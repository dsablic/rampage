//! What a decoder must know of Thumb-1 code beyond its instructions: far jumps and switch helpers.
//!
//! Far jumps: its `b` reaches 2 KiB, so in a larger function compilers write `bl label` for a jump
//! further away: the function has saved `lr`, and nothing returns. Taken for a call, each such label becomes a function
//! and its function falls apart.
//!
//! The code at the label tells it from a function. A `bl` whose target is out of `b`'s reach is a far jump when some
//! path from the target does what no function's own code does before saving anything (see [`ThumbFrame`]): it reads a
//! callee-saved register or pops words nobody pushed, or leads to another far jump's target. Code that saves `lr`, or
//! moves to another stack, starts a function whatever follows.
//!
//! Switch helpers ([`SwitchHelper`]) are few instructions that every libgcc has had since 2007: they are known by them.

use std::collections::{BTreeMap, BTreeSet};

use crate::thumb_frame::ThumbFrame;
use crate::{Binary, SymbolKind};
use rampage_arch::{Arch, SwitchHelper};

/// Least distance of a far jump. `b` reaches 2,046 bytes ahead; compilers add up their estimate of the code between,
/// so a jump somewhat nearer is already far (1,972 bytes is the nearest seen).
const LEAST_DISTANCE: u64 = 1900;
/// Instructions followed from one target.
const MAX_WALK: usize = 400;
/// Targets judged; an image with more is not Thumb-1 firmware.
const MAX_TARGETS: usize = 1 << 17;

/// The code of libgcc's `__gnu_thumb1_case_*`.
const HELPERS: [(SwitchHelper, &[u16]); 5] = [
    (SwitchHelper::SignedBytes, &[0xB402, 0x4671, 0x0849, 0x0049, 0x5609, 0x0049, 0x448E, 0xBC02, 0x4770]),
    (SwitchHelper::Bytes, &[0xB402, 0x4671, 0x0849, 0x0049, 0x5C09, 0x0049, 0x448E, 0xBC02, 0x4770]),
    (SwitchHelper::SignedHalves, &[0xB403, 0x4671, 0x0849, 0x0040, 0x0049, 0x5E09, 0x0049, 0x448E, 0xBC03, 0x4770]),
    (SwitchHelper::Halves, &[0xB403, 0x4671, 0x0849, 0x0040, 0x0049, 0x5A09, 0x0049, 0x448E, 0xBC03, 0x4770]),
    (SwitchHelper::Words, &[0xB403, 0x4671, 0x3102, 0x0889, 0x0080, 0x0089, 0x5808, 0x1840, 0x4686, 0xBC03, 0x46F7]),
];

/// What [`find`] found, each sorted by address.
#[derive(Debug, Clone, Default)]
pub(crate) struct Thumb1 {
    /// See [`rampage_arch::Target::far_jumps`].
    pub(crate) far_jumps: std::sync::Arc<[u64]>,
    /// See [`rampage_arch::Target::switch_helpers`].
    pub(crate) switch_helpers: std::sync::Arc<[(u64, SwitchHelper)]>,
}

/// The far jumps and switch helpers of `binary`. None unless its code is Thumb-1: as the build attributes say, or,
/// without them, when hardly any of it saves registers with a 32-bit instruction.
pub(crate) fn find(binary: &Binary, thumb1: Option<bool>) -> Thumb1 {
    if binary.arch != Arch::Arm || thumb1 == Some(false) || binary.thumb.is_empty() {
        return Thumb1::default();
    }
    let mut helpers: BTreeMap<u64, SwitchHelper> = BTreeMap::new();
    let code = Code { binary, big_endian: binary.target().big_endian };
    let mut sites: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let (mut narrow, mut wide) = (0usize, 0usize);
    for range in binary.code_ranges() {
        for thumb in &binary.thumb {
            let start = range.start.max(thumb.start).next_multiple_of(2);
            let end = range.end.min(thumb.end);
            if start >= end {
                continue;
            }
            let Some(bytes) = binary.read_to_segment_end(start) else { continue };
            let length = usize::try_from(end - start).unwrap_or(usize::MAX).min(bytes.len());
            let halves = bytes[..length].as_chunks::<2>().0;
            for (index, pair) in halves.windows(2).enumerate() {
                let (first, second) = (code.half(pair[0]), code.half(pair[1]));
                narrow += usize::from(first & 0xFF00 == 0xB500);
                wide += usize::from(first == 0xE92D && second & 0xE000 == 0x4000);
                let site = start + 2 * index as u64;
                if first & 0xFFFE == 0xB402 && second == 0x4671 {
                    let is = |code_of: &[u16]| {
                        halves[index..].len() >= code_of.len()
                            && code_of.iter().zip(&halves[index..]).all(|(&op, &bytes)| op == code.half(bytes))
                    };
                    helpers.extend(HELPERS.iter().find(|(_, code)| is(code)).map(|&(helper, _)| (site, helper)));
                }
                if let Some(target) = call_target(site, first, second)
                    && target.abs_diff(site + 4) >= LEAST_DISTANCE
                {
                    sites.entry(target).or_default().push(site);
                }
            }
        }
    }
    if thumb1.is_none() && wide * 64 > narrow || sites.len() > MAX_TARGETS {
        return Thumb1::default();
    }
    let functions: BTreeSet<u64> = binary
        .symbols
        .iter()
        .filter(|symbol| symbol.kind == SymbolKind::Function)
        .map(|symbol| symbol.address)
        .chain(binary.function_starts.iter().copied())
        .chain(binary.entry)
        .map(|start| start & !1)
        .collect();
    sites.retain(|target, _| binary.is_code(*target) && !functions.contains(target));
    let mut labels: BTreeSet<u64> = BTreeSet::new();
    let mut open: Vec<u64> = sites.keys().copied().collect();
    loop {
        let before = labels.len();
        open.retain(|&target| {
            let label = code.is_label(target, &labels, &helpers);
            if label {
                labels.insert(target);
            }
            !label
        });
        if labels.len() == before {
            break;
        }
    }
    let mut found: Vec<u64> = labels.iter().flat_map(|label| &sites[label]).copied().collect();
    found.sort_unstable();
    Thumb1 { far_jumps: found.into(), switch_helpers: helpers.into_iter().collect() }
}

/// Where the `bl` of these halfwords at `address` leads.
fn call_target(address: u64, first: u16, second: u16) -> Option<u64> {
    if first & 0xF800 != 0xF000 || second & 0xD000 != 0xD000 {
        return None;
    }
    let (first, second) = (u32::from(first), u32::from(second));
    let sign = first >> 10 & 1;
    let bit = |shift: u32| (second >> shift ^ sign ^ 1) & 1;
    let offset = sign << 24 | bit(13) << 23 | bit(11) << 22 | (first & 0x3FF) << 12 | (second & 0x7FF) << 1;
    let offset = i64::from((offset << 7).cast_signed() >> 7);
    address.checked_add(4)?.checked_add_signed(offset)
}

struct Code<'a> {
    binary: &'a Binary,
    big_endian: bool,
}

impl Code<'_> {
    fn half(&self, bytes: [u8; 2]) -> u16 {
        if self.big_endian { u16::from_be_bytes(bytes) } else { u16::from_le_bytes(bytes) }
    }

    fn at(&self, address: u64) -> Option<u16> {
        if !self.binary.is_code(address) {
            return None;
        }
        Some(self.half(self.binary.read(address, 2)?.try_into().ok()?))
    }

    /// Whether the code at `target` belongs to a function that began elsewhere, where `labels` are known to.
    /// A call to one of `helpers` ends a path: a table follows it.
    fn is_label(&self, target: u64, labels: &BTreeSet<u64>, helpers: &BTreeMap<u64, SwitchHelper>) -> bool {
        let mut seen: BTreeMap<u64, ThumbFrame> = BTreeMap::new();
        // Each with the frame there, and whether a call lies before it: the code after one that does not return is
        // another function's or data, so what it does there says nothing against `target`.
        let mut paths = vec![(target, ThumbFrame::default(), false)];
        let mut steps = 0;
        while let Some((mut at, mut frame, mut called)) = paths.pop() {
            loop {
                if at != target && labels.contains(&at) {
                    return true;
                }
                steps += 1;
                if steps > MAX_WALK {
                    return false;
                }
                match seen.entry(at) {
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert(frame);
                    }
                    std::collections::btree_map::Entry::Occupied(mut entry) => {
                        if !entry.get_mut().join(frame) {
                            break;
                        }
                        frame = *entry.get();
                    }
                }
                let Some(op) = self.at(at) else { break };
                if op >= 0xE800 {
                    let Some(second) = self.at(at + 2) else { break };
                    if let Some(to) = call_target(at, op, second) {
                        if labels.contains(&to) {
                            return true;
                        }
                        if helpers.contains_key(&to) {
                            break;
                        }
                        called = true;
                    } else if op & 0xFF80 != 0xF380 {
                        // Thumb-1 has no other 32-bit instructions than `mrs`, `msr` and the barriers.
                        if called {
                            break;
                        }
                        return false;
                    }
                    at += 4;
                    continue;
                }
                let next = at + 2;
                match op {
                    // push {..., lr}
                    0xB500..=0xB5FF if called => break,
                    0xB500..=0xB5FF => return false,
                    // bkpt; udf and svc end or suspend a path in ways that say nothing.
                    0xBE00..=0xBEFF | 0xDE00..=0xDFFF => break,
                    // b.cond
                    0xD000..=0xDDFF => {
                        let offset = i64::from(op.to_le_bytes()[0].cast_signed()) * 2;
                        if let Some(to) = (at + 4).checked_add_signed(offset) {
                            paths.push((to, frame, called));
                        }
                        at = next;
                        continue;
                    }
                    // b
                    0xE000..=0xE7FF => {
                        let offset = i64::from((op << 5).cast_signed() >> 5) * 2;
                        let Some(to) = (at + 4).checked_add_signed(offset) else { break };
                        at = to;
                        continue;
                    }
                    // bx, blx: a lone `bx r4` is a call's helper (`_call_via_r4`).
                    0x4700..=0x47FF => {
                        if at != target && !frame.may_read(op >> 3 & 15) {
                            return true;
                        }
                        if op & 0x80 == 0 {
                            break;
                        }
                        called = true;
                        at = next;
                        continue;
                    }
                    _ => {}
                }
                // mov sp, rN: from a saved register it takes back its function's frame, else it changes stacks.
                let to_stack = op & 0xFF87 == 0x4685;
                if to_stack && frame.may_read(op >> 3 & 15) {
                    return false;
                }
                if !frame.step(op, None) {
                    return true;
                }
                // pop {..., pc} and mov pc, rN
                if op & 0xFF00 == 0xBD00 || op & 0xFF87 == 0x4687 {
                    break;
                }
                at = next;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RawCodeOptions, RawProfile};

    /// `bl` from `site` to `target`.
    fn bl(site: u64, target: u64) -> [u16; 2] {
        let offset = target.wrapping_sub(site + 4) as u32;
        let (sign, i1, i2) = (offset >> 24 & 1, offset >> 23 & 1, offset >> 22 & 1);
        let first = 0xF000 | sign << 10 | offset >> 12 & 0x3FF;
        let second = 0xD000 | (i1 ^ sign ^ 1) << 13 | (i2 ^ sign ^ 1) << 11 | offset >> 1 & 0x7FF;
        [first as u16, second as u16]
    }

    /// The far jumps of an image whose function at 0 saves r4 and lr and does `bl` at 2 to `code`, placed at `target`.
    fn far(target: u64, code: &[u16]) -> Vec<u64> {
        thumb1(target, code).far_jumps.to_vec()
    }

    fn thumb1(target: u64, code: &[u16]) -> rampage_arch::Target {
        let mut image = vec![0x46C0u16; 0x1000];
        image[0] = 0xB510;
        image[1..3].copy_from_slice(&bl(2, target));
        image[target as usize / 2..][..code.len()].copy_from_slice(code);
        let bytes = image.iter().flat_map(|half| half.to_le_bytes()).collect();
        let options = RawCodeOptions {
            profile: RawProfile::CortexM,
            base: 0,
            entry: Some(0),
            seeds: Vec::new(),
            vector_table: None,
            pointer_tables: false,
            vector_table_search: false,
        };
        Binary::from_raw_code(bytes, options).unwrap().target()
    }

    #[test]
    fn a_bl_to_code_of_the_same_function_is_a_jump() {
        assert_eq!(call_target(2, bl(2, 0x900)[0], bl(2, 0x900)[1]), Some(0x900));
        assert_eq!(call_target(0x900, bl(0x900, 2)[0], bl(0x900, 2)[1]), Some(2));
        // movs r0, r4; pop {r4, pc}: reads what the function saved, and pops it.
        assert_eq!(far(0x900, &[0x0020, 0xBD10]), [2]);
        // movs r0, #1; pop {r4, pc}
        assert_eq!(far(0x900, &[0x2001, 0xBD10]), [2]);
        // mov sp, r7; pop {r4, pc}: a function with a frame pointer returns.
        assert_eq!(far(0x900, &[0x46BD, 0xBD10]), [2]);
        // Past a call and one arm of an `if`: cmp r0, #0; beq +2; bl 0x40; movs r0, r5.
        let [first, second] = bl(0x904, 0x40);
        assert_eq!(far(0x900, &[0x2800, 0xD001, first, second, 0x0028, 0xBD10]), [2]);
        // Within reach of `b` it is a call, whatever the code there does.
        assert_eq!(far(0x700, &[0x0020, 0xBD10]), [] as [u64; 0]);
    }

    #[test]
    fn switch_helpers_are_known_by_their_code() {
        for (helper, code) in HELPERS {
            assert_eq!(*thumb1(0x900, code).switch_helpers, [(0x900, helper)]);
            assert_eq!(thumb1(0x900, &code[..code.len() - 1]).switch_helpers.len(), 0);
        }
    }

    #[test]
    fn a_bl_to_a_function_is_a_call() {
        let calls = |code: &[u16]| assert_eq!(far(0x900, code), [] as [u64; 0], "{code:x?}");
        // movs r0, #1; bx lr
        calls(&[0x2001, 0x4770]);
        // movs r3, #0; push {r4, lr}; movs r4, r0; pop {r4, pc}: scheduled before the push.
        calls(&[0x2300, 0xB510, 0x0004, 0xBD10]);
        // push {r4}; movs r4, r0; pop {r4}; bx lr
        calls(&[0xB410, 0x0004, 0xBC10, 0x4770]);
        // nop (mov r8, r8); subs r0, #1; bne -2; bx lr
        calls(&[0x46C0, 0x3801, 0xD1FC, 0x4770]);
        // bx r4: `_call_via_r4`.
        calls(&[0x4720]);
        // stmia r0!, {r4-r7}; mov r1, r8; bx lr: `setjmp`.
        calls(&[0xC0F0, 0x4641, 0x4770]);
        // mov sp, r2; pop {r4, pc}: takes another stack.
        calls(&[0x4695, 0xBD10]);
        // ldr.w r0, [r4]: no Thumb-1 code.
        calls(&[0xF8D4, 0x0000, 0x4770]);
    }
}
