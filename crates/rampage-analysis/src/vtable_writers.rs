//! Function starts found through the vtables RTTI names: code that loads a vtable's address point from a 32-bit
//! ARM literal pool. Constructors are reached through calls discovery may never see (a factory reached through a
//! function pointer, a static initializer table), so a class's constructor can sit in an undiscovered gap while its
//! vtable's slots are all found. A literal-pool word equal to a vtable's address point is evidence of code that
//! stores the vptr: the instruction that loads it, and the prologue it follows, are offered as a function start.
//!
//! Only a load in a gap (code no discovered block holds) counts, and only a start that is a `push {…, lr}` (or up
//! to two literal loads before one) right after a boundary: a discovered block's end, an unconditional branch or
//! return, padding, or a word discovered code loads as a literal. Every instruction from that start to the load
//! must decode, none of them an unconditional branch or return or a literal-pool word. A start that a branch
//! earlier in the same gap targets (a shrink-wrapped slow path after an early `bx lr`) is not offered, nor one
//! strictly inside an `.ARM.exidx` range with an `.ARM.extab` entry of its own (one function's range).

use std::collections::{BTreeMap, BTreeSet};

use rampage_arch::{Arch, Disassembler, Flow};
use rampage_loaders::{Binary, ExidxRange, exidx_allows};

use crate::discover::{Program, XrefKind};

/// Most pool words judged in one image.
const MAX_POOLS: usize = 65_536;
/// Farthest a prologue may lie before the load (a long constructor's body).
const MAX_PROLOGUE_DISTANCE: u64 = 16 * 1024;
/// Literal loads a function may make before its `push` (`ldr r3, =vtable; push {r4, lr}`).
const MAX_PRE_PROLOGUE_LOADS: usize = 2;
/// `push` instructions tried per load, nearest first.
const MAX_PUSH_CANDIDATES: usize = 4;
/// How far before a start the same gap is searched for a branch into it.
const MAX_BRANCH_SEARCH: u64 = 4 * 1024;

/// What [`gap_seeds`] offers.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct GapSeeds {
    /// Function starts with their Thumb mode, sorted.
    pub seeds: Vec<(u64, bool)>,
    /// More than [`MAX_POOLS`] candidate pool words: later ones were not judged.
    pub pools_truncated: bool,
}

/// Discovered code as disjoint, sorted `[start, end)` intervals.
pub(crate) struct Covered(Vec<(u64, u64)>);

impl Covered {
    pub(crate) fn of(program: &Program) -> Self {
        let mut blocks: Vec<(u64, u64)> = program
            .functions
            .iter()
            .flat_map(|function| function.blocks.iter().map(|block| (block.start, block.end)))
            .collect();
        blocks.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(blocks.len());
        for (start, end) in blocks {
            match merged.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        Self(merged)
    }

    pub(crate) fn contains(&self, address: u64) -> bool {
        let index = self.0.partition_point(|&(start, _)| start <= address);
        index > 0 && address < self.0[index - 1].1
    }

    /// Whether a discovered block ends exactly at `address`.
    fn ends_at(&self, address: u64) -> bool {
        let index = self.0.partition_point(|&(start, _)| start < address);
        index > 0 && self.0[index - 1].1 == address
    }
}

pub(crate) struct Code<'a> {
    binary: &'a Binary,
    instructions_big_endian: bool,
    data_big_endian: bool,
}

impl Code<'_> {
    fn word(&self, address: u64) -> Option<u32> {
        let bytes: [u8; 4] = self.binary.code_from(address)?.get(..4)?.try_into().ok()?;
        Some(if self.data_big_endian { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) })
    }

    fn instruction_word(&self, address: u64) -> Option<u32> {
        let bytes: [u8; 4] = self.binary.code_from(address)?.get(..4)?.try_into().ok()?;
        Some(if self.instructions_big_endian { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) })
    }

    pub(crate) fn halfword(&self, address: u64) -> Option<u16> {
        let bytes: [u8; 2] = self.binary.code_from(address)?.get(..2)?.try_into().ok()?;
        Some(if self.instructions_big_endian { u16::from_be_bytes(bytes) } else { u16::from_le_bytes(bytes) })
    }
}

/// The literal an A32 `ldr rN, [pc, #±imm12]` at `at` loads from.
fn a32_literal(word: u32, at: u64) -> Option<u64> {
    if word & 0x0F7F_0000 != 0x051F_0000 || word >> 28 == 0xF {
        return None;
    }
    let base = at.checked_add(8)?;
    let offset = u64::from(word & 0xFFF);
    if word & (1 << 23) != 0 { base.checked_add(offset) } else { base.checked_sub(offset) }
}

/// The literal a T16 `ldr rN, [pc, #imm8*4]` or T32 `ldr.w rN, [pc, #±imm12]` at `at` loads from.
fn t32_literal(code: &Code, at: u64) -> Option<u64> {
    let first = code.halfword(at)?;
    let base = (at.checked_add(4)?) & !3;
    if first & 0xF800 == 0x4800 {
        return base.checked_add(u64::from(first & 0xFF) * 4);
    }
    if first & 0xFF7F == 0xF85F {
        let offset = u64::from(code.halfword(at + 2)? & 0xFFF);
        return if first & 0x80 != 0 { base.checked_add(offset) } else { base.checked_sub(offset) };
    }
    None
}

/// A `push {…, lr}`: A32 `stmdb sp!` or `str lr, [sp, #-4]!`, T16 `push` with LR, T32 `push.w` with LR.
pub(crate) fn is_push(code: &Code, at: u64, thumb: bool) -> bool {
    if thumb {
        let Some(first) = code.halfword(at) else { return false };
        first & 0xFF00 == 0xB500
            || (first == 0xE92D && code.halfword(at + 2).is_some_and(|second| second & 0x4000 != 0))
    } else {
        code.instruction_word(at)
            .is_some_and(|word| (word & 0xFFFF_0000 == 0xE92D_0000 && word & 0x4000 != 0) || word == 0xE52D_E004)
    }
}

/// Fill between functions: zero, or a `nop` (A32 `nop`/`mov r0, r0`, T16 `nop`/`mov r8, r8`).
fn is_padding(code: &Code, at: u64, thumb: bool) -> bool {
    if thumb {
        code.halfword(at).is_some_and(|half| matches!(half, 0 | 0xBF00 | 0x46C0))
    } else {
        code.instruction_word(at).is_some_and(|word| matches!(word, 0 | 0xE320_F000 | 0xE1A0_0000))
    }
}

pub(crate) struct Finder<'a> {
    pub(crate) code: Code<'a>,
    program: &'a Program,
    pub(crate) covered: Covered,
    decoder: &'a mut dyn Disassembler,
    /// [`Binary::arm_exidx_ranges`].
    exidx: &'a [ExidxRange],
}

/// Whether a flow ends straight-line execution: nothing after it is reached by falling through.
pub(crate) fn ends_flow(flow: Flow, conditional: bool) -> bool {
    !conditional && matches!(flow, Flow::Jump(_) | Flow::Return | Flow::IndirectJump | Flow::Halt)
}

impl<'a> Finder<'a> {
    pub(crate) fn new(binary: &'a Binary, program: &'a Program, decoder: &'a mut dyn Disassembler) -> Self {
        let target = binary.target();
        let code = Code { binary, instructions_big_endian: target.big_endian, data_big_endian: target.data_big_endian };
        Self { code, program, covered: Covered::of(program), decoder, exidx: &binary.arm_exidx_ranges }
    }

    /// One instruction decoded in `thumb` mode, with its length.
    pub(crate) fn decode(&mut self, at: u64, thumb: bool) -> Option<(Flow, bool, u64, Option<u64>)> {
        let bytes = self.code.binary.code_from(at)?;
        let bytes = &bytes[..bytes.len().min(4)];
        self.decoder.set_code_modes(&[(at, thumb)]);
        self.decoder.begin_run();
        let insn = self.decoder.decode(bytes, at);
        Some((insn.flow, insn.conditional, u64::from(insn.len), insn.data_ref))
    }

    /// Whether the code at `start` cannot be reached by falling through from what precedes it.
    fn follows_boundary(&mut self, start: u64, thumb: bool) -> bool {
        if self.covered.ends_at(start) {
            return true;
        }
        let unit = if thumb { 2 } else { 4 };
        let Some(previous) = start.checked_sub(unit) else { return true };
        if self.code.binary.code_from(previous).is_none() || is_padding(&self.code, previous, thumb) {
            return true;
        }
        // A literal discovered code loads (the previous function's pool).
        let literal = |at: u64| self.program.xrefs_to(at).iter().any(|xref| xref.kind == XrefKind::Data);
        if literal(previous) || (thumb && previous >= 2 && literal(previous - 2)) {
            return true;
        }
        // A pool word an undiscovered function before it loads: an `ldr rN, [pc, #imm]` within reach names it.
        let pool = previous & !3;
        if self.loaded_literal(pool, thumb) {
            return true;
        }
        // A T32 instruction ends at `start` too when the halfword before it is its second half.
        let candidates: &[u64] = if thumb { &[2, 4] } else { &[4] };
        for &back in candidates {
            let Some(at) = start.checked_sub(back) else { continue };
            if let Some((flow, conditional, len, _)) = self.decode(at, thumb)
                && at + len == start
                && ends_flow(flow, conditional)
            {
                return true;
            }
        }
        false
    }

    /// Whether a literal load (A32, or T16/T32 in Thumb code) up to 4 KiB before `pool` reads it.
    fn loaded_literal(&self, pool: u64, thumb: bool) -> bool {
        let low = pool.saturating_sub(4096 + 8);
        if thumb {
            let mut at = low.next_multiple_of(2);
            while at < pool {
                if t32_literal(&self.code, at) == Some(pool) {
                    return true;
                }
                at += 2;
            }
        } else {
            let mut at = low.next_multiple_of(4);
            while at < pool {
                if self.code.instruction_word(at).and_then(|word| a32_literal(word, at)) == Some(pool) {
                    return true;
                }
                at += 4;
            }
        }
        false
    }

    /// The literal-pool words loads in `[low, high)` read, within that range.
    fn literals_in(&self, low: u64, high: u64, thumb: bool) -> BTreeSet<u64> {
        let mut literals = BTreeSet::new();
        let first = low.saturating_sub(4096 + 8);
        if thumb {
            let mut at = first.next_multiple_of(2);
            while at < high {
                if let Some(literal) = t32_literal(&self.code, at).filter(|literal| (low..high).contains(literal)) {
                    literals.insert(literal);
                }
                at += 2;
            }
        } else {
            let mut at = first.next_multiple_of(4);
            while at < high {
                if let Some(literal) = self
                    .code
                    .instruction_word(at)
                    .and_then(|word| a32_literal(word, at))
                    .filter(|literal| (low..high).contains(literal))
                {
                    literals.insert(literal);
                }
                at += 4;
            }
        }
        literals
    }

    /// Whether straight-line code runs from `start` to `load`: every instruction decodes, none ends the flow (an
    /// unconditional branch or return), and none is a literal-pool word in `literals`.
    fn runs_to(&mut self, start: u64, load: u64, thumb: bool, literals: &BTreeSet<u64>) -> bool {
        let mut at = start;
        while at < load {
            if literals.contains(&(at & !3)) {
                return false;
            }
            match self.decode(at, thumb) {
                Some((Flow::Invalid, ..)) | Some((.., 0, _)) | None => return false,
                Some((flow, conditional, len, _)) => {
                    if ends_flow(flow, conditional) {
                        return false;
                    }
                    at += len;
                }
            }
        }
        at == load
    }

    /// Whether the halfword at `at` is the second half of a T32 instruction: a halfword from 0xE800 up opens one unless
    /// it is itself a second half, and any lower one ends an instruction, so the length of the run of high halfwords
    /// just before `at` says which.
    fn second_half(&self, at: u64) -> bool {
        let mut second = false;
        let mut before = at;
        while let Some(previous) = before.checked_sub(2)
            && self.code.halfword(previous).is_some_and(|half| half >= 0xE800)
        {
            second = !second;
            before = previous;
        }
        second
    }

    /// Whether a branch in the undiscovered code just before `start` (the same gap) targets `[start, load]`:
    /// then `start` is a block of an earlier function, not a function's entry.
    fn branched_into(&mut self, start: u64, load: u64, thumb: bool) -> bool {
        let unit = if thumb { 2 } else { 4 };
        let lowest = start.saturating_sub(MAX_BRANCH_SEARCH);
        let mut at = start;
        while let Some(previous) = at.checked_sub(unit).filter(|&previous| previous >= lowest) {
            if self.covered.contains(previous) || self.code.binary.code_from(previous).is_none() {
                break;
            }
            at = previous;
            if thumb && self.second_half(at) {
                continue;
            }
            if let Some((Flow::Jump(target) | Flow::ConditionalJump(target), ..)) = self.decode(at, thumb)
                && (start..=load).contains(&target)
            {
                return true;
            }
        }
        false
    }

    /// Whether a function may start at `start`, the beginning of straight-line code reaching `load`.
    pub(crate) fn admits(&mut self, start: u64, load: u64, thumb: bool) -> bool {
        exidx_allows(self.exidx, start)
            && self.follows_boundary(start, thumb)
            && !self.branched_into(start, load, thumb)
    }

    /// The function start a load in a gap belongs to: a `push {…, lr}` before it (the nearest few tried in turn),
    /// with straight-line code to it, that follows a boundary, with at most two literal loads before the push.
    fn start_of(&mut self, load: u64, thumb: bool, pool: u64) -> Option<u64> {
        match self.decode(load, thumb) {
            Some((Flow::Next, _, _, Some(loaded))) if loaded == pool => {}
            _ => return None,
        }
        let unit = if thumb { 2 } else { 4 };
        let lowest = load.saturating_sub(MAX_PROLOGUE_DISTANCE);
        let literals = self.literals_in(lowest, load, thumb);
        let mut pushes = Vec::new();
        let mut at = load;
        while pushes.len() < MAX_PUSH_CANDIDATES {
            let Some(previous) = at.checked_sub(unit).filter(|&previous| previous >= lowest) else { break };
            at = previous;
            if self.covered.contains(at) || literals.contains(&(at & !3)) {
                break;
            }
            // A32 only: an instruction that ends the flow bounds the search (a Thumb halfword may be a second
            // half; `runs_to` judges those).
            if !thumb
                && let Some((flow, conditional, ..)) = self.decode(at, false)
                && ends_flow(flow, conditional)
            {
                break;
            }
            if is_push(&self.code, at, thumb) {
                pushes.push(at);
            }
        }
        for push in pushes {
            if !self.runs_to(push, load, thumb, &literals) {
                // A farther push reaches the load only through this code too.
                return None;
            }
            if let Some(start) = self.start_before(push, load, thumb) {
                return Some(start);
            }
        }
        None
    }

    /// `push` itself, or one of at most two literal loads just before it, when it is admitted as a start.
    fn start_before(&mut self, push: u64, load: u64, thumb: bool) -> Option<u64> {
        let unit = if thumb { 2 } else { 4 };
        let mut start = push;
        for _ in 0..=MAX_PRE_PROLOGUE_LOADS {
            if self.admits(start, load, thumb) {
                return Some(start);
            }
            // `ldr rN, [pc, #imm]` before the push (A32 or T16; the T32 form is wider than one unit).
            let previous = start.checked_sub(unit)?;
            let literal = if thumb {
                self.code.halfword(previous).is_some_and(|half| half & 0xF800 == 0x4800)
            } else {
                self.code.instruction_word(previous).is_some_and(|word| a32_literal(word, previous).is_some())
            };
            if !literal || self.covered.contains(previous) {
                return None;
            }
            start = previous;
        }
        None
    }
}

/// Function starts (with their Thumb mode) for code in undiscovered gaps that loads one of `address_points` (the
/// address points of vtables RTTI names) from a literal pool. 32-bit ARM only; empty elsewhere.
pub fn gap_seeds(
    binary: &Binary,
    program: &Program,
    address_points: &BTreeSet<u64>,
    decoder: &mut dyn Disassembler,
) -> GapSeeds {
    if binary.arch != Arch::Arm || address_points.is_empty() {
        return GapSeeds::default();
    }
    let target = binary.target();
    let code = Code { binary, instructions_big_endian: target.big_endian, data_big_endian: target.data_big_endian };
    // Thumb code exists when the profile has no A32, discovery decoded some, or a vtable slot has the Thumb bit (a
    // stripped image's loader knows no Thumb ranges).
    let thumb_code = target.m_profile
        || program.code_modes.iter().any(|&(_, thumb)| thumb)
        || address_points.iter().any(|&point| code.word(point).is_some_and(|slot| slot & 1 == 1));
    let covered = Covered::of(program);
    // Pool words in gaps: aligned words holding an address point, or the vtable's start two words before it (Clang
    // loads `_ZTV…` and adds 8).
    let address_points: BTreeSet<u64> =
        address_points.iter().flat_map(|&point| [Some(point), point.checked_sub(8)]).flatten().collect();
    let address_points = &address_points;
    let mut pools = Vec::new();
    let mut pools_truncated = false;
    'ranges: for range in binary.code_ranges() {
        let mut at = range.start.next_multiple_of(4);
        while at.saturating_add(4) <= range.end {
            if code.word(at).is_some_and(|word| address_points.contains(&u64::from(word))) && !covered.contains(at) {
                if pools.len() >= MAX_POOLS {
                    pools_truncated = true;
                    break 'ranges;
                }
                pools.push(at);
            }
            at += 4;
        }
    }
    // Every literal load of a pool word, found in one pass over the code rather than a window around each pool
    // (a load reaches at most 4 KiB from its pool either way): A32 loads, then Thumb ones where Thumb code may be.
    let pool_set: BTreeSet<u64> = pools.iter().copied().collect();
    let mut loads: BTreeMap<u64, Vec<(u64, bool)>> = BTreeMap::new();
    if !target.m_profile {
        for range in binary.code_ranges() {
            let mut at = range.start.next_multiple_of(4);
            while at < range.end {
                if let Some(pool) = code.instruction_word(at).and_then(|word| a32_literal(word, at))
                    && pool_set.contains(&pool)
                    && !covered.contains(at)
                {
                    loads.entry(pool).or_default().push((at, false));
                }
                at += 4;
            }
        }
    }
    if thumb_code || pools.iter().any(|&pool| target.is_thumb(pool)) {
        for range in binary.code_ranges() {
            let mut at = range.start.next_multiple_of(2);
            while at < range.end {
                if let Some(pool) = t32_literal(&code, at)
                    && pool_set.contains(&pool)
                    && (thumb_code || target.is_thumb(pool))
                    && !covered.contains(at)
                {
                    loads.entry(pool).or_default().push((at, true));
                }
                at += 2;
            }
        }
    }
    let mut finder = Finder { code, program, covered, decoder, exidx: &binary.arm_exidx_ranges };
    let mut starts = BTreeSet::new();
    for pool in pools {
        let loads = loads.remove(&pool).unwrap_or_default();
        for (load, thumb) in loads {
            if let Some(start) = finder.start_of(load, thumb, pool) {
                starts.insert((start, thumb));
            }
        }
    }
    let known: BTreeSet<u64> = program.functions.iter().map(|function| function.address).collect();
    GapSeeds { seeds: starts.into_iter().filter(|(start, _)| !known.contains(start)).collect(), pools_truncated }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A little-endian ARM snapshot holding `bytes` at 0x1000.
    fn snapshot(bytes: &[u8]) -> Binary {
        let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        let snapshot = format!(
            r#"{{"format": "rampage-snapshot-v1", "arch": "arm", "big_endian": false,
                "provenance": "owned synthetic vtable writer fixture",
                "regions": [{{"name": "text", "address": "0x1000", "permissions": "r-x", "bytes": "{hex}"}}]}}"#
        );
        Binary::from_snapshot_bytes(snapshot.into_bytes()).unwrap()
    }

    /// An A32 image of `words` at 0x1000, then the address point 0x3008 as a last word.
    fn a32(words: &[u32]) -> Binary {
        let bytes: Vec<u8> = words.iter().chain([&0x0000_3008u32]).flat_map(|word| word.to_le_bytes()).collect();
        snapshot(&bytes)
    }

    /// A discovered leaf at 0x1000, then undiscovered code whose literal pool holds the address point 0x3008;
    /// `before_push` is the word ahead of the second `push`.
    fn image(before_push: u32) -> Binary {
        a32(&[
            0xE12F_FF1E, // 0x1000 bx lr (discovered)
            0xE92D_4010, // 0x1004 push {r4, lr}
            0xE59F_3004, // 0x1008 ldr r3, [pc, #4] -> 0x1014
            0xE580_3000, // 0x100c str r3, [r0]
            0xE8BD_8010, // 0x1010 pop {r4, pc}
            0x0000_3008, // 0x1014 pool: the address point
            0xE350_0000, // 0x1018 cmp r0, #0
            before_push, // 0x101c
            0xE92D_4010, // 0x1020 push {r4, lr}
            0xE59F_3004, // 0x1024 ldr r3, [pc, #4] -> 0x1030
            0xE8BD_8010, // 0x1028 pop {r4, pc}
            0x0000_3008, // 0x102c
        ])
    }

    fn seeds(binary: &Binary) -> Vec<(u64, bool)> {
        let program = crate::discover::discover(binary, || binary.decoder().unwrap(), &[0x1000]);
        let mut decoder = binary.decoder().unwrap();
        gap_seeds(binary, &program, &BTreeSet::from([0x3008]), decoder.as_mut()).seeds
    }

    #[test]
    fn a_vtable_load_in_a_gap_offers_its_prologue_only_after_a_boundary() {
        // The second push follows a conditional return: a shrink-wrapped prologue, not a start.
        let starts = seeds(&image(0x012F_FF1E));
        assert_eq!(starts, vec![(0x1004, false)]);
        // After an unconditional branch it is one.
        let starts = seeds(&image(0xEAFF_FFFE));
        assert_eq!(starts, vec![(0x1004, false), (0x1020, false)]);
    }

    /// Review of the ninth run's change: a slow path after an unconditional early return still follows a boundary,
    /// but a branch before it in the same gap targets it.
    #[test]
    fn a_shrink_wrapped_slow_path_after_an_early_return_is_no_start() {
        let binary = a32(&[
            0xE12F_FF1E, // 0x1000 bx lr (discovered)
            0xE590_3000, // 0x1004 ldr r3, [r0]
            0xE353_0000, // 0x1008 cmp r3, #0
            0x0A00_0000, // 0x100c beq 0x1014
            0xE12F_FF1E, // 0x1010 bx lr
            0xE92D_4010, // 0x1014 push {r4, lr}
            0xE59F_3004, // 0x1018 ldr r3, [pc, #4] -> 0x1024
            0xE580_3000, // 0x101c str r3, [r0]
            0xE8BD_8010, // 0x1020 pop {r4, pc}
        ]);
        assert_eq!(seeds(&binary), vec![]);
    }

    /// A leaf that loads the vtable with no `push` of its own is not walked back past the previous function's
    /// return to that function's prologue.
    #[test]
    fn a_leaf_load_does_not_borrow_the_previous_functions_prologue() {
        let binary = a32(&[
            0xE12F_FF1E, // 0x1000 bx lr (discovered)
            0xE92D_4010, // 0x1004 push {r4, lr}
            0xE1A0_4000, // 0x1008 mov r4, r0
            0xE8BD_8010, // 0x100c pop {r4, pc}
            0xE59F_2004, // 0x1010 ldr r2, [pc, #4] -> 0x101c
            0xE580_2000, // 0x1014 str r2, [r0]
            0xE12F_FF1E, // 0x1018 bx lr
        ]);
        assert_eq!(seeds(&binary), vec![]);
        // Nor past a literal-pool word: the same leaf after a pool word an earlier load reads.
        let binary = a32(&[
            0xE12F_FF1E, // 0x1000 bx lr (discovered)
            0xE92D_4010, // 0x1004 push {r4, lr}
            0xE59F_0000, // 0x1008 ldr r0, [pc, #0] -> 0x1010
            0xEAFF_FFFE, // 0x100c b .
            0xE1A0_0000, // 0x1010 pool word (it decodes as `mov r0, r0`)
            0xE59F_2004, // 0x1014 ldr r2, [pc, #4] -> 0x1020
            0xE580_2000, // 0x1018 str r2, [r0]
            0xE12F_FF1E, // 0x101c bx lr
        ]);
        assert_eq!(seeds(&binary), vec![]);
    }

    /// Where `.ARM.exidx` gives a range with an entry of its own, a start strictly inside it is refused; a range
    /// with an inline descriptor may be several merged functions.
    #[test]
    fn a_start_inside_one_functions_unwind_range_is_refused() {
        let mut binary = image(0xEAFF_FFFE);
        let range = |start, own_entry| ExidxRange { start, own_entry, thumb: false };
        binary.arm_exidx_ranges = vec![range(0x1000, false), range(0x1004, true)];
        assert_eq!(seeds(&binary), vec![(0x1004, false)]);
        binary.arm_exidx_ranges = vec![range(0x1000, false), range(0x1004, false)];
        assert_eq!(seeds(&binary), vec![(0x1004, false), (0x1020, false)]);
        // The range ends with its table's code: past that, the start is allowed again.
        binary.arm_exidx_ranges = vec![range(0x1000, false), range(0x1004, true), range(0x1010, false)];
        assert_eq!(seeds(&binary), vec![(0x1004, false), (0x1020, false)]);
    }

    #[test]
    fn a32_literal_loads_resolve_both_directions() {
        // ldr r3, [pc, #16] at 0x1000 loads 0x1018; ldr r3, [pc, #-4] loads 0x1004.
        assert_eq!(a32_literal(0xE59F_3010, 0x1000), Some(0x1018));
        assert_eq!(a32_literal(0xE51F_3004, 0x1000), Some(0x1004));
        // str r3, [pc, #16] is no load; an unconditional-space word is no ldr.
        assert_eq!(a32_literal(0xE58F_3010, 0x1000), None);
        assert_eq!(a32_literal(0xF59F_3010, 0x1000), None);
    }

    fn code(binary: &Binary) -> Code<'_> {
        Code { binary, instructions_big_endian: false, data_big_endian: false }
    }

    fn halfwords(halves: &[u16]) -> Binary {
        snapshot(&halves.iter().flat_map(|half| half.to_le_bytes()).collect::<Vec<_>>())
    }

    #[test]
    fn thumb_literal_loads_and_pushes() {
        let binary = halfwords(&[
            0xF8DF, 0x3008, // 0x1000 ldr.w r3, [pc, #8] -> 0x100c
            0xF85F, 0x3008, // 0x1004 ldr.w r3, [pc, #-8] -> 0x1000
            0x4B01, // 0x1008 ldr r3, [pc, #4] -> 0x1010 (base aligned down from 0x100c)
            0x4B01, // 0x100a ldr r3, [pc, #4] -> 0x1010
            0xB510, // 0x100c push {r4, lr}
            0xB410, // 0x100e push {r4}
            0xE92D, 0x4FF0, // 0x1010 push.w {r4-r11, lr}
            0xE92D, 0x0FF0, // 0x1014 push.w {r4-r11}
        ]);
        let code = code(&binary);
        assert_eq!(t32_literal(&code, 0x1000), Some(0x100c));
        assert_eq!(t32_literal(&code, 0x1004), Some(0x1000));
        assert_eq!(t32_literal(&code, 0x1008), Some(0x1010));
        assert_eq!(t32_literal(&code, 0x100a), Some(0x1010));
        assert_eq!(t32_literal(&code, 0x100c), None);
        assert!(is_push(&code, 0x100c, true));
        assert!(!is_push(&code, 0x100e, true));
        assert!(is_push(&code, 0x1010, true));
        assert!(!is_push(&code, 0x1014, true));
    }

    #[test]
    fn boundaries_before_a_start() {
        let binary = a32(&[
            0xE12F_FF1E, // 0x1000 bx lr (discovered)
            0xE92D_4010, // 0x1004 push {r4, lr}: after a discovered block
            0xE59F_0004, // 0x1008 ldr r0, [pc, #4] -> 0x1014
            0x012F_FF1E, // 0x100c bxeq lr
            0xE92D_4010, // 0x1010 push {r4, lr}: after a conditional return
            0x0000_0000, // 0x1014 a pool word the load at 0x1008 reads
            0xE92D_4010, // 0x1018 push {r4, lr}: after it
            0xE320_F000, // 0x101c nop
            0xE92D_4010, // 0x1020 push {r4, lr}: after padding
            0xEAFF_FFFE, // 0x1024 b .
            0xE92D_4010, // 0x1028 push {r4, lr}: after a branch
            0xE1A0_4000, // 0x102c mov r4, r0
            0xE92D_4010, // 0x1030 push {r4, lr}: after an ordinary instruction
        ]);
        let program = crate::discover::discover(&binary, || binary.decoder().unwrap(), &[0x1000]);
        let mut decoder = binary.decoder().unwrap();
        let mut finder = Finder {
            code: code(&binary),
            program: &program,
            covered: Covered::of(&program),
            decoder: decoder.as_mut(),
            exidx: &[],
        };
        let judged: Vec<bool> =
            [0x1004, 0x1010, 0x1018, 0x1020, 0x1028, 0x1030].map(|at| finder.follows_boundary(at, false)).into();
        assert_eq!(judged, [true, false, true, true, true, false]);
    }

    /// The second half of a `b.w` can spell a `cbnz` to the code after its literal pool; it is no branch there.
    #[test]
    fn a_second_half_that_spells_a_branch_is_none() {
        // 0x1002 holds 0xB91E, `cbnz r6, 0x100c` on its own; two pool words; 0x100c push {r4, lr}.
        let branched = |first: u16| {
            let code = [first, 0xB91E, 0x16F8, 0x0001, 0xF1BC, 0x0000, 0xB510, 0xBD10];
            let bytes: Vec<u8> = code.iter().flat_map(|half| half.to_le_bytes()).collect();
            let binary = snapshot(&bytes);
            let program = Program::default();
            let mut decoder = binary.decoder().unwrap();
            Finder::new(&binary, &program, decoder.as_mut()).branched_into(0x100c, 0x100c, true)
        };
        assert!(branched(0xBF00), "after a nop it is a branch");
        assert!(!branched(0xF003), "after the first half of b.w it is not");
    }
}
