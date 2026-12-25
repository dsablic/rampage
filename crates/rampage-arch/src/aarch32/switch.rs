//! AArch32 inline switch dispatches, recognised from their encodings: Thumb `tbb`/`tbh [pc, Rm]` (byte or halfword
//! offsets from the table, which follows the instruction), A32 `ldr pc, [pc, Rm, lsl #2]` (absolute words after
//! the instruction plus 8, bit 0 selecting Thumb) and A32 `add pc, pc, Rm, lsl #2` (a branch instruction per entry).
//!
//! Within a straight-line run, [`Guard`] bounds the index from the compare right before the dispatch: GCC's
//! `cmp Rm, #N` then `ldrls pc, [pc, Rm, lsl #2]` (or `addls pc, ...`), and `cmp Rm, #N; bhi default; tbb [pc, Rm]`.
//! Anything else between them, or a dispatch on another register, leaves the table unbounded.
//!
//! Thumb-1 code has none of these: it scales the index, loads an entry and moves it, or adds it, to PC, with other
//! instructions between; or it calls a helper that does so. [`WordSwitch`] follows that.

use crate::{JumpTable, MAX_JUMP_TABLE_ENTRIES, SwitchHelper, TargetWidth};

use super::spec_types::{a32_expand_imm, t32_expand_imm};

/// Condition codes the bound reads.
const HS: u8 = 2;
const LO: u8 = 3;
const HI: u8 = 8;
const LS: u8 = 9;
const ALWAYS: u8 = 14;

/// A dispatch instruction: where its table is and how it reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dispatch {
    /// A table of entries; `entries` is 1 until a bound is known.
    Table(JumpTable),
    /// A branch instruction per entry, from this address.
    Branches(u64),
}

/// A dispatch with the register that indexes it and its condition (14 for always).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Recognised {
    pub dispatch: Dispatch,
    pub index: u8,
    pub condition: u8,
}

fn halfword(bytes: &[u8], offset: usize, big_endian: bool) -> Option<u16> {
    let pair = [*bytes.get(offset)?, *bytes.get(offset + 1)?];
    Some(if big_endian { u16::from_be_bytes(pair) } else { u16::from_le_bytes(pair) })
}

fn word(bytes: &[u8], big_endian: bool) -> Option<u32> {
    let quad = [*bytes.first()?, *bytes.get(1)?, *bytes.get(2)?, *bytes.get(3)?];
    Some(if big_endian { u32::from_be_bytes(quad) } else { u32::from_le_bytes(quad) })
}

/// The switch dispatch at `at`, if the instruction there is one. `big_endian` is the instruction byte order.
pub fn dispatch(bytes: &[u8], at: u64, thumb: bool, big_endian: bool) -> Option<Recognised> {
    let relative = |entry_size, table| JumpTable {
        guard: at,
        table,
        entry_size,
        entries: 1,
        signed: false,
        base: Some(table),
        shift: 1,
        alignment: 2,
        target_width: TargetWidth::Bits32,
        isa_bit: false,
    };
    if thumb {
        // TBB/TBH [PC, Rm]: halfword offsets from the instruction after it, where the table starts.
        let (first, second) = (halfword(bytes, 0, big_endian)?, halfword(bytes, 2, big_endian)?);
        if first != 0xe8df || second & 0xffe0 != 0xf000 {
            return None;
        }
        let size = if second & 0x10 != 0 { 2 } else { 1 };
        let dispatch = Dispatch::Table(relative(size, at + 4));
        return Some(Recognised { dispatch, index: (second & 15) as u8, condition: ALWAYS });
    }
    let word = word(bytes, big_endian)?;
    let condition = (word >> 28) as u8;
    let dispatch = match word & 0x0fff_fff0 {
        // LDR PC, [PC, Rm, LSL #2]: absolute words after the PC (this instruction plus 8); bit 0 selects Thumb.
        0x079f_f100 => {
            Dispatch::Table(JumpTable { base: None, shift: 0, entry_size: 4, isa_bit: true, ..relative(4, at + 8) })
        }
        // ADD PC, PC, Rm, LSL #2: a branch instruction per entry.
        0x008f_f100 => Dispatch::Branches(at + 8),
        _ => return None,
    };
    (condition < 15).then_some(Recognised { dispatch, index: (word & 15) as u8, condition })
}

/// `cmp Rn, #imm`, unconditional: the register and the immediate.
fn compare_immediate(bytes: &[u8], thumb: bool, big_endian: bool) -> Option<(u8, u64)> {
    if thumb {
        let first = halfword(bytes, 0, big_endian)?;
        if first & 0xf800 == 0x2800 {
            return Some((((first >> 8) & 7) as u8, u64::from(first & 0xff)));
        }
        let second = halfword(bytes, 2, big_endian)?;
        if first & 0xfbf0 == 0xf1b0 && second & 0x8f00 == 0x0f00 {
            let imm12 = u64::from(first >> 10 & 1) << 11 | u64::from(second >> 12 & 7) << 8 | u64::from(second & 0xff);
            return Some(((first & 15) as u8, t32_expand_imm(imm12)));
        }
        return None;
    }
    let word = word(bytes, big_endian)?;
    (word & 0xfff0_f000 == 0xe350_0000).then(|| (((word >> 16) & 15) as u8, a32_expand_imm(u64::from(word & 0xfff))))
}

/// A conditional branch's condition.
fn branch_condition(bytes: &[u8], thumb: bool, big_endian: bool) -> Option<u8> {
    let condition = if thumb {
        let first = halfword(bytes, 0, big_endian)?;
        if first & 0xf000 == 0xd000 {
            ((first >> 8) & 15) as u8
        } else {
            let second = halfword(bytes, 2, big_endian)?;
            if first & 0xf800 != 0xf000 || second & 0xd000 != 0x8000 {
                return None;
            }
            ((first >> 6) & 15) as u8
        }
    } else {
        let word = word(bytes, big_endian)?;
        if word & 0x0f00_0000 != 0x0a00_0000 {
            return None;
        }
        (word >> 28) as u8
    };
    (condition < ALWAYS).then_some(condition)
}

/// The bound a straight-line run proves for a dispatch's index.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Guard {
    /// The compare just decoded: register, immediate, address.
    compare: Option<(u8, u64, u64)>,
    /// Where the branch just decoded after a compare falls through: the register is below `entries`.
    bounded: Option<(u8, u64, u64)>,
}

impl Guard {
    /// Steps the instruction at `at` (decoded outside an IT block when `in_it` is false); returns the dispatch's
    /// table with its entry count when the compare right before bounds it.
    pub(crate) fn step(
        &mut self,
        bytes: &[u8],
        at: u64,
        thumb: bool,
        big_endian: bool,
        in_it: bool,
    ) -> Option<JumpTable> {
        let (compare, bounded) = (self.compare.take(), self.bounded.take());
        if in_it {
            return None;
        }
        if let Some(recognised) = dispatch(bytes, at, thumb, big_endian) {
            let Dispatch::Table(table) = recognised.dispatch else { return None };
            let index = recognised.index;
            let (entries, guard) = match (recognised.condition, compare, bounded) {
                (LS, Some((register, imm, guard)), _) if register == index => (imm.checked_add(1)?, guard),
                (LO, Some((register, imm, guard)), _) if register == index => (imm, guard),
                (ALWAYS, _, Some((register, entries, guard))) if register == index => (entries, guard),
                _ => return None,
            };
            return (entries > 0 && entries <= MAX_JUMP_TABLE_ENTRIES).then_some(JumpTable { entries, guard, ..table });
        }
        if let Some((register, imm)) = compare_immediate(bytes, thumb, big_endian) {
            self.compare = Some((register, imm, at));
            return None;
        }
        if let (Some((register, imm, guard)), Some(condition)) = (compare, branch_condition(bytes, thumb, big_endian)) {
            // `bhi default` falls through for an index at most the immediate, `bhs default` for one below it.
            let entries = match condition {
                HI => imm.checked_add(1),
                HS => Some(imm),
                _ => None,
            };
            self.bounded = entries.map(|entries| (register, entries, guard));
        }
        None
    }
}

/// An index below `entries`, by the compare at `guard`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Bound {
    entries: u64,
    guard: u64,
}

/// What a register holds on the way to a Thumb-1 dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// A bounded index, shifted left by `scale`.
    Index { bound: Bound, scale: u8 },
    /// An address plus such an index.
    Slot { address: u64, bound: Bound, scale: u8 },
    /// The entry of a table it selects, shifted left by the table's `shift` and with its `base` added.
    Entry(JumpTable),
    /// An address the function had put aside on the stack.
    Address(u64),
}

/// A table with entries of `1 << scale` bytes, not yet shifted or added to a base.
fn table(address: u64, bound: Bound, scale: u8, signed: bool) -> JumpTable {
    JumpTable {
        guard: bound.guard,
        table: address,
        entry_size: 1 << scale,
        entries: bound.entries,
        signed,
        base: None,
        shift: 0,
        alignment: 2,
        target_width: TargetWidth::Bits32,
        isa_bit: false,
    }
}

impl SwitchHelper {
    /// The table after a call to the helper that returns to `next`.
    fn table(self, next: u64, bound: Bound) -> JumpTable {
        match self {
            // Its words are offsets from the table, which starts at the next word.
            SwitchHelper::Words => {
                let start = next.next_multiple_of(4);
                JumpTable { base: Some(start), ..table(start, bound, 2, true) }
            }
            _ => {
                let halves = matches!(self, SwitchHelper::Halves | SwitchHelper::SignedHalves);
                let signed = matches!(self, SwitchHelper::SignedBytes | SwitchHelper::SignedHalves);
                JumpTable { base: Some(next), shift: 1, ..table(next, bound, u8::from(halves), signed) }
            }
        }
    }
}

/// Stack slots remembered at a time.
const MAX_SLOTS: usize = 32;

/// Thumb-1 switch dispatches. All start from `cmp rI, #N` and a branch to the default. GCC then loads an address and
/// moves it to PC (`lsls rO, rI, #2; ldr rT, [rB, rO]; mov pc, rT`) or, for size, calls a helper with the index in `r0`
/// ([`SwitchHelper`]). Clang adds a byte or halfword from the table after the dispatch to PC (`add rI, pc;
/// ldrb rI, [rI, #4]; lsls rI, rI, #1; add pc, rI`) or a word to the table's address. A table's address `rB` is a
/// literal, often loaded long before in a loop's preheader and kept in a register or on the stack; and where the
/// default is out of a conditional branch's reach, the compare is followed by `bls` over a jump to it, so the bound
/// holds where that branch is taken.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct WordSwitch {
    steps: [Option<Step>; 8],
    /// Known addresses in stack slots, by offset from SP, sorted.
    slots: Vec<(u16, u64)>,
    /// The compare just decoded: register, immediate, address.
    compare: Option<(u8, u64, u64)>,
    /// The bound that holds where the conditional branch just decoded is taken.
    taken: Option<(u8, Step)>,
    /// The compare whose bound the conditional branch just decoded proved for its fall-through path only.
    branched: Option<u64>,
}

impl WordSwitch {
    /// Steps the 16-bit Thumb instruction `op` at `at`, outside an IT block. `value` gives the addresses registers hold
    /// before it and `written` the registers it writes. Returns the table when it dispatches through one.
    pub(crate) fn step(
        &mut self,
        op: u16,
        at: u64,
        written: u16,
        value: impl Fn(u8) -> Option<u64>,
    ) -> Option<JumpTable> {
        let compare = self.compare.take();
        self.taken = None;
        self.branched = None;
        let field = |shift: u16| (op >> shift & 7) as u8;
        let step = |register: u8| self.steps[usize::from(register)];
        let address = |register: u8| match step(register) {
            Some(Step::Address(address)) => Some(address),
            _ => value(register),
        };
        // A known address plus a step, in either order.
        let sum = || {
            [(field(3), field(6)), (field(6), field(3))]
                .into_iter()
                .find_map(|(base, other)| Some((address(base)?, step(other)?)))
        };
        // The entry of `1 << size` bytes that `slot`, `offset` past an address, selects.
        let entry = |slot: Option<Step>, offset: u64, size: u8, signed: bool| match slot {
            Some(Step::Slot { address, bound, scale }) if scale == size => {
                Some((field(0), Step::Entry(table(address + offset, bound, size, signed))))
            }
            _ => None,
        };
        let summed = || match sum() {
            Some((address, Step::Index { bound, scale })) => Some(Step::Slot { address, bound, scale }),
            _ => None,
        };
        let offset = u64::from(op >> 6 & 31);
        let mut dispatched = None;
        let mut result = None;
        match op {
            // movs rD, rM and mov rD, rM
            _ if op & 0xFFC0 == 0 || op & 0xFFC0 == 0x4600 => result = step(field(3)).map(|step| (field(0), step)),
            // lsls rD, rM, #1 or #2
            _ if op & 0xFF80 == 0x0080 || op & 0xFFC0 == 0x0040 => {
                let by = (op >> 6 & 3) as u8;
                result = match step(field(3)) {
                    Some(Step::Index { bound, scale: 0 }) if by < 3 => Some(Step::Index { bound, scale: by }),
                    Some(Step::Entry(table)) if by == 1 && table.shift == 0 && table.base.is_none() => {
                        Some(Step::Entry(JumpTable { shift: 1, ..table }))
                    }
                    _ => None,
                }
                .map(|step| (field(0), step));
            }
            // adds rD, rN, rM
            _ if op & 0xFE00 == 0x1800 => {
                result = match sum() {
                    Some((base, Step::Entry(table))) if table.entry_size == 4 && table.base.is_none() => {
                        Some(Step::Entry(JumpTable { base: Some(base), signed: true, ..table }))
                    }
                    _ => summed(),
                }
                .map(|step| (field(0), step));
            }
            // add rD, pc
            _ if op & 0xFFF8 == 0x4478 => {
                if let Some(Step::Index { bound, scale }) = step(field(0)) {
                    result = Some((field(0), Step::Slot { address: at + 4, bound, scale }));
                }
            }
            // ldr, ldrh, ldrb, ldrsh and ldrsb rT, [rN, rM]
            _ if op & 0xFE00 == 0x5800 => result = entry(summed(), 0, 2, false),
            _ if op & 0xFE00 == 0x5A00 => result = entry(summed(), 0, 1, false),
            _ if op & 0xFE00 == 0x5C00 => result = entry(summed(), 0, 0, false),
            _ if op & 0xFE00 == 0x5E00 => result = entry(summed(), 0, 1, true),
            _ if op & 0xFE00 == 0x5600 => result = entry(summed(), 0, 0, true),
            // ldr, ldrb and ldrh rT, [rN, #imm]
            _ if op & 0xF800 == 0x6800 => result = entry(step(field(3)), 4 * offset, 2, false),
            _ if op & 0xF800 == 0x7800 => result = entry(step(field(3)), offset, 0, false),
            _ if op & 0xF800 == 0x8800 => result = entry(step(field(3)), 2 * offset, 1, false),
            // cmp rN, #imm
            _ if op & 0xF800 == 0x2800 => self.compare = Some((field(8), u64::from(op & 0xFF), at)),
            // b.cond
            _ if op & 0xF000 == 0xD000 => {
                if let Some((register, imm, guard)) = compare {
                    let (entries, taken) = match (op >> 8 & 15) as u8 {
                        HI => (imm + 1, false),
                        HS => (imm, false),
                        LS => (imm + 1, true),
                        LO => (imm, true),
                        _ => (0, false),
                    };
                    let bound = (register, Step::Index { bound: Bound { entries, guard }, scale: 0 });
                    match taken {
                        _ if entries == 0 => {}
                        true => self.taken = Some(bound),
                        false => {
                            self.branched = Some(guard);
                            result = Some(bound);
                        }
                    }
                }
            }
            // str rT, [sp, #imm]
            _ if op & 0xF800 == 0x9000 => {
                let offset = op & 0xFF;
                let stored = address(field(8));
                let found = self.slots.binary_search_by_key(&offset, |&(offset, _)| offset);
                match (found, stored) {
                    (Ok(index), Some(stored)) => self.slots[index].1 = stored,
                    (Ok(index), None) => {
                        self.slots.remove(index);
                    }
                    (Err(index), Some(stored)) if self.slots.len() < MAX_SLOTS => {
                        self.slots.insert(index, (offset, stored));
                    }
                    (Err(_), _) => {}
                }
            }
            // ldr rT, [sp, #imm]
            _ if op & 0xF800 == 0x9800 => {
                let found = self.slots.binary_search_by_key(&(op & 0xFF), |&(offset, _)| offset);
                result = found.ok().map(|index| (field(8), Step::Address(self.slots[index].1)));
            }
            // add and sub sp, push and pop move the slots.
            _ if op & 0xFF00 == 0xB000 || op & 0xF600 == 0xB400 => self.slots.clear(),
            // mov sp, rM
            _ if op & 0xFF87 == 0x4685 => self.slots.clear(),
            // mov pc, rM
            _ if op & 0xFFC7 == 0x4687 => match step(field(3)) {
                Some(Step::Entry(table)) if table.entry_size == 4 && table.shift == 0 => dispatched = Some(table),
                _ => {}
            },
            // add pc, rM
            _ if op & 0xFFC7 == 0x4487 => match step(field(3)) {
                Some(Step::Entry(table)) if table.shift == 1 => {
                    dispatched = Some(JumpTable { base: Some(at + 4), ..table });
                }
                _ => {}
            },
            _ => {}
        }
        self.forget(written);
        if let Some((register, step)) = result {
            self.steps[usize::from(register)] = Some(step);
        }
        dispatched.filter(|table| table.entries <= MAX_JUMP_TABLE_ENTRIES)
    }

    /// The table a call to `helper` that would return to `next` dispatches through, when `r0` holds a bounded index.
    pub(crate) fn helper_table(&self, helper: SwitchHelper, next: u64) -> Option<JumpTable> {
        match self.steps[0] {
            Some(Step::Index { bound, scale: 0 }) if bound.entries <= MAX_JUMP_TABLE_ENTRIES => {
                Some(helper.table(next, bound))
            }
            _ => None,
        }
    }

    /// Steps any other instruction, which writes the registers `written` and, when `stack`, may move SP or store to the
    /// stack.
    pub(crate) fn other(&mut self, written: u16, stack: bool) {
        self.compare = None;
        self.taken = None;
        self.branched = None;
        self.forget(written);
        if stack {
            self.slots.clear();
        }
    }

    fn forget(&mut self, written: u16) {
        for (register, step) in self.steps.iter_mut().enumerate() {
            if written >> register & 1 != 0 {
                *step = None;
            }
        }
    }

    /// What holds where the instruction just decoded falls through.
    pub(crate) fn fall_through(&self) -> Self {
        Self { compare: None, taken: None, branched: None, ..self.clone() }
    }

    /// What holds where the conditional branch just decoded is taken.
    pub(crate) fn where_taken(&self) -> Self {
        // A bound the fall-through path proved (`bhi`) is of the same compare, and does not hold here.
        let guard_of = |step: &Step| match *step {
            Step::Index { bound, .. } => Some(bound.guard),
            _ => None,
        };
        let mut facts = self.fall_through();
        if let Some(at) = self.branched {
            for step in &mut facts.steps {
                if step.as_ref().and_then(guard_of) == Some(at) {
                    *step = None;
                }
            }
        }
        if let Some((register, step)) = self.taken {
            facts.steps[usize::from(register)] = Some(step);
        }
        facts
    }

    /// What holds on both of two paths that join.
    pub(crate) fn meet(&self, other: &Self) -> Self {
        let mut steps = self.steps;
        for (step, other) in steps.iter_mut().zip(other.steps) {
            *step = step.filter(|&step| Some(step) == other);
        }
        let slots = self.slots.iter().filter(|slot| other.slots.contains(slot)).copied().collect();
        Self { steps, slots, compare: None, taken: None, branched: None }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(code: &[&[u8]], thumb: bool) -> Option<JumpTable> {
        run_in_it(code, thumb, &[])
    }

    /// As `run`, with the instructions at the indices `in_it` decoded inside an IT block.
    fn run_in_it(code: &[&[u8]], thumb: bool, in_it: &[usize]) -> Option<JumpTable> {
        let mut guard = Guard::default();
        let mut at = 0x1000;
        let mut table = None;
        for (index, bytes) in code.iter().enumerate() {
            table = guard.step(bytes, at, thumb, false, in_it.contains(&index));
            at += bytes.len() as u64;
        }
        table
    }

    #[test]
    fn a32_ldrls_reads_the_words_after_it_bounded_by_the_compare() {
        // cmp r0, #38; ldrls pc, [pc, r0, lsl #2]
        let table = run(&[&0xe350_0026u32.to_le_bytes(), &0x979f_f100u32.to_le_bytes()], false).unwrap();
        assert_eq!((table.table, table.entries, table.guard, table.entry_size), (0x100c, 39, 0x1000, 4));
        assert!(table.isa_bit && table.base.is_none());
        // On another register, or with an instruction between, there is no bound.
        assert_eq!(run(&[&0xe350_1026u32.to_le_bytes(), &0x979f_f100u32.to_le_bytes()], false), None);
        let nop = 0xe320_f000u32.to_le_bytes();
        assert_eq!(run(&[&0xe350_0026u32.to_le_bytes(), &nop, &0x979f_f100u32.to_le_bytes()], false), None);
    }

    #[test]
    fn thumb_tbb_is_bounded_where_bhi_falls_through() {
        // cmp r3, #5; bhi .+8; tbb [pc, r3]
        let code: [&[u8]; 3] = [&[0x05, 0x2b], &[0x02, 0xd8], &[0xdf, 0xe8, 0x03, 0xf0]];
        let table = run(&code, true).unwrap();
        assert_eq!((table.table, table.entries, table.entry_size, table.base), (0x1008, 6, 1, Some(0x1008)));
        // `bls` falls through for an index above the bound.
        let code: [&[u8]; 3] = [&[0x05, 0x2b], &[0x02, 0xd9], &[0xdf, 0xe8, 0x03, 0xf0]];
        assert_eq!(run(&code, true), None);
    }

    #[test]
    fn a32_ldrlo_is_bounded_by_the_immediate_itself() {
        // cmp r0, #38; ldrlo pc, [pc, r0, lsl #2]: the index is below 38.
        let table = run(&[&0xe350_0026u32.to_le_bytes(), &0x379f_f100u32.to_le_bytes()], false).unwrap();
        assert_eq!((table.table, table.entries, table.guard), (0x100c, 38, 0x1000));
        // Another condition (`ldrhi`) bounds nothing.
        assert_eq!(run(&[&0xe350_0026u32.to_le_bytes(), &0x879f_f100u32.to_le_bytes()], false), None);
    }

    #[test]
    fn thumb_bhs_tbh_and_a_wide_compare() {
        // cmp r3, #5; bhs .+8; tbb [pc, r3]: `bhs` falls through for an index below the immediate.
        let code: [&[u8]; 3] = [&[0x05, 0x2b], &[0x02, 0xd2], &[0xdf, 0xe8, 0x03, 0xf0]];
        let table = run(&code, true).unwrap();
        assert_eq!((table.entries, table.entry_size), (5, 1));
        // cmp.w r3, #256 (an imm12 of 0xf80 expands to 0x80 rotated right by 31); bhi; tbh [pc, r3]: halfword
        // offsets, scaled by two from the table after the dispatch.
        let code: [&[u8]; 3] = [&[0xb3, 0xf5, 0x80, 0x7f], &[0x02, 0xd8], &[0xdf, 0xe8, 0x13, 0xf0]];
        let table = run(&code, true).unwrap();
        assert_eq!((table.table, table.entries, table.entry_size), (0x100a, 257, 2));
        assert_eq!((table.base, table.shift, table.guard), (Some(0x100a), 1, 0x1000));
    }

    #[test]
    fn an_it_block_resets_the_bound() {
        // cmp r3, #5; bhi .+8; tbb [pc, r3], with the branch or the dispatch inside an IT block.
        let code: [&[u8]; 3] = [&[0x05, 0x2b], &[0x02, 0xd8], &[0xdf, 0xe8, 0x03, 0xf0]];
        assert!(run_in_it(&code, true, &[]).is_some());
        assert_eq!(run_in_it(&code, true, &[1]), None);
        assert_eq!(run_in_it(&code, true, &[2]), None);
        // A compare inside the block bounds nothing either.
        assert_eq!(run_in_it(&code, true, &[0]), None);
    }

    /// Steps Thumb-1 code with `r5` holding 0x2000 throughout; the table its last instruction dispatches through, if
    /// any, and the state after it.
    fn run_words(switch: &mut WordSwitch, code: &[(u16, u16)], from: u64) -> Option<JumpTable> {
        let mut table = None;
        for (index, &(op, written)) in code.iter().enumerate() {
            let value = |register| (register == 5).then_some(0x2000);
            table = switch.step(op, from + 2 * index as u64, written, value);
        }
        table
    }

    #[test]
    fn a_thumb1_word_table_is_bounded_past_other_instructions() {
        // cmp r3, #9; bhi default; movs r0, #1; lsls r3, r3, #2; ldr r3, [r5, r3]; mov pc, r3
        let code = [(0x2B09, 0), (0xD810, 0), (0x2001, 1), (0x009B, 8), (0x58EB, 8), (0x469F, 0)];
        let table = run_words(&mut WordSwitch::default(), &code, 0x1000).unwrap();
        assert_eq!((table.table, table.entries, table.entry_size, table.guard), (0x2000, 10, 4, 0x1000));
        // The index is overwritten after the compare: movs r3, #1 in place of movs r0, #1.
        let mut changed = code;
        changed[2] = (0x2301, 8);
        assert_eq!(run_words(&mut WordSwitch::default(), &changed, 0x1000), None);
        // `bls` falls through for an index above the bound.
        let mut above = code;
        above[1] = (0xD910, 0);
        assert_eq!(run_words(&mut WordSwitch::default(), &above, 0x1000), None);
    }

    /// The default out of a conditional branch's reach: `cmp r3, #9; bls over; bl default; over:`, with the table's
    /// address put aside on the stack before.
    #[test]
    fn a_thumb1_word_table_is_bounded_where_bls_is_taken() {
        let mut switch = WordSwitch::default();
        // str r5, [sp, #84]; cmp r3, #9; bls over
        run_words(&mut switch, &[(0x9515, 0), (0x2B09, 0), (0xD901, 0)], 0x1000);
        // ldr r2, [sp, #84]; lsls r3, r3, #2; ldr r3, [r2, r3]; mov pc, r3
        let over = [(0x9A15, 4), (0x009B, 8), (0x58D3, 8), (0x469F, 0)];
        let table = run_words(&mut switch.where_taken(), &over, 0x1008).unwrap();
        assert_eq!((table.table, table.entries, table.guard), (0x2000, 10, 0x1002));
        assert_eq!(run_words(&mut switch.fall_through(), &over, 0x1008), None);
        // A path that joins with another address in the slot, or with none, leaves the table unknown.
        assert_eq!(run_words(&mut switch.where_taken().meet(&WordSwitch::default()), &over, 0x1008), None);
        // So does moving SP: sub sp, #12.
        let mut moved = switch.where_taken();
        run_words(&mut moved, &[(0xB083, 0)], 0x1006);
        assert_eq!(run_words(&mut moved, &over, 0x1008), None);
    }

    #[test]
    fn a_thumb1_bound_on_the_fall_through_does_not_hold_where_the_branch_is_taken() {
        let mut switch = WordSwitch::default();
        // cmp r3, #9; bhi default
        run_words(&mut switch, &[(0x2B09, 0), (0xD810, 0)], 0x1000);
        // lsls r3, r3, #2; ldr r3, [r5, r3]; mov pc, r3
        let dispatch = [(0x009B, 8), (0x58EB, 8), (0x469F, 0)];
        assert!(run_words(&mut switch.fall_through(), &dispatch, 0x1004).is_some());
        assert_eq!(run_words(&mut switch.where_taken(), &dispatch, 0x1004), None);
    }

    /// Clang: `lsls r0, r0, #1; add r0, pc; ldrh r0, [r0, #4]; lsls r0, r0, #1; add pc, r0`, the table after it.
    #[test]
    fn thumb1_offsets_are_added_to_pc() {
        // cmp r0, #29; bhi default
        let bound = [(0x281D, 0), (0xD810, 0)];
        let halves = [(0x0040, 1), (0x4478, 1), (0x8880, 1), (0x0040, 1), (0x4487, 0)];
        let bytes = [(0x4478, 1), (0x7900, 1), (0x0040, 1), (0x4487, 0)];
        let run = |code: &[(u16, u16)]| run_words(&mut WordSwitch::default(), &[&bound, code].concat(), 0x1000);
        let table = run(&halves).unwrap();
        // `add r0, pc` at 0x1006 reads 0x100A and `add pc, r0` at 0x100C reads 0x1010.
        assert_eq!((table.table, table.entry_size, table.entries, table.signed), (0x100E, 2, 30, false));
        assert_eq!((table.base, table.shift, table.target(0x1D)), (Some(0x1010), 1, Some(0x104A)));
        let table = run(&bytes).unwrap();
        assert_eq!((table.table, table.entry_size, table.base), (0x100C, 1, Some(0x100E)));
        // An offset that is not doubled is not one of these.
        assert_eq!(run(&[(0x4478, 1), (0x7900, 1), (0x4487, 0)]), None);
        // ldrb with an index scaled for halfwords reads some other table.
        assert_eq!(run(&[(0x0040, 1), (0x4478, 1), (0x7900, 1), (0x0040, 1), (0x4487, 0)]), None);
    }

    /// Clang, far cases: `lsls r0, r0, #2; adr r1, table; ldr r0, [r1, r0]; adds r0, r1, r0; mov pc, r0`.
    #[test]
    fn thumb1_words_are_offsets_from_the_table() {
        // cmp r3, #9; bhi default; lsls r3, r3, #2; ldr r3, [r5, r3]; adds r3, r5, r3; mov pc, r3
        let code = [(0x2B09, 0), (0xD810, 0), (0x009B, 8), (0x58EB, 8), (0x18EB, 8), (0x469F, 0)];
        let table = run_words(&mut WordSwitch::default(), &code, 0x1000).unwrap();
        assert_eq!((table.table, table.base, table.signed, table.shift), (0x2000, Some(0x2000), true, 0));
        assert_eq!(table.target(0xFFFF_FFF0), Some(0x1FF0));
    }

    #[test]
    fn a_switch_helper_reads_the_table_after_its_call() {
        // cmp r0, #5; bhi default
        let mut switch = WordSwitch::default();
        run_words(&mut switch, &[(0x2805, 0), (0xD810, 0)], 0x1000);
        let table = |helper, next| switch.helper_table(helper, next).unwrap();
        let bytes = table(SwitchHelper::Bytes, 0x100A);
        assert_eq!((bytes.table, bytes.entry_size, bytes.entries, bytes.guard), (0x100A, 1, 6, 0x1000));
        assert_eq!(
            (bytes.target(0xFF), table(SwitchHelper::SignedBytes, 0x100A).target(0xFF)),
            (Some(0x1208), Some(0x1008))
        );
        let halves = table(SwitchHelper::Halves, 0x100A);
        assert_eq!((halves.entry_size, halves.target(0xFFFF)), (2, Some(0x2_1008)));
        assert_eq!(table(SwitchHelper::SignedHalves, 0x100A).target(0xFFFF), Some(0x1008));
        // Words are aligned, and count from the table in bytes.
        let words = table(SwitchHelper::Words, 0x100A);
        assert_eq!((words.table, words.entry_size, words.target(0x20)), (0x100C, 4, Some(0x102C)));
        // Without a bound on r0 the table's length is unknown.
        assert_eq!(WordSwitch::default().helper_table(SwitchHelper::Bytes, 0x100A), None);
        run_words(&mut switch, &[(0x2001, 1)], 0x1004);
        assert_eq!(switch.helper_table(SwitchHelper::Bytes, 0x100A), None);
    }
}
