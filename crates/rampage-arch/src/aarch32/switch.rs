//! AArch32 inline switch dispatches, recognised from their encodings: Thumb `tbb`/`tbh [pc, Rm]` (byte or halfword
//! offsets from the table, which follows the instruction), A32 `ldr pc, [pc, Rm, lsl #2]` (absolute words after
//! the instruction plus 8, bit 0 selecting Thumb) and A32 `add pc, pc, Rm, lsl #2` (a branch instruction per entry).
//!
//! Within a straight-line run, [`Guard`] bounds the index from the compare right before the dispatch: GCC's
//! `cmp Rm, #N` then `ldrls pc, [pc, Rm, lsl #2]` (or `addls pc, ...`), and `cmp Rm, #N; bhi default; tbb [pc, Rm]`.
//! Anything else between them, or a dispatch on another register, leaves the table unbounded.

use crate::{JumpTable, MAX_JUMP_TABLE_ENTRIES, TargetWidth};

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
}
