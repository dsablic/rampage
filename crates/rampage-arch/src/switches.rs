//! Switch jump tables in 32-bit MIPS (MIPS32 and MIPS16e alike), SPARC, m68k, PowerPC, z/Architecture and RISC-V code,
//! followed through
//! registers within
//! a straight-line run. On MIPS a range check sets a flag (`sltiu $v0, $a0, N`, or MIPS16e `sltiu $a0, N` into `$t8`),
//! a branch on it leaves for the default (`beqz $v0` or `bteqz`), so the index is below `N` where execution falls
//! through; the index is scaled (`sll`), added to the table's address (`addu`) and an entry loaded (`lw`, `lh`, `lhu`).
//! The jump goes to the entry itself (an absolute table) or to the entry plus a base (`addu` of the global pointer for
//! GCC's `.gpword` tables, of the table's own address for MIPS16e's halfword tables, whose entries carry the ISA bit).
//! Register numbers are the shared tracker's (Capstone's) ids in both modes.
//!
//! SPARC, m68k, PowerPC and z/Architecture compare, and branch on condition codes: those are registers here too, whose
//! numbers no other
//! has. RISC-V compares and branches in one instruction, often a copy of the index.
//!
//! So are the words of the stack frame that 64-bit MIPS and PowerPC code keeps an index or a table's address in
//! ([`stack_slot`]).

use crate::{JumpTable, MAX_JUMP_TABLE_ENTRIES, TargetWidth};

/// What one instruction does, as far as recognising a switch needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Op {
    Constant {
        to: u16,
        value: u64,
    },
    /// `to = index < bound` (unsigned).
    SetBelow {
        to: u16,
        index: u16,
        bound: Bound,
    },
    /// `to = the low byte of index < entries` (unsigned).
    SetLowByteBelow {
        to: u16,
        index: u16,
        entries: u64,
    },
    /// `to = (from & ((1 << bits) - 1)) << shift`, with `bits` up to 8.
    LowBits {
        to: u16,
        from: u16,
        bits: u8,
        shift: u8,
    },
    /// A conditional branch on `flag`: `beqz`/`bteqz` (`taken_if_zero`) or `bnez`/`btnez`.
    Branch {
        flag: u16,
        taken_if_zero: bool,
    },
    /// A conditional branch taken where `left < right` (unsigned), or where not if `unless`: RISC-V's `bltu`, `bgeu`.
    BranchBelow {
        left: u16,
        right: u16,
        unless: bool,
    },
    ShiftLeft {
        to: u16,
        from: u16,
        amount: u8,
    },
    ShiftRight {
        to: u16,
        from: u16,
        amount: u8,
    },
    Add {
        to: u16,
        left: u16,
        right: u16,
    },
    Move {
        to: u16,
        from: u16,
    },
    Load {
        to: u16,
        base: u16,
        disp: i64,
        size: u8,
        signed: bool,
    },
    /// Loads a byte and clears the rest of the register.
    LoadByte {
        to: u16,
    },
    /// Loads a byte and extends its sign over the rest of the register.
    LoadSignedByte {
        to: u16,
    },
    /// Loads entry `index << shift` bytes behind `base`.
    LoadIndexed {
        to: u16,
        base: Base,
        index: u16,
        shift: u8,
        size: u8,
        signed: bool,
    },
    /// `jr`/`jrc` through `register`: the dispatch.
    Jump {
        register: u16,
    },
    /// The dispatch to the sum of `register` and `base`.
    JumpFrom {
        base: Base,
        register: u16,
    },
    Call,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Bound {
    Immediate(u64),
    Register(u16),
    /// One more than the register holds: the index may be equal.
    Through(u16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Base {
    Address(u64),
    Register { register: u16, disp: i64 },
}

/// The condition codes: whether the first operand of a comparison is not higher than the second, and whether it is not
/// lower.
pub(crate) const NOT_HIGHER: u16 = u16::MAX - 1;
pub(crate) const NOT_LOWER: u16 = u16::MAX - 2;
/// The number for a value that an instruction reads from memory and adds to a register.
pub(crate) const LOADED: u16 = u16::MAX - 4;
/// The flag that condition register field `field` of a PowerPC holds after an unsigned comparison: [`NOT_HIGHER`]'s
/// kind.
pub(crate) const fn condition_field(field: u16) -> u16 {
    u16::MAX - 16 - field
}
/// The numbers of the words in a stack frame, above every register's.
const STACK_SLOTS: std::ops::Range<u16> = 0x2000..0xe000;
/// How far from a stack register a word may lie to have a number.
const FRAME: u16 = 0x6000;

/// The number of the word whose low byte lies `offset` from stack register `which` (the first or the second).
pub(crate) fn stack_slot(which: usize, offset: i64) -> Option<u16> {
    let offset = u16::try_from(offset).ok().filter(|&offset| offset < FRAME)?;
    Some(STACK_SLOTS.start + u16::try_from(which).ok().filter(|&which| which < 2)? * FRAME + offset)
}

/// Whether a number is that of a word in the stack frame.
pub(crate) fn is_stack_slot(register: u16) -> bool {
    STACK_SLOTS.contains(&register)
}

/// The number for `zero` where no register always reads zero.
pub(crate) const NO_ZERO: u16 = u16::MAX - 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Known {
    Constant(u64),
    /// A constant read back from the stack frame. A call may have changed it there, if it got the address: good enough
    /// for a table, whose entries have to make sense, but not for an address the code refers to.
    Reloaded(u64),
    /// The same number as in another register, at least in its low 32 bits: a range check of one bounds both.
    SameAs(u16),
    /// The low byte of another register: a range check of it bounds that one's low byte too.
    LowByteOf(u16),
    /// A byte that was loaded, below 256: what a `switch` with a case for every value goes by.
    Byte,
    /// A byte that was loaded with its sign: the whole register where that byte is below 128.
    SignedByte,
    /// Its low byte is below `entries`.
    LowByteBelow {
        entries: u64,
        guard: u64,
    },
    /// Non-zero exactly when the low byte of `index` is below `entries`.
    LowByteTest {
        index: u16,
        entries: u64,
        guard: u64,
    },
    /// Non-zero exactly when `index < entries`: the comparison at `guard`.
    Below {
        index: u16,
        entries: u64,
        guard: u64,
    },
    /// An index below `entries`.
    Bounded {
        entries: u64,
        guard: u64,
    },
    Scaled {
        entries: u64,
        guard: u64,
        shift: u8,
    },
    /// The address of entry `index`: `table + (index << shift)`.
    Slot {
        table: u64,
        entries: u64,
        guard: u64,
        shift: u8,
    },
    /// A value loaded from such a slot.
    Entry {
        table: u64,
        entries: u64,
        guard: u64,
        size: u8,
        signed: bool,
    },
    /// An entry plus `base`.
    Relative {
        table: u64,
        entries: u64,
        guard: u64,
        size: u8,
        signed: bool,
        base: u64,
    },
}

impl Known {
    /// The register whose change makes this untrue.
    fn about(&self) -> Option<u16> {
        match *self {
            Known::Below { index, .. }
            | Known::LowByteTest { index, .. }
            | Known::SameAs(index)
            | Known::LowByteOf(index) => Some(index),
            _ => None,
        }
    }

    /// Whether this says nothing of the register's value by itself.
    fn relates(&self) -> bool {
        matches!(
            self,
            Known::SameAs(_) | Known::LowByteOf(_) | Known::LowByteBelow { .. } | Known::Byte | Known::SignedByte
        )
    }
}

/// What a run knows about registers at one point, sorted by register: the facts [`crate::RegisterFacts`] carries
/// across joins.
pub(crate) type Registers = Vec<(u16, Known)>;

/// The guard of an index that no instruction bounds: each path gives it a constant.
pub(crate) const NO_GUARD: u64 = u64::MAX;

/// Largest constant that says how many values an index has where paths give it different ones.
const MAX_CHOSEN: u64 = 255;

/// How many values from 0 on `known` allows, and the instruction that says so.
fn few_values(known: Known) -> Option<(u64, u64)> {
    match known {
        Known::Constant(value) if value <= MAX_CHOSEN => Some((value + 1, NO_GUARD)),
        Known::Bounded { entries, guard } => Some((entries, guard)),
        _ => None,
    }
}

/// What holds on both of two paths that join. Each may have compared an index by itself: the wider bound holds then, or
/// the one that the lower address proves.
pub(crate) fn meet(a: &Registers, b: &Registers) -> Registers {
    let wider = |(entries, guard): (u64, u64), (others, other): (u64, u64)| match entries.cmp(&others) {
        std::cmp::Ordering::Equal => (entries, guard.min(other)),
        std::cmp::Ordering::Greater => (entries, guard),
        std::cmp::Ordering::Less => (others, other),
    };
    let both = |&(register, mine): &(u16, Known)| {
        let &(_, theirs) = b.iter().find(|(other, _)| *other == register)?;
        let known = match (mine, theirs) {
            _ if mine == theirs => mine,
            (Known::Bounded { entries, guard }, Known::Bounded { entries: others, guard: other }) => {
                let (entries, guard) = wider((entries, guard), (others, other));
                Known::Bounded { entries, guard }
            }
            (Known::LowByteBelow { entries, guard }, Known::LowByteBelow { entries: others, guard: other }) => {
                let (entries, guard) = wider((entries, guard), (others, other));
                Known::LowByteBelow { entries, guard }
            }
            _ => {
                let ((entries, guard), (others, other)) = (few_values(mine)?, few_values(theirs)?);
                let (entries, guard) = wider((entries, guard), (others, other));
                Known::Bounded { entries, guard }
            }
        };
        Some((register, known))
    };
    a.iter().filter_map(both).collect()
}

/// The run's switch facts, and the table the jump just decoded dispatches through.
#[derive(Debug, Clone, Default)]
pub(crate) struct Switches {
    known: Registers,
    /// Where the conditional branch decoded last is taken, and how many of its delay slots, which run on that path
    /// too, are still to come.
    taken: Option<(Registers, u8)>,
    table: Option<JumpTable>,
    /// Capstone's id of `$zero`.
    zero: u16,
    /// Addresses have 64 bits, not 32.
    wide: bool,
}

impl Switches {
    pub(crate) fn new(zero: u16) -> Self {
        Self { known: Vec::new(), taken: None, table: None, zero, wide: false }
    }

    /// For code that may lie above the first 4 GB, as 64-bit MIPS programs do.
    pub(crate) fn wide(self) -> Self {
        Self { wide: true, ..self }
    }

    /// The highest address, which a register's value may not exceed.
    pub(crate) fn highest(&self) -> u64 {
        if self.wide { u64::MAX } else { u64::from(u32::MAX) }
    }

    /// Capstone's id of `$zero`, which always reads zero.
    pub(crate) fn zero(&self) -> u16 {
        self.zero
    }

    pub(crate) fn reset(&mut self) {
        self.known.clear();
        self.taken = None;
        self.table = None;
    }

    /// Forgets the table of the instruction decoded before, when the next one does not decode.
    pub(crate) fn clear_table(&mut self) {
        self.table = None;
    }

    /// The table the instruction last stepped dispatches through.
    pub(crate) fn table(&self) -> Option<JumpTable> {
        self.table
    }

    /// What the run knows on the fall-through path.
    pub(crate) fn facts(&self) -> Registers {
        let mut known = self.known.clone();
        known.sort_unstable();
        known
    }

    /// What the run knows where the conditional branch just decoded (with its delay slots) is taken.
    pub(crate) fn taken_facts(&self) -> Registers {
        let mut known = self.taken.as_ref().map_or_else(|| self.known.clone(), |(taken, _)| taken.clone());
        known.sort_unstable();
        known
    }

    /// Continues the run from `facts`, which hold on every path into the next instruction.
    pub(crate) fn assume(&mut self, facts: Registers) {
        self.known = facts;
        self.taken = None;
        self.table = None;
    }

    /// Forgets that `registers` hold a byte, as something this does not follow compares one.
    pub(crate) fn forget_bytes(&mut self, registers: impl Iterator<Item = u16>) {
        forget_bytes(&mut self.known, self.zero, registers);
    }

    /// The constant that the run has set `register` to.
    pub(crate) fn constant(&self, register: u16) -> Option<u64> {
        match get(&self.known, self.zero, register) {
            Some(Known::Constant(value)) => Some(value),
            _ => None,
        }
    }

    /// The registers known to hold a constant.
    pub(crate) fn constants(&self) -> impl Iterator<Item = (u16, u64)> + '_ {
        self.known.iter().filter_map(|&(register, known)| match known {
            Known::Constant(value) => Some((register, value)),
            _ => None,
        })
    }

    /// Takes over what the address tracker found the instruction last stepped to put in `registers`, so that it holds
    /// across joins too.
    pub(crate) fn learn(&mut self, registers: &[u16], value: &dyn Fn(u16) -> Option<u64>) {
        let highest = self.highest();
        for &register in registers {
            let Some(value) = value(register).filter(|&value| value <= highest) else { continue };
            set(&mut self.known, self.zero, register, Known::Constant(value));
            if let Some((taken, _)) = &mut self.taken {
                set(taken, self.zero, register, Known::Constant(value));
            }
        }
    }

    /// The words known in the stack frame whose low byte lies in `offsets` from stack register `which`.
    pub(crate) fn stack_slots(&self, which: usize, offsets: std::ops::Range<i64>) -> Vec<u16> {
        let first = STACK_SLOTS.start + which as u16 * FRAME;
        let offset = |slot: u16| slot.checked_sub(first).filter(|&offset| offset < FRAME).map(i64::from);
        let taken = self.taken.iter().flat_map(|(known, _)| known);
        let known = self.known.iter().chain(taken).flat_map(|(register, known)| [Some(*register), known.about()]);
        known.flatten().filter(|&slot| offset(slot).is_some_and(|offset| offsets.contains(&offset))).collect()
    }

    /// Forgets the registers that `keep` does not name.
    pub(crate) fn retain(&mut self, keep: impl Fn(u16) -> bool) {
        self.known.retain(|(register, value)| keep(*register) && value.about().is_none_or(&keep));
    }

    /// Follows the instruction at `address` before the address tracker steps it: `value` gives the registers'
    /// values before it. `writes` are the registers it changes. A jump's table has targets with the ISA bit when
    /// `isa_bit`, which must be `alignment`-aligned once it is cleared. A branch's `slots` are its delay slots.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn step(
        &mut self,
        op: Op,
        writes: &[u16],
        address: u64,
        value: &dyn Fn(u16) -> Option<u64>,
        isa_bit: bool,
        alignment: u64,
        slots: u8,
    ) {
        self.table = None;
        let zero = self.zero;
        let mask = self.highest();
        // A delay slot runs on the taken path too; after the last one, the taken path has left the run.
        self.taken = match self.taken.take() {
            Some((mut taken, left)) if left > 0 => {
                apply(&mut taken, zero, mask, op, writes, address, value, isa_bit, alignment);
                Some((taken, left - 1))
            }
            _ => None,
        };
        if let Op::Branch { flag, taken_if_zero } = op {
            let mut taken = self.known.clone();
            if let Some(Known::Below { index, entries, guard }) = get(&self.known, zero, flag) {
                // `beqz` falls through, and `bnez` is taken, where the flag is set: the index is in range.
                let bounded = if taken_if_zero { &mut self.known } else { &mut taken };
                bound(bounded, zero, index, entries, guard);
            }
            if let Some(Known::LowByteTest { index, entries, guard }) = get(&self.known, zero, flag) {
                let bounded = if taken_if_zero { &mut self.known } else { &mut taken };
                bound_low_byte(bounded, zero, index, entries, guard);
            }
            self.taken = Some((taken, slots));
            return;
        }
        if let Op::BranchBelow { left, right, unless } = op {
            let mut taken = self.known.clone();
            let constant = |register| value_of(&self.known, zero, register, value);
            // The index is in range where it is below its bound, or where the last index is not below it.
            let (index, entries, below) = match (constant(left), constant(right)) {
                (None, Some(count)) => (left, Some(count), true),
                (Some(last), None) => (right, last.checked_add(1), false),
                _ => (left, None, true),
            };
            if let Some(entries) = entries.filter(|&count| count > 0 && count <= MAX_JUMP_TABLE_ENTRIES) {
                let bounded = if below != unless { &mut taken } else { &mut self.known };
                bound(bounded, zero, index, entries, address);
            } else {
                // With a bound that some other block may set.
                for known in [&mut self.known, &mut taken] {
                    forget_bytes(known, zero, [left, right].into_iter());
                }
            }
            self.taken = Some((taken, slots));
            return;
        }
        if let Op::SetBelow { index, bound: Bound::Register(last) | Bound::Through(last), .. } = op
            && value_of(&self.known, zero, last, value).is_none()
        {
            self.forget_bytes([index, last].into_iter());
        }
        self.table = apply(&mut self.known, zero, mask, op, writes, address, value, isa_bit, alignment);
    }
}

/// Notes that `index`, and with it every register that holds the same, is below `entries`.
fn bound(known: &mut Registers, zero: u16, index: u16, entries: u64, guard: u64) {
    let origin = match get(known, zero, index) {
        Some(Known::SameAs(origin)) => origin,
        Some(Known::LowByteOf(origin)) => {
            bound_low_byte(known, zero, origin, entries, guard);
            index
        }
        _ => index,
    };
    let same = known.iter().filter(|(_, value)| *value == Known::SameAs(origin)).map(|&(register, _)| register);
    for register in same.chain([origin]).collect::<Vec<_>>() {
        set(known, zero, register, Known::Bounded { entries, guard });
    }
}

/// The operation of `to = from & mask` where that keeps the low bits of a small index.
pub(crate) fn and(to: u16, from: u16, mask: i64) -> Op {
    match mask {
        1..=0xff if (mask as u64 + 1).is_power_of_two() => {
            Op::LowBits { to, from, bits: mask.trailing_ones() as u8, shift: 0 }
        }
        _ => Op::Other,
    }
}

/// Notes that the low byte of `index` is below `entries`, and with it every register that holds only that.
fn bound_low_byte(known: &mut Registers, zero: u16, index: u16, entries: u64, guard: u64) {
    let bytes = known.iter().filter(|(_, value)| *value == Known::LowByteOf(index)).map(|&(register, _)| register);
    for register in bytes.collect::<Vec<_>>() {
        set(known, zero, register, Known::Bounded { entries, guard });
    }
    let whole = is_byte(known, zero, index) || entries <= 128 && is_signed_byte(known, zero, index);
    set(
        known,
        zero,
        index,
        if whole { Known::Bounded { entries, guard } } else { Known::LowByteBelow { entries, guard } },
    );
}

/// Forgets that `registers`, or what they are copies of, hold a byte.
fn forget_bytes(known: &mut Registers, zero: u16, registers: impl Iterator<Item = u16>) {
    for register in registers {
        let origin = match get(known, zero, register) {
            Some(Known::SameAs(origin)) => origin,
            _ => register,
        };
        known.retain(|&(register, value)| register != origin || value != Known::Byte);
    }
}

/// Whether `register` holds a byte that was loaded, or a copy of one.
fn is_byte(known: &Registers, zero: u16, register: u16) -> bool {
    origin(known, zero, register) == Some(Known::Byte)
}

/// Whether `register` holds a byte that was loaded with its sign, or a copy of one.
fn is_signed_byte(known: &Registers, zero: u16, register: u16) -> bool {
    origin(known, zero, register) == Some(Known::SignedByte)
}

/// What is known of `register`, or of the one that it is a copy of.
fn origin(known: &Registers, zero: u16, register: u16) -> Option<Known> {
    match get(known, zero, register) {
        Some(Known::SameAs(origin)) => get(known, zero, origin),
        known => known,
    }
}

fn get(known: &Registers, zero: u16, register: u16) -> Option<Known> {
    if register == zero {
        return Some(Known::Constant(0));
    }
    known.iter().find(|(known, _)| *known == register).map(|&(_, known)| known)
}

/// A register's value: a constant this run set, else what `value` (the address tracker) knows.
fn value_of(known: &Registers, zero: u16, register: u16, value: &dyn Fn(u16) -> Option<u64>) -> Option<u64> {
    match get(known, zero, register) {
        Some(Known::Constant(constant) | Known::Reloaded(constant)) => Some(constant),
        None => value(register),
        Some(known) if known.relates() => value(register),
        Some(_) => None,
    }
}

fn set(known: &mut Registers, zero: u16, register: u16, value: Known) {
    if register == zero {
        return;
    }
    known.retain(|(known, _)| *known != register);
    known.push((register, value));
}

/// Steps `known` over one instruction other than a branch; returns the table a jump dispatches through.
#[allow(clippy::too_many_arguments)]
fn apply(
    known: &mut Registers,
    zero: u16,
    mask: u64,
    op: Op,
    writes: &[u16],
    address: u64,
    value: &dyn Fn(u16) -> Option<u64>,
    isa_bit: bool,
    alignment: u64,
) -> Option<JumpTable> {
    let entries = |count: Option<u64>| count.filter(|&count| count > 0 && count <= MAX_JUMP_TABLE_ENTRIES);
    let read = |register| get(known, zero, register).filter(|known| !known.relates());
    // What `left + right` holds when `left` is a scaled index or a loaded entry and `right` a known address.
    let add = |left, right| match read(left)? {
        Known::Scaled { entries, guard, shift: shift @ 0..=3 } => {
            let table = value_of(known, zero, right, value)?;
            Some(Known::Slot { table, entries, guard, shift })
        }
        Known::Entry { table, entries, guard, size, signed } => {
            let base = value_of(known, zero, right, value)?;
            Some(Known::Relative { table, entries, guard, size, signed, base })
        }
        _ => None,
    };
    let base_of = |base| match base {
        Base::Address(address) => Some(address),
        Base::Register { register, disp } => {
            value_of(known, zero, register, value).map(|value| value.wrapping_add(disp as u64) & mask)
        }
    };
    // Of two registers added, the one that is no constant is the index.
    let ordered = |base, index| match base {
        Base::Register { register, disp: 0 }
            if !matches!(read(register), None | Some(Known::Constant(_) | Known::Reloaded(_)))
                && matches!(read(index), None | Some(Known::Constant(_) | Known::Reloaded(_))) =>
        {
            (Base::Register { register: index, disp: 0 }, register)
        }
        _ => (base, index),
    };
    let mut table = None;
    let result = match op {
        Op::Constant { to, value } => Some((to, Known::Constant(value & mask))),
        Op::SetBelow { to, index, bound } => {
            let count = match bound {
                Bound::Immediate(bound) => Some(bound & 0xffff_ffff),
                Bound::Register(register) => value_of(known, zero, register, value),
                Bound::Through(register) => value_of(known, zero, register, value).map(|last| last.wrapping_add(1)),
            };
            // What was read from the stack frame is compared for all that reads it, and the flag may replace a copy
            // of the index. One that replaces the index itself says nothing about the register afterwards.
            let guard = address;
            entries(count).and_then(|entries| match get(known, zero, index) {
                Some(Known::SameAs(origin)) if to == index || is_stack_slot(origin) => {
                    Some((to, Known::Below { index: origin, entries, guard }))
                }
                Some(Known::LowByteOf(index)) if to != index && entries <= 256 => {
                    Some((to, Known::LowByteTest { index, entries, guard }))
                }
                _ if to != index => Some((to, Known::Below { index, entries, guard })),
                _ => None,
            })
        }
        Op::SetLowByteBelow { to, index, entries: count } => {
            entries(Some(count)).map(|entries| (to, Known::LowByteTest { index, entries, guard: address }))
        }
        Op::LowBits { to, from, bits, shift } => {
            let all = 1 << bits;
            let range = match get(known, zero, from) {
                Some(Known::LowByteBelow { entries, guard }) if bits == 8 => Some((entries, guard)),
                Some(Known::Bounded { entries, guard }) if entries <= all => Some((entries, guard)),
                // A `switch` on fewer bits needs no comparison; one on a byte may have its comparison ahead.
                _ if bits < 8 => Some((all, address)),
                _ => None,
            };
            match (range, shift) {
                (None, 0) if is_byte(known, zero, from) => match get(known, zero, from) {
                    Some(Known::Byte) if to != from => Some((to, Known::SameAs(from))),
                    same => same.map(|same| (to, same)),
                },
                (None, 1..=3) if is_byte(known, zero, from) => {
                    Some((to, Known::Scaled { entries: 256, guard: address, shift }))
                }
                (Some((entries, guard)), 0) => Some((to, Known::Bounded { entries, guard })),
                (Some((entries, guard)), 1..=3) => Some((to, Known::Scaled { entries, guard, shift })),
                (None, 0) if to != from => Some((to, Known::LowByteOf(from))),
                _ => None,
            }
        }
        Op::ShiftLeft { to, from, amount } => match read(from) {
            Some(Known::Bounded { entries, guard }) if amount <= 3 || amount == 32 => {
                Some((to, Known::Scaled { entries, guard, shift: amount }))
            }
            None if (1..=3).contains(&amount) && is_byte(known, zero, from) => {
                Some((to, Known::Scaled { entries: 256, guard: address, shift: amount }))
            }
            _ => None,
        },
        // `slli a5, a0, 32; srli a5, a5, 30` scales the low half of a register.
        Op::ShiftRight { to, from, amount } => match read(from) {
            Some(Known::Scaled { entries, guard, shift: 32 }) if amount == 32 => {
                Some((to, Known::Bounded { entries, guard }))
            }
            Some(Known::Scaled { entries, guard, shift: 32 }) if (29..32).contains(&amount) => {
                Some((to, Known::Scaled { entries, guard, shift: 32 - amount }))
            }
            _ => None,
        },
        Op::Add { to, left, right } => add(left, right).or_else(|| add(right, left)).map(|known| (to, known)),
        Op::Move { to, from } => match get(known, zero, from) {
            Some(Known::SameAs(origin)) if origin == to => None,
            Some(Known::Byte | Known::SignedByte) if to != from => Some((to, Known::SameAs(from))),
            Some(Known::Constant(value)) if is_stack_slot(from) => Some((to, Known::Reloaded(value))),
            Some(known) => Some((to, known)),
            None if to != from => Some((to, Known::SameAs(from))),
            None => None,
        },
        Op::LoadByte { to } => Some((to, Known::Byte)),
        Op::LoadSignedByte { to } => Some((to, Known::SignedByte)),
        Op::Load { to, base, disp, size, signed } => match read(base) {
            Some(Known::Slot { table, entries, guard, shift }) if size >= 2 && size == 1 << shift => {
                let table = table.wrapping_add(disp as u64) & mask;
                Some((to, Known::Entry { table, entries, guard, size, signed }))
            }
            _ => None,
        },
        Op::LoadIndexed { to, base, index, shift, size, signed } => {
            let (base, index) = ordered(base, index);
            let scaled = match read(index) {
                Some(Known::Bounded { entries, guard }) => Some((entries, guard, shift)),
                Some(Known::Scaled { entries, guard, shift: before }) => Some((entries, guard, before + shift)),
                _ => None,
            };
            let scaled = scaled.filter(|&(.., shift)| size >= 2 && shift <= 3 && size == 1 << shift);
            scaled
                .zip(base_of(base))
                .map(|((entries, guard, _), table)| (to, Known::Entry { table, entries, guard, size, signed }))
        }
        Op::Jump { .. } | Op::JumpFrom { .. } => {
            let target = match op {
                Op::Jump { register } => read(register),
                Op::JumpFrom { base, register } => {
                    let (base, register) = ordered(base, register);
                    match (read(register), base_of(base)) {
                        (Some(Known::Entry { table, entries, guard, size, signed }), Some(base)) => {
                            Some(Known::Relative { table, entries, guard, size, signed, base })
                        }
                        _ => None,
                    }
                }
                _ => None,
            };
            let dispatch = match target {
                // An absolute table holds whole addresses.
                Some(Known::Entry { table, entries, guard, size: size @ (4 | 8), signed }) => {
                    Some((table, entries, guard, size, signed, None))
                }
                Some(Known::Relative { table, entries, guard, size, signed, base }) => {
                    Some((table, entries, guard, size, signed, Some(base)))
                }
                _ => None,
            };
            table = dispatch.map(|(table, entries, guard, entry_size, signed, base)| JumpTable {
                // No instruction bounds it: the jump itself stands for the guard.
                guard: if guard == NO_GUARD { address } else { guard },
                table,
                entry_size,
                entries,
                signed,
                base,
                shift: 0,
                alignment,
                target_width: if mask == u64::MAX { TargetWidth::Bits64 } else { TargetWidth::Bits32 },
                isa_bit,
                open_ended: false,
            });
            None
        }
        Op::Call => {
            known.clear();
            None
        }
        Op::Branch { .. } | Op::BranchBelow { .. } | Op::Other => None,
    };
    // Forget the registers written, and range flags about them.
    known.retain(|(register, value)| {
        !writes.contains(register) && value.about().is_none_or(|index| !writes.contains(&index))
    });
    if let Some((register, value)) = result {
        set(known, zero, register, value);
    }
    table
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZERO: u16 = 1;
    const A0: u16 = 5;
    const V0: u16 = 3;
    const V1: u16 = 4;
    const T8: u16 = 25;
    const GP: u16 = 29;

    fn run(switches: &mut Switches, ops: &[(Op, &[u16])], isa_bit: bool) -> Option<JumpTable> {
        let value = |register: u16| (register == GP).then_some(0x1_8000);
        for (index, (op, writes)) in ops.iter().enumerate() {
            switches.step(*op, writes, 0x1000 + 4 * index as u64, &value, isa_bit, if isa_bit { 2 } else { 4 }, 0);
        }
        switches.table()
    }

    #[test]
    fn a_gp_relative_word_table_is_bounded_by_its_range_check() {
        let mut switches = Switches::new(ZERO);
        let ops: &[(Op, &[u16])] = &[
            (Op::SetBelow { to: V0, index: A0, bound: Bound::Immediate(6) }, &[V0]),
            (Op::Branch { flag: V0, taken_if_zero: true }, &[]),
            (Op::ShiftLeft { to: V0, from: A0, amount: 2 }, &[V0]),
            (Op::Constant { to: V1, value: 0x4000 }, &[V1]),
            (Op::Add { to: V0, left: V1, right: V0 }, &[V0]),
            (Op::Load { to: V0, base: V0, disp: 0x10, size: 4, signed: true }, &[V0]),
            (Op::Add { to: V0, left: V0, right: GP }, &[V0]),
            (Op::Jump { register: V0 }, &[]),
        ];
        let table = run(&mut switches, ops, false).unwrap();
        assert_eq!((table.guard, table.table, table.entries, table.entry_size), (0x1000, 0x4010, 6, 4));
        assert_eq!(table.base, Some(0x1_8000));
        assert_eq!(table.target(0xffff_a000), Some(0x1_2000));
    }

    #[test]
    fn a_halfword_table_relative_to_itself_carries_the_isa_bit() {
        let mut switches = Switches::new(ZERO);
        let ops: &[(Op, &[u16])] = &[
            (Op::SetBelow { to: T8, index: V0, bound: Bound::Immediate(3) }, &[T8]),
            (Op::Branch { flag: T8, taken_if_zero: true }, &[]),
            (Op::ShiftLeft { to: V1, from: V0, amount: 1 }, &[V1]),
            (Op::Constant { to: V0, value: 0x2000 }, &[V0]),
            (Op::Add { to: V1, left: V0, right: V1 }, &[V1]),
            (Op::Load { to: V1, base: V1, disp: 0, size: 2, signed: true }, &[V1]),
            (Op::Add { to: V0, left: V0, right: V1 }, &[V0]),
            (Op::Jump { register: V0 }, &[]),
        ];
        let table = run(&mut switches, ops, true).unwrap();
        assert_eq!((table.table, table.entries, table.entry_size, table.base), (0x2000, 3, 2, Some(0x2000)));
        assert_eq!((table.target(0x41), table.target_mode(0x41)), (Some(0x2040), Some(true)));
        assert_eq!(table.target(0xfff1), Some(0x1ff0));
        // An even entry selects MIPS32, which must be word aligned.
        assert_eq!((table.target(0x40), table.target_mode(0x40)), (Some(0x2040), Some(false)));
        assert_eq!(table.target(0x42), None);
    }

    #[test]
    fn no_table_without_a_fall_through_bound() {
        // `bnez` falls through where the index is out of range; a rewritten index loses its flag.
        for ops in [
            &[(Op::Branch { flag: V0, taken_if_zero: false }, &[][..])][..],
            &[(Op::Constant { to: A0, value: 9 }, &[A0][..]), (Op::Branch { flag: V0, taken_if_zero: true }, &[])],
        ] {
            let mut switches = Switches::new(ZERO);
            let mut all = vec![(Op::SetBelow { to: V0, index: A0, bound: Bound::Immediate(6) }, &[V0][..])];
            all.extend_from_slice(ops);
            all.extend_from_slice(&[
                (Op::ShiftLeft { to: V0, from: A0, amount: 2 }, &[V0][..]),
                (Op::Constant { to: V1, value: 0x4000 }, &[V1]),
                (Op::Add { to: V0, left: V1, right: V0 }, &[V0]),
                (Op::Load { to: V0, base: V0, disp: 0, size: 4, signed: true }, &[V0]),
                (Op::Jump { register: V0 }, &[]),
            ]);
            assert_eq!(run(&mut switches, &all, false), None);
        }
    }

    #[test]
    fn paths_that_each_bound_an_index_keep_the_wider_bound() {
        let bounded = |entries, guard| vec![(4, Known::Bounded { entries, guard })];
        let low = |entries, guard| vec![(4, Known::LowByteBelow { entries, guard })];
        for (a, b, both) in [
            (bounded(5, 0x20), bounded(5, 0x10), bounded(5, 0x10)),
            (bounded(5, 0x10), bounded(7, 0x20), bounded(7, 0x20)),
            (low(5, 0x20), low(5, 0x10), low(5, 0x10)),
            (bounded(5, 0x10), low(5, 0x10), Vec::new()),
            (bounded(5, 0x10), vec![(5, Known::Bounded { entries: 5, guard: 0x10 })], Vec::new()),
            (vec![(4, Known::Constant(1))], vec![(4, Known::Constant(2))], bounded(3, NO_GUARD)),
            (vec![(4, Known::Constant(7))], bounded(8, 0x10), bounded(8, 0x10)),
            (vec![(4, Known::Constant(7))], bounded(4, 0x10), bounded(8, NO_GUARD)),
            (vec![(4, Known::Constant(1))], vec![(4, Known::Constant(0x4000))], Vec::new()),
        ] {
            assert_eq!(meet(&a, &b), both);
            assert_eq!(meet(&b, &a), both);
        }
    }

    #[test]
    fn an_index_that_is_a_constant_on_each_path_selects_from_a_table() {
        let paths = [7, 4].map(|value| vec![(A0, Known::Constant(value))]);
        let mut switches = Switches { known: meet(&paths[0], &paths[1]), ..Switches::new(ZERO) };
        let ops: &[(Op, &[u16])] = &[
            (Op::ShiftLeft { to: V0, from: A0, amount: 2 }, &[V0]),
            (Op::Constant { to: V1, value: 0x4000 }, &[V1]),
            (Op::Add { to: V0, left: V1, right: V0 }, &[V0]),
            (Op::Load { to: V0, base: V0, disp: 0, size: 4, signed: true }, &[V0]),
            (Op::Add { to: V0, left: V0, right: V1 }, &[V0]),
            (Op::Jump { register: V0 }, &[]),
        ];
        let table = run(&mut switches, ops, false).unwrap();
        // The jump is the sixth instruction.
        assert_eq!((table.guard, table.table, table.entries), (0x1014, 0x4000, 8));
    }
}
