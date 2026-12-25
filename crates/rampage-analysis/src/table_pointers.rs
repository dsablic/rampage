//! Function starts held in the data of an M-profile ELF: command tables, arrays of handlers, driver and device
//! records, callbacks in literal pools. Nothing calls such a function directly, and in an image linked at 0 a table's
//! address is a small number discovery does not take for a reference, so a stripped image loses them all.
//!
//! Every aligned odd word outside discovered code whose even address is code is a candidate. What it points at
//! decides, in this order, each step after the discovery the one before it extended:
//!
//! 1. The word lies in `.init_array`, `.preinit_array` or `.fini_array`: a function pointer by definition.
//! 2. The target opens with a `push {…, lr}`, follows a boundary (the end of other code, a literal pool,
//!    padding) and nothing just before it branches to it. Case labels and constants that reach into code lack that.
//! 3. The target opens otherwise (a leaf, a tail call). It must follow a boundary, run to a return, a tail call or a
//!    loop on itself, read no callee-saved register it has not saved and pop nothing it did not push. A lone word
//!    counts only from [`LEAST_LONE_ADDRESS`] up, since small constants reach low addresses. Lower, or in data in the
//!    same stretch of code as its target (where compilers put switch tables), it must be in a table: at least
//!    [`MIN_TABLE`] distinct targets at one stride, every one a function already found or passing this same test, and
//!    for data among code at least [`MIN_KNOWN`] of them already found.
//!
//! A target inside a discovered function, or inside a function symbol's extent, is never a start.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use rampage_arch::{Arch, Disassembler, Flow};
use rampage_loaders::{Binary, Format, SymbolKind};

use crate::discover::Program;
use crate::memory::starts_text;
use crate::vtable_writers::{Finder, ends_flow, is_push};

/// Rounds of discovery the pass may add starts to.
pub(crate) const MAX_ROUNDS: usize = 8;
/// Candidate words kept; an image with more is not a microcontroller's.
const MAX_POINTERS: usize = 1 << 18;
/// Distinct targets a table of functions without a `push` needs.
const MIN_TABLE: usize = 3;
/// Of those, the functions already found that a table among the code it points into needs.
const MIN_KNOWN: usize = 2;
/// Lowest address a lone word may give a function without a `push`: 16-bit constants never reach it.
const LEAST_LONE_ADDRESS: u64 = 0x1_0000;
/// Widest stride of a table, in words.
const MAX_STRIDE_WORDS: u64 = 16;
/// Empty slots in a row a table may hold (an optional callback left null).
const MAX_EMPTY: usize = 2;
/// Bytes past a target within which a jump stays in its function.
const MAX_FORWARD: u64 = 1024;
/// Instructions a target's straight-line code may take to reach its exit.
const MAX_WALK: usize = 256;

/// Whether the pass reads `binary`: an M-profile ELF. A Raw image has scans of its own.
pub(crate) fn applies(binary: &Binary) -> bool {
    binary.arch == Arch::Arm && binary.format == Format::Elf && binary.m_profile()
}

/// A word that may point at a function.
struct Pointer {
    slot: u64,
    target: u64,
    /// The word lies in the stretch of code its target does, as a switch's table of labels would.
    beside: bool,
    /// The word lies in an array of functions the ELF declares.
    declared: bool,
}

pub(crate) struct TablePass {
    pointers: Vec<Pointer>,
    data_big_endian: bool,
    /// The extents of sized function symbols, sorted.
    symbols: Vec<Range<u64>>,
}

/// Sections that hold tables of the toolchain's own, whose words are offsets and codes.
fn holds_no_pointers(name: &str) -> bool {
    [".ARM.", ".eh_frame", ".gcc_except_table", ".rel", ".dyn", ".hash", ".gnu"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

fn declares_functions(name: &str) -> bool {
    [".init_array", ".preinit_array", ".fini_array"].iter().any(|prefix| name.starts_with(prefix))
}

fn word(binary: &Binary, address: u64, big_endian: bool) -> Option<u32> {
    let bytes: [u8; 4] = binary.read(address, 4)?.try_into().ok()?;
    Some(if big_endian { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) })
}

impl TablePass {
    pub(crate) fn new(binary: &Binary) -> Self {
        let data_big_endian = binary.target().data_big_endian;
        let mut ranges: Vec<(Range<u64>, bool)> = binary
            .sections
            .iter()
            .filter(|section| !holds_no_pointers(&section.name))
            .map(|section| {
                (section.address..section.address.saturating_add(section.size), declares_functions(&section.name))
            })
            .collect();
        if ranges.is_empty() {
            ranges.extend(binary.code_ranges().iter().cloned().map(|range| (range, false)));
        }
        let beside = |slot: u64, target: u64| {
            binary.code_ranges().iter().any(|range| range.contains(&slot) && range.contains(&target))
        };
        let mut pointers = BTreeMap::new();
        'ranges: for (range, declared) in ranges {
            let Some(bytes) = binary.read_to_segment_end(range.start) else { continue };
            let skip = range.start.next_multiple_of(4) - range.start;
            let length = usize::try_from(range.end - range.start).unwrap_or(usize::MAX).min(bytes.len());
            let Some(bytes) = bytes[..length].get(skip as usize..) else { continue };
            for (index, &bytes) in bytes.as_chunks::<4>().0.iter().enumerate() {
                let value = if data_big_endian { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) };
                let target = u64::from(value & !1);
                if value & 1 == 0 || !binary.is_code(target) {
                    continue;
                }
                let slot = range.start + skip + 4 * index as u64;
                pointers.insert(slot, Pointer { slot, target, beside: beside(slot, target), declared });
                if pointers.len() == MAX_POINTERS {
                    break 'ranges;
                }
            }
        }
        let mut symbols: Vec<Range<u64>> = binary
            .symbols
            .iter()
            .filter(|symbol| symbol.kind == SymbolKind::Function && symbol.size > 0)
            .map(|symbol| (symbol.address & !1)..(symbol.address & !1).saturating_add(symbol.size))
            .collect();
        symbols.sort_unstable_by_key(|range| (range.start, range.end));
        Self { pointers: pointers.into_values().collect(), data_big_endian, symbols }
    }

    /// Whether `address` lies past the start of a sized function symbol, within its extent.
    fn inside_symbol(&self, address: u64) -> bool {
        let index = self.symbols.partition_point(|range| range.start < address);
        index > 0 && address < self.symbols[index - 1].end
    }

    /// The starts the pointers give that `program` has not found, sorted; empty when there is nothing to add.
    pub(crate) fn round(&self, binary: &Binary, program: &Program, decoder: &mut dyn Disassembler) -> Vec<u64> {
        let known: BTreeSet<u64> = program.functions.iter().map(|function| function.address).collect();
        let mut judge = Judge { finder: Finder::new(binary, program, decoder), known, verdicts: BTreeMap::new() };
        let open = |judge: &Judge, pointer: &Pointer| {
            !judge.known.contains(&pointer.target)
                && !judge.finder.covered.contains(pointer.target)
                && !judge.finder.covered.contains(pointer.slot)
                && !self.inside_symbol(pointer.target)
        };
        let mut found = BTreeSet::new();
        for pointer in &self.pointers {
            if open(&judge, pointer) && (pointer.declared || judge.opens_function(pointer.target)) {
                found.insert(pointer.target);
            }
        }
        if !found.is_empty() {
            return found.into_iter().collect();
        }
        for pointer in &self.pointers {
            if pointer.target >= LEAST_LONE_ADDRESS
                && !pointer.beside
                && open(&judge, pointer)
                && judge.plain_function(pointer.target)
            {
                found.insert(pointer.target);
            }
        }
        // A string shares the code section in many images: a word that points at one is no function, but says nothing
        // about the words around it (a command's name beside its handler).
        let strings: BTreeSet<usize> = self
            .pointers
            .iter()
            .enumerate()
            .filter(|(_, pointer)| {
                starts_text(binary, pointer.target | 1)
                    && !judge.known.contains(&pointer.target)
                    && !judge.plain_function(pointer.target)
            })
            .map(|(index, _)| index)
            .collect();
        for table in self.tables(binary, &judge, &strings) {
            let targets: BTreeSet<u64> = table.iter().map(|&index| self.pointers[index].target).collect();
            let known = targets.iter().filter(|target| judge.known.contains(target)).count();
            if targets.len() < MIN_TABLE
                || known == targets.len()
                || known < MIN_KNOWN && table.iter().any(|&index| self.pointers[index].beside)
            {
                continue;
            }
            if table.iter().all(|&index| {
                let pointer = &self.pointers[index];
                judge.known.contains(&pointer.target) || open(&judge, pointer) && judge.plain_function(pointer.target)
            }) {
                found.extend(targets.into_iter().filter(|target| !judge.known.contains(target)));
            }
        }
        found.into_iter().collect()
    }

    /// Runs of at least [`MIN_TABLE`] pointers at one stride, as indices into `pointers`: the narrowest stride first,
    /// each pointer in one run, so a mixed array cannot pass by leaving entries out. `skipped` pointers are in none.
    fn tables(&self, binary: &Binary, judge: &Judge, skipped: &BTreeSet<usize>) -> Vec<Vec<usize>> {
        let at: BTreeMap<u64, usize> = self
            .pointers
            .iter()
            .enumerate()
            .filter(|(index, pointer)| !skipped.contains(index) && !judge.finder.covered.contains(pointer.slot))
            .map(|(index, pointer)| (pointer.slot, index))
            .collect();
        let mut used = vec![false; self.pointers.len()];
        let mut tables = Vec::new();
        for stride in (1..=MAX_STRIDE_WORDS).map(|words| 4 * words) {
            for (&start, &first) in &at {
                if used[first] {
                    continue;
                }
                let mut run = vec![first];
                let mut empty = 0;
                let mut slot = start + stride;
                loop {
                    match at.get(&slot) {
                        Some(&index) if !used[index] => {
                            run.push(index);
                            empty = 0;
                        }
                        None if empty < MAX_EMPTY && word(binary, slot, self.data_big_endian) == Some(0) => empty += 1,
                        _ => break,
                    }
                    slot += stride;
                }
                if run.len() >= MIN_TABLE {
                    for &index in &run {
                        used[index] = true;
                    }
                    tables.push(run);
                }
            }
        }
        tables
    }
}

struct Judge<'a> {
    finder: Finder<'a>,
    known: BTreeSet<u64>,
    /// [`Self::plain_function`] per target.
    verdicts: BTreeMap<u64, bool>,
}

impl Judge<'_> {
    /// Whether a function that saves `lr` first thing starts at `target`.
    fn opens_function(&mut self, target: u64) -> bool {
        is_push(&self.finder.code, target, true)
            && self.exit(target).is_some()
            && self.finder.admits(target, target, true)
    }

    /// Whether a function that does not open with a `push {…, lr}` starts at `target`.
    fn plain_function(&mut self, target: u64) -> bool {
        if let Some(&verdict) = self.verdicts.get(&target) {
            return verdict;
        }
        let verdict = match self.exit(target) {
            Some(Exit::Return | Exit::Loop) => true,
            Some(Exit::Jump(to)) => self.known.contains(&to) || self.opens_function(to),
            None => false,
        } && self.finder.admits(target, target, true);
        self.verdicts.insert(target, verdict);
        verdict
    }

    /// How code from `target` ends, taking no conditional branch and following jumps a little further on (the end of
    /// an `if`'s first arm); `None` when it does not decode that far, ends some other way or cannot begin a function
    /// (see [`Frame`]).
    fn exit(&mut self, target: u64) -> Option<Exit> {
        let mut frame = Frame::default();
        let mut at = target;
        for _ in 0..MAX_WALK {
            let (flow, conditional, len, _) = self.finder.decode(at, true)?;
            if flow == Flow::Invalid || len == 0 {
                return None;
            }
            let first = self.finder.code.halfword(at)?;
            let second = if len == 4 { self.finder.code.halfword(at + 2) } else { None };
            if !frame.step(first, second) {
                return None;
            }
            at += len;
            if !ends_flow(flow, conditional) {
                continue;
            }
            match flow {
                Flow::Return => return Some(Exit::Return),
                Flow::Jump(to) if (target..at).contains(&to) => return Some(Exit::Loop),
                Flow::Jump(to)
                    if (at..target + MAX_FORWARD).contains(&to)
                        && !self.known.contains(&to)
                        && !is_push(&self.finder.code, to, true) =>
                {
                    at = to;
                }
                Flow::Jump(to) => return Some(Exit::Jump(to)),
                _ => return None,
            }
        }
        None
    }
}

/// How straight-line code ends.
enum Exit {
    Return,
    /// A jump back into itself.
    Loop,
    /// A jump elsewhere: a tail call when a function starts there.
    Jump(u64),
}

/// What straight-line Thumb code from an entry has saved: the callee-saved registers (r4 to r11) it may read, and the
/// bytes it has pushed. Code in the middle of a function reads registers and pops words its function saved earlier.
#[derive(Default)]
struct Frame {
    /// Bit per register written or saved.
    set: u16,
    pushed: u32,
}

/// Bits of r4 to r11.
const CALLEE_SAVED: u16 = 0x0FF0;

impl Frame {
    /// Takes one instruction; false when an entry could not have run it. Only the common forms are read; others
    /// count as reading nothing.
    fn step(&mut self, first: u16, second: Option<u16>) -> bool {
        let (reads, writes) = match second {
            Some(second) => match self.wide(first, second) {
                Some(effect) => effect,
                None => return false,
            },
            None => match self.narrow(first) {
                Some(effect) => effect,
                None => return false,
            },
        };
        if reads & CALLEE_SAVED & !self.set != 0 {
            return false;
        }
        self.set |= writes;
        true
    }

    fn pop(&mut self, registers: u16) -> bool {
        match self.pushed.checked_sub(4 * registers.count_ones()) {
            Some(left) => {
                self.pushed = left;
                true
            }
            None => false,
        }
    }

    /// The registers a 16-bit instruction reads and writes, as bits; `None` for a pop of words never pushed.
    fn narrow(&mut self, op: u16) -> Option<(u16, u16)> {
        let low = |shift: u16| 1u16 << (op >> shift & 7);
        Some(match op >> 11 {
            0b00000..=0b00010 => (low(3), low(0)),
            0b00011 => (low(3) | if op & 0x400 == 0 { low(6) } else { 0 }, low(0)),
            0b00100 => (0, low(8)),
            0b00101..=0b00111 => (low(8), low(8)),
            0b01000 if op & 0x400 == 0 => {
                // Data processing: `rsbs` and `mvns` read only their operand.
                (low(3) | if matches!(op >> 6 & 15, 9 | 15) { 0 } else { low(0) }, low(0))
            }
            0b01000 => {
                let destination = 1u16 << (op & 7 | op >> 4 & 8);
                let source = 1u16 << (op >> 3 & 15);
                match op >> 8 & 3 {
                    2 => (source, destination),
                    3 => (source, 0),
                    _ => (source | destination, destination),
                }
            }
            0b01001 | 0b10011 | 0b10100 | 0b10101 => (0, low(8)),
            0b01010 | 0b01011 if op & 0x0E00 < 0x0600 => (low(0) | low(3) | low(6), 0),
            0b01010 | 0b01011 => (low(3) | low(6), low(0)),
            0b01100 | 0b01110 | 0b10000 => (low(0) | low(3), 0),
            0b01101 | 0b01111 | 0b10001 => (low(3), low(0)),
            0b10010 => (low(8), 0),
            0b10110 | 0b10111 => match op >> 8 & 15 {
                0 if op & 0x80 == 0 => {
                    // `add sp, #n`: only what was pushed or reserved can be released.
                    self.pushed = self.pushed.checked_sub(u32::from(op & 0x7F) * 4)?;
                    (0, 0)
                }
                0 => {
                    self.pushed += u32::from(op & 0x7F) * 4;
                    (0, 0)
                }
                4 | 5 => {
                    self.pushed += 4 * (op & 0x1FF).count_ones();
                    (0, op & 0xFF)
                }
                12 | 13 => {
                    if !self.pop(op & 0x1FF) {
                        return None;
                    }
                    (0, op & 0xFF)
                }
                1 | 3 | 9 | 11 => (low(0), 0),
                2 | 10 => (low(3), low(0)),
                _ => (0, 0),
            },
            0b11000 => (low(8) | op & 0xFF, 0),
            0b11001 => (low(8), op & 0xFF),
            _ => (0, 0),
        })
    }

    /// As [`Self::narrow`], for a 32-bit instruction: the base or first operand register, and the registers its
    /// second halfword may name as destinations.
    fn wide(&mut self, first: u16, second: u16) -> Option<(u16, u16)> {
        let base = 1u16 << (first & 15);
        let destinations = 1u16 << (second >> 8 & 15) | 1u16 << (second >> 12);
        Some(match first {
            // push.w and pop.w
            0xE92D => {
                self.pushed += 4 * second.count_ones();
                (0, second)
            }
            0xE8BD => {
                if !self.pop(second) {
                    return None;
                }
                (0, second)
            }
            // str rT, [sp, #-n]! and strd rT, rT2, [sp, #-n]! save registers.
            0xF84D if second & 0x0F00 == 0x0D00 => {
                self.pushed += u32::from(second & 0xFF);
                (0, 1u16 << (second >> 12))
            }
            0xE96D => {
                self.pushed += u32::from(second & 0xFF) * 4;
                (0, destinations)
            }
            // ldr rT, [sp], #n and ldrd rT, rT2, [sp], #n restore them.
            0xF85D if second & 0x0F00 == 0x0B00 => {
                self.pushed = self.pushed.checked_sub(u32::from(second & 0xFF))?;
                (0, 1u16 << (second >> 12))
            }
            0xE8FD => {
                self.pushed = self.pushed.checked_sub(u32::from(second & 0xFF) * 4)?;
                (0, destinations)
            }
            // Coprocessor and floating point, then branches and system instructions.
            _ if first & 0xEC00 == 0xEC00 => (0, 0),
            _ if first & 0xF800 == 0xF000 && second & 0x8000 != 0 => (0, 0),
            // movw, movt: the low bits are part of the constant.
            _ if first & 0xFBF0 == 0xF240 || first & 0xFBF0 == 0xF2C0 => (0, 1u16 << (second >> 8 & 15)),
            _ => (base, destinations),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs `code` from its first halfword; whether an entry could have run all of it.
    fn entry(code: &[u16]) -> bool {
        let mut frame = Frame::default();
        let mut at = 0;
        while at < code.len() {
            let wide = code[at] >= 0xE800;
            if !frame.step(code[at], wide.then(|| code[at + 1])) {
                return false;
            }
            at += if wide { 2 } else { 1 };
        }
        true
    }

    #[test]
    fn an_entry_reads_only_what_it_was_given_or_saved() {
        // ldr r3, [r0]; str r1, [r3]; bx lr
        assert!(entry(&[0x6803, 0x6019, 0x4770]));
        // str r1, [r4]: r4 is the caller's.
        assert!(!entry(&[0x6021]));
        // push {r4}; mov r4, r0; str r1, [r4]; pop {r4}; bx lr
        assert!(entry(&[0xB410, 0x4604, 0x6021, 0xBC10, 0x4770]));
        // movs r4, #1; adds r0, r4, r0: written first.
        assert!(entry(&[0x2401, 0x1820]));
        // mov r0, r8 and ldr.w r0, [r8]: the high registers count too.
        assert!(!entry(&[0x4640]));
        assert!(!entry(&[0xF8D8, 0x0000]));
        // push.w {r8, lr}; ldr.w r0, [r8]; pop.w {r8, pc}
        assert!(entry(&[0xE92D, 0x4100, 0xF8D8, 0x0000, 0xE8BD, 0x8100]));
        // movw r2, #0x4000 with 4 in the low bits is no read of r4.
        assert!(entry(&[0xF244, 0x0200]));
        // strd r4, r5, [sp, #-8]!; ldrd r4, r5, [sp], #8; bx lr
        assert!(entry(&[0xE96D, 0x4502, 0xE8FD, 0x4502, 0x4770]));
    }

    #[test]
    fn an_entry_releases_only_the_stack_it_took() {
        // pop {r4, pc} and add sp, #8 end functions that began elsewhere.
        assert!(!entry(&[0xBD10]));
        assert!(!entry(&[0xB002]));
        assert!(!entry(&[0xE8BD, 0x8010]));
        // sub sp, #8; add sp, #8; bx lr
        assert!(entry(&[0xB082, 0xB002, 0x4770]));
        // push {r4, lr}; pop {r4, r5, pc}: one word too many.
        assert!(!entry(&[0xB510, 0xBD30]));
    }
}
