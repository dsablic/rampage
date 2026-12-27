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
use rampage_loaders::thumb_frame::ThumbFrame;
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
    symbols: SymbolExtents,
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

/// The extents of an ARM image's sized function symbols, sorted.
pub(crate) struct SymbolExtents(Vec<Range<u64>>);

impl SymbolExtents {
    pub(crate) fn of(binary: &Binary) -> Self {
        let mut symbols: Vec<Range<u64>> = binary
            .symbols
            .iter()
            .filter(|symbol| symbol.kind == SymbolKind::Function && symbol.size > 0)
            .map(|symbol| (symbol.address & !1)..(symbol.address & !1).saturating_add(symbol.size))
            .collect();
        symbols.sort_unstable_by_key(|range| (range.start, range.end));
        Self(symbols)
    }

    /// Whether `address` lies past the start of a sized function symbol, within its extent.
    pub(crate) fn inside(&self, address: u64) -> bool {
        let index = self.0.partition_point(|range| range.start < address);
        index > 0 && address < self.0[index - 1].end
    }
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
        Self { pointers: pointers.into_values().collect(), data_big_endian, symbols: SymbolExtents::of(binary) }
    }

    /// The starts the pointers give that `program` has not found, sorted; empty when there is nothing to add.
    pub(crate) fn round(&self, binary: &Binary, program: &Program, decoder: &mut dyn Disassembler) -> Vec<u64> {
        let known: BTreeSet<u64> = program.functions.iter().map(|function| function.address).collect();
        let mut judge = Judge { finder: Finder::new(binary, program, decoder), known, verdicts: BTreeMap::new() };
        let open = |judge: &Judge, pointer: &Pointer| {
            !judge.known.contains(&pointer.target)
                && !judge.finder.covered.contains(pointer.target)
                && !judge.finder.covered.contains(pointer.slot)
                && !self.symbols.inside(pointer.target)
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
    /// (see [`ThumbFrame`]).
    fn exit(&mut self, target: u64) -> Option<Exit> {
        let mut frame = ThumbFrame::default();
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
