//! Data words that hold a function's address: handler tables, vtables, constructor lists, factory and callback
//! pointers. Code never names such a function, so the code references of discovery do not show it.
//!
//! The index is built once per project, on first use, from the finished analysis; it is not stored with it. Where the
//! image's relocation records list every absolute pointer (a position-independent ELF, a PE with base relocations,
//! Mach-O chained fixups, a relocatable object), only the words they name count, wherever they lie. Elsewhere every
//! aligned pointer-sized word of the data sections is read, and one that equals a function's entry (with the ISA bit
//! its instruction set demands) counts, unless it lies in text or compressed data. A value that reads as a plain number
//! (in firmware linked at address 0 most functions' addresses do) counts only near another function's pointer that
//! does not. In code, where a word may be part of an instruction, it counts only when discovered code reads it, beside
//! another function's pointer, or in a record of addresses and small numbers that starts where code refers to
//! (constants merged into the code section). A literal pool word whose load refers to the function is that code
//! reference, not a data word. A recognised vector table's entries always count.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::Arc;

use rampage_analysis::discover::{Program, Xref, XrefKind};
use rampage_arch::Arch;
use rampage_loaders::{Binary, SectionKind, SymbolKind};
use serde::Serialize;

use crate::project::Analysis;
use crate::{ApiError, Project};

/// Bytes of data read for one index.
const MAX_SCANNED_BYTES: u64 = 1 << 30;
/// Words kept.
const MAX_WORDS: usize = 1 << 20;
/// A value below this may as well be a size or a flag: it counts only near another function's pointer.
const SMALL_VALUE: u64 = 0x1_0000;
/// No number below this counts as a pointer, whatever stands beside it: sizes, indices and flags are most often so
/// small, and in firmware linked at address 0 the vector table is there.
const TINY_VALUE: u64 = 0x100;
/// An image mapped from below this address on is linked low: the addresses in it are plausible numbers.
const LOW_BASE: u64 = 0x2_0000;
/// A value with these bits clear is as likely a flag or a table constant (0x10000, 0x20000).
const ROUND_MASK: u64 = 0xffff;
/// Words on either side of a plain number searched for a function pointer: a record of a name, a function and a few
/// more fields repeats within them.
const NEARBY_WORDS: usize = 4;
/// The window entropy is measured in around a word, and the bits per byte above which it is compressed or encrypted
/// data. 256 random bytes measure about 7.2; a table of distinct 32-bit pointers stays under 6.
const ENTROPY_WINDOW: usize = 256;
const PACKED_ENTROPY: f64 = 6.8;
/// Rows a result lists by default, and the most.
const DEFAULT_ROWS: usize = 100;
/// Refused words a note names.
const LISTED_REFUSED: usize = 4;
/// Words of one table a data reference stands for ([`DataPointers::table_at`]).
const MAX_TABLE_WORDS: u64 = 1024;

/// Sections whose words are the unwinder's or the runtime's own tables: they name every function.
const TABLE_SECTIONS: [&str; 10] = [
    ".eh_frame",
    ".gcc_except_table",
    ".ARM.exidx",
    ".ARM.extab",
    ".pdata",
    ".xdata",
    ".interp",
    "__eh_frame",
    "__unwind_info",
    "__gcc_except_tab",
];

/// Constructor lists, which some loaders give a kind of their own.
const CONSTRUCTOR_SECTIONS: [&str; 3] = [".init_array", ".fini_array", ".preinit_array"];

/// What says a word is a pointer to the function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PointerEvidence {
    /// The image's relocation records say the word holds an address.
    Relocation,
    /// An aligned word equal to the function's entry, in data that is no text and not compressed.
    WordValue,
    /// An entry of the image's recognised vector table.
    VectorTable,
}

/// Why a word equal to a function's entry was not counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    Text,
    Packed,
    SmallNumber,
    RoundNumber,
    PackedNumbers,
    InCode,
}

impl Refusal {
    fn reason(self) -> &'static str {
        match self {
            Self::Text => "inside text",
            Self::Packed => "in compressed or encrypted data",
            Self::SmallNumber => "a small number with no function pointer near it",
            Self::RoundNumber => "a multiple of 0x10000, as flags and masks are, with no function pointer near it",
            Self::PackedNumbers => "small numbers side by side, as packed fields are, with no function pointer near it",
            Self::InCode => "in code, and nothing reads it: a pointer or part of an instruction",
        }
    }
}

/// Every data word holding a function's entry.
#[derive(Debug, Default)]
pub(crate) struct DataPointers {
    /// (function, word address, evidence), sorted.
    words: Vec<(u64, u64, PointerEvidence)>,
    /// (word address, function), sorted.
    by_address: Vec<(u64, u64)>,
    /// The words refused for each function: the first few, and how many.
    refused: BTreeMap<u64, (Vec<(u64, Refusal)>, usize)>,
    /// The image's sized data symbols: (address, size, index in `Binary::symbols`), sorted.
    objects: Vec<(u64, u64, usize)>,
    width: u8,
    /// Bytes of data the image maps, and of its code.
    data_bytes: u64,
    code_bytes: u64,
    /// Not every byte was read, or not every word kept.
    truncated: bool,
    /// Pointers the image's records place that were not read, and why.
    unread: Option<String>,
    /// Only relocated words count: the image lists them all.
    relocated_only: bool,
}

impl DataPointers {
    /// Whether certainly no data word holds `function`'s entry: none was found or refused, and all were read.
    pub(crate) fn never_held(&self, function: u64) -> bool {
        self.to(function).is_empty()
            && !self.refused.contains_key(&function)
            && !self.truncated
            && self.unread.is_none()
    }
}

/// One data word holding a function's address.
#[derive(Debug, Clone, Serialize)]
pub struct DataReference {
    /// The word's address.
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub at: u64,
    /// The section (or, without sections, the segment) holding it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    /// What the word is part of: a class's vtable slot, a vector table entry, a named object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub holder: Option<String>,
    pub evidence: PointerEvidence,
    /// The word lies in a code section: constants merged into the code, or an operand of code discovery did not
    /// reach.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub in_code_section: bool,
    /// Instructions of discovered code that reference the word itself.
    #[serde(skip_serializing_if = "is_zero")]
    pub code_references: usize,
    /// The word is bound by the function's name: why another function may stand there at run time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bound_by_name: Option<&'static str>,
}

/// What a bind to a symbol the image defines itself says about it.
pub(crate) const BOUND_BY_NAME: &str =
    "a weak definition bound by name: the dynamic linker may use another library's definition instead";

fn is_zero(count: &usize) -> bool {
    *count == 0
}

/// A page of the data words holding one address in code.
#[derive(Debug, Clone, Serialize)]
pub struct DataReferences {
    /// The address the words hold, without a code pointer's ISA bit.
    #[serde(skip)]
    pub address: u64,
    /// The function starting there, when discovery found one.
    #[serde(serialize_with = "rampage_arch::hex::optional_address", skip_serializing_if = "Option::is_none")]
    pub function: Option<u64>,
    pub total: usize,
    /// The search stopped at a limit, so more words may hold the address.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub total_is_lower_bound: bool,
    /// Words that equal the address but were not counted, and why.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_counted: Option<String>,
    /// Pointers the image's own records place that could not be read, and why.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_read: Option<String>,
    /// A relocation or the vector table says that one of the words is a pointer, not its value alone.
    #[serde(skip)]
    pub proven: bool,
    pub items: Vec<DataReference>,
}

/// Sorted, disjoint ranges.
fn merged(mut ranges: Vec<Range<u64>>) -> Vec<Range<u64>> {
    ranges.retain(|range| range.start < range.end);
    ranges.sort_unstable_by_key(|range| (range.start, range.end));
    let mut out: Vec<Range<u64>> = Vec::with_capacity(ranges.len());
    for range in ranges {
        match out.last_mut() {
            Some(last) if range.start <= last.end => last.end = last.end.max(range.end),
            _ => out.push(range),
        }
    }
    out
}

/// `ranges` without the parts in `holes`; both sorted and disjoint.
fn without(ranges: &[Range<u64>], holes: &[Range<u64>]) -> Vec<Range<u64>> {
    let mut out = Vec::new();
    for range in ranges {
        let mut start = range.start;
        let first = holes.partition_point(|hole| hole.end <= range.start);
        for hole in holes[first..].iter().take_while(|hole| hole.start < range.end) {
            if hole.start > start {
                out.push(start..hole.start);
            }
            start = start.max(hole.end);
        }
        if start < range.end {
            out.push(start..range.end);
        }
    }
    out
}

/// The parts of `ranges` inside `bounds`; both sorted and disjoint.
fn within(ranges: &[Range<u64>], bounds: &[Range<u64>]) -> Vec<Range<u64>> {
    without(ranges, &without(ranges, bounds))
}

fn holds(ranges: &[Range<u64>], address: u64) -> bool {
    let index = ranges.partition_point(|range| range.end <= address);
    ranges.get(index).is_some_and(|range| range.contains(&address))
}

fn is_table_section(name: &str) -> bool {
    TABLE_SECTIONS.iter().any(|table| name.starts_with(table)) || name.contains("gopclntab")
}

/// The mapped data of `binary`: its data sections, or, in an image without them or whose code ranges also hold
/// constants, every readable segment outside the functions discovered (`blocks`); and the rest of its code, those
/// functions included.
fn data_ranges(binary: &Binary, metadata: &[Range<u64>], blocks: &[Range<u64>]) -> (Vec<Range<u64>>, Vec<Range<u64>>) {
    let stored = |address: u64, size: u64| address..address.saturating_add(size);
    let whole = binary.sections.is_empty() || binary.code_holds_data();
    let mut ranges: Vec<Range<u64>> = if whole {
        let readable = binary.segments.iter().filter(|segment| segment.perms.read);
        readable.map(|segment| stored(segment.address, segment.size.min(segment.file_size))).collect()
    } else {
        binary
            .sections
            .iter()
            .filter(|section| {
                matches!(section.kind, SectionKind::Data | SectionKind::ReadOnlyData)
                    || CONSTRUCTOR_SECTIONS.iter().any(|name| section.name.starts_with(name))
            })
            .map(|section| stored(section.address, section.size.min(section.file_size)))
            .collect()
    };
    ranges.retain(|range| binary.segment_containing(range.start).is_some());
    let data = without(&without(&merged(ranges), metadata), blocks);
    let sections = binary.sections.iter().filter(|section| !whole && section.kind == SectionKind::Code);
    let mut code: Vec<Range<u64>> =
        sections.map(|section| stored(section.address, section.size.min(section.file_size))).collect();
    code.retain(|range| binary.segment_containing(range.start).is_some());
    if whole {
        code = blocks.to_vec();
    }
    let code = without(&without(&merged(code), metadata), &data);
    (data, code)
}

/// Whether the word at `offset` of `bytes` reads as text: its printable bytes belong to a run of at least four that
/// goes on outside the word, or its halfwords and the four before or after are UTF-16 letters.
fn in_text(bytes: &[u8], offset: usize, width: usize) -> bool {
    let printable = |index: usize| bytes.get(index).is_some_and(|byte| (0x20..0x7f).contains(byte));
    let word = offset..offset + width;
    for index in word.clone().filter(|&index| printable(index)) {
        let (mut start, mut end) = (index, index + 1);
        while start > 0 && offset.saturating_sub(start) < 8 && printable(start - 1) {
            start -= 1;
        }
        while end < word.end + 8 && printable(end) {
            end += 1;
        }
        if end - start >= 4 && (start < word.start || end > word.end) {
            return true;
        }
    }
    let wide = |at: usize| {
        let pair = bytes.get(at..at + 2);
        pair.is_some_and(|pair| {
            pair[1] == 0 && (0x20..0x7f).contains(&pair[0]) || pair[0] == 0 && (0x20..0x7f).contains(&pair[1])
        })
    };
    word.clone().step_by(2).all(wide)
        && (offset >= 8 && (offset - 8..offset).step_by(2).all(wide) || (word.end..word.end + 8).step_by(2).all(wide))
}

/// Whether the bytes around `offset` measure as compressed or encrypted; a stretch under half the window says
/// nothing.
fn in_packed(bytes: &[u8], offset: usize) -> bool {
    let start = offset.saturating_sub(ENTROPY_WINDOW / 2).min(bytes.len().saturating_sub(ENTROPY_WINDOW));
    let window = &bytes[start..bytes.len().min(start + ENTROPY_WINDOW)];
    window.len() == ENTROPY_WINDOW && rampage_loaders::shannon_entropy(window) > PACKED_ENTROPY
}

impl DataPointers {
    fn build(project: &Project, analysis: &Analysis) -> Self {
        Self::build_from(project, analysis, project.loaded_pointers(), None)
    }

    /// The words holding any function's entry or, with `sought`, the words holding that address, where no function
    /// was discovered.
    fn build_from(
        project: &Project,
        analysis: &Analysis,
        loaded: &rampage_loaders::LoadedPointers,
        sought: Option<u64>,
    ) -> Self {
        let (binary, program) = (&project.binary, &analysis.program);
        let mut index = Self::default();
        let Some(width) = binary.stored_pointer_size().filter(|_| !binary.is_sleigh_raw()) else { return index };
        index.width = width;
        index.unread = loaded.unread.clone();
        let bounds = || Some((program.functions.first()?.address, program.functions.last()?.address));
        let Some((first, last)) = sought.map(|address| (address, address)).or_else(bounds) else { return index };
        let mut holes: Vec<Range<u64>> = loaded.metadata.clone();
        let tables = binary.sections.iter().filter(|section| is_table_section(&section.name));
        holes.extend(tables.map(|section| section.address..section.address.saturating_add(section.size)));
        let metadata = merged(holes);
        let blocks = program.functions.iter().flat_map(|function| &function.blocks);
        // An object the symbols place in a code section is data, also where discovery took it for code.
        let objects = binary.symbols.iter().filter(|symbol| symbol.kind == SymbolKind::Data && symbol.size > 0);
        let objects = objects.filter(|symbol| binary.is_code(symbol.address));
        let objects =
            merged(objects.map(|symbol| symbol.address..symbol.address.saturating_add(symbol.size)).collect());
        let entries = first..=last.saturating_add(1);
        let targets = Targets { project, program, sought, entries, objects: &objects };
        let blocks = without(&merged(blocks.map(|block| block.start..block.end).collect()), &objects);
        let (data, code) = data_ranges(binary, &metadata, &blocks);
        let (in_objects, code) = (within(&code, &objects), without(&code, &objects));
        let data = merged([data, in_objects].concat());
        let bytes = |ranges: &[Range<u64>]| ranges.iter().map(|range| range.end - range.start).sum();
        (index.data_bytes, index.code_bytes) = (bytes(&data), bytes(&code));
        index.relocated_only = loaded.exhaustive;
        for &(at, value) in &loaded.words {
            if !holds(&metadata, at)
                && let Some(target) = targets.of(value)
                && !targets.loaded_by_reference(at, target)
                && !(holds(&blocks, at) && targets.operand_of_reference(at, target))
            {
                index.keep(target, at, PointerEvidence::Relocation);
            }
        }
        // Words judged already, by address.
        let mut judged: BTreeSet<u64> = loaded.words.iter().map(|&(at, _)| at).collect();
        if let Some(table) = rampage_loaders::raw_vectors::image_table(binary) {
            // Slot 0 is the initial stack pointer.
            for slot in 1..table.words_read as u64 {
                let Some(at) = table.address.checked_add(4 * slot) else { break };
                let target = binary.stored_word(at, 4).and_then(|value| targets.of(value));
                if let Some(target) = target.filter(|_| judged.insert(at)) {
                    index.keep(target, at, PointerEvidence::VectorTable);
                }
            }
        }
        if !loaded.exhaustive {
            let mut budget = MAX_SCANNED_BYTES;
            index.scan(&targets, &data, None, &judged, &mut budget);
            index.scan(&targets, &code, Some(&blocks), &judged, &mut budget);
        }
        index.words.sort_unstable_by_key(|&(function, at, _)| (function, at));
        index.words.dedup_by_key(|&mut (function, at, _)| (function, at));
        index.by_address = index.words.iter().map(|&(function, at, _)| (at, function)).collect();
        index.by_address.sort_unstable();
        let symbols = binary.symbols.iter().enumerate();
        let sized = symbols.filter(|(_, symbol)| symbol.kind == SymbolKind::Data && symbol.size > 0);
        index.objects = sized.map(|(position, symbol)| (symbol.address, symbol.size, position)).collect();
        index.objects.sort_unstable();
        index
    }

    fn keep(&mut self, function: u64, at: u64, evidence: PointerEvidence) {
        if self.words.len() < MAX_WORDS {
            self.words.push((function, at, evidence));
        } else {
            self.truncated = true;
        }
    }

    /// Reads every aligned word of `data` but those `judged` already; with `code`, the discovered functions' blocks,
    /// `data` is code, where a word needs more than its value.
    fn scan(
        &mut self,
        targets: &Targets,
        data: &[Range<u64>],
        code: Option<&[Range<u64>]>,
        judged: &BTreeSet<u64>,
        budget: &mut u64,
    ) {
        let (binary, program, width) = (&targets.project.binary, targets.program, usize::from(self.width));
        // Small numbers side by side are addresses only in an image linked low.
        let low = binary.segments.iter().map(|segment| segment.address).min().is_some_and(|base| base < LOW_BASE);
        let packed = |value: u64| value & ROUND_MASK == 0 || low && packs_small_numbers(value);
        let nearby = if low { NEARBY_WORDS } else { 2 };
        // The cases of a resolved switch are jumps of its function, already references of the dispatch.
        let switches = program.functions.iter().flat_map(|function| &function.switches);
        let switches = merged(switches.map(rampage_analysis::discover::Switch::table_bytes).collect());
        // Each range in stretches of one segment.
        let mut pending: Vec<Range<u64>> = data.iter().rev().cloned().collect();
        while let Some(range) = pending.pop() {
            let Some(bytes) = binary.read_to_segment_end(range.start) else { continue };
            let length = usize::try_from(range.end - range.start).unwrap_or(usize::MAX).min(bytes.len());
            let bytes = &bytes[..length];
            if range.start + (length as u64) < range.end {
                pending.push(range.start + length as u64..range.end);
            }
            if *budget < length as u64 {
                self.truncated = true;
                return;
            }
            *budget -= length as u64;
            let skew = (range.start.next_multiple_of(width as u64) - range.start) as usize;
            let word = |offset: usize| -> Option<u64> {
                let bytes = bytes.get(offset..offset.checked_add(width)?)?;
                let fold = |value: u64, &byte: &u8| value << 8 | u64::from(byte);
                Some(if binary.big_endian { bytes.iter().fold(0, fold) } else { bytes.iter().rev().fold(0, fold) })
            };
            for offset in (skew..length).step_by(width) {
                let Some(value) = word(offset) else { continue };
                let Some(function) = targets.of(value) else { continue };
                let at = range.start + offset as u64;
                if binary.import_slot(at).is_some()
                    || judged.contains(&at)
                    || holds(&switches, at)
                    || targets.loaded_by_reference(at, function)
                    || code.is_some_and(|blocks| holds(blocks, at) && targets.operand_of_reference(at, function))
                {
                    continue;
                }
                // Two function pointers of which at least one is no packed number vouch for each other.
                let names_function = |neighbour: u64| {
                    neighbour != value
                        && neighbour >= TINY_VALUE
                        && !(packed(neighbour) && packed(value))
                        && targets.is_code_pointer(neighbour)
                };
                let near_function = || {
                    (1..=nearby).any(|distance| {
                        let neighbours = [offset.checked_sub(distance * width), offset.checked_add(distance * width)];
                        neighbours.into_iter().flatten().filter_map(word).any(names_function)
                    })
                };
                // What makes a word in code data: code reads it, or two different pointers stand in a row (two instructions do
                // not both end in one), or it belongs to a record that starts where code refers to.
                let beside_code_pointer = || {
                    [offset.checked_sub(width), offset.checked_add(width)]
                        .into_iter()
                        .flatten()
                        .filter_map(word)
                        .any(names_function)
                };
                // A table of small values (16-bit pairs) repeats one word; that is no list of pointers.
                let repeated = || {
                    let neighbours = [offset.checked_sub(width), offset.checked_add(width)];
                    neighbours.into_iter().flatten().filter_map(word).any(|neighbour| neighbour == value)
                };
                let read = |offset: usize| {
                    let at = range.start + offset as u64;
                    let within = program.xrefs_within(at, at.saturating_add(width as u64 - 1));
                    within.iter().any(|xref| xref.kind == XrefKind::Data)
                };
                let in_record = || {
                    let before = (0..MAX_RECORD_WORDS).map_while(|index| offset.checked_sub(index * width));
                    let mut record = before.take_while(|&at| word(at).is_some_and(|word| fits_record(binary, word)));
                    record.any(read)
                };
                // Neither makes a number a pointer: code loads constants such as 0x10000 from its literal pools.
                let proven_data =
                    || code.is_some() && (read(offset) || in_record() && (!repeated() || beside_code_pointer()));
                let refusal = if in_text(bytes, offset, width) {
                    Some(Refusal::Text)
                } else if (value < SMALL_VALUE || packed(value)) && (value < TINY_VALUE || !near_function()) {
                    Some(match value {
                        _ if value < SMALL_VALUE => Refusal::SmallNumber,
                        _ if value & ROUND_MASK == 0 => Refusal::RoundNumber,
                        _ => Refusal::PackedNumbers,
                    })
                } else if proven_data() {
                    None
                } else if in_packed(bytes, offset) {
                    Some(Refusal::Packed)
                } else if code.is_some() && !(if low { near_function() } else { beside_code_pointer() }) {
                    Some(Refusal::InCode)
                } else {
                    None
                };
                match refusal {
                    None => self.keep(function, at, PointerEvidence::WordValue),
                    Some(refusal) => {
                        let (first, total) = self.refused.entry(function).or_default();
                        if first.len() < LISTED_REFUSED {
                            first.push((at, refusal));
                        }
                        *total += 1;
                    }
                }
            }
        }
    }

    /// The words holding `function`'s entry.
    fn to(&self, function: u64) -> &[(u64, u64, PointerEvidence)] {
        let start = self.words.partition_point(|&(to, ..)| to < function);
        let end = self.words.partition_point(|&(to, ..)| to <= function);
        &self.words[start..end]
    }

    /// The words that equal `target` but were not counted, the first few named with why.
    fn refusals(&self, target: u64) -> Option<String> {
        let (first, total) = self.refused.get(&target)?;
        let mut first = first.clone();
        first.sort_unstable_by_key(|&(at, _)| at);
        let listed: Vec<String> =
            first.iter().map(|&(at, refusal)| format!("{at:#x} ({})", refusal.reason())).collect();
        let more = total - listed.len();
        let more = if more > 0 { format!(" and {more} more") } else { String::new() };
        (!listed.is_empty()).then(|| {
            format!("words that hold its value but are not proven to be pointers: {}{more}", listed.join(", "))
        })
    }

    /// The function the word at `at` holds.
    pub(crate) fn at(&self, at: u64) -> Option<u64> {
        let index = self.by_address.binary_search_by_key(&at, |&(at, _)| at).ok()?;
        Some(self.by_address[index].1)
    }

    /// The sized data symbol around `address`: where it starts, its size and its index in `Binary::symbols`.
    fn object_at(&self, address: u64) -> Option<(u64, u64, usize)> {
        let last = self.objects.partition_point(|&(start, ..)| start <= address).checked_sub(1)?;
        Some(self.objects[last]).filter(|&(start, size, _)| address - start < size)
    }

    /// The functions held by the words of `range`.
    fn within(&self, range: Range<u64>) -> impl Iterator<Item = u64> + '_ {
        let start = self.by_address.partition_point(|&(at, _)| at < range.start);
        self.by_address[start..].iter().take_while(move |&&(at, _)| at < range.end).map(|&(_, function)| function)
    }

    /// The functions a table at `address` holds: of the sized object `object` there, else of the words in a row from
    /// `address` on.
    fn table_at(&self, address: u64, object: Option<Range<u64>>) -> BTreeSet<u64> {
        let width = u64::from(self.width.max(1));
        let limit = MAX_TABLE_WORDS * width;
        if let Some(object) = object {
            let end = object.end.min(object.start.saturating_add(limit)).max(address.saturating_add(width));
            return self.within(object.start..end).collect();
        }
        (0..MAX_TABLE_WORDS).map_while(|index| self.at(address.checked_add(index * width)?)).collect()
    }
}

/// What a word may point at: any discovered function, or one address where none was discovered.
struct Targets<'a> {
    project: &'a Project,
    program: &'a Program,
    sought: Option<u64>,
    /// The values worth a look: a code pointer may be one above its function's address.
    entries: std::ops::RangeInclusive<u64>,
    /// Data objects the symbols place in code sections: what discovery decoded there is no code.
    objects: &'a [Range<u64>],
}

impl Targets<'_> {
    fn of(&self, value: u64) -> Option<u64> {
        if !self.entries.contains(&value) {
            return None;
        }
        match self.sought {
            Some(address) => (value == address || self.project.isa_bit() && value == address | 1).then_some(address),
            None => self.project.pointed_function(self.program, value),
        }
    }

    fn is_code_pointer(&self, value: u64) -> bool {
        self.of(value).is_some() || self.project.pointed_function(self.program, value).is_some()
    }

    /// Whether the word at `at`, inside a discovered function, is an operand of an instruction that refers to
    /// `target`.
    fn operand_of_reference(&self, at: u64, target: u64) -> bool {
        let mut references = self.project.references_to(self.program, target).iter();
        references.any(|xref| at.checked_sub(xref.from).is_some_and(|offset| offset < MAX_INSTRUCTION))
    }

    /// Whether an instruction loads `target`'s address from the word at `at` (a literal, a GOT entry): that
    /// instruction already is a code reference to it.
    fn loaded_by_reference(&self, at: u64, target: u64) -> bool {
        let loads = self.program.xrefs_to(at);
        let references = || self.project.references_to(self.program, target);
        !loads.is_empty()
            && references()
                .iter()
                .any(|xref| !holds(self.objects, xref.from) && loads.iter().any(|load| load.from == xref.from))
    }
}

/// Whether a word reads as part of a constant record: an address in the image, a small number (or two, in a 64-bit
/// word), or all ones.
fn fits_record(binary: &Binary, word: u64) -> bool {
    let small = |word: u64| word < SMALL_VALUE;
    small(word)
        || small(word >> 32) && word >> 32 != 0 && small(word & u64::from(u32::MAX))
        || word == u64::MAX
        || word == u64::from(u32::MAX)
        || binary.segment_containing(word).is_some()
}

/// Whether `value` reads as small numbers side by side: two halves below 0x100, or two bytes below 0x20.
fn packs_small_numbers(value: u64) -> bool {
    let (high, low) = (value >> 16, value & 0xffff);
    if high > 0 { high < 0x100 && low < 0x100 } else { low >> 8 < 0x20 && low & 0xff < 0x20 }
}

/// Bytes of the longest instruction.
const MAX_INSTRUCTION: u64 = 15;
/// Words of a record looked back over for the reference to its start.
const MAX_RECORD_WORDS: usize = 1024;

impl Project {
    /// Whether this architecture's code pointers carry the instruction set in their low bit.
    fn isa_bit(&self) -> bool {
        matches!(self.binary.arch, Arch::Arm | Arch::Mips)
    }

    /// The references to `address`: for a function whose code pointers carry an ISA bit, those to its even address and
    /// to its odd pointer.
    pub(crate) fn references_to<'a>(&self, program: &'a Program, address: u64) -> &'a [Xref] {
        let (even, odd) = (address & !1, address | 1);
        if self.isa_bit() && self.pointed_function(program, odd) == Some(even) {
            program.xrefs_within(even, odd)
        } else {
            program.xrefs_to(address)
        }
    }

    /// The function a code pointer of value `word` points at: one that starts there or, on ARM and 32-bit MIPS, at
    /// the even address below an odd one. The ISA bit must agree with the function's instruction set where that is
    /// known.
    pub(crate) fn pointed_function(&self, program: &Program, word: u64) -> Option<u64> {
        let compressed = |address: u64| -> Option<bool> {
            let modes = &program.code_modes;
            let learned = || modes.binary_search_by_key(&address, |&(at, _)| at).ok().map(|index| modes[index].1);
            let marked = |ranges: &[Range<u64>]| ranges.iter().any(|range| range.contains(&address)).then_some(true);
            match self.binary.arch {
                Arch::Arm if self.binary.m_profile() => Some(true),
                Arch::Arm => learned().or_else(|| marked(&self.binary.thumb)),
                Arch::Mips if self.binary.mips16() => learned().or_else(|| marked(self.binary.mips16_ranges())),
                Arch::Mips if self.binary.undecoded_isa().is_some() => None,
                _ => Some(false),
            }
        };
        let isa_bit = self.isa_bit();
        let odd = isa_bit && word & 1 == 1;
        let address = if odd { word & !1 } else { word };
        program.function_at(address)?;
        let agrees = !isa_bit || compressed(address).is_none_or(|compressed| compressed == odd);
        agrees.then_some(address)
    }

    /// The absolute pointers the image's relocation records place.
    pub(crate) fn loaded_pointers(&self) -> &rampage_loaders::LoadedPointers {
        self.loaded_pointers.get_or_init(|| self.binary.loaded_pointers())
    }

    /// The pointer the loader puts into the word at `at`, which the file may hold as zero or encoded.
    pub(crate) fn loaded_pointer(&self, at: u64) -> Option<u64> {
        let words = &self.loaded_pointers().words;
        words.binary_search_by_key(&at, |&(at, _)| at).ok().map(|index| words[index].1)
    }

    /// The data words holding function entries, indexed on first use.
    pub(crate) fn data_pointers(&self) -> Result<&DataPointers, ApiError> {
        let analysis = self.analysis()?;
        Ok(self.data_pointers.get_or_init(|| Arc::new(DataPointers::build(self, analysis))))
    }

    fn data_pointers_shared(&self) -> Result<Arc<DataPointers>, ApiError> {
        self.data_pointers()?;
        Ok(self.data_pointers.get().expect("just built").clone())
    }

    /// The function whose entry `address` names, bare or as a code pointer with its ISA bit set.
    pub(crate) fn function_pointed_at(&self, address: u64) -> Option<u64> {
        let program = &self.analysis().ok()?.program;
        program
            .function_at(address)
            .map(|function| function.address)
            .or_else(|| self.pointed_function(program, address))
    }

    /// The index `address`'s words are in, and the address they hold: every function's, or for another address in
    /// code one of its own. `None` for an address outside code.
    fn pointers_to(&self, address: u64) -> Result<Option<(Arc<DataPointers>, u64)>, ApiError> {
        if let Some(function) = self.function_pointed_at(address) {
            return Ok(Some((self.data_pointers_shared()?, function)));
        }
        let target = if self.isa_bit() { address & !1 } else { address };
        if !self.binary.is_code(target) {
            return Ok(None);
        }
        let analysis = self.analysis()?;
        let mut last = self.sought_pointers.lock().unwrap_or_else(|poison| poison.into_inner());
        if let Some((sought, index)) = last.as_ref()
            && *sought == target
        {
            return Ok(Some((index.clone(), target)));
        }
        let index = Arc::new(DataPointers::build_from(self, analysis, self.loaded_pointers(), Some(target)));
        *last = Some((target, index.clone()));
        Ok(Some((index, target)))
    }

    /// The data words holding `address`, a function's entry or another address in code, `offset..offset + limit` of
    /// them described; `None` for an address outside code, whose pointers are not looked for.
    pub fn data_references(
        &self,
        address: u64,
        offset: usize,
        limit: Option<usize>,
    ) -> Result<Option<DataReferences>, ApiError> {
        let Some((index, target)) = self.pointers_to(address)? else { return Ok(None) };
        let words = index.to(target);
        let page: Vec<_> = words.iter().skip(offset).take(limit.unwrap_or(DEFAULT_ROWS)).collect();
        let items = if page.is_empty() { Vec::new() } else { self.describe_words(target, &page)? };
        Ok(Some(DataReferences {
            address: target,
            function: self.function_pointed_at(target),
            total: words.len(),
            total_is_lower_bound: index.truncated,
            not_counted: index.refusals(target),
            not_read: index.unread.clone(),
            proven: words.iter().any(|&(.., evidence)| evidence != PointerEvidence::WordValue),
            items,
        }))
    }

    fn describe_words(
        &self,
        function: u64,
        words: &[&(u64, u64, PointerEvidence)],
    ) -> Result<Vec<DataReference>, ApiError> {
        let program = &self.analysis()?.program;
        let (classes, _) = self.class_index()?;
        let vectors = rampage_loaders::raw_vectors::image_table(&self.binary);
        let index = self.data_pointers()?;
        let loaded = self.loaded_pointers();
        let describe = |&&(_, at, evidence): &&(u64, u64, PointerEvidence)| {
            let vector = vectors.as_ref().and_then(|table| {
                let index = at.checked_sub(table.address)? / 4;
                (index < table.words_read as u64)
                    .then(|| format!("vector table, {}", rampage_loaders::raw_vectors::slot_name(index as usize)))
            });
            let named = || {
                let (address, _, symbol) = index.object_at(at)?;
                let name = &self.binary.symbols[symbol].name;
                let name = rampage_analysis::language::demangle(name).unwrap_or_else(|| name.clone());
                Some(if at == address { name } else { format!("{name}+{:#x}", at - address) })
            };
            let holder = classes
                .slot_at(function, at)
                .map(|(class, slot)| match class {
                    Some(class) => format!("vtable of {}, slot {slot}", crate::graph::reach_name(class.to_owned())),
                    None => format!("a vtable, slot {slot}"),
                })
                .or(vector)
                .or_else(|| self.name_at(at).filter(|_| self.binary.import_slot(at).is_none()))
                .or_else(named)
                .map(crate::graph::reach_name);
            let section = self.binary.sections.iter().find(|section| {
                section.kind != SectionKind::UninitializedData
                    && at.checked_sub(section.address).is_some_and(|offset| offset < section.size)
            });
            let in_code = section.is_some_and(|section| section.kind == SectionKind::Code);
            let section = section
                .map(|section| section.name.clone())
                .or_else(|| self.binary.segment_containing(at).map(|segment| segment.name.clone()))
                .filter(|name| !name.is_empty());
            let in_code_section = in_code && evidence != PointerEvidence::VectorTable;
            DataReference {
                at,
                section,
                holder,
                evidence,
                in_code_section,
                code_references: program.xrefs_to(at).len(),
                bound_by_name: loaded.bound_by_name.binary_search(&at).is_ok().then_some(BOUND_BY_NAME),
            }
        };
        Ok(words.iter().map(describe).collect())
    }

    /// What `xrefs` to `address` can say about data when no word there holds it: what was searched, what was not, and
    /// the words that hold the value but were not counted.
    pub(crate) fn data_references_note(&self, address: u64) -> Result<String, ApiError> {
        let Some((index, target)) = self.pointers_to(address)? else {
            return Ok("data was not searched for words holding this address (only addresses in code are)".into());
        };
        if index.width == 0 {
            return Ok("data was not searched for its address: this target's pointer width is not known".into());
        }
        let kib = index.data_bytes.div_ceil(1024);
        let mut note = if index.relocated_only {
            format!("no pointer the image's relocations place in its {kib} KiB of data, or in code, holds its address")
        } else {
            format!("no aligned word of the image's {kib} KiB of data holds its address")
        };
        if !index.relocated_only && index.code_bytes > 0 {
            note.push_str(&format!(
                " (in its {} KiB of code, only words that code reads, that stand beside another function pointer or \
                 in a record code refers to were counted)",
                index.code_bytes.div_ceil(1024)
            ));
        }
        if let Some(refused) = index.refusals(target) {
            note.push_str(&format!("; {refused}"));
        }
        if let Some(unread) = &index.unread {
            note.push_str(&format!("; pointers the image's own records place were not read: {unread}"));
        }
        if index.truncated {
            note.push_str("; the search stopped at its limit, so some data was not read");
        }
        Ok(note)
    }

    /// The functions whose addresses the data at `address`, which code refers to, holds: a callback record, a handler
    /// table. The global offset table is left out (code reads one entry of it at a time).
    pub(crate) fn functions_held_at(&self, address: u64) -> Result<BTreeSet<u64>, ApiError> {
        let index = self.data_pointers()?;
        let object = index.object_at(address).map(|(start, size, _)| start..start.saturating_add(size));
        let functions = index.table_at(address, object);
        if !functions.is_empty() && self.binary.in_global_offset_table(address) {
            return Ok(index.at(address).into_iter().collect());
        }
        Ok(functions)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The word scan against the truth relocation records give: in position-independent images every absolute
    /// pointer has one, so a word the scan counts without its record is a false reference.
    #[test]
    fn the_word_scan_counts_only_words_the_relocations_name() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");
        let (mut images, mut counted) = (0, 0);
        let mut wrong = Vec::new();
        for directory in ["bin", "mips", "msvc-cpp", "arguments"] {
            for entry in std::fs::read_dir(root.join(directory)).unwrap() {
                let path = entry.unwrap().path();
                if !["elf", "so", "exe", "dll"].iter().any(|kind| path.extension().is_some_and(|found| found == *kind))
                {
                    continue;
                }
                let Ok(binary) = Binary::open(&path) else { continue };
                let loaded = binary.loaded_pointers();
                if !loaded.exhaustive || loaded.words.is_empty() {
                    continue;
                }
                let truth: BTreeSet<u64> = loaded.words.iter().map(|&(at, _)| at).collect();
                let project = Project::new(binary);
                let Ok(analysis) = project.analysis() else { continue };
                let blind = rampage_loaders::LoadedPointers { words: Vec::new(), exhaustive: false, ..loaded };
                let index = DataPointers::build_from(&project, analysis, &blind, None);
                images += 1;
                counted += index.words.len();
                // In go-headers-x64-pie.elf, based at 0, a stored 1,000,000 is the address of a function as well.
                let number = |function: u64| function == 1_000_000 && path.ends_with("go-headers-x64-pie.elf");
                let outside = index.words.iter().filter(|(function, at, _)| !truth.contains(at) && !number(*function));
                wrong.extend(outside.map(|(function, at, _)| format!("{}: {at:#x} -> {function:#x}", path.display())));
            }
        }
        assert!(images >= 10 && counted >= 100, "{images} images, {counted} words");
        assert!(wrong.is_empty(), "{} of {counted} in {images} images: {wrong:#?}", wrong.len());
        println!("{counted} words in {images} images");
    }

    /// A search that stopped at its limit gives lower bounds, with rows and without.
    #[test]
    fn a_search_cut_at_its_limit_gives_a_lower_bound() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/firmware/cortex-m3.elf");
        let project = Project::new(Binary::open(path).unwrap());
        let analysis = project.analysis().unwrap();
        let mut index = DataPointers::build(&project, analysis);
        let held = index.words[0].0;
        let mut other = analysis.program.functions.iter().map(|function| function.address);
        let other = other.rfind(|&address| index.to(address).is_empty()).unwrap();
        index.truncated = true;
        assert!(project.data_pointers.set(Arc::new(index)).is_ok());
        let found = project.data_references(held, 0, Some(1)).unwrap().unwrap();
        assert!(found.total > 0 && found.total_is_lower_bound, "{found:?}");
        let notes = project.xrefs_to_empty_notes(held).unwrap().concat();
        assert!(notes.contains("at least"), "{notes}");
        assert!(project.data_references_note(other).unwrap().contains("stopped at its limit"));
    }

    /// A word whose bytes run on as text is text; four bytes that happen to print are not.
    #[test]
    fn text_is_told_from_pointers() {
        assert!(in_text(b"xx\0\0GET /ind\0\0", 4, 4));
        assert!(!in_text(&[0, 0, 0, 0, 0x41, 0x42, 0x43, 0, 0, 0, 0, 0], 4, 4));
        // UTF-16 "abcdefgh", and two neighbouring pointers 0x00410062, 0x00420064.
        let wide: Vec<u8> = b"abcdefgh".iter().flat_map(|&byte| [byte, 0]).collect();
        assert!(in_text(&wide, 4, 4));
        assert!(!in_text(&[0x62, 0, 0x41, 0, 0x64, 0, 0x42, 0, 0, 0, 0, 0], 0, 4));
    }
}
