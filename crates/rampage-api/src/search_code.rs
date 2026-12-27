//! Read-only search over production-discovered instruction boundaries, not executable-section sweeps.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use rampage_analysis::discover::{Block, Program, XrefKind};
use rampage_arch::{Flow, Insn, OperandEvidence, OperandKind};
use serde::Serialize;

use crate::project::Analysis;
use crate::search::{SearchControl, SearchFieldAccess, SearchStopReason};
use crate::{ApiError, Project};

const MAX_INSTRUCTIONS: usize = 1_000_000;
const MAX_HITS: usize = 100_000;
const MAX_TEXT: usize = 4096;
const MAX_SOURCE_STRING: usize = 16_384;
const MAX_SOURCE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
pub enum CodeValue {
    Unsigned(u64),
    Signed(i64),
}

#[derive(Debug, Clone)]
pub struct CodeImmediate {
    pub value: CodeValue,
    /// Semantic operand width, not the encoded immediate field's width.
    pub width_bits: Option<u16>,
    pub include_displacements: bool,
    pub include_addresses: bool,
}

impl CodeImmediate {
    fn validate(&self) -> Result<(), ApiError> {
        if let Some(width) = self.width_bits {
            if !(1..=64).contains(&width) {
                return Err(invalid("immediate width must be in 1..=64"));
            }
            let fits = match self.value {
                CodeValue::Unsigned(value) => width == 64 || value < (1u64 << width),
                CodeValue::Signed(value) => {
                    width == 64 || (-(1i64 << (width - 1))..(1i64 << (width - 1))).contains(&value)
                }
            };
            if !fits {
                return Err(invalid("immediate value does not fit its requested semantic width"));
            }
        }
        Ok(())
    }

    fn matches(&self, unsigned: Option<u64>, signed: Option<i64>, width: Option<u16>) -> bool {
        self.width_bits.is_none_or(|wanted| width == Some(wanted))
            && match self.value {
                CodeValue::Unsigned(wanted) => unsigned == Some(wanted),
                CodeValue::Signed(wanted) => signed == Some(wanted),
            }
    }
}

/// Whole-field ASCII-case-insensitive glob: `*` matches zero or more bytes, `?` one byte;
/// every other character (including backslash) is literal. Whitespace is collapsed to one space.
/// Assembly patterns are ASCII, bounded to 512 bytes, and never interpreted as regular expressions.
#[derive(Debug, Clone)]
pub struct CodePattern(String, Option<String>);

impl CodePattern {
    pub fn new(pattern: &str) -> Result<Self, ApiError> {
        if pattern.is_empty() || pattern.len() > 512 || !pattern.is_ascii() || pattern.contains('\0') {
            return Err(invalid("assembly glob must contain 1..=512 ASCII bytes without NUL"));
        }
        let pattern = normalize(pattern);
        if pattern.is_empty() {
            return Err(invalid("assembly glob must not be whitespace-only"));
        }
        let canonical = pattern.bytes().any(|byte| byte.is_ascii_digit()).then(|| canonical_numbers(&pattern, true));
        Ok(Self(pattern, canonical))
    }

    /// Matches the text as rendered, or, when the pattern names a number, with the numbers of both in hex:
    /// decoders print immediates in decimal (`#1472`) or hex (`0x5c0`), and a pattern may name either.
    fn matches(&self, text: &str) -> bool {
        let text = normalize(text);
        glob_matches(&self.0, &text)
            || self.1.as_ref().is_some_and(|canonical| glob_matches(canonical, &canonical_numbers(&text, false)))
    }
}

fn glob_matches(pattern: &str, text: &str) -> bool {
    {
        let (pattern, text) = (pattern.as_bytes(), text.as_bytes());
        let (mut p, mut t, mut star, mut retry) = (0, 0, None, 0);
        while t < text.len() {
            if p < pattern.len() && pattern[p] == b'*' {
                star = Some(p);
                p += 1;
                retry = t;
            } else if p < pattern.len() && (pattern[p] == b'?' || pattern[p] == text[t]) {
                p += 1;
                t += 1;
            } else if let Some(at) = star {
                retry += 1;
                t = retry;
                p = at + 1;
            } else {
                return false;
            }
        }
        while p < pattern.len() && pattern[p] == b'*' {
            p += 1;
        }
        p == pattern.len()
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceStringEncoding {
    Utf8,
    Utf16Le,
    Utf16Be,
}

/// A literal, case-sensitive Unicode substring of text starting at a retained data-xref target.
/// Source text is decoded in the selected encoding up to NUL, backing end, or the source bound.
#[derive(Debug, Clone)]
pub struct SourceString {
    text: String,
    encoding: SourceStringEncoding,
}

impl SourceString {
    pub fn new(text: &str, encoding: SourceStringEncoding) -> Result<Self, ApiError> {
        if text.is_empty() || text.len() > MAX_TEXT || text.contains('\0') {
            return Err(invalid("source string must contain 1..=4096 UTF-8 bytes without NUL"));
        }
        Ok(Self { text: text.to_owned(), encoding })
    }
}

#[derive(Debug, Clone)]
pub enum CodeReference {
    Address(u64),
    String(SourceString),
    /// Exact retained import name and, when supplied, exact library identity; no analyst-name matching.
    Import {
        name: String,
        library: Option<String>,
    },
    Constant(CodeImmediate),
}

#[derive(Debug, Clone)]
pub enum CodeSearchKind {
    Immediate(CodeImmediate),
    Instruction {
        mnemonic: CodePattern,
        operands: Option<CodePattern>,
    },
    FunctionsReferencing(CodeReference),
    /// Loads, stores and address formations at `offset` from a base register (not the stack pointer or PC): a
    /// structure field, grouped by function.
    Field {
        offset: i64,
        access: SearchFieldAccess,
        /// Only stores of this constant (masked to the store's width), known from the store's block.
        value: Option<u64>,
    },
}

impl SearchFieldAccess {
    fn admits(self, access: FieldAccess) -> bool {
        match self {
            Self::Any => true,
            Self::Read => matches!(access, FieldAccess::Read | FieldAccess::ReadWrite),
            Self::Write => matches!(access, FieldAccess::Write | FieldAccess::ReadWrite),
            Self::Address => access == FieldAccess::Address,
        }
    }
}

/// How one instruction uses a base-register-plus-offset operand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldAccess {
    Read,
    Write,
    /// A read-modify-write (`add [rdi+8], 1`, an atomic).
    ReadWrite,
    /// The field's address is formed (`add r0, r4, #8`, `lea rdi, [rbx+8]`), as when a sub-object is passed on.
    Address,
}

/// Sample sites listed per function in a field search.
const MAX_FIELD_SITES: usize = 4;

/// One function's uses of the searched field: counts over every matching site the scan reached, and the first
/// few sites.
#[derive(Debug, Clone, Default, Serialize)]
pub struct FieldAccessSummary {
    /// Reads, including read-modify-writes.
    pub reads: usize,
    /// Writes, including read-modify-writes.
    pub writes: usize,
    pub addresses: usize,
    pub sites: Vec<FieldSite>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FieldSite {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub site: u64,
    pub access: FieldAccess,
    pub text: String,
}

impl FieldAccessSummary {
    fn record(&mut self, site: u64, access: FieldAccess, text: &str) {
        self.reads += usize::from(matches!(access, FieldAccess::Read | FieldAccess::ReadWrite));
        self.writes += usize::from(matches!(access, FieldAccess::Write | FieldAccess::ReadWrite));
        self.addresses += usize::from(access == FieldAccess::Address);
        if self.sites.len() < MAX_FIELD_SITES {
            let mut text = text.to_owned();
            truncate_text(&mut text, 256);
            self.sites.push(FieldSite { site, access, text });
        }
    }
}

/// Checked native query. Ranges are half-open instruction-site ranges; a range never seeds decoding.
#[derive(Debug, Clone)]
pub struct CodeSearchQuery {
    kind: CodeSearchKind,
    range: Option<Range<u64>>,
    offset: usize,
    limit: usize,
    max_instructions: usize,
    /// A field search with a value: list the stores whose value is not fixed in their block.
    unknown_values: bool,
    /// Only these functions' blocks (a class's code).
    functions: Option<BTreeSet<u64>>,
    max_hits: usize,
    max_bytes: u64,
    max_work: u64,
}

impl CodeSearchQuery {
    pub fn new(kind: CodeSearchKind) -> Result<Self, ApiError> {
        match &kind {
            CodeSearchKind::Immediate(value) | CodeSearchKind::FunctionsReferencing(CodeReference::Constant(value)) => {
                value.validate()?
            }
            CodeSearchKind::FunctionsReferencing(CodeReference::Import { name, library })
                if name.is_empty()
                    || name.len() > MAX_TEXT
                    || name.contains('\0')
                    || library.as_ref().is_some_and(|s| s.is_empty() || s.len() > MAX_TEXT || s.contains('\0')) =>
            {
                return Err(invalid("import identity must contain 1..=4096 bytes without NUL"));
            }
            _ => {}
        }
        Ok(Self {
            kind,
            range: None,
            offset: 0,
            limit: 100,
            max_instructions: MAX_INSTRUCTIONS,
            unknown_values: false,
            functions: None,
            max_hits: MAX_HITS,
            max_bytes: crate::search::MAX_SEARCH_SCAN_BYTES,
            max_work: crate::search::MAX_SEARCH_MATCH_WORK,
        })
    }

    pub fn with_range(mut self, range: Option<Range<u64>>) -> Result<Self, ApiError> {
        if range.as_ref().is_some_and(|range| range.start >= range.end) {
            return Err(invalid("code search range must be nonempty and increasing"));
        }
        self.range = range;
        Ok(self)
    }

    pub fn with_page(mut self, offset: usize, limit: usize) -> Result<Self, ApiError> {
        if limit == 0 || limit > crate::search::MAX_SEARCH_PAGE || offset.checked_add(limit).is_none() {
            return Err(invalid("code search page requires 1..=1000 hits and a nonoverflowing offset"));
        }
        self.offset = offset;
        self.limit = limit;
        Ok(self)
    }

    pub fn with_bounds(mut self, instructions: usize, hits: usize) -> Result<Self, ApiError> {
        let most = match self.kind {
            CodeSearchKind::Field { .. } => crate::search::MAX_FIELD_SEARCH_INSTRUCTIONS as usize,
            _ => MAX_INSTRUCTIONS,
        };
        if instructions == 0 || instructions > most || hits == 0 || hits > MAX_HITS {
            return Err(invalid(&format!(
                "code search bounds require 1..={most} instructions and 1..={MAX_HITS} hits"
            )));
        }
        self.max_instructions = instructions;
        self.max_hits = hits;
        Ok(self)
    }

    /// With a field value filter: also list (up to [`MAX_UNKNOWN_VALUE_STORES`]) the stores whose value their block
    /// does not fix.
    pub fn with_unknown_values(mut self, unknown_values: bool) -> Self {
        self.unknown_values = unknown_values;
        self
    }

    /// Visits only the blocks of these functions.
    pub fn with_functions(mut self, functions: Option<BTreeSet<u64>>) -> Self {
        self.functions = functions;
        self
    }

    pub fn with_scan_bounds(mut self, bytes: u64, work: u64) -> Result<Self, ApiError> {
        let (most_bytes, most_work) = match self.kind {
            CodeSearchKind::Field { .. } => {
                (crate::search::MAX_FIELD_SEARCH_SCAN_BYTES, crate::search::MAX_FIELD_SEARCH_MATCH_WORK)
            }
            _ => (crate::search::MAX_SEARCH_SCAN_BYTES, crate::search::MAX_SEARCH_MATCH_WORK),
        };
        if bytes == 0 || bytes > most_bytes || work == 0 || work > most_work {
            return Err(invalid("code search byte/work bounds exceed public search limits"));
        }
        self.max_bytes = bytes;
        self.max_work = work;
        Ok(self)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CodeSearchEvidence {
    pub kind: &'static str,
    #[serde(serialize_with = "rampage_arch::hex::optional_address")]
    pub target: Option<u64>,
    pub operand: Option<OperandEvidence>,
    pub source_encoding: Option<SourceStringEncoding>,
}

#[derive(Debug, Clone)]
pub struct CodeSearchHit {
    /// Sort/pagination key: the instruction site, or the function entry in reference mode.
    pub address: u64,
    pub site: u64,
    pub function: u64,
    pub function_name: String,
    pub function_name_truncated: bool,
    pub bytes: String,
    pub text: String,
    pub text_truncated: bool,
    pub flow: Flow,
    pub evidence: CodeSearchEvidence,
    pub decode_gate: Option<rampage_arch::DecodeGate>,
    /// For a field search: the function's uses of the field.
    pub field: Option<FieldAccessSummary>,
    /// For a function row found by reference: the function's referencing instructions when `site` is not the only one.
    pub sites: Option<ReferenceSites>,
}

/// Referencing instructions a function row lists; `total` counts them all.
const MAX_REFERENCE_SITES: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReferenceSites {
    pub total: usize,
    /// The first ones, by address.
    #[serde(serialize_with = "rampage_arch::hex::addresses")]
    pub first: Vec<u64>,
}

impl Serialize for CodeSearchHit {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(None)?;
        for (key, address) in [("address", self.address), ("site", self.site), ("function", self.function)] {
            map.serialize_entry(key, &format!("{address:#x}"))?;
        }
        map.serialize_entry("function_name", &self.function_name)?;
        map.serialize_entry("function_name_truncated", &self.function_name_truncated)?;
        map.serialize_entry("bytes", &self.bytes)?;
        map.serialize_entry("text", &self.text)?;
        map.serialize_entry("text_truncated", &self.text_truncated)?;
        map.serialize_entry("flow", &crate::listing::presented_flow(self.flow, self.decode_gate))?;
        map.serialize_entry("evidence", &self.evidence)?;
        if let Some(gate) = self.decode_gate {
            map.serialize_entry("decode_gate", &gate)?;
        }
        if let Some(field) = &self.field {
            map.serialize_entry("field", field)?;
        }
        if let Some(sites) = &self.sites {
            map.serialize_entry("sites", sites)?;
        }
        map.end()
    }
}

#[derive(Debug, Serialize)]
pub struct CodeSearchReport {
    pub hits: Vec<CodeSearchHit>,
    /// Exact observed distinct total unless `total_is_lower_bound` is true.
    pub total: usize,
    pub total_is_lower_bound: bool,
    pub offset: usize,
    pub limit: usize,
    pub decoded_instructions: usize,
    /// Successful decoded bytes, including repeated boundaries in overlapping discovered blocks.
    pub decoded_bytes: u64,
    /// Charged decoder input windows, including overfetch and rejected attempts; overlaps count again.
    pub inspected_code_bytes: u64,
    /// Other charged source inspection: pointer/string bytes and code-window bytes not in `decoded_bytes`.
    /// Thus `decoded_bytes + source_bytes` is the total charged byte inspection, without double counting.
    pub source_bytes: u64,
    pub examined_references: u64,
    /// Bounded preparation entries/name comparisons, conservative ordered-index costs, decoder
    /// windows/probes, and string inspection. Preparation retains at most one million entries.
    pub match_work: u64,
    pub cancelled: bool,
    pub stop_reason: SearchStopReason,
    pub scan_complete: bool,
    pub hit_cap_reached: bool,
    /// When a budget or cancellation stopped the block scan: the first instruction site not searched. Searching
    /// again with the range starting here (and the same end) continues the scan; sites in blocks overlapping it may
    /// be reported again.
    pub resume_at: Option<u64>,
    /// Why no import of the name asked for was found.
    pub import_note: Option<String>,
    pub limitations: Vec<String>,
    /// With a field value filter and `unknown_values`: the first stores (by site) whose value is not fixed.
    pub unknown_value_stores: Vec<UnknownValueStore>,
    pub unknown_value_stores_total: usize,
}

/// Unknown-value stores a field search lists; the rest are counted.
pub const MAX_UNKNOWN_VALUE_STORES: usize = 100;

/// A field store whose stored value its block does not fix.
#[derive(Serialize, Debug, Clone)]
pub struct UnknownValueStore {
    pub site: u64,
    pub function: u64,
    pub text: String,
}

impl Project {
    pub fn search_code(&self, query: &CodeSearchQuery) -> Result<CodeSearchReport, ApiError> {
        self.search_code_controlled(query, &SearchControl::default())
    }

    pub fn search_code_controlled(
        &self,
        query: &CodeSearchQuery,
        control: &SearchControl<'_>,
    ) -> Result<CodeSearchReport, ApiError> {
        crate::search::bytes_source_check(&self.binary)?;
        if control.cancelled() {
            return Ok(cancelled_report(query, "Cancelled before native analysis initialization."));
        }
        let analysis = self.analysis()?;
        if self.binary.is_sleigh_raw()
            && matches!(
                &query.kind,
                CodeSearchKind::Immediate(_) | CodeSearchKind::FunctionsReferencing(CodeReference::Constant(_))
            )
        {
            return Err(ApiError::Unavailable(
                "selected Sleigh Project decoder has no typed operand evidence; immediate search is unsupported".into(),
            ));
        }
        // Analysis initialization is not interruptible; preparation below must not inherit that exception.
        if control.cancelled() {
            return Ok(cancelled_report(query, "Cancelled immediately after native analysis initialization."));
        }
        let report = search_program(self, analysis, query, control)?;
        crate::search::bytes_source_check(&self.binary)?;
        Ok(report)
    }
}

fn cancelled_report(query: &CodeSearchQuery, limitation: &str) -> CodeSearchReport {
    CodeSearchReport {
        import_note: None,
        hits: vec![],
        total: 0,
        total_is_lower_bound: true,
        offset: query.offset,
        limit: query.limit,
        decoded_instructions: 0,
        decoded_bytes: 0,
        inspected_code_bytes: 0,
        source_bytes: 0,
        examined_references: 0,
        match_work: 0,
        cancelled: true,
        stop_reason: SearchStopReason::Cancelled,
        scan_complete: false,
        hit_cap_reached: false,
        resume_at: None,
        limitations: vec![limitation.into()],
        unknown_value_stores: Vec::new(),
        unknown_value_stores_total: 0,
    }
}

fn native_search_address_bits(
    width: Option<rampage_arch::TargetWidth>,
    kind: &CodeSearchKind,
) -> Result<Option<u16>, ApiError> {
    let bits = width.map(|width| u16::from(width.bytes()) * 8);
    if bits.is_none()
        && matches!(
            kind,
            CodeSearchKind::Immediate(CodeImmediate { include_addresses: true, .. })
                | CodeSearchKind::FunctionsReferencing(CodeReference::Constant(CodeImmediate {
                    include_addresses: true,
                    ..
                }))
        )
    {
        return Err(invalid("code/data address evidence width is unavailable for this native search"));
    }
    Ok(bits)
}

fn search_program(
    project: &Project,
    analysis: &Analysis,
    query: &CodeSearchQuery,
    control: &SearchControl<'_>,
) -> Result<CodeSearchReport, ApiError> {
    let program = &analysis.program;
    let xrefs_by_source = analysis.xrefs_by_source.as_slice();
    if control.cancelled() {
        return Ok(cancelled_report(query, "Cancelled before metadata preparation."));
    }
    let address_bits = native_search_address_bits(project.binary.arch.native_address_width(), &query.kind)?;
    let mut hits: BTreeMap<u64, CodeSearchHit> = BTreeMap::new();
    let mut decoded = 0;
    let mut decoded_bytes = 0u64;
    let mut inspected_code_bytes = 0u64;
    let mut work = 0u64;
    let mut incomplete = control.cancelled();
    let mut stop_reason = if incomplete { SearchStopReason::Cancelled } else { SearchStopReason::Complete };
    let mut hit_cap = false;
    let mut invalid_blocks = 0;
    let mut unsupported_operands = 0;
    let mut unresolved_flows = 0;
    let mut source_bytes = 0;
    let mut unknown_gates = 0;
    // Instructions decoded without the semantic context they needed (an unknown mode, unbacked lookahead).
    let mut evidence_gaps = 0;
    let mut source_truncated = false;
    let mut references_read = 0;
    let mut inspection = SourceInspection { bytes: &mut source_bytes, truncated: &mut source_truncated };
    let prepared = prepare_search(project, analysis, query, control, &mut work, &mut references_read, &mut inspection);
    let Prepared { blocks, import_targets, string_targets } = match prepared {
        Ok(prepared) => prepared,
        Err(reason) => {
            incomplete = true;
            stop_reason = reason;
            Prepared::default()
        }
    };
    let mut decoder = if incomplete { None } else { Some(crate::decoder::project_decoder(project)?) };
    let mut preview_decoder: Option<Box<dyn rampage_arch::Disassembler>> = None;
    if let Some(decoder) = &mut decoder {
        // The analysis builds the shared mode map once, like the block index: charging its construction to every
        // search spent two thirds of the budget on a large Thumb image before the first instruction.
        decoder.set_shared_code_modes(analysis.shared_code_modes());
    }
    let annotations = project.annotations();
    let reference_mode = matches!(&query.kind, CodeSearchKind::FunctionsReferencing(_) | CodeSearchKind::Field { .. });
    // A field search's uses by function, attached to each function's row at the end.
    let mut fields: BTreeMap<u64, FieldAccessSummary> = BTreeMap::new();
    // A reference search's matching instructions by function (a block can belong to two scans of one function).
    let mut reference_sites: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    // With a value filter: the field stores found, kept once their stored constants are known.
    let mut valued: Vec<(FieldAccess, CodeSearchHit)> = Vec::new();
    // Stores the filter left out because their block does not fix what they store, and the first of them.
    let mut value_unknown = 0;
    let mut unknown_value_stores: Vec<UnknownValueStore> = Vec::new();
    // Visited in (start, end, function, index) order. The block and instruction the scan is at, for `resume_at`
    // when it stops early.
    let blocks = match blocks {
        Some(retained) => Visit::Retained(retained.into_values().collect()),
        None => Visit::Spans(analysis.block_spans(query.range.as_ref())),
    };
    let mut position: Option<(usize, u64)> = None;
    // Instructions charged to the instruction budget: those at or after the range start. A block that overlaps
    // the range start is decoded from its own start, uncharged up to the range, so a resumed scan always reaches
    // further than the call before it.
    let mut counted = 0;
    let odd_target = match &query.kind {
        CodeSearchKind::FunctionsReferencing(CodeReference::Address(target)) => {
            odd_pointer(project, &analysis.program, *target)
        }
        _ => None,
    };
    'blocks: for block_index in 0..blocks.len() {
        if incomplete {
            break;
        }
        let (block, function) = match &blocks {
            Visit::Retained(retained) => retained[block_index],
            Visit::Spans(spans) => {
                // Resolving a block is one binary search of the functions.
                if let Err(reason) = charge_work(query, control, &mut work, slice_search_work(program.functions.len()))
                {
                    incomplete = true;
                    stop_reason = reason;
                    break;
                }
                let span = &spans[block_index];
                if query.range.as_ref().is_some_and(|range| span.end <= range.start) {
                    continue;
                }
                match program.function_at(span.function).and_then(|function| function.blocks.get(span.index)) {
                    Some(block) => (block, span.function),
                    None => {
                        invalid_blocks += 1;
                        continue;
                    }
                }
            }
        };
        position = Some((block_index, block.start));
        if control.cancelled() {
            incomplete = true;
            stop_reason = SearchStopReason::Cancelled;
            break;
        }
        let decoder = decoder.as_mut().expect("successful preparation initialized the decoder");
        if let Err(reason) = charge_work(query, control, &mut work, project.binary.segments.len() as u64) {
            incomplete = true;
            stop_reason = reason;
            break;
        }
        let Some(bytes) = block.end.checked_sub(block.start).and_then(|size| project.binary.read(block.start, size))
        else {
            invalid_blocks += 1;
            continue;
        };
        decoder.begin_run();
        let mut offset = 0;
        let mut gated = false;
        while offset < bytes.len() && !gated {
            if control.cancelled() {
                incomplete = true;
                stop_reason = SearchStopReason::Cancelled;
                break 'blocks;
            }
            let address = block.start + offset as u64;
            if query.range.as_ref().is_some_and(|range| address >= range.end) {
                break;
            }
            position = Some((block_index, address));
            let charged = query.range.as_ref().is_none_or(|range| address >= range.start);
            // Past the instruction budget the scan goes on only until a resume would get further than this call's
            // range start: through the blocks that start at or before it, which a resume could not reach.
            if charged
                && counted >= query.max_instructions
                && resume_point(
                    blocks.next_start(block_index, query.range.as_ref()),
                    address,
                    query.range.as_ref().map(|range| range.start),
                )
                .is_some()
            {
                incomplete = true;
                stop_reason = SearchStopReason::InstructionBudget;
                break 'blocks;
            }
            if decoded_bytes + source_bytes as u64 == query.max_bytes || work == query.max_work {
                incomplete = true;
                stop_reason = if work == query.max_work {
                    SearchStopReason::MatchWorkBudget
                } else {
                    SearchStopReason::ScanByteBudget
                };
                break 'blocks;
            }
            // Decoders may inspect beyond the eventual instruction length. Never expose an uncharged tail.
            let window = match project.binary.arch {
                rampage_arch::Arch::X86 | rampage_arch::Arch::X86_64 => 15,
                rampage_arch::Arch::Arm | rampage_arch::Arch::Aarch64 => 4,
                _ => 32,
            };
            let window = window.min(bytes.len() - offset);
            if window as u64 > query.max_bytes - decoded_bytes - source_bytes as u64 {
                incomplete = true;
                stop_reason = SearchStopReason::ScanByteBudget;
                break 'blocks;
            }
            if let Err(reason) = charge_work(query, control, &mut work, 1 + window as u64) {
                incomplete = true;
                stop_reason = reason;
                break 'blocks;
            }
            source_bytes += window;
            inspected_code_bytes += window as u64;
            let mut decode_bytes = &bytes[offset..offset + window];
            if preview_decoder.is_none()
                && matches!(
                    project.binary.arch,
                    rampage_arch::Arch::X86
                        | rampage_arch::Arch::X86_64
                        | rampage_arch::Arch::Mips
                        | rampage_arch::Arch::Mips64
                        | rampage_arch::Arch::PowerPc
                        | rampage_arch::Arch::PowerPc64
                        | rampage_arch::Arch::Sparc
                        | rampage_arch::Arch::Sparc64
                )
            {
                if let Err(reason) = charge_work(query, control, &mut work, project.binary.thumb.len() as u64) {
                    incomplete = true;
                    stop_reason = reason;
                    break 'blocks;
                }
                preview_decoder = Some(crate::decoder::project_decoder(project)?);
            }
            let semantic_limit = match semantic_lookahead(
                project,
                decoder.as_ref(),
                preview_decoder.as_deref_mut(),
                decode_bytes,
                address,
                query,
                control,
                &mut work,
            ) {
                Ok(limit) => limit,
                // Unknown semantic context (no retained mode here) costs this instruction its get-PC lookahead,
                // not the rest of the scan: it is decoded from its own window and the total becomes a lower bound.
                Err(SearchStopReason::IncompleteEvidence) => {
                    evidence_gaps += 1;
                    None
                }
                Err(reason) => {
                    incomplete = true;
                    stop_reason = reason;
                    break 'blocks;
                }
            };
            let mut expanded_window = None;
            if let Some(limit) = semantic_limit.filter(|&limit| limit > window) {
                // Production get-PC classification reads following instructions, potentially past this
                // discovered block. code_from stops at the original code range/file-backed segment end.
                let metadata_work = (project.binary.segments.len() as u64).saturating_mul(2)
                    + tree_work(project.binary.sections.len().saturating_add(project.binary.segments.len()));
                if let Err(reason) = charge_work(query, control, &mut work, metadata_work) {
                    incomplete = true;
                    stop_reason = reason;
                    break 'blocks;
                }
                let available = project.binary.code_from(address).unwrap_or_default();
                let expanded = available.len().min(limit);
                if expanded < window {
                    evidence_gaps += 1;
                    expanded_window = None;
                } else {
                    expanded_window = Some((available, expanded));
                }
            }
            if let Some((available, expanded)) = expanded_window.take() {
                let extra = expanded - window;
                if extra as u64 > query.max_bytes - decoded_bytes - source_bytes as u64 {
                    incomplete = true;
                    stop_reason = SearchStopReason::ScanByteBudget;
                    break 'blocks;
                }
                if let Err(reason) = charge_work(query, control, &mut work, extra as u64) {
                    incomplete = true;
                    stop_reason = reason;
                    break 'blocks;
                }
                source_bytes += extra;
                inspected_code_bytes += extra as u64;
                decode_bytes = &available[..expanded];
            }
            let pointer_state =
                RefCell::new(PointerInspection { source_bytes, work, stop: None, cache: BTreeMap::new() });
            let mut instruction = decoder.decode_with_memory(decode_bytes, address, &|at, size| {
                pointer_state.borrow_mut().read(project, query, control, decoded_bytes, at, size)
            });
            let decode_gate = decoder.decode_gate();
            gated = decode_gate.is_some();
            let pointer_state = pointer_state.into_inner();
            source_bytes = pointer_state.source_bytes;
            work = pointer_state.work;
            decoded += 1;
            counted += usize::from(charged);
            if let Some(reason) = pointer_state.stop {
                incomplete = true;
                stop_reason = reason;
                break 'blocks;
            }
            let size = usize::from(instruction.len);
            if size == 0
                || size > decode_bytes.len()
                || size > bytes.len() - offset
                || (instruction.flow == Flow::Invalid && decode_gate.is_none())
            {
                invalid_blocks += 1;
                break;
            }
            if gated {
                unknown_gates += 1;
            }
            source_bytes -= size;
            decoded_bytes += size as u64;
            let native = &bytes[offset..offset + size];
            offset += size;
            if let Err(reason) = charge_work(query, control, &mut work, slice_search_work(program.resolved_flows.len()))
            {
                incomplete = true;
                stop_reason = reason;
                break 'blocks;
            }
            if decode_gate.is_none()
                && let Ok(index) = program
                    .resolved_flows
                    .binary_search_by_key(&(function, address), |resolved| (resolved.function, resolved.address))
            {
                instruction.flow = program.resolved_flows[index].flow;
            }
            if matches!(instruction.flow, Flow::IndirectCall | Flow::IndirectJump) {
                unresolved_flows += 1;
            }
            if query.range.as_ref().is_some_and(|range| !range.contains(&address)) {
                continue;
            }
            let text = if decode_gate.is_some() {
                if let Err(reason) = charge_work(query, control, &mut work, tree_work(program.decode_gates.len())) {
                    incomplete = true;
                    stop_reason = reason;
                    break 'blocks;
                }
                let retained_gate =
                    program.decode_gate_at(function, address).filter(|retained| Some(retained.gate) == decode_gate);
                match retained_gate {
                    Some(retained) => retained.text.clone(),
                    None => decoder.format(decode_bytes, address),
                }
            } else {
                decoder.format(native, address)
            };
            let evidence = match &query.kind {
                CodeSearchKind::Immediate(value)
                | CodeSearchKind::FunctionsReferencing(CodeReference::Constant(value)) => {
                    let operands = decoder.operands(native, address);
                    if operands.is_none()
                        || operands
                            .as_ref()
                            .is_some_and(|items| items.iter().any(|operand| operand.kind == OperandKind::Unsupported))
                    {
                        unsupported_operands += 1;
                    }
                    immediate_evidence(value, &instruction, operands.as_deref(), address_bits, project.binary.arch)
                }
                CodeSearchKind::Field { offset, access, value } => {
                    // ARM and AArch64 are read from their own rendering (`ldr r0, [r4, #8]`, `ldp x0, x1,
                    // [x19, #16]!`), which covers every addressing form; other targets from typed operands, and an
                    // instruction with a memory operand but no evidence is a gap.
                    let rendered = matches!(project.binary.arch, rampage_arch::Arch::Arm | rampage_arch::Arch::Aarch64);
                    let operands = if rendered { None } else { decoder.operands(native, address) };
                    if !rendered && operands.is_none() && text.contains(['[', '(']) {
                        unsupported_operands += 1;
                    }
                    match field_access(project.binary.arch, &text, operands.as_deref(), *offset) {
                        // A store of a given constant is decided once the scan is over, all its blocks at once.
                        Some((found, operand)) if value.is_some() && SearchFieldAccess::Write.admits(found) => {
                            // Its stored value is evaluated after the scan: charged here, so the match-work budget
                            // bounds that pass too.
                            if let Err(reason) = charge_work(query, control, &mut work, VALUE_SITE_WORK) {
                                incomplete = true;
                                stop_reason = reason;
                                break 'blocks;
                            }
                            let mut text = text.clone();
                            let text_truncated = truncate_text(&mut text, MAX_TEXT);
                            valued.push((
                                found,
                                CodeSearchHit {
                                    address: function,
                                    site: address,
                                    function,
                                    function_name: String::new(),
                                    function_name_truncated: false,
                                    bytes: rampage_arch::hex::bytes(native),
                                    text,
                                    text_truncated,
                                    flow: instruction.flow,
                                    evidence: evidence("field_access", None, operand),
                                    decode_gate,
                                    field: None,
                                    sites: None,
                                },
                            ));
                            None
                        }
                        Some((found, operand)) if value.is_none() && access.admits(found) => {
                            fields.entry(function).or_default().record(address, found, &text);
                            Some(evidence("field_access", None, operand))
                        }
                        _ => None,
                    }
                }
                CodeSearchKind::Instruction { mnemonic, operands } => {
                    let (actual_mnemonic, actual_operands) = assembly_fields(&text);
                    (mnemonic.matches(actual_mnemonic)
                        && operands.as_ref().is_none_or(|pattern| pattern.matches(actual_operands)))
                    .then(|| evidence("instruction_pattern", None, None))
                }
                CodeSearchKind::FunctionsReferencing(reference) => {
                    if import_targets.contains(&function) {
                        continue;
                    }
                    if let Err(reason) =
                        charge_work(query, control, &mut work, slice_search_work(xrefs_by_source.len()))
                    {
                        incomplete = true;
                        stop_reason = reason;
                        break 'blocks;
                    }
                    let start = xrefs_by_source.partition_point(|&index| program.xrefs[index].from < address);
                    let mut matched = None;
                    for &index in &xrefs_by_source[start..] {
                        let xref = &program.xrefs[index];
                        if xref.from != address {
                            break;
                        }
                        if references_read == MAX_INSTRUCTIONS {
                            incomplete = true;
                            stop_reason = SearchStopReason::MatchWorkBudget;
                            break 'blocks;
                        }
                        if control.cancelled() || work == query.max_work {
                            incomplete = true;
                            stop_reason = if control.cancelled() {
                                SearchStopReason::Cancelled
                            } else {
                                SearchStopReason::MatchWorkBudget
                            };
                            break 'blocks;
                        }
                        references_read += 1;
                        work += 1;
                        match reference {
                            CodeReference::Address(target)
                                if xref.to == *target || odd_target.is_some_and(|odd| xref.to == odd) =>
                            {
                                matched = Some(evidence("address_xref", Some(xref.to), None));
                            }
                            CodeReference::Import { .. } if import_targets.contains(&xref.to) => {
                                matched = Some(evidence("import_xref", Some(xref.to), None));
                            }
                            CodeReference::String(source)
                                if xref.kind == XrefKind::Data && string_targets.contains(&xref.to) =>
                            {
                                // Preparation verified every matching target's source text; charge the lookup.
                                if let Err(reason) =
                                    charge_work(query, control, &mut work, tree_work(string_targets.len()))
                                {
                                    incomplete = true;
                                    stop_reason = reason;
                                    break 'blocks;
                                }
                                let mut found = evidence("string_xref", Some(xref.to), None);
                                found.source_encoding = Some(source.encoding);
                                matched = Some(found);
                            }
                            _ => {}
                        }
                        if matched.is_some() {
                            break;
                        }
                    }
                    matched
                }
            };
            let Some(evidence) = evidence else { continue };
            let key = if reference_mode { function } else { address };
            if matches!(&query.kind, CodeSearchKind::FunctionsReferencing(_)) {
                reference_sites.entry(function).or_default().insert(address);
            }
            let mut text = text;
            let text_truncated = truncate_text(&mut text, MAX_TEXT);
            let hit = CodeSearchHit {
                address: key,
                site: address,
                function,
                function_name: String::new(),
                function_name_truncated: false,
                bytes: rampage_arch::hex::bytes(native),
                text,
                text_truncated,
                flow: instruction.flow,
                evidence,
                decode_gate,
                field: None,
                sites: None,
            };
            retain_hit(&mut hits, &mut hit_cap, query.max_hits, hit, |function| {
                project.function_name_in(&annotations, function)
            });
        }
    }
    if let CodeSearchKind::Field { value: Some(value), .. } = &query.kind
        && !valued.is_empty()
    {
        // The stores whose block fixes the stored constant to `value`; the rest are left out. Sites are evaluated
        // in address order, a chunk at a time (each block decoded once per chunk), with cancellation checked
        // between chunks.
        valued.sort_by_key(|(_, hit)| hit.site);
        let mut unknown = 0;
        let mut kept = Vec::new();
        for chunk in valued.chunks(VALUE_CHUNK_SITES) {
            if control.cancelled() {
                incomplete = true;
                stop_reason = SearchStopReason::Cancelled;
                // The scan went past sites never evaluated: no resume point would cover them.
                position = None;
                break;
            }
            let sites: Vec<u64> = chunk.iter().map(|(_, hit)| hit.site).collect();
            let stores = project.store_values(&sites).map_err(|error| {
                ApiError::Unavailable(format!("a field value filter needs the target's p-code stores: {error}"))
            })?;
            for (found, hit) in chunk {
                match stores.get(&hit.site).map(Vec::as_slice) {
                    // A store-multiple or pair writes several words; which one lies at the offset is not known.
                    Some([store]) if store.value.is_some() => {
                        if store.value.is_some_and(|stored| stored_matches(*value, stored, store.width)) {
                            kept.push((*found, hit.clone()));
                        }
                    }
                    _ => {
                        unknown += 1;
                        if query.unknown_values && unknown_value_stores.len() < MAX_UNKNOWN_VALUE_STORES {
                            unknown_value_stores.push(UnknownValueStore {
                                site: hit.site,
                                function: hit.function,
                                text: hit.text.clone(),
                            });
                        }
                    }
                }
            }
        }
        for (found, hit) in kept {
            fields.entry(hit.function).or_default().record(hit.site, found, &hit.text);
            retain_hit(&mut hits, &mut hit_cap, query.max_hits, hit, |function| {
                project.function_name_in(&annotations, function)
            });
        }
        value_unknown = unknown;
    }
    for hit in hits.values_mut() {
        hit.field = fields.remove(&hit.function);
        hit.sites = reference_sites.remove(&hit.function).filter(|sites| sites.len() > 1).map(|sites| ReferenceSites {
            total: sites.len(),
            first: sites.into_iter().take(MAX_REFERENCE_SITES).collect(),
        });
    }
    let scan_complete =
        !incomplete && invalid_blocks == 0 && unsupported_operands == 0 && unknown_gates == 0 && evidence_gaps == 0;
    let mut limitations = vec![
        "Only production-discovered blocks and retained xrefs are searched; undiscovered code, unresolved indirect \
         references, and runtime-generated/decoded strings are not covered. No target code is executed."
            .into(),
    ];
    if incomplete {
        limitations.push(
            "Cancelled or bounded preparation, decoder inspection, reference, or source-byte work stopped; \
             totals are lower bounds. Decoder input windows are charged before decoding; cached pointer \
             probes charge work, but charge immutable pointer bytes only once per instruction."
                .into(),
        );
    }
    if hit_cap {
        limitations.push("Hit retention capped; the smallest observed address keys are retained before paging.".into());
    }
    if invalid_blocks != 0 {
        limitations.push(format!("{invalid_blocks} blocks were unbacked or failed complete-instruction decoding."));
    }
    if unsupported_operands != 0 {
        limitations.push(format!(
            "{unsupported_operands} instructions had absent/partial native operand evidence; their unsupported \
             operands were not guessed from text."
        ));
    }
    if unknown_gates != 0 {
        limitations.push(format!(
            "{unknown_gates} valid instructions have unknown successors; their gate/text/length are retained, \
             their legacy Invalid flow is a STOP sentinel, and no successor or complete-search claim is made."
        ));
    }
    if evidence_gaps != 0 {
        limitations.push(format!(
            "{evidence_gaps} instructions were decoded without their get-PC lookahead (no retained mode or backed \
             bytes there); a hit there may be missed."
        ));
    }
    if unresolved_flows != 0 {
        limitations.push(format!("{unresolved_flows} decoded indirect transfers lacked retained resolved flows."));
    }
    if value_unknown != 0 && query.unknown_values {
        limitations.push(format!(
            "{value_unknown} stores to the field do not fix the value stored in their block (a value from an \
             argument, a load, another block or a condition) or write several words (a pair, a store-multiple): \
             value_unknown lists the first {} as candidates.",
            unknown_value_stores.len()
        ));
    } else if value_unknown != 0 {
        limitations.push(format!(
            "{value_unknown} stores to the field were left out because their block does not fix the value stored \
             (a value from an argument, a load, another block or a condition) or they write several words (a pair, \
             a store-multiple); unknown_values: true lists them as candidates."
        ));
    }
    if source_truncated {
        limitations
            .push("Source strings exceeded the bounded preview; only valid decoded prefixes were tested.".into());
    }
    if matches!(&query.kind, CodeSearchKind::FunctionsReferencing(CodeReference::Import { .. }))
        && !import_targets.is_empty()
    {
        limitations.push(
            "Import users follow retained slot xrefs and named, slot-linked stubs only; unnamed forwarding \
             functions and forwarding chains are not inferred."
                .into(),
        );
    }
    // A name the finished lookup found no import for: a complete import table settles that it is not imported.
    let absent = match &query.kind {
        CodeSearchKind::FunctionsReferencing(CodeReference::Import { name, library })
            if import_targets.is_empty() && !incomplete =>
        {
            Some(crate::import_absence::explain(project, name, library.as_deref()))
        }
        _ => None,
    };
    let taken_for = match &query.kind {
        CodeSearchKind::FunctionsReferencing(CodeReference::Import { name, .. }) => {
            crate::import_absence::taken_for(project, name)
        }
        _ => None,
    };
    let doubted = matches!(&query.kind, CodeSearchKind::FunctionsReferencing(CodeReference::Import { name, .. })
        if crate::import_absence::leaves_doubt(project, name));
    let missing_import_identity = doubted || absent.as_ref().is_some_and(|absent| !absent.settled);
    let total_is_lower_bound =
        !scan_complete || hit_cap || unsupported_operands != 0 || source_truncated || missing_import_identity;
    let import_note = match (taken_for, absent) {
        (Some(taken), Some(absent)) => Some(format!("{taken} {}", absent.text)),
        (taken, absent) => taken.or(absent.map(|absent| absent.text)),
    };
    let total = hits.len() + usize::from(hit_cap);
    let resumable = matches!(
        stop_reason,
        SearchStopReason::InstructionBudget
            | SearchStopReason::MatchWorkBudget
            | SearchStopReason::ScanByteBudget
            | SearchStopReason::TimeBudget
            | SearchStopReason::Cancelled
    );
    let resume_at = position.filter(|_| incomplete && resumable).and_then(|(index, site)| {
        resume_point(
            blocks.next_start(index, query.range.as_ref()),
            site,
            query.range.as_ref().map(|range| range.start),
        )
    });
    if incomplete && resumable && resume_at.is_none() && stop_reason != SearchStopReason::Cancelled {
        limitations.push(format!(
            "The budget stopped the scan before it got past the range start ({work} of {} match work, {} of {} \
             scanned bytes used), so there is no resume point: a larger budget, if below its maximum, or a range \
             starting further on (past a block that starts here) lets it progress.",
            query.max_work,
            decoded_bytes + source_bytes as u64,
            query.max_bytes
        ));
    }
    if stop_reason == SearchStopReason::Complete && total_is_lower_bound {
        stop_reason = if hit_cap { SearchStopReason::ResultCap } else { SearchStopReason::IncompleteEvidence };
    }
    Ok(CodeSearchReport {
        import_note,
        hits: hits.into_values().skip(query.offset).take(query.limit).collect(),
        total,
        total_is_lower_bound,
        offset: query.offset,
        limit: query.limit,
        decoded_instructions: decoded,
        decoded_bytes,
        inspected_code_bytes,
        source_bytes: source_bytes as u64,
        examined_references: references_read as u64,
        match_work: work,
        cancelled: stop_reason == SearchStopReason::Cancelled,
        stop_reason,
        scan_complete,
        hit_cap_reached: hit_cap,
        resume_at,
        limitations,
        unknown_value_stores,
        unknown_value_stores_total: value_unknown,
    })
}

/// Match work charged per field store a value filter evaluates after the scan (its block is emulated up to it).
const VALUE_SITE_WORK: u64 = 64;
/// Sites a value filter evaluates between cancellation checks.
const VALUE_CHUNK_SITES: usize = 512;

/// Whether a store of `width` bytes that wrote `stored` stores `value`: the value fits the width, or is its sign
/// extension (-1 for a byte of 0xff), never a value whose higher bits the store drops (0x101 is no byte of 1).
fn stored_matches(value: u64, stored: u64, width: u8) -> bool {
    if width >= 8 {
        return stored == value;
    }
    let bits = 8 * u32::from(width.max(1));
    let mask = (1u64 << bits) - 1;
    let fits = value & !mask == 0;
    let sign_extended = value | mask == u64::MAX && value & (1 << (bits - 1)) != 0;
    (fits || sign_extended) && stored & mask == value & mask
}

/// Keeps `hit` under its key (the earliest site per key wins), dropping the largest key past `max_hits`, and names
/// its function with `name` once it is kept.
fn retain_hit(
    hits: &mut BTreeMap<u64, CodeSearchHit>,
    hit_cap: &mut bool,
    max_hits: usize,
    mut hit: CodeSearchHit,
    name: impl FnOnce(u64) -> String,
) {
    let key = hit.address;
    if let Some(previous) = hits.get(&key)
        && (previous.site, previous.function) <= (hit.site, hit.function)
    {
        return;
    }
    if !hits.contains_key(&key) && hits.len() == max_hits {
        *hit_cap = true;
        if hits.last_key_value().is_some_and(|(&last, _)| key > last) {
            return;
        }
        hits.pop_last();
    }
    hit.function_name = name(hit.function);
    hit.function_name_truncated = truncate_text(&mut hit.function_name, 512);
    hits.insert(key, hit);
}

/// The blocks a scan visits, in (start, end, function, index) order.
enum Visit<'a> {
    /// The blocks preparation retained: for an address, string or import reference, only those holding a matching xref.
    Retained(Vec<(&'a Block, u64)>),
    /// The analysis' sorted block index over the range, resolved as each block is visited, so a scan of the whole
    /// image costs nothing before its first instruction.
    Spans(&'a [crate::project::BlockSpan]),
}

impl Visit<'_> {
    fn len(&self) -> usize {
        match self {
            Visit::Retained(blocks) => blocks.len(),
            Visit::Spans(spans) => spans.len(),
        }
    }

    /// The start of the first block after `index` that the scan visits: the index's spans include blocks nested in
    /// an earlier one that end at or before the range start, which the scan skips.
    fn next_start(&self, index: usize, range: Option<&Range<u64>>) -> Option<u64> {
        match self {
            Visit::Retained(blocks) => blocks.get(index + 1).map(|(block, _)| block.start),
            Visit::Spans(spans) => spans
                .get(index + 1..)?
                .iter()
                .find(|span| range.is_none_or(|range| span.end > range.start))
                .map(|span| span.start),
        }
    }
}

/// Where a scan stopped at `site` continues, given the start of the block after the one being scanned: at or below
/// every site not yet searched (`site` itself, and each later block from where it enters the range; blocks are in
/// start order, so the next one starts lowest), so nothing is skipped. `None` unless that point lies past the
/// requested range start: the next call would stop where this one did.
fn resume_point(next_start: Option<u64>, site: u64, range_start: Option<u64>) -> Option<u64> {
    let lower = range_start.unwrap_or(0);
    let next = next_start.map_or(site, |start| start.max(lower));
    Some(site.min(next)).filter(|&at| at > lower)
}

/// How the instruction `text` uses `offset` from a base register that is neither the stack pointer nor PC, with the
/// operand evidence when the decoder gives it: from typed memory operands, or on 32-bit ARM from its rendering.
fn field_access(
    arch: rampage_arch::Arch,
    text: &str,
    operands: Option<&[OperandEvidence]>,
    offset: i64,
) -> Option<(FieldAccess, Option<OperandEvidence>)> {
    let (mnemonic, operand_text) = assembly_fields(text);
    let mnemonic = mnemonic.to_ascii_lowercase();
    if matches!(arch, rampage_arch::Arch::Arm | rampage_arch::Arch::Aarch64) {
        return arm_field_access(&mnemonic, &operand_text.to_ascii_lowercase(), offset).map(|access| (access, None));
    }
    let x86 = matches!(arch, rampage_arch::Arch::X86 | rampage_arch::Arch::X86_64);
    // Hints that name memory (`nop dword ptr [rax + 8]`, prefetches) touch no field, even as an address.
    if x86 && x86_field_access(&mnemonic, 0).is_none() {
        return None;
    }
    for operand in operands? {
        let Some(memory) = &operand.memory else { continue };
        if memory.relative || memory.index.is_some() || memory.displacement != offset {
            continue;
        }
        let Some(base) = memory.base.as_deref() else { continue };
        if is_stack_or_pc(base) {
            continue;
        }
        let access = if memory.access_size.is_none() {
            FieldAccess::Address
        } else if x86 {
            x86_field_access(&mnemonic, operand.index)?
        } else {
            load_store_access(&mnemonic)?
        };
        return Some((access, Some(operand.clone())));
    }
    None
}

/// Stack slots, PC-relative words and the AArch64 frame pointer's locals are not structure fields; nor is MIPS
/// `$gp` plus an offset, a slot of the global table.
fn is_stack_or_pc(register: &str) -> bool {
    let register = register.to_ascii_lowercase();
    let register = register.trim_start_matches('$');
    matches!(
        register,
        "sp" | "wsp" | "r13" | "pc" | "r15" | "esp" | "rsp" | "rip" | "eip" | "29" | "gp" | "28" | "x29" | "fp"
    )
}

/// A load-store architecture's access from its mnemonic: stores start with `s` (`str`, `stp`, `sw`, `stw`, `s32i`),
/// loads with `l`; atomics read and write; prefetches and cache operations are no access.
fn load_store_access(mnemonic: &str) -> Option<FieldAccess> {
    const ATOMICS: [&str; 18] = [
        "ldadd", "ldclr", "ldeor", "ldset", "ldsmax", "ldsmin", "ldumax", "ldumin", "stadd", "stclr", "steor", "stset",
        "stsmax", "stsmin", "stumax", "stumin", "swp", "cas",
    ];
    let mnemonic = mnemonic.strip_prefix('v').unwrap_or(mnemonic);
    if ATOMICS.iter().any(|atomic| mnemonic.starts_with(atomic)) {
        Some(FieldAccess::ReadWrite)
    } else if mnemonic.starts_with('s') {
        Some(FieldAccess::Write)
    } else if mnemonic.starts_with('l') {
        Some(FieldAccess::Read)
    } else {
        None
    }
}

/// An x86 memory operand's access. Exchanges (`xchg`, `xadd`, `cmpxchg*`) read and write it wherever it is; any
/// other source operand is read. A destination is written by moves, stores and `set`cc, read and written by
/// arithmetic, logic, shifts, rotates and bit-set/clear/complement, and otherwise read (compares, tests, `div`,
/// one-operand `mul`, x87 loads, pushes, indirect transfers).
fn x86_field_access(mnemonic: &str, index: u8) -> Option<FieldAccess> {
    const SKIPPED: [&str; 4] = ["nop", "prefetch", "clflush", "clwb"];
    const EXCHANGES: [&str; 3] = ["xchg", "xadd", "cmpxchg"];
    const WRITES: [&str; 15] = [
        "mov",
        "vmov",
        "set",
        "pop",
        "fst",
        "fist",
        "fnst",
        "fbstp",
        "stmxcsr",
        "vstmxcsr",
        "vextract",
        "fxsave",
        "pextr",
        "vpextr",
        "extractps",
    ];
    const READ_WRITES: [&str; 25] = [
        "add", "adc", "sub", "sbb", "and", "or", "xor", "inc", "dec", "neg", "not", "shl", "shr", "sar", "sal", "rol",
        "ror", "rcl", "rcr", "shld", "shrd", "bts", "btr", "btc", "andn",
    ];
    if SKIPPED.iter().any(|prefix| mnemonic.starts_with(prefix)) {
        return None;
    }
    Some(if EXCHANGES.iter().any(|prefix| mnemonic.starts_with(prefix)) {
        FieldAccess::ReadWrite
    } else if index != 0 {
        FieldAccess::Read
    } else if WRITES.iter().any(|prefix| mnemonic.starts_with(prefix)) {
        FieldAccess::Write
    } else if READ_WRITES.contains(&mnemonic) {
        FieldAccess::ReadWrite
    } else {
        FieldAccess::Read
    })
}

/// 32-bit ARM, Thumb and AArch64 from the rendering: a load or store (pair, exclusive, acquire/release, atomic,
/// FP/SIMD) at `[rN]`, `[rN, #imm]` or `[rN, #imm]!` (a post-indexed `[rN], #imm` reaches offset 0), and a
/// non-flag-setting `add`/`sub rd, rN, #imm` with `rd` other than `rN` forming a field's address (a pointer bump
/// such as `add r4, r4, #8` is not one). The second word of a pair (`ldrd`, `ldp`) and register-offset forms are
/// not matched.
fn arm_field_access(mnemonic: &str, operands: &str, offset: i64) -> Option<FieldAccess> {
    let mnemonic = mnemonic.split('.').next().unwrap_or(mnemonic);
    let general = |register: &str| {
        !is_stack_or_pc(register)
            && (register.starts_with(['r', 'x']) && register != "xzr" || matches!(register, "lr" | "ip" | "sb" | "sl"))
    };
    if let Some(open) = operands.find('[') {
        let close = open + operands[open..].find(']')?;
        let mut inner = operands[open + 1..close].split(',').map(str::trim);
        let base = inner.next()?;
        let displacement = match (inner.next(), inner.next()) {
            (None, _) => 0,
            (Some(immediate), None) => parse_arm_immediate(immediate)?,
            _ => return None,
        };
        // Post-indexed: the access is at the base itself.
        let post_indexed = operands[close + 1..].trim_start().starts_with(',');
        let displacement = if post_indexed { 0 } else { displacement };
        if displacement != offset || !general(base) || mnemonic.starts_with("pl") {
            return None;
        }
        return load_store_access(mnemonic);
    }
    let sign = match mnemonic {
        "add" | "addw" => 1,
        "sub" | "subw" => -1,
        _ => return None,
    };
    let parts: Vec<&str> = operands.split(',').map(str::trim).collect();
    let [target, base, immediate] = parts[..] else { return None };
    (target != base && general(base) && parse_arm_immediate(immediate)?.checked_mul(sign)? == offset)
        .then_some(FieldAccess::Address)
}

/// `#8`, `#-8`, `#0x5c0` or `#-0x8`.
fn parse_arm_immediate(text: &str) -> Option<i64> {
    let text = text.strip_prefix('#')?;
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let value = match digits.strip_prefix("0x") {
        Some(hex) => i64::from_str_radix(hex, 16).ok()?,
        None => digits.parse::<i64>().ok()?,
    };
    Some(if negative { -value } else { value })
}

fn immediate_evidence(
    query: &CodeImmediate,
    instruction: &Insn,
    operands: Option<&[OperandEvidence]>,
    address_bits: Option<u16>,
    arch: rampage_arch::Arch,
) -> Option<CodeSearchEvidence> {
    for operand in operands.unwrap_or_default() {
        if operand.kind == OperandKind::Immediate
            && (operand.memory.is_none() || query.include_addresses)
            && query.matches(operand.immediate, operand.signed_value, operand.width_bits)
        {
            return Some(evidence("immediate", None, Some(operand.clone())));
        }
        if query.include_displacements
            && let Some(memory) = &operand.memory
            && (memory.access_size.is_some() || query.include_addresses)
            && ((!memory.relative && memory.base.is_some()) || query.include_addresses)
            && query.matches(u64::try_from(memory.displacement).ok(), Some(memory.displacement), None)
        {
            return Some(evidence("displacement", None, Some(operand.clone())));
        }
    }
    // 32-bit ARM and Thumb have no typed operands, but the decoder reports the word an `ldr rN, =value` loads from
    // a read-only literal pool, or a MOVW/MOVT pair builds: the constants firmware keeps out of encodings. MIPS
    // builds them from `lui` and `ori`/`addiu`, which its decoder reports the same way; Xtensa loads them with `l32r`.
    let loaded = match arch {
        rampage_arch::Arch::Arm => operands.is_none(),
        rampage_arch::Arch::Mips | rampage_arch::Arch::Mips64 | rampage_arch::Arch::Xtensa => true,
        _ => false,
    };
    if loaded && let Some(value) = instruction.immediate {
        let (signed, width) = match u32::try_from(value) {
            Ok(word) => (i64::from(word as i32), 32),
            Err(_) => (value as i64, 64),
        };
        if query.matches(Some(value), Some(signed), Some(width)) {
            return Some(evidence("loaded_constant", None, None));
        }
    }
    if query.include_addresses {
        let address_bits = address_bits?;
        let branch = match instruction.flow {
            Flow::Call(target) | Flow::Jump(target) | Flow::ConditionalJump(target) => Some(target),
            _ => None,
        };
        for target in branch.into_iter().chain(instruction.data_ref) {
            if query.matches(Some(target), i64::try_from(target).ok(), Some(address_bits)) {
                return Some(evidence("address", Some(target), None));
            }
        }
    }
    None
}

type PreparedBlocks<'a> = BTreeMap<(u64, u64, u64, usize), (&'a Block, u64)>;

#[derive(Default)]
struct Prepared<'a> {
    /// The blocks to visit; none means every block in the range, read from the analysis' block index.
    blocks: Option<PreparedBlocks<'a>>,
    import_targets: BTreeSet<u64>,
    /// Data-xref targets whose source text contains the queried string (string references only).
    string_targets: BTreeSet<u64>,
}

/// Charged source-string inspection, shared by preparation and the report.
struct SourceInspection<'a> {
    bytes: &'a mut usize,
    truncated: &'a mut bool,
}

/// The odd code pointer to the Thumb or MIPS16e function at `address`, which code refers to it by as well.
fn odd_pointer(project: &Project, program: &Program, address: u64) -> Option<u64> {
    let odd = Some(address | 1).filter(|&odd| odd != address)?;
    (project.pointed_function(program, odd) == Some(address)).then_some(odd)
}

/// Preparation is all-or-nothing: a partial inventory cannot establish the global address order.
/// Entries and conservative tree-comparison work are charged before retention; there is no unbounded sort.
/// String, address and import references visit only the blocks holding a retained xref that can match, so their
/// cost follows the matching references rather than the size of the program (a constant is in no reference index).
/// Every other search retains nothing here: it walks the analysis' sorted block index, so a whole-image scan starts at once and can always resume.
fn prepare_search<'a>(
    project: &Project,
    analysis: &'a Analysis,
    query: &CodeSearchQuery,
    control: &SearchControl<'_>,
    work: &mut u64,
    references: &mut usize,
    inspection: &mut SourceInspection<'_>,
) -> Result<Prepared<'a>, SearchStopReason> {
    let program = &analysis.program;
    charge_work(query, control, work, 0)?;
    let mut prepared = Prepared::default();
    let sources = match &query.kind {
        CodeSearchKind::FunctionsReferencing(CodeReference::Import { name, library }) => {
            let meant = crate::import_absence::meant(project, name);
            for name in if meant.imports.is_empty() { vec![name.as_str()] } else { meant.imports } {
                prepared.import_targets.extend(import_targets(
                    project,
                    program,
                    &analysis.xrefs_by_source,
                    name,
                    library.as_deref(),
                    query,
                    control,
                    work,
                    references,
                )?);
            }
            Some(reference_sources(program, &prepared.import_targets, None, query, control, work)?)
        }
        CodeSearchKind::FunctionsReferencing(CodeReference::Address(target)) => {
            let targets = [Some(*target), odd_pointer(project, program, *target)].into_iter().flatten().collect();
            Some(reference_sources(program, &targets, None, query, control, work)?)
        }
        CodeSearchKind::FunctionsReferencing(CodeReference::String(source)) => {
            prepared.string_targets = string_targets(project, program, source, query, control, work, inspection)?;
            Some(reference_sources(program, &prepared.string_targets, Some(XrefKind::Data), query, control, work)?)
        }
        _ => None,
    };
    let mut entries = 0;
    let mut count = |work: &mut u64| -> Result<(), SearchStopReason> {
        charge_work(query, control, work, 1)?;
        entries += 1;
        if entries > MAX_INSTRUCTIONS {
            return Err(SearchStopReason::MatchWorkBudget);
        }
        Ok(())
    };
    let retain = |prepared: &mut Prepared<'a>,
                  function: u64,
                  index: usize,
                  block: &'a Block,
                  work: &mut u64|
     -> Result<(), SearchStopReason> {
        if query.range.as_ref().is_some_and(|range| block.start >= range.end || range.start >= block.end) {
            return Ok(());
        }
        let blocks = prepared.blocks.get_or_insert_default();
        charge_work(query, control, work, tree_work(blocks.len()))?;
        blocks.insert((block.start, block.end, function, index), (block, function));
        Ok(())
    };
    if let Some(functions) = &query.functions {
        prepared.blocks = Some(PreparedBlocks::new());
        for &address in functions {
            count(work)?;
            charge_work(query, control, work, tree_work(program.functions.len()))?;
            let Some(function) = program.function_at(address) else { continue };
            for (index, block) in function.blocks.iter().enumerate() {
                retain(&mut prepared, function.address, index, block, work)?;
            }
        }
        return Ok(prepared);
    }
    if let Some(sources) = sources {
        prepared.blocks = Some(PreparedBlocks::new());
        for source in sources {
            charge_work(query, control, work, tree_work(analysis.block_count()))?;
            for (function, index) in analysis.blocks_containing(source) {
                count(work)?;
                charge_work(query, control, work, tree_work(program.functions.len()))?;
                let Some(function) = program.function_at(function) else { continue };
                retain(&mut prepared, function.address, index, &function.blocks[index], work)?;
            }
        }
        return Ok(prepared);
    }
    // Every other search visits the analysis' sorted block index directly, charging each block as it is reached.
    Ok(prepared)
}

/// The sources of retained xrefs (of `kind`, when given) to any of `targets`, read through the target-ordered
/// xref table.
fn reference_sources(
    program: &Program,
    targets: &BTreeSet<u64>,
    kind: Option<XrefKind>,
    query: &CodeSearchQuery,
    control: &SearchControl<'_>,
    work: &mut u64,
) -> Result<BTreeSet<u64>, SearchStopReason> {
    let mut sources = BTreeSet::new();
    for &target in targets {
        charge_work(query, control, work, tree_work(program.xrefs.len()))?;
        for xref in program.xrefs_to(target) {
            charge_work(query, control, work, 1)?;
            if kind.is_some_and(|kind| xref.kind != kind) {
                continue;
            }
            if sources.len() == MAX_INSTRUCTIONS {
                return Err(SearchStopReason::MatchWorkBudget);
            }
            charge_work(query, control, work, tree_work(sources.len()))?;
            sources.insert(xref.from);
        }
    }
    Ok(sources)
}

/// Data-xref targets whose source text contains `source`. The encoded needle is found first by one linear
/// substring scan of each segment holding a data-xref target (one work unit per candidate start, like exact
/// text search); only targets close enough before an occurrence to reach it within the source-string bound
/// are then decoded and tested, with the same rules as before.
fn string_targets(
    project: &Project,
    program: &Program,
    source: &SourceString,
    query: &CodeSearchQuery,
    control: &SearchControl<'_>,
    work: &mut u64,
    inspection: &mut SourceInspection<'_>,
) -> Result<BTreeSet<u64>, SearchStopReason> {
    let needle: Vec<u8> = match source.encoding {
        SourceStringEncoding::Utf8 => source.text.as_bytes().to_vec(),
        SourceStringEncoding::Utf16Le => source.text.encode_utf16().flat_map(u16::to_le_bytes).collect(),
        SourceStringEncoding::Utf16Be => source.text.encode_utf16().flat_map(u16::to_be_bytes).collect(),
    };
    let finder = memchr::memmem::Finder::new(&needle);
    let xrefs = &program.xrefs;
    let mut candidates = BTreeSet::new();
    for segment in &project.binary.segments {
        charge_work(query, control, work, 1 + tree_work(xrefs.len()))?;
        let start = segment.address;
        let end = start.saturating_add(segment.file_size);
        let mut cursor = xrefs.partition_point(|xref| xref.to < start);
        if xrefs.get(cursor).is_none_or(|xref| xref.to >= end) {
            continue;
        }
        let Some(bytes) = project.binary.read(start, segment.file_size) else { continue };
        charge_work(query, control, work, bytes.len() as u64)?;
        for found in finder.find_iter(bytes) {
            let at = start + found as u64;
            // A target can match only when its bounded source text reaches past this occurrence.
            let low = (at + needle.len() as u64).saturating_sub(MAX_SOURCE_STRING as u64).max(start);
            while cursor < xrefs.len() && xrefs[cursor].to < low {
                charge_work(query, control, work, 1)?;
                cursor += 1;
            }
            while cursor < xrefs.len() && xrefs[cursor].to <= at {
                charge_work(query, control, work, 1)?;
                let xref = &xrefs[cursor];
                cursor += 1;
                if xref.kind != XrefKind::Data || candidates.contains(&xref.to) {
                    continue;
                }
                if candidates.len() == MAX_HITS {
                    return Err(SearchStopReason::MatchWorkBudget);
                }
                charge_work(query, control, work, tree_work(candidates.len()))?;
                candidates.insert(xref.to);
            }
        }
    }
    let mut matched = BTreeSet::new();
    for target in candidates {
        if *inspection.bytes >= MAX_SOURCE_BYTES {
            return Err(SearchStopReason::MatchWorkBudget);
        }
        charge_work(query, control, work, (project.binary.segments.len() as u64).saturating_mul(2))?;
        let remaining = (query.max_work - *work).min(query.max_bytes - *inspection.bytes as u64) as usize;
        if remaining == 0 {
            return Err(if *work == query.max_work {
                SearchStopReason::MatchWorkBudget
            } else {
                SearchStopReason::ScanByteBudget
            });
        }
        let before = *inspection.bytes;
        charge_work(query, control, work, tree_work(xrefs.len()))?;
        let end = go_literal_end(project, program, target, source);
        let found = source_matches(project, target, end, source, inspection.bytes, inspection.truncated, remaining);
        *work += (*inspection.bytes - before) as u64;
        if found {
            charge_work(query, control, work, tree_work(matched.len()))?;
            matched.insert(target);
        }
    }
    Ok(matched)
}

fn tree_work(entries: usize) -> u64 {
    // Reserve for a full linear search of each B-tree node as well as its height.
    (u64::from(usize::BITS - entries.leading_zeros()) + 1) * 12
}

/// Comparisons a binary search of a sorted slice of `entries` makes: one per halving.
fn slice_search_work(entries: usize) -> u64 {
    u64::from(usize::BITS - entries.leading_zeros()) + 1
}

/// Only get-PC candidates need semantic context beyond the ordinary instruction window. All bytes
/// passed here have already been charged. Link-register decoders probe four following instructions;
/// x86 probes one following instruction. Preview decoders are independent, never the live run's state.
#[allow(clippy::too_many_arguments)]
fn semantic_lookahead(
    project: &Project,
    decoder: &dyn rampage_arch::Disassembler,
    mut preview: Option<&mut (dyn rampage_arch::Disassembler + 'static)>,
    bytes: &[u8],
    address: u64,
    query: &CodeSearchQuery,
    control: &SearchControl<'_>,
    work: &mut u64,
) -> Result<Option<usize>, SearchStopReason> {
    let arch = project.binary.arch;
    if project.binary.is_sleigh_raw() {
        // Sleigh may translate delay slots past a gated block end; discovery saw those backed bytes too.
        return Ok(Some(32));
    }
    match arch {
        rampage_arch::Arch::Aarch64 => Ok(bytes.starts_with(&[0x01, 0x00, 0x00, 0x94]).then_some(20)),
        rampage_arch::Arch::Arm => {
            let Some(word) = bytes.first_chunk::<4>() else { return Ok(None) };
            let thumb_candidate = *word == [0x00, 0xf0, 0x00, 0xf8] || *word == [0xf0, 0x00, 0xf8, 0x00];
            // Admit both instruction byte orders conservatively (BE8 differs from data order).
            // The live decoder, with its retained target, alone decides the instruction's meaning.
            let arm_candidate = [u32::from_le_bytes(*word), u32::from_be_bytes(*word)]
                .into_iter()
                .any(|word| word & 0x0fff_ffff == 0x0bff_ffff && word >> 28 != 0xf);
            // Only a word shaped like a branch-and-link to the next instruction needs its mode looked up. Nearly
            // every instruction is no get-PC candidate in either mode and costs nothing more here.
            if !thumb_candidate && !arm_candidate {
                return Ok(None);
            }
            charge_work(query, control, work, tree_work(project.binary.thumb.len()) + tree_work(MAX_INSTRUCTIONS))?;
            let candidate = match decoder.code_mode_at(address) {
                Some(true) => thumb_candidate,
                Some(false) => arm_candidate,
                None => return Err(SearchStopReason::IncompleteEvidence),
            };
            Ok(candidate.then_some(20))
        }
        rampage_arch::Arch::X86 | rampage_arch::Arch::X86_64 => {
            let opcode = bytes.iter().copied().find(|byte| {
                !matches!(byte, 0xf0 | 0xf2 | 0xf3 | 0x2e | 0x36 | 0x3e | 0x26 | 0x64 | 0x65 | 0x66 | 0x67)
                    && !(arch == rampage_arch::Arch::X86_64 && (0x40..=0x4f).contains(byte))
            });
            if opcode != Some(0xe8) {
                return Ok(None);
            }
            charge_work(query, control, work, bytes.len() as u64)?;
            let preview = preview.as_mut().ok_or(SearchStopReason::IncompleteEvidence)?;
            preview.begin_run();
            let instruction = preview.decode(bytes, address);
            Ok((instruction.flow == Flow::Call(address.wrapping_add(u64::from(instruction.len))))
                .then_some(usize::from(instruction.len) + 15))
        }
        rampage_arch::Arch::Mips
        | rampage_arch::Arch::Mips64
        | rampage_arch::Arch::PowerPc
        | rampage_arch::Arch::PowerPc64
        | rampage_arch::Arch::Sparc
        | rampage_arch::Arch::Sparc64 => {
            charge_work(query, control, work, bytes.len() as u64 + project.binary.thumb.len() as u64)?;
            let preview = preview.as_mut().ok_or(SearchStopReason::IncompleteEvidence)?;
            preview.begin_run();
            let instruction = preview.decode(bytes, address);
            let next = address.wrapping_add(u64::from(instruction.len) * (1 + u64::from(arch.delay_slots())));
            Ok((instruction.flow == Flow::Call(next)).then_some(usize::from(instruction.len) + 16))
        }
        _ => Ok(None),
    }
}

fn charge_work(
    query: &CodeSearchQuery,
    control: &SearchControl<'_>,
    work: &mut u64,
    amount: u64,
) -> Result<(), SearchStopReason> {
    if control.cancelled() {
        return Err(SearchStopReason::Cancelled);
    }
    if control.expired() {
        return Err(SearchStopReason::TimeBudget);
    }
    if amount > query.max_work - *work {
        return Err(SearchStopReason::MatchWorkBudget);
    }
    *work += amount;
    Ok(())
}

struct PointerInspection {
    source_bytes: usize,
    work: u64,
    stop: Option<SearchStopReason>,
    // Decoder-local caching only: repeated probes of the same slot/width in this one instruction
    // reuse immutable source evidence. Every probe still incurs its own work charge.
    cache: BTreeMap<(u64, u8), Option<u64>>,
}

impl PointerInspection {
    fn read(
        &mut self,
        project: &Project,
        query: &CodeSearchQuery,
        control: &SearchControl<'_>,
        decoded_bytes: u64,
        address: u64,
        size: u8,
    ) -> Option<u64> {
        if self.stop.is_some() {
            return None;
        }
        if let Err(reason) = charge_work(query, control, &mut self.work, 1) {
            self.stop = Some(reason);
            return None;
        }
        if let Some(value) = self.cache.get(&(address, size)) {
            return *value;
        }
        if !matches!(size, 4 | 8) {
            return None;
        }
        // Binary's permission/backing/pointer methods each use a linear segment lookup. Reserve
        // their conservative metadata cost before entering any of those noninterruptible lookups.
        let metadata_work = (project.binary.segments.len() as u64).saturating_mul(4);
        if let Err(reason) = charge_work(query, control, &mut self.work, metadata_work) {
            self.stop = Some(reason);
            return None;
        }
        let eligible = project.binary.segment_containing(address).is_some_and(|segment| {
            segment.perms.read && !segment.perms.write && project.binary.read(address, u64::from(size)).is_some()
        });
        if !eligible {
            self.cache.insert((address, size), None);
            return None;
        }
        if u64::from(size) > query.max_bytes - decoded_bytes - self.source_bytes as u64 {
            self.stop = Some(SearchStopReason::ScanByteBudget);
            return None;
        }
        if let Err(reason) = charge_work(query, control, &mut self.work, u64::from(size)) {
            self.stop = Some(reason);
            return None;
        }
        self.source_bytes += usize::from(size);
        let value = project.binary.read_pointer(address, size);
        self.cache.insert((address, size), value);
        value
    }
}

#[allow(clippy::too_many_arguments)]
fn import_targets(
    project: &Project,
    program: &Program,
    xrefs_by_source: &[usize],
    name: &str,
    library: Option<&str>,
    query: &CodeSearchQuery,
    control: &SearchControl<'_>,
    work: &mut u64,
    references: &mut usize,
) -> Result<BTreeSet<u64>, SearchStopReason> {
    let mut slots = BTreeSet::new();
    let mut targets = BTreeSet::new();
    for slot in &project.binary.import_slots {
        let comparisons = 1 + slot.name.len() as u64 + slot.library.as_ref().map_or(0, |name| name.len() as u64);
        charge_work(query, control, work, comparisons)?;
        if slot.name == name && library.is_none_or(|wanted| slot.library.as_deref() == Some(wanted)) {
            if slots.len() == MAX_HITS {
                return Err(SearchStopReason::MatchWorkBudget);
            }
            charge_work(query, control, work, tree_work(slots.len()) * 2)?;
            slots.insert(slot.address);
            targets.insert(slot.address);
        }
    }
    // A relocatable object's code reaches its externs at the places the loader gave them, slot or not. The object
    // names no library for them.
    for item in project.binary.relocated().map_or(&[][..], |relocated| &relocated.externs) {
        charge_work(query, control, work, 1 + item.name.len() as u64)?;
        if item.name == name && library.is_none() {
            charge_work(query, control, work, tree_work(targets.len()))?;
            targets.insert(item.address);
        }
    }
    for (address, retained_name) in project.inventory_loader_names() {
        charge_work(query, control, work, 1 + retained_name.len() as u64)?;
        if retained_name != name && retained_name.strip_suffix("@plt") != Some(name) {
            continue;
        }
        charge_work(query, control, work, tree_work(program.functions.len()))?;
        let Some(function) = program.function_at(address) else { continue };
        // A same-named symbol alone is not a library-qualified import identity. Link its body to a slot.
        let mut linked = false;
        for block in &function.blocks {
            charge_work(query, control, work, 1 + tree_work(xrefs_by_source.len()))?;
            let start = xrefs_by_source.partition_point(|&index| program.xrefs[index].from < block.start);
            for &index in &xrefs_by_source[start..] {
                charge_work(query, control, work, 1 + tree_work(slots.len()))?;
                if *references == MAX_INSTRUCTIONS {
                    return Err(SearchStopReason::MatchWorkBudget);
                }
                *references += 1;
                let xref = &program.xrefs[index];
                if xref.from >= block.end {
                    break;
                }
                if slots.contains(&xref.to) {
                    linked = true;
                    break;
                }
            }
            if linked {
                break;
            }
        }
        if linked {
            charge_work(query, control, work, tree_work(targets.len()))?;
            targets.insert(address);
        }
    }
    Ok(targets)
}

/// Where the UTF-8 text at `target` ends in a Go image: Go string data is not NUL-terminated, so literals run
/// together. A static string header's length ends the literal exactly; otherwise the next address code or a
/// header references begins another literal (the `go_literal` bound that list_strings reports). `None` outside
/// Go images and for UTF-16 queries, which keep NUL/bound termination.
fn go_literal_end(project: &Project, program: &Program, target: u64, source: &SourceString) -> Option<u64> {
    if !matches!(source.encoding, SourceStringEncoding::Utf8) {
        return None;
    }
    crate::go_strings::literal_end(program, project.go_strings(program)?, target)
}

fn source_matches(
    project: &Project,
    address: u64,
    end: Option<u64>,
    query: &SourceString,
    inspected: &mut usize,
    truncated: &mut bool,
    work_remaining: usize,
) -> bool {
    let Some(bytes) = project.binary.read_to_segment_end(address) else { return false };
    // A literal end is a terminator like the segment end: text past it belongs to another literal.
    let bytes = match end {
        Some(end) => &bytes[..bytes.len().min(usize::try_from(end - address).unwrap_or(usize::MAX))],
        None => bytes,
    };
    let limit = bytes.len().min(MAX_SOURCE_STRING).min(MAX_SOURCE_BYTES - *inspected).min(work_remaining);
    *truncated |= limit < bytes.len() && limit < MAX_SOURCE_STRING;
    let bytes = &bytes[..limit];
    match query.encoding {
        SourceStringEncoding::Utf8 => {
            let end = bytes.iter().position(|&byte| byte == 0).unwrap_or(bytes.len());
            *inspected += end + usize::from(end < bytes.len());
            *truncated |= end == bytes.len() && limit == MAX_SOURCE_STRING;
            // A bound may cut a UTF-8 scalar. Its complete prefix remains valid source evidence.
            let text = match std::str::from_utf8(&bytes[..end]) {
                Ok(text) => text,
                Err(error) if error.error_len().is_none() && end == bytes.len() => {
                    *truncated = true;
                    std::str::from_utf8(&bytes[..error.valid_up_to()]).unwrap_or_default()
                }
                Err(_) => return false,
            };
            text.contains(&query.text)
        }
        SourceStringEncoding::Utf16Le | SourceStringEncoding::Utf16Be => {
            let mut words = Vec::new();
            let mut terminated = false;
            for pair in bytes.as_chunks::<2>().0 {
                *inspected += 2;
                let pair = [pair[0], pair[1]];
                let word = match query.encoding {
                    SourceStringEncoding::Utf16Be => u16::from_be_bytes(pair),
                    _ => u16::from_le_bytes(pair),
                };
                if word == 0 {
                    terminated = true;
                    break;
                }
                words.push(word);
            }
            if !terminated {
                *truncated |= limit == MAX_SOURCE_STRING || !bytes.len().is_multiple_of(2);
                if words.last().is_some_and(|word| (0xd800..=0xdbff).contains(word)) {
                    words.pop();
                    *truncated = true;
                }
            }
            String::from_utf16(&words).is_ok_and(|text| text.contains(&query.text))
        }
    }
}

fn assembly_fields(text: &str) -> (&str, &str) {
    let mut rest = text.trim();
    loop {
        let (mnemonic, operands) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
        if ["lock", "rep", "repe", "repne", "repz", "repnz", "bnd", "xacquire", "xrelease", "notrack"]
            .iter()
            .any(|prefix| mnemonic.eq_ignore_ascii_case(prefix))
        {
            rest = operands.trim_start();
        } else {
            return (mnemonic, operands.trim());
        }
    }
}

/// `text` with each standalone decimal number (not part of a name such as `r10`, and not an x86 scale such as the
/// `8` of `rcx*8`) written in hex, so `#1472` and `#0x5c0` read alike. In a `pattern`, `*` before a number is the
/// wildcard unless a name precedes it (`*1472*` is a number; `rcx*8` a scale).
fn canonical_numbers(text: &str, pattern: bool) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len() + 8);
    let mut at = 0;
    while at < bytes.len() {
        let before = at.checked_sub(1).map(|index| bytes[index]);
        let scale = before == Some(b'*')
            && (!pattern || at >= 2 && (bytes[at - 2].is_ascii_alphanumeric() || bytes[at - 2] == b'_'));
        let standalone = before.is_none_or(|byte| !(byte.is_ascii_alphanumeric() || byte == b'_'));
        if standalone && !scale && bytes[at].is_ascii_digit() {
            let hex = bytes[at] == b'0' && bytes.get(at + 1) == Some(&b'x');
            let start = if hex { at + 2 } else { at };
            let mut end = start;
            while end < bytes.len() && (if hex { bytes[end].is_ascii_hexdigit() } else { bytes[end].is_ascii_digit() })
            {
                end += 1;
            }
            let ends_cleanly = end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
            match u64::from_str_radix(&text[start..end], if hex { 16 } else { 10 }).ok().filter(|_| ends_cleanly) {
                Some(value) => out.push_str(&format!("{value:#x}")),
                None => out.push_str(&text[at..end.max(at + 1)]),
            }
            at = end.max(at + 1);
            continue;
        }
        let next = text[at..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&text[at..at + next]);
        at += next;
    }
    out
}

fn normalize(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ").to_ascii_lowercase()
}

pub(crate) fn truncate_text(text: &mut String, limit: usize) -> bool {
    if text.len() <= limit {
        return false;
    }
    let mut end = limit;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    true
}

fn evidence(kind: &'static str, target: Option<u64>, operand: Option<OperandEvidence>) -> CodeSearchEvidence {
    CodeSearchEvidence { kind, target, operand, source_encoding: None }
}

fn invalid(message: &str) -> ApiError {
    ApiError::Invalid(message.to_owned())
}

#[cfg(test)]
mod tests {
    use rampage_analysis::discover::{Block, DiscoveredFunction, ResolvedFlow};
    use rampage_loaders::{Binary, Import, ImportSlot, Symbol, SymbolKind};

    use super::*;

    fn snapshot(arch: &str, regions: &[(u64, &str, &str)], seeds: &[u64]) -> Binary {
        snapshot_endian(arch, regions, seeds, false)
    }

    fn snapshot_endian(arch: &str, regions: &[(u64, &str, &str)], seeds: &[u64], big_endian: bool) -> Binary {
        let regions: Vec<_> = regions
            .iter()
            .map(|(address, permissions, bytes)| {
                serde_json::json!({
                    "name": format!("owned-{address:x}"), "address": format!("{address:#x}"),
                    "permissions": permissions, "bytes": bytes,
                })
            })
            .collect();
        Binary::from_snapshot_bytes(
            serde_json::to_vec(&serde_json::json!({
                "format": "rampage-snapshot-v1", "arch": arch,
                "big_endian": big_endian,
                "provenance": "Owned instruction-search test bytes; never executed",
                "regions": regions,
                "entry": seeds.first().map(|address| format!("{address:#x}")),
                "seeds": seeds.iter().map(|address| format!("{address:#x}")).collect::<Vec<_>>(),
            }))
            .unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn missing_native_address_bits_refuse_address_search_without_disabling_scalar_matching() {
        let mut value = constant(CodeValue::Unsigned(0x2000));
        assert_eq!(native_search_address_bits(None, &CodeSearchKind::Immediate(value.clone())).unwrap(), None);
        value.include_addresses = true;
        assert!(native_search_address_bits(None, &CodeSearchKind::Immediate(value.clone())).is_err());
        assert!(
            native_search_address_bits(
                None,
                &CodeSearchKind::FunctionsReferencing(CodeReference::Constant(value.clone()))
            )
            .is_err()
        );
        assert_eq!(
            native_search_address_bits(Some(rampage_arch::TargetWidth::Bits32), &CodeSearchKind::Immediate(value))
                .unwrap(),
            Some(32)
        );
    }

    fn constant(value: CodeValue) -> CodeImmediate {
        CodeImmediate { value, width_bits: None, include_displacements: false, include_addresses: false }
    }

    fn immediate(value: CodeImmediate) -> CodeSearchQuery {
        CodeSearchQuery::new(CodeSearchKind::Immediate(value)).unwrap()
    }

    fn sites(report: &CodeSearchReport) -> Vec<u64> {
        report.hits.iter().map(|hit| hit.site).collect()
    }

    fn constants() -> Project {
        Project::new(snapshot(
            "x86_64",
            &[
                // The jump skips a MOV-shaped data gap. MOV/CMP immediates are not load/LEA displacements.
                (0x1000, "r-x", "b82a00000083f82a8b432a488d432aeb05b82a000000b8ffffffffc3"),
                (0x2000, "r-x", "b82a000000c3"),
                (0x3000, "r--", "b82a000000c3"),
            ],
            &[0x1000, 0x2000],
        ))
    }

    #[test]
    fn immediate_search_uses_structured_operands_and_never_sweeps_gaps_or_data() {
        let project = constants();
        let query = immediate(constant(CodeValue::Unsigned(42)));
        let report = project.search_code(&query).unwrap();
        assert_eq!(sites(&report), [0x1000, 0x1005, 0x2000]);
        assert!(report.hits.iter().all(|hit| hit.evidence.kind == "immediate"));
        assert_eq!(report.hits[1].evidence.operand.as_ref().unwrap().width_bits, Some(32));

        let mut value = constant(CodeValue::Unsigned(42));
        value.include_displacements = true;
        assert_eq!(sites(&project.search_code(&immediate(value.clone())).unwrap()), [0x1000, 0x1005, 0x1008, 0x2000]);
        value.include_addresses = true;
        assert_eq!(sites(&project.search_code(&immediate(value)).unwrap()), [0x1000, 0x1005, 0x1008, 0x100b, 0x2000]);
    }

    #[test]
    fn semantic_sign_and_width_are_not_encoded_immediate_width() {
        let project = constants();
        let mut value = constant(CodeValue::Signed(-1));
        value.width_bits = Some(32);
        let report = project.search_code(&immediate(value.clone())).unwrap();
        assert_eq!(sites(&report), [0x1016]);
        assert_eq!(report.hits[0].evidence.operand.as_ref().unwrap().immediate, Some(0xffff_ffff));
        value.width_bits = Some(64);
        assert!(project.search_code(&immediate(value)).unwrap().hits.is_empty());
        let mut value = constant(CodeValue::Unsigned(42));
        value.width_bits = Some(8);
        assert!(project.search_code(&immediate(value)).unwrap().hits.is_empty());
    }

    #[test]
    fn ranges_filter_real_instruction_starts_and_branch_addresses_are_opt_in() {
        let project = constants();
        let query = immediate(constant(CodeValue::Unsigned(42))).with_range(Some(0x1001..0x1008)).unwrap();
        assert_eq!(sites(&project.search_code(&query).unwrap()), [0x1005]);
        let mut value = constant(CodeValue::Unsigned(0x1016));
        assert!(project.search_code(&immediate(value.clone())).unwrap().hits.is_empty());
        value.include_addresses = true;
        let report = project.search_code(&immediate(value)).unwrap();
        assert_eq!(sites(&report), [0x100f]);
        assert_eq!(report.hits[0].evidence.kind, "address");
    }

    #[test]
    fn mnemonic_and_operand_patterns_match_separate_native_rendered_fields() {
        let project = constants();
        let query = CodeSearchQuery::new(CodeSearchKind::Instruction {
            mnemonic: CodePattern::new("m?v").unwrap(),
            operands: Some(CodePattern::new("EAX, *").unwrap()),
        })
        .unwrap();
        assert_eq!(sites(&project.search_code(&query).unwrap()), [0x1000, 0x1008, 0x1016, 0x2000]);
        let query = CodeSearchQuery::new(CodeSearchKind::Instruction {
            mnemonic: CodePattern::new("eax").unwrap(),
            operands: None,
        })
        .unwrap();
        assert!(project.search_code(&query).unwrap().hits.is_empty());
        assert!(CodePattern::new("*[rax*]").unwrap().matches("qword ptr [rax*4]"));
        assert!(!CodePattern::new("mov").unwrap().matches("cmov"));
        assert_eq!(assembly_fields("lock add dword ptr [rax],1"), ("add", "dword ptr [rax],1"));
    }

    #[test]
    fn reference_constants_deduplicate_functions_before_global_paging() {
        let project = constants();
        let query = CodeSearchQuery::new(CodeSearchKind::FunctionsReferencing(CodeReference::Constant(constant(
            CodeValue::Unsigned(42),
        ))))
        .unwrap()
        .with_page(1, 1)
        .unwrap();
        let report = project.search_code(&query).unwrap();
        assert_eq!(report.total, 2);
        assert_eq!(report.hits.len(), 1);
        assert_eq!((report.hits[0].address, report.hits[0].site, report.hits[0].function), (0x2000, 0x2000, 0x2000));
        let capped = project.search_code(&query.with_bounds(100, 1).unwrap()).unwrap();
        assert!(capped.hits.is_empty());
        assert!(capped.hit_cap_reached && capped.total_is_lower_bound);
        assert_eq!(capped.total, 2);
    }

    #[test]
    fn unicode_source_string_xrefs_preserve_encoding_site_and_source_name() {
        let text = "Hello 世界 🦀";
        for encoding in [SourceStringEncoding::Utf8, SourceStringEncoding::Utf16Le, SourceStringEncoding::Utf16Be] {
            let bytes: Vec<u8> = match encoding {
                SourceStringEncoding::Utf8 => text.bytes().chain([0]).collect(),
                SourceStringEncoding::Utf16Le => text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect(),
                SourceStringEncoding::Utf16Be => text.encode_utf16().chain([0]).flat_map(u16::to_be_bytes).collect(),
            };
            let hex = rampage_arch::hex::bytes(&bytes);
            let mut binary = snapshot(
                "x86_64",
                &[
                    (0x1000, "r-x", "488d05f91f0000488d0df21f0000c3"),
                    (0x2000, "r-x", "488d05f90f0000c3"),
                    (0x3000, "r--", &hex),
                ],
                &[0x1000, 0x2000],
            );
            binary.symbols.push(Symbol {
                name: "source_function".into(),
                address: 0x1000,
                size: 15,
                kind: SymbolKind::Function,
            });
            let project = Project::new(binary);
            let query = CodeSearchQuery::new(CodeSearchKind::FunctionsReferencing(CodeReference::String(
                SourceString::new("世界 🦀", encoding).unwrap(),
            )))
            .unwrap();
            let report = project.search_code(&query).unwrap();
            assert_eq!(report.total, 2, "{report:?}");
            assert_eq!(sites(&report), [0x1000, 0x2000]);
            assert_eq!(report.hits[0].function_name, "source_function");
            assert_eq!(report.hits[0].evidence.target, Some(0x3000));
            assert_eq!(report.hits[0].evidence.kind, "string_xref");
            let page = project.search_code(&query.with_page(1, 1).unwrap()).unwrap();
            assert_eq!(sites(&page), [0x2000]);
        }
    }

    /// Benchmark v2: functions_referencing a string stopped on match_work with nothing scanned on a 50 MB image,
    /// because preparation charged every block of the program and then decoded every instruction. The string's
    /// occurrences are found first and only blocks holding a data xref to a matching target are decoded, so the
    /// same query on a program with thousands more functions costs the same decoding and nearly the same work.
    #[test]
    fn string_and_address_references_decode_only_referencing_blocks_whatever_the_program_size() {
        let text = "needle in the data";
        let data = rampage_arch::hex::bytes(&text.bytes().chain([0]).chain(*b"other\0").collect::<Vec<_>>());
        let report = |extra_functions: u64, reference: CodeReference| {
            // 0x1000 references the string; 0x2000 references "other"; the extra functions reference nothing.
            let filler = "c3".repeat(extra_functions as usize);
            let mut regions = vec![
                (0x1000, "r-x", "488d05f91f0000488d0df21f0000c3"),
                (0x2000, "r-x", "488d050c100000c3"),
                (0x3000, "r--", data.as_str()),
            ];
            if extra_functions != 0 {
                regions.push((0x10000, "r-x", filler.as_str()));
            }
            let seeds: Vec<u64> =
                [0x1000, 0x2000].into_iter().chain((0..extra_functions).map(|i| 0x10000 + i)).collect();
            let project = Project::new(snapshot("x86_64", &regions, &seeds));
            let blocks: usize =
                project.analysis().unwrap().program.functions.iter().map(|function| function.blocks.len()).sum();
            assert!(blocks as u64 >= 2 + extra_functions);
            let query = CodeSearchQuery::new(CodeSearchKind::FunctionsReferencing(reference)).unwrap();
            project.search_code(&query).unwrap()
        };
        let string = || CodeReference::String(SourceString::new("in the", SourceStringEncoding::Utf8).unwrap());
        let (small, large) = (report(0, string()), report(20_000, string()));
        for report in [&small, &large] {
            assert_eq!(sites(report), [0x1000], "{report:?}");
            assert_eq!(report.hits[0].evidence.kind, "string_xref");
            assert_eq!(report.hits[0].evidence.target, Some(0x3000));
            assert!(report.scan_complete && report.stop_reason == SearchStopReason::Complete);
        }
        // One block decoded (three instructions), not the 20 000 others.
        assert_eq!((small.decoded_instructions, large.decoded_instructions), (3, 3));
        // Old preparation alone charged at least two units per block (40 000 here); now only log-sized lookups grow.
        assert!(large.match_work < small.match_work + 1_000, "{} vs {}", large.match_work, small.match_work);

        let (small, large) =
            (report(0, CodeReference::Address(0x3013)), report(20_000, CodeReference::Address(0x3013)));
        for report in [&small, &large] {
            assert_eq!(sites(report), [0x2000], "{report:?}");
            assert_eq!(report.hits[0].evidence.kind, "address_xref");
        }
        assert_eq!((small.decoded_instructions, large.decoded_instructions), (2, 2));
        assert!(large.match_work < small.match_work + 1_000, "{} vs {}", large.match_work, small.match_work);
    }

    /// Go string data is not NUL-terminated: the text at an earlier referenced literal runs on into the next one.
    /// A string reference matches only the literal holding the text, bounded by the next referenced literal.
    #[test]
    fn go_string_references_stop_at_the_next_referenced_literal() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin/hello-go-x64.elf");
        let project = Project::new(Binary::open(&path).unwrap());
        assert!(project.binary.go_table.is_some());
        let program = &project.analysis().unwrap().program;
        let mut targets: Vec<u64> =
            program.xrefs.iter().filter(|xref| xref.kind == XrefKind::Data).map(|xref| xref.to).collect();
        targets.dedup();
        let headers = project.go_strings(program).unwrap();
        let end = |target| crate::go_strings::literal_end(program, headers, target);
        // Two adjacent referenced literals, the earlier one's bytes running into a distinctive later one, which no
        // static string header splits or bounds.
        let (earlier, later, needle) = targets
            .windows(3)
            .find_map(|window| {
                let (earlier, later, next) = (window[0], window[1], window[2]);
                let run = project.binary.read(earlier, next - earlier)?;
                let text = std::str::from_utf8(run).ok()?;
                let needle = &text[(later - earlier) as usize..];
                (later - earlier < 64
                    && end(earlier) == Some(later)
                    && end(later) == Some(next)
                    && needle.len() >= 8
                    && !text.contains('\0')
                    && needle.bytes().all(|byte| byte.is_ascii_alphanumeric())
                    && !text[..(later - earlier) as usize].contains(needle))
                .then(|| (earlier, later, needle.to_owned()))
            })
            .expect("fixture has adjacent referenced Go literals");
        let query = CodeSearchQuery::new(CodeSearchKind::FunctionsReferencing(CodeReference::String(
            SourceString::new(&needle, SourceStringEncoding::Utf8).unwrap(),
        )))
        .unwrap()
        .with_page(0, 1000)
        .unwrap();
        let report = project.search_code(&query).unwrap();
        let matched: BTreeSet<u64> = report.hits.iter().filter_map(|hit| hit.evidence.target).collect();
        assert!(matched.contains(&later), "{needle:?} at {later:#x}: {report:?}");
        assert!(!matched.contains(&earlier), "{needle:?}: {earlier:#x} is another literal");
    }

    /// The headers of a position-independent image that another linker linked: the words are 0 in the file, and the
    /// loader writes the addresses.
    #[test]
    fn go_headers_that_the_loader_fills_bound_literals() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/bin/go-headers-x64-pie.elf");
        let project = Project::new(Binary::open(path).unwrap());
        let headers = project.go_strings(&project.analysis().unwrap().program).expect("Go image");
        let texts: BTreeSet<_> = headers
            .in_range(0, u64::MAX)
            .iter()
            .filter_map(|header| std::str::from_utf8(project.binary.read(header.start, header.length?)?).ok())
            .collect();
        for text in ["brisk and early", "rather overcast", "quite undecided"] {
            assert!(texts.contains(text), "{text:?} not among {} literals", texts.len());
        }
    }

    /// A literal referenced only from a static `{ptr, len}` header in data gets a start and its exact length: the
    /// code-referenced literal before it ends at its start, and its own text ends at the header length.
    #[test]
    fn go_header_literals_bound_string_references() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin/hello-go-x64.elf");
        let project = Project::new(Binary::open(&path).unwrap());
        let program = &project.analysis().unwrap().program;
        let headers = project.go_strings(program).expect("Go image");
        let code: BTreeSet<u64> =
            program.xrefs.iter().filter(|xref| xref.kind == XrefKind::Data).map(|xref| xref.to).collect();
        // A header-only literal right after a code-referenced one, its text distinctive and absent before it.
        let (earlier, start, length) = headers
            .in_range(0, u64::MAX)
            .iter()
            .filter(|header| !code.contains(&header.start))
            .filter_map(|header| Some((header.start, header.length?)))
            .find_map(|(start, length)| {
                let earlier = *code.range(..start).next_back()?;
                let text = std::str::from_utf8(project.binary.read(start, length)?).ok()?;
                let before = std::str::from_utf8(project.binary.read(earlier, start - earlier)?).ok()?;
                (start - earlier < 256
                    && text.len() >= 6
                    && text.bytes().all(|byte| byte.is_ascii_alphanumeric())
                    && !before.contains(text)
                    && !before.contains('\0'))
                .then_some((earlier, start, length))
            })
            .expect("fixture has a header-only Go literal after a code-referenced one");
        assert_eq!(crate::go_strings::literal_end(program, headers, earlier), Some(start));
        assert_eq!(crate::go_strings::literal_end(program, headers, start), Some(start + length));
        let needle = std::str::from_utf8(project.binary.read(start, length).unwrap()).unwrap();
        let query = CodeSearchQuery::new(CodeSearchKind::FunctionsReferencing(CodeReference::String(
            SourceString::new(needle, SourceStringEncoding::Utf8).unwrap(),
        )))
        .unwrap()
        .with_page(0, 1000)
        .unwrap();
        let report = project.search_code(&query).unwrap();
        let matched: BTreeSet<u64> = report.hits.iter().filter_map(|hit| hit.evidence.target).collect();
        assert!(!matched.contains(&earlier), "{needle:?}: {earlier:#x} ends at {start:#x}");
    }

    fn import_users(project: &Project, name: &str, library: Option<&str>) -> CodeSearchReport {
        let kind = CodeReference::Import { name: name.into(), library: library.map(str::to_owned) };
        let query = CodeSearchQuery::new(CodeSearchKind::FunctionsReferencing(kind)).unwrap();
        project.search_code(&query).unwrap()
    }

    /// Fifteenth field run: a name the image does not import was "incomplete evidence" and "a lower bound" though
    /// the import table is complete.
    #[test]
    fn a_name_that_is_not_imported_is_a_settled_answer() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");
        for (name, defined) in [
            ("bin/hello-x64-dyn.elf", "main"),
            ("mips/router-gnu-mips-sym.elf", "crc32_update"),
            ("bin/hello-x64.exe", "main"),
            ("bin/hello-arm64.macho", "_main"),
        ] {
            let project = Project::new(rampage_loaders::Binary::open(root.join(name)).unwrap());
            let report = import_users(&project, "no_such_import", None);
            let note = report.import_note.as_deref().unwrap_or_else(|| panic!("{name}: {report:?}"));
            assert!(note.starts_with("Not imported: ") && !note.contains("is defined"), "{name}: {note}");
            assert!(!report.total_is_lower_bound && report.total == 0, "{name}: {report:?}");
            assert_eq!(report.stop_reason, SearchStopReason::Complete, "{name}");
            if let Some(address) = project.symbol_address(defined) {
                let note = import_users(&project, defined, None).import_note.unwrap();
                assert!(note.contains(&format!("{defined} is defined in the image at {address:#x}")), "{name}: {note}");
            } else {
                assert!(name.ends_with(".exe"), "{name}: {defined}");
            }
        }
        // A name spelled another way is pointed out; a name the image imports has users or a slot to look at.
        let project = Project::new(rampage_loaders::Binary::open(root.join("bin/hello-arm64.macho")).unwrap());
        let import = project.binary.imports.iter().find(|import| import.name.starts_with('_')).unwrap().name.clone();
        let note = import_users(&project, import.trim_start_matches('_'), None).import_note.unwrap();
        assert!(note.contains(&format!("The image imports {import}")), "{note}");
        assert!(import_users(&project, &import, None).import_note.is_none());
    }

    /// Where the import table cannot be complete the total stays a lower bound, and the note says why.
    #[test]
    fn an_incomplete_import_table_keeps_the_uncertain_answer() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");
        let statically = Project::new(rampage_loaders::Binary::open(root.join("bin/musl-static-x86_64.elf")).unwrap());
        let mut packed = rampage_loaders::Binary::open(root.join("bin/hello-x64.exe")).unwrap();
        packed.sections[0].name = "UPX0".into();
        for (project, why) in [(statically, "statically linked"), (Project::new(packed), "UPX0 marks a packed image")] {
            let report = import_users(&project, "no_such_import", None);
            let note = report.import_note.as_deref().unwrap();
            assert!(note.contains(why) && note.contains("lower bound"), "{note}");
            assert!(report.total_is_lower_bound, "{report:?}");
            assert_eq!(report.stop_reason, SearchStopReason::IncompleteEvidence);
        }
        // An import by ordinal may be the name asked for.
        let mut binary = rampage_loaders::Binary::open(root.join("bin/hello-x64.exe")).unwrap();
        binary.imports.push(Import { library: Some("WS2_32.dll".into()), name: "#23".into() });
        let report = import_users(&Project::new(binary), "socket", None);
        assert!(report.total_is_lower_bound, "{report:?}");
        let note = report.import_note.unwrap();
        assert!(note.contains("1 of the imports are by ordinal") && !note.starts_with("Not imported"), "{note}");
        // A run-time lookup is worth a word where the image can do one.
        let mut binary = rampage_loaders::Binary::open(root.join("bin/hello-x64.exe")).unwrap();
        binary.imports.push(Import { library: Some("KERNEL32.dll".into()), name: "GetProcAddress".into() });
        let note = import_users(&Project::new(binary), "no_such_import", None).import_note.unwrap();
        assert!(note.starts_with("Not imported") && note.contains("It imports GetProcAddress"), "{note}");
    }

    #[test]
    fn import_references_follow_slot_linked_stubs_and_keep_library_identity() {
        let mut binary = snapshot(
            "x86_64",
            &[
                (0x1000, "r-x", "e8fb0f0000c3"),
                (0x2000, "r-x", "ff25fa0f0000"),
                (0x3000, "rw-", "00000000000000000000000000000000"),
                (0x4000, "r-x", "ff1502f0ffffc3"),
            ],
            &[0x1000, 0x4000],
        );
        for (address, library) in [(0x3000, "libA"), (0x3008, "libB")] {
            binary.imports.push(Import { library: Some(library.into()), name: "puts".into() });
            binary.import_slots.push(ImportSlot { address, name: "puts".into(), library: Some(library.into()) });
        }
        binary.symbols.push(Symbol { name: "puts".into(), address: 0x2000, size: 6, kind: SymbolKind::Function });
        let project = Project::new(binary);
        let query = CodeSearchQuery::new(CodeSearchKind::FunctionsReferencing(CodeReference::Import {
            name: "puts".into(),
            library: Some("libA".into()),
        }))
        .unwrap();
        let report = project.search_code(&query).unwrap();
        assert_eq!(sites(&report), [0x1000], "{report:?}");
        assert_eq!(report.hits[0].evidence.target, Some(0x2000));
        let query = CodeSearchQuery::new(CodeSearchKind::FunctionsReferencing(CodeReference::Import {
            name: "puts".into(),
            library: Some("libB".into()),
        }))
        .unwrap();
        assert_eq!(sites(&project.search_code(&query).unwrap()), [0x4000]);
    }

    /// Fourteenth field run: an import's users were looked for by decoding the whole program, so on a large image the
    /// instruction budget ended the scan before the first of them. Only the blocks holding a retained reference to
    /// the slot or its stub are decoded, whatever lies before them.
    #[test]
    fn import_references_decode_only_referencing_blocks_whatever_the_program_size() {
        let report = |extra_functions: u64| {
            let filler = "c3".repeat(extra_functions as usize);
            let mut regions = vec![
                (0x10_0000, "r-x", "e8fb0f0000e8f60f0000c3"),
                (0x10_1000, "r-x", "ff25fa0f0000"),
                (0x10_2000, "rw-", "0000000000000000"),
                (0x10_4000, "r-x", "ff15fadfffffc3"),
            ];
            if extra_functions != 0 {
                regions.insert(0, (0x1000, "r-x", filler.as_str()));
            }
            let seeds: Vec<u64> =
                (0..extra_functions).map(|index| 0x1000 + index).chain([0x10_0000, 0x10_4000]).collect();
            let mut binary = snapshot("x86_64", &regions, &seeds);
            binary.imports.push(Import { library: None, name: "puts".into() });
            binary.import_slots.push(ImportSlot { address: 0x10_2000, name: "puts".into(), library: None });
            binary.symbols.push(Symbol {
                name: "puts@plt".into(),
                address: 0x10_1000,
                size: 6,
                kind: SymbolKind::Function,
            });
            let query = CodeSearchQuery::new(CodeSearchKind::FunctionsReferencing(CodeReference::Import {
                name: "puts".into(),
                library: None,
            }))
            .unwrap()
            .with_bounds(100, 100)
            .unwrap();
            Project::new(binary).search_code(&query).unwrap()
        };
        for report in [report(0), report(20_000)] {
            // The caller of the stub (at two sites) and the caller through the slot; not the stub itself.
            assert_eq!(sites(&report), [0x10_0000, 0x10_4000], "{report:?}");
            assert_eq!(report.stop_reason, SearchStopReason::Complete);
            assert!(!report.total_is_lower_bound);
            let sites = ReferenceSites { total: 2, first: vec![0x10_0000, 0x10_0005] };
            assert_eq!((report.hits[0].sites.as_ref(), report.hits[1].sites.as_ref()), (Some(&sites), None));
        }
    }

    fn retained_search(project: &Project, analysis: &Analysis, query: &CodeSearchQuery) -> CodeSearchReport {
        search_program(project, analysis, query, &SearchControl::default()).unwrap()
    }

    fn function(address: u64, end: u64) -> DiscoveredFunction {
        DiscoveredFunction {
            address,
            blocks: vec![Block { start: address, end }],
            instruction_count: 2,
            switches: vec![],
            resumes: vec![],
        }
    }

    #[test]
    fn retained_learned_thumb_mode_controls_instruction_boundaries() {
        let project = Project::new(snapshot("arm", &[(0x1000, "r-x", "2a207047")], &[0x1000]));
        assert!(project.binary.thumb.is_empty());
        let program = Analysis::new(Program {
            functions: vec![function(0x1000, 0x1004)],
            code_modes: vec![(0x1000, true)],
            ..Default::default()
        });
        let query = CodeSearchQuery::new(CodeSearchKind::Instruction {
            mnemonic: CodePattern::new("mov*").unwrap(),
            operands: Some(CodePattern::new("r0,*").unwrap()),
        })
        .unwrap();
        let report = retained_search(&project, &program, &query);
        assert_eq!(sites(&report), [0x1000]);
        assert_eq!(report.hits[0].bytes, "2a20");
        assert_eq!(report.decoded_instructions, 2);
        let unsupported = retained_search(&project, &program, &immediate(constant(CodeValue::Unsigned(42))));
        assert!(unsupported.hits.is_empty());
        assert!(unsupported.total_is_lower_bound);
        assert!(unsupported.limitations.iter().any(|text| text.contains("native operand evidence")));
    }

    #[test]
    fn retained_a64_indirect_call_flow_is_applied_without_fabricating_operand_evidence() {
        let project = Project::new(snapshot("aarch64", &[(0x1000, "r-x", "00003fd6c0035fd6")], &[0x1000]));
        let program = Analysis::new(Program {
            functions: vec![function(0x1000, 0x1008)],
            resolved_flows: vec![ResolvedFlow { function: 0x1000, address: 0x1000, flow: Flow::Call(0x2000) }],
            ..Default::default()
        });
        let mut value = constant(CodeValue::Unsigned(0x2000));
        value.include_addresses = true;
        let report = retained_search(&project, &program, &immediate(value));
        assert_eq!(sites(&report), [0x1000]);
        assert_eq!(report.hits[0].flow, Flow::Call(0x2000));
        assert!(report.hits[0].text.to_ascii_lowercase().starts_with("blr"));
        assert!(report.hits[0].evidence.operand.is_none());
    }

    #[test]
    fn a64_native_memory_and_address_forming_evidence_are_opt_in() {
        let project =
            Project::new(snapshot("aarch64", &[(0x1000, "r-x", "20a840b920a0029102158052c0035fd6")], &[0x1000]));
        let mut value = constant(CodeValue::Unsigned(168));
        assert_eq!(sites(&project.search_code(&immediate(value.clone())).unwrap()), [0x1008]);
        value.include_displacements = true;
        assert_eq!(sites(&project.search_code(&immediate(value.clone())).unwrap()), [0x1000, 0x1008]);
        value.include_addresses = true;
        assert_eq!(sites(&project.search_code(&immediate(value)).unwrap()), [0x1000, 0x1004, 0x1008]);
    }

    fn first_instruction_query() -> CodeSearchQuery {
        CodeSearchQuery::new(CodeSearchKind::Instruction { mnemonic: CodePattern::new("*").unwrap(), operands: None })
            .unwrap()
            .with_bounds(1, 100)
            .unwrap()
    }

    #[test]
    fn a64_get_pc_uses_precharged_production_context_without_a_false_address_hit() {
        let project = Project::new(snapshot("aarch64", &[(0x1000, "r-x", "01000094e0031eaac0035fd6")], &[0x1000]));
        assert_eq!(project.function_listing(0x1000).unwrap().blocks[0][0].flow, Flow::Next);
        let report = project.search_code(&first_instruction_query()).unwrap();
        assert_eq!(sites(&report), [0x1000]);
        assert_eq!(report.hits[0].flow, Flow::Next);
        assert_eq!((report.decoded_bytes, report.inspected_code_bytes, report.source_bytes), (4, 12, 8));
        let mut value = constant(CodeValue::Unsigned(0x1004));
        value.include_addresses = true;
        assert!(project.search_code(&immediate(value)).unwrap().hits.is_empty());
        for bytes in [4, 11] {
            let query =
                first_instruction_query().with_scan_bounds(bytes, crate::search::MAX_SEARCH_MATCH_WORK).unwrap();
            let report = project.search_code(&query).unwrap();
            assert_eq!(report.stop_reason, SearchStopReason::ScanByteBudget);
            assert!(report.hits.is_empty() && report.total_is_lower_bound && !report.scan_complete);
            assert_eq!((report.decoded_instructions, report.decoded_bytes), (0, 0));
            assert_eq!((report.inspected_code_bytes, report.source_bytes), (4, 4));
        }
    }

    #[test]
    fn a64_get_pc_can_read_the_fourth_following_word_but_never_crosses_an_unbacked_gap() {
        let project = Project::new(snapshot(
            "aarch64",
            &[(0x1000, "r-x", "010000941f2003d51f2003d51f2003d5e0031eaac0035fd6")],
            &[0x1000],
        ));
        let query = first_instruction_query().with_scan_bounds(20, crate::search::MAX_SEARCH_MATCH_WORK).unwrap();
        let report = project.search_code(&query).unwrap();
        assert_eq!(report.hits[0].flow, Flow::Next);
        assert_eq!((report.decoded_bytes, report.inspected_code_bytes, report.source_bytes), (4, 20, 16));
        let project = Project::new(snapshot(
            "aarch64",
            &[(0x1000, "r-x", "01000094"), (0x1008, "r-x", "e0031eaac0035fd6")],
            &[0x1000],
        ));
        let report = project.search_code(&first_instruction_query()).unwrap();
        assert_eq!(report.hits[0].flow, Flow::Call(0x1004));
        assert_eq!((report.inspected_code_bytes, report.source_bytes), (4, 0));
    }

    #[test]
    fn x86_get_pc_preserves_a_long_following_instruction_without_mutating_the_live_run_twice() {
        let project =
            Project::new(snapshot("x86_64", &[(0x1000, "r-x", "e80000000066666666666666488b0424c3")], &[0x1000]));
        assert_eq!(project.function_listing(0x1000).unwrap().blocks[0][0].flow, Flow::Next);
        let report = project.search_code(&first_instruction_query()).unwrap();
        assert_eq!(report.hits[0].flow, Flow::Next);
        assert_eq!((report.decoded_bytes, report.inspected_code_bytes, report.source_bytes), (5, 17, 12));
        let mut value = constant(CodeValue::Unsigned(0x1005));
        value.include_addresses = true;
        assert!(project.search_code(&immediate(value)).unwrap().hits.is_empty());
        let query = first_instruction_query().with_scan_bounds(15, crate::search::MAX_SEARCH_MATCH_WORK).unwrap();
        let report = project.search_code(&query).unwrap();
        assert!(report.hits.is_empty() && report.total_is_lower_bound);
        assert_eq!(report.stop_reason, SearchStopReason::ScanByteBudget);
        assert_eq!((report.decoded_bytes, report.inspected_code_bytes, report.source_bytes), (0, 15, 15));
    }

    #[test]
    fn arm_thumb_and_capstone_link_idioms_keep_bounded_context_across_block_ends() {
        for (arch, hex, big_endian, thumb) in [
            ("arm", "ffffffeb0e00a0e1", false, false),
            ("arm", "00f000f800bf7046", false, true),
            ("powerpc", "480000057fc802a6", true, false),
            ("mips", "04110001000000003c1c0002279c80b4039fe021", true, false),
            ("sparc", "4000000201000000ae03c017", true, false),
        ] {
            let mut binary = snapshot_endian(arch, &[(0x1000, "r-x", hex)], &[0x1000], big_endian);
            if thumb {
                binary.thumb.push(0x1000..0x1000 + (hex.len() / 2) as u64);
            }
            let project = Project::new(binary);
            let report = project.search_code(&first_instruction_query()).unwrap();
            assert_eq!(report.hits[0].flow, Flow::Next, "{arch}: {report:?}");
            let end = 0x1000 + 4 * (1 + u64::from(project.binary.arch.delay_slots()));
            let program = Analysis::new(Program { functions: vec![function(0x1000, end)], ..Default::default() });
            let report = retained_search(&project, &program, &first_instruction_query());
            assert_eq!(report.hits[0].flow, Flow::Next, "{arch}: {report:?}");
            assert!(report.inspected_code_bytes <= 20);
            let query = first_instruction_query().with_scan_bounds(4, crate::search::MAX_SEARCH_MATCH_WORK).unwrap();
            let report = retained_search(&project, &program, &query);
            assert!(report.hits.is_empty() && report.total_is_lower_bound, "{arch}: {report:?}");
            assert_eq!(report.stop_reason, SearchStopReason::ScanByteBudget);
        }
    }

    fn literal_load() -> Project {
        Project::new(snapshot(
            "aarch64",
            &[(0x1000, "r-x", "40000058c0035fd6"), (0x1008, "r--", "0020000000000000")],
            &[0x1000],
        ))
    }

    fn ldr_query(bytes: u64) -> CodeSearchQuery {
        CodeSearchQuery::new(CodeSearchKind::Instruction {
            mnemonic: CodePattern::new("ldr").unwrap(),
            operands: Some(CodePattern::new("x0,*").unwrap()),
        })
        .unwrap()
        .with_bounds(1, 100)
        .unwrap()
        .with_scan_bounds(bytes, crate::search::MAX_SEARCH_MATCH_WORK)
        .unwrap()
    }

    #[test]
    fn a64_literal_callbacks_charge_unique_pointer_bytes_even_when_decoder_probes_twice() {
        let project = literal_load();
        let report = project.search_code(&ldr_query(12)).unwrap();
        assert_eq!(sites(&report), [0x1000], "{report:?}");
        assert_eq!(report.decoded_bytes, 4);
        assert_eq!(report.inspected_code_bytes, 4);
        assert_eq!(report.source_bytes, 8);
        assert_eq!(report.decoded_bytes + report.source_bytes, 12);
        assert_eq!(report.stop_reason, SearchStopReason::InstructionBudget);

        let query = ldr_query(32);
        let mut probes = PointerInspection { source_bytes: 0, work: 0, stop: None, cache: BTreeMap::new() };
        let control = SearchControl::default();
        assert_eq!(probes.read(&project, &query, &control, 0, 0x1008, 8), Some(0x2000));
        let first_work = probes.work;
        assert_eq!(probes.read(&project, &query, &control, 0, 0x1008, 8), Some(0x2000));
        assert_eq!(probes.source_bytes, 8);
        assert_eq!(probes.work, first_work + 1);
    }

    #[test]
    fn refused_literal_read_preserves_inspection_counts_but_never_admits_a_fallback_match() {
        let project = literal_load();
        let report = project.search_code(&ldr_query(4)).unwrap();
        assert!(report.hits.is_empty());
        assert_eq!(report.stop_reason, SearchStopReason::ScanByteBudget);
        assert_eq!((report.decoded_instructions, report.decoded_bytes), (1, 0));
        assert_eq!((report.inspected_code_bytes, report.source_bytes), (4, 4));
        assert!(report.total_is_lower_bound && !report.scan_complete);

        let report = project.search_code(&ldr_query(3)).unwrap();
        assert_eq!(report.stop_reason, SearchStopReason::ScanByteBudget);
        assert_eq!((report.decoded_instructions, report.inspected_code_bytes, report.source_bytes), (0, 0, 0));
        assert!(report.hits.is_empty());

        let query = ldr_query(32).with_scan_bounds(32, 1).unwrap();
        let mut probes = PointerInspection { source_bytes: 0, work: 0, stop: None, cache: BTreeMap::new() };
        assert_eq!(probes.read(&project, &query, &SearchControl::default(), 0, 0x1008, 8), None);
        assert_eq!(probes.source_bytes, 0);
        assert_eq!(probes.stop, Some(SearchStopReason::MatchWorkBudget));
    }

    #[test]
    fn mutable_or_unbacked_pointer_probes_are_not_source_inspection() {
        let project = Project::new(snapshot(
            "aarch64",
            &[(0x1000, "r-x", "40000058c0035fd6"), (0x1008, "rw-", "0020000000000000")],
            &[0x1000],
        ));
        let report = project.search_code(&ldr_query(12)).unwrap();
        assert_eq!(sites(&report), [0x1000]);
        assert_eq!(report.source_bytes, 0);
        let query = ldr_query(32);
        let mut probes = PointerInspection { source_bytes: 0, work: 0, stop: None, cache: BTreeMap::new() };
        assert_eq!(probes.read(&project, &query, &SearchControl::default(), 0, 0xffff, 8), None);
        assert_eq!(probes.source_bytes, 0);
        assert_eq!(probes.stop, None);
    }

    fn metadata_project() -> Project {
        let mut binary = snapshot("x86_64", &[(0x1000, "r-x", "90c3")], &[0x1000]);
        for index in 0..4096 {
            binary.symbols.push(Symbol {
                name: format!("retained_data_{index}"),
                address: 0x10000 + index,
                size: 1,
                kind: SymbolKind::Data,
            });
            binary.import_slots.push(ImportSlot {
                address: 0x20000 + index * 8,
                name: format!("unused_import_{index}"),
                library: Some("retained_library".into()),
            });
        }
        let project = Project::new(binary);
        project.analysis().unwrap();
        project
    }

    #[test]
    fn cancellation_after_analysis_precedes_all_metadata_preparation() {
        use std::sync::atomic::AtomicBool;

        let project = metadata_project();
        let analysis = project.analysis().unwrap();
        let cancel = AtomicBool::new(true);
        let control = SearchControl { cancel: Some(&cancel), ..Default::default() };
        let query = CodeSearchQuery::new(CodeSearchKind::FunctionsReferencing(CodeReference::Import {
            name: "unused_import_4095".into(),
            library: None,
        }))
        .unwrap();
        // Model cancellation arriving as analysis returns, before calling any preparation helper.
        let report = search_program(&project, analysis, &query, &control).unwrap();
        assert!(report.cancelled);
        assert_eq!(report.stop_reason, SearchStopReason::Cancelled);
        assert_eq!((report.match_work, report.examined_references, report.decoded_instructions), (0, 0, 0));
        assert!(report.hits.is_empty());
        let report = project.search_code_controlled(&query, &control).unwrap();
        assert_eq!(report.match_work, 0);
    }

    #[test]
    fn tiny_work_stops_cached_import_and_name_inventory_without_decoding() {
        let project = metadata_project();
        let query = CodeSearchQuery::new(CodeSearchKind::FunctionsReferencing(CodeReference::Import {
            name: "unused_import_4095".into(),
            library: None,
        }))
        .unwrap()
        .with_scan_bounds(1024, 1)
        .unwrap();
        let report = project.search_code(&query).unwrap();
        assert_eq!(report.stop_reason, SearchStopReason::MatchWorkBudget);
        assert!(report.match_work <= 1);
        assert_eq!((report.decoded_instructions, report.examined_references), (0, 0));
        assert!(report.total_is_lower_bound && !report.scan_complete);
    }

    /// A budget too small for one instruction stops before decoding; with nothing searched there is no resume point,
    /// and the report says what was used and how to get further.
    #[test]
    fn a_budget_below_one_instruction_stops_with_no_resume_and_says_why() {
        let hex = "7500".repeat(2048) + "c3";
        let project = Project::new(snapshot("x86_64", &[(0x1000, "r-x", &hex)], &[0x1000]));
        let analysis = project.analysis().unwrap();
        assert!(analysis.program.functions.iter().map(|function| function.blocks.len()).sum::<usize>() > 1000);
        let query = CodeSearchQuery::new(CodeSearchKind::Instruction {
            mnemonic: CodePattern::new("j*").unwrap(),
            operands: None,
        })
        .unwrap()
        .with_scan_bounds(1024, 1)
        .unwrap();
        let report = project.search_code(&query).unwrap();
        assert_eq!(report.match_work, 0);
        assert_eq!(report.stop_reason, SearchStopReason::MatchWorkBudget);
        assert_eq!((report.decoded_instructions, report.resume_at), (0, None));
        assert!(
            report.limitations.iter().any(|text| text.contains("(0 of 1 match work, 0 of 1024 scanned bytes used)")),
            "{:?}",
            report.limitations
        );
        assert!(report.hits.is_empty() && report.total_is_lower_bound);
    }

    #[test]
    fn import_stub_preparation_charges_retained_xrefs_before_each_visit() {
        let mut code = Vec::new();
        for index in 0..256i32 {
            code.extend([0x48, 0x8d, 0x05]);
            code.extend((0x3000i32 - (0x1000 + index * 7 + 7)).to_le_bytes());
        }
        code.push(0xc3);
        let hex = rampage_arch::hex::bytes(&code);
        let mut binary = snapshot("x86_64", &[(0x1000, "r-x", &hex), (0x3000, "r--", "0000000000000000")], &[0x1000]);
        binary.symbols.push(Symbol {
            name: "foo".into(),
            address: 0x1000,
            size: code.len() as u64,
            kind: SymbolKind::Function,
        });
        binary.import_slots.push(ImportSlot { address: 0x4000, name: "foo".into(), library: None });
        let project = Project::new(binary);
        assert_eq!(project.analysis().unwrap().program.xrefs.len(), 256);
        let query = CodeSearchQuery::new(CodeSearchKind::FunctionsReferencing(CodeReference::Import {
            name: "foo".into(),
            library: None,
        }))
        .unwrap()
        .with_scan_bounds(4096, 250)
        .unwrap();
        let report = project.search_code(&query).unwrap();
        assert_eq!(report.stop_reason, SearchStopReason::MatchWorkBudget);
        assert!(report.examined_references > 0 && report.examined_references < 256, "{report:?}");
        assert!(report.match_work <= 250);
        assert_eq!(report.decoded_instructions, 0);
        assert!(report.hits.is_empty() && report.total_is_lower_bound);
    }

    #[test]
    fn cross_function_block_order_and_paging_stay_sorted_when_instruction_budget_caps_scan() {
        let project = Project::new(snapshot(
            "aarch64",
            &[(0x1000, "r-x", "1f2003d5"), (0x1800, "r-x", "1f2003d5"), (0x2000, "r-x", "1f2003d5")],
            &[0x1000],
        ));
        let mut first = function(0x1000, 0x1004);
        first.blocks.push(Block { start: 0x2000, end: 0x2004 });
        let program = Analysis::new(Program { functions: vec![first, function(0x1800, 0x1804)], ..Default::default() });
        let query = CodeSearchQuery::new(CodeSearchKind::Instruction {
            mnemonic: CodePattern::new("nop").unwrap(),
            operands: None,
        })
        .unwrap()
        .with_bounds(2, 100)
        .unwrap()
        .with_page(1, 1)
        .unwrap();
        let report = retained_search(&project, &program, &query);
        assert_eq!(sites(&report), [0x1800]);
        assert_eq!(report.total, 2);
        assert_eq!(report.stop_reason, SearchStopReason::InstructionBudget);
        assert!(report.total_is_lower_bound);
        // Ninth field run: a stopped instruction scan names where to continue, and continuing there finishes it.
        assert_eq!(report.resume_at, Some(0x2000));
        let resumed = query.clone().with_range(Some(0x2000..0x3000)).unwrap().with_page(0, 10).unwrap();
        let resumed = retained_search(&project, &program, &resumed);
        assert_eq!(
            (sites(&resumed), resumed.stop_reason, resumed.resume_at),
            (vec![0x2000], SearchStopReason::Complete, None)
        );
        let report = retained_search(&project, &program, &query.with_scan_bounds(1024, 1).unwrap());
        assert!(report.hits.is_empty());
        assert_eq!(report.stop_reason, SearchStopReason::MatchWorkBudget);
        assert!(report.total_is_lower_bound);
    }

    /// Review of the ninth-run fix: a block overlapping the range start was decoded from its own start and charged
    /// for it, so a resume could stop where the call before it did; and a resume at the stop site dropped a later
    /// block starting between the stopped block's start and that site.
    #[test]
    fn repeated_resumes_always_progress_terminate_and_keep_overlapping_blocks() {
        let nops = "1f2003d5".repeat(64);
        let project = Project::new(snapshot("aarch64", &[(0x1000, "r-x", &nops), (0x2000, "r-x", "1f2003d5")], &[]));
        // A 64-instruction block, a second function's block inside it, and a third function after it.
        let functions = vec![function(0x1000, 0x1100), function(0x1010, 0x1020), function(0x2000, 0x2004)];
        let program = Analysis::new(Program { functions, ..Default::default() });
        let kind = || CodeSearchKind::Instruction { mnemonic: CodePattern::new("nop").unwrap(), operands: None };
        let mut start = None;
        let mut seen = BTreeSet::new();
        let mut calls = 0;
        loop {
            calls += 1;
            assert!(calls <= 64, "resumes never end");
            let query = CodeSearchQuery::new(kind())
                .unwrap()
                .with_range(start.map(|start| start..0x3000))
                .unwrap()
                .with_page(0, 1000)
                .unwrap()
                .with_bounds(10, 1000)
                .unwrap();
            let report = retained_search(&project, &program, &query);
            seen.extend(sites(&report));
            let Some(resume) = report.resume_at else {
                assert_eq!(report.stop_reason, SearchStopReason::Complete, "{report:?}");
                break;
            };
            assert!(start.is_none_or(|start| resume > start), "{resume:#x} does not pass {start:?}");
            // The block inside the first one starts below the first stop: the resume keeps it.
            if start.is_none() {
                assert_eq!(resume, 0x1010);
            }
            start = Some(resume);
        }
        assert_eq!(seen.len(), 65, "every instruction is searched");
        // The block at the range start is charged only from the range on: a range inside the 64-instruction block
        // gets ten instructions past its start.
        let query = CodeSearchQuery::new(kind())
            .unwrap()
            .with_range(Some(0x10c0..0x3000))
            .unwrap()
            .with_bounds(10, 1000)
            .unwrap();
        assert_eq!(retained_search(&project, &program, &query).resume_at, Some(0x10e8));
        // Resuming from inside the long block, past the nested block that ends before the range start, reaches every
        // instruction from the range start on.
        let (mut start, mut seen, mut calls) = (0x10c0, BTreeSet::new(), 0);
        loop {
            calls += 1;
            assert!(calls <= 16, "resumes never end");
            let query = CodeSearchQuery::new(kind())
                .unwrap()
                .with_range(Some(start..0x3000))
                .unwrap()
                .with_bounds(10, 1000)
                .unwrap();
            let report = retained_search(&project, &program, &query);
            seen.extend(sites(&report));
            let Some(resume) = report.resume_at else { break };
            assert!(resume > start);
            start = resume;
        }
        assert_eq!(seen.len(), 17, "{seen:x?}");
        assert!(seen.iter().all(|&site| site >= 0x10c0));
        // A stop at the range start with nothing later gives no resume: the next call would stop there again.
        assert_eq!(resume_point(None, 0x1000, Some(0x1000)), None);
    }

    /// Tenth field run: an instruction or immediate scan of a large image charged every block's retention (and the
    /// mode map) before decoding, and stopped at the match-work budget with nothing scanned and no resume point.
    /// The scan now walks the analysis' block index: a budget far below that old preparation cost still decodes,
    /// stops with a resume point, and resuming covers every instruction.
    #[test]
    fn a_whole_image_scan_starts_at_once_and_resumes_to_the_end() {
        let hex = "7500".repeat(2048) + "c3";
        let project = Project::new(snapshot("x86_64", &[(0x1000, "r-x", &hex)], &[0x1000]));
        let blocks: usize =
            project.analysis().unwrap().program.functions.iter().map(|function| function.blocks.len()).sum();
        assert!(blocks > 1000);
        let mut start = None;
        let mut seen = BTreeSet::new();
        let mut calls = 0;
        loop {
            calls += 1;
            assert!(calls <= 64, "resumes never end");
            let query = CodeSearchQuery::new(CodeSearchKind::Instruction {
                mnemonic: CodePattern::new("*").unwrap(),
                operands: None,
            })
            .unwrap()
            .with_range(start.map(|start| start..0x3000))
            .unwrap()
            .with_page(0, 1000)
            .unwrap()
            .with_bounds(MAX_INSTRUCTIONS, MAX_HITS)
            .unwrap()
            .with_scan_bounds(1 << 20, 5_000)
            .unwrap();
            let report = project.search_code(&query).unwrap();
            assert!(report.decoded_instructions > 0, "call {calls} made no progress: {report:?}");
            assert!(report.total < 1000, "one page holds every hit of a call");
            seen.extend(report.hits.iter().map(|hit| hit.site));
            let Some(resume) = report.resume_at else {
                assert_eq!(report.stop_reason, SearchStopReason::Complete, "{report:?}");
                break;
            };
            assert_eq!(report.stop_reason, SearchStopReason::MatchWorkBudget);
            assert!(start.is_none_or(|start| resume > start));
            start = Some(resume);
        }
        assert!(calls > 1);
        assert_eq!(seen.len(), 2049, "every instruction is searched once resumed");
    }

    fn field(offset: i64, access: SearchFieldAccess) -> CodeSearchQuery {
        CodeSearchQuery::new(CodeSearchKind::Field { offset, access, value: None }).unwrap()
    }

    fn field_summary(report: &CodeSearchReport) -> (usize, usize, usize) {
        let field = report.hits[0].field.as_ref().unwrap();
        (field.reads, field.writes, field.addresses)
    }

    #[test]
    fn x86_field_search_groups_reads_writes_and_address_formation_by_function() {
        // mov [rdi+0x30], eax; mov eax, [rdi+0x30]; add dword [rdi+0x30], 1; lea rsi, [rdi+0x30];
        // mov [rsp+0x30], eax (a stack slot); cmp dword [rdi+0x30], 0; mov [rdi+0x34], eax; ret
        let code = "894730".to_owned()
            + "8b4730"
            + "83473001"
            + "488d7730"
            + "89442430"
            + "837f3000"
            + "894734"
            + "0f1f4030"
            + "c3";
        let project = Project::new(snapshot("x86_64", &[(0x1000, "r-x", &code)], &[0x1000]));
        let report = project.search_code(&field(0x30, SearchFieldAccess::Any)).unwrap();
        assert_eq!(report.hits.len(), 1, "one row per function");
        assert_eq!((report.hits[0].address, report.hits[0].site), (0x1000, 0x1000));
        assert_eq!(field_summary(&report), (3, 2, 1));
        let sites: Vec<(u64, FieldAccess)> =
            report.hits[0].field.as_ref().unwrap().sites.iter().map(|site| (site.site, site.access)).collect();
        assert_eq!(
            sites,
            [
                (0x1000, FieldAccess::Write),
                (0x1003, FieldAccess::Read),
                (0x1006, FieldAccess::ReadWrite),
                (0x100a, FieldAccess::Address)
            ]
        );
        let writes = project.search_code(&field(0x30, SearchFieldAccess::Write)).unwrap();
        assert_eq!(field_summary(&writes), (1, 2, 0));
        let addresses = project.search_code(&field(0x30, SearchFieldAccess::Address)).unwrap();
        assert_eq!(field_summary(&addresses), (0, 0, 1));
        assert!(project.search_code(&field(0x38, SearchFieldAccess::Any)).unwrap().hits.is_empty());
        // The renderer's own text of a displacement matches an operand glob in either radix.
        let text = &report.hits[0].text;
        assert!(CodePattern::new("*0x30]*").unwrap().matches(text), "{text}");
        assert!(CodePattern::new("*48]*").unwrap().matches(text), "{text}");
    }

    #[test]
    fn x86_field_accesses_by_mnemonic_and_operand_position() {
        use FieldAccess::{Read, ReadWrite, Write};
        let table = [
            ("mov", 0, Some(Write)),
            ("mov", 1, Some(Read)),
            ("movss", 0, Some(Write)),
            ("setne", 0, Some(Write)),
            ("pop", 0, Some(Write)),
            ("fstp", 0, Some(Write)),
            ("add", 0, Some(ReadWrite)),
            ("add", 1, Some(Read)),
            ("inc", 0, Some(ReadWrite)),
            ("bts", 0, Some(ReadWrite)),
            ("shl", 0, Some(ReadWrite)),
            ("cmpxchg", 0, Some(ReadWrite)),
            ("cmpxchg16b", 0, Some(ReadWrite)),
            ("xchg", 1, Some(ReadWrite)),
            ("xadd", 0, Some(ReadWrite)),
            ("cmp", 0, Some(Read)),
            ("test", 0, Some(Read)),
            ("bt", 0, Some(Read)),
            ("div", 0, Some(Read)),
            ("idiv", 0, Some(Read)),
            ("mul", 0, Some(Read)),
            ("imul", 0, Some(Read)),
            ("vucomiss", 1, Some(Read)),
            ("push", 0, Some(Read)),
            ("call", 0, Some(Read)),
            ("fld", 0, Some(Read)),
            ("nop", 0, None),
            ("prefetcht0", 0, None),
        ];
        for (mnemonic, index, expected) in table {
            assert_eq!(x86_field_access(mnemonic, index), expected, "{mnemonic} operand {index}");
        }
    }

    #[test]
    fn mips_field_search_uses_typed_operands_and_skips_the_global_pointer() {
        // sw $v0, 0x24($a0); lw $v0, 0x24($a0); sw $v0, 0x24($gp); sw $v0, 0x24($sp); jr $ra; nop
        let code = "ac8200248c820024af820024afa2002403e0000800000000";
        let project = Project::new(snapshot_endian("mips", &[(0x1000, "r-x", code)], &[0x1000], true));
        let report = project.search_code(&field(0x24, SearchFieldAccess::Any)).unwrap();
        assert_eq!(field_summary(&report), (1, 1, 0), "{report:?}");
        let sites: Vec<u64> = report.hits[0].field.as_ref().unwrap().sites.iter().map(|site| site.site).collect();
        assert_eq!(sites, [0x1000, 0x1004]);
    }

    #[test]
    fn arm_field_search_reads_the_rendering_and_skips_stack_slots() {
        // str r0, [r4, #0x5c0]; ldr r1, [r4, #0x5c0]; add r0, r4, #0x24; str r0, [sp, #0x5c0]; bx lr
        let project =
            Project::new(snapshot("arm", &[(0x1000, "r-x", "c00584e5c01594e5240084e2c0058de51eff2fe1")], &[0x1000]));
        let report = project.search_code(&field(0x5c0, SearchFieldAccess::Any)).unwrap();
        assert_eq!(field_summary(&report), (1, 1, 0), "{report:?}");
        let writes = project.search_code(&field(0x5c0, SearchFieldAccess::Write)).unwrap();
        assert_eq!(writes.hits[0].site, 0x1000);
        let sub_object = project.search_code(&field(0x24, SearchFieldAccess::Any)).unwrap();
        assert_eq!(field_summary(&sub_object), (0, 0, 1));
        assert_eq!(sub_object.hits[0].site, 0x1008);
        assert_eq!(arm_field_access("ldr", "r0, [r4], #8", 0), Some(FieldAccess::Read));
        assert_eq!(arm_field_access("ldr", "r0, [r4, r5]", 0), None);
        assert_eq!(arm_field_access("sub", "r0, r4, #8", -8), Some(FieldAccess::Address));
        assert_eq!(arm_field_access("pld", "[r4, #8]", 8), None);
        // A pointer bump and a flag-setting add are not field addresses.
        assert_eq!(arm_field_access("add", "r4, r4, #8", 8), None);
        assert_eq!(arm_field_access("adds", "r0, r4, #8", 8), None);
    }

    /// Review of the twelfth-run fix: a hundred unknown-value candidates in functions with long names passed the
    /// search page's 60,000 bytes, so the whole search failed. The candidates are fitted to their own byte budget,
    /// names cut short, and given on the first page only.
    #[test]
    fn unknown_value_candidates_fit_the_first_search_page() {
        // 150 functions of `str r4, [r5]; bx lr`, each with a 500-character name.
        let code = "004085e51eff2fe1".repeat(150);
        let seeds: Vec<u64> = (0..150).map(|index| 0x1000 + 8 * index).collect();
        let project = Project::new(snapshot("arm", &[(0x1000, "r-x", &code)], &seeds));
        for (index, &seed) in seeds.iter().enumerate() {
            project.rename(seed, Some(&format!("f{index}_{}", "n".repeat(500)))).unwrap();
        }
        let page = |offset: usize| {
            let request = format!(
                r#"{{"mode": {{"kind": "field", "offset": 0, "value": 1, "unknown_values": true}}, "offset": {offset}}}"#
            );
            project.search_page(&crate::SearchRequest::from_json(request.as_bytes()).unwrap()).unwrap()
        };
        let first = page(0);
        let candidates = &first["value_unknown"];
        assert_eq!(candidates["total"], 150, "{candidates}");
        let stores = candidates["stores"].as_array().unwrap();
        assert!(!stores.is_empty() && stores.len() < 100, "{} stores", stores.len());
        assert!(candidates.to_string().len() <= crate::search::MAX_VALUE_UNKNOWN_BYTES + 100);
        assert!(stores.iter().all(|store| store["function"]["name"].as_str().unwrap().len() <= 163));
        assert!(stores[0]["function"]["name_truncated"].as_bool().unwrap());
        assert!(page(1).get("value_unknown").is_none(), "later pages leave the candidates out");
    }

    /// Review of the twelfth-run fix: a field search's budgets let a whole large image be scanned, so a wall-clock
    /// deadline bounds one call; a passed deadline stops the scan as a resumable time budget.
    #[test]
    fn a_passed_deadline_stops_a_field_search() {
        let project = Project::new(snapshot("arm", &[(0x1000, "r-x", "004085e51eff2fe1")], &[0x1000]));
        let control = SearchControl { deadline: Some(std::time::Instant::now()), ..Default::default() };
        let report = project.search_code_controlled(&field(0, SearchFieldAccess::Any), &control).unwrap();
        assert_eq!(report.stop_reason, SearchStopReason::TimeBudget, "{report:?}");
        let open = project.search_code(&field(0, SearchFieldAccess::Any)).unwrap();
        assert_eq!(open.stop_reason, SearchStopReason::Complete);
        // Every architecture's decoder window fits the field budgets eight million times over.
        let most = crate::search::SearchBudget::most(&crate::search::SearchMode::Field {
            offset: 0,
            access: SearchFieldAccess::Any,
            value: None,
            unknown_values: false,
            class: None,
        });
        assert!(most.match_work >= most.instructions * 34 && most.scan_bytes >= most.instructions * 36);
    }

    /// Eleventh field run: a ready flag set to 1 at offset 0 was lost among every `[reg]` store of the range. A
    /// value keeps only the stores whose block fixes the stored constant to it.
    #[test]
    fn a_field_value_keeps_only_stores_of_that_constant() {
        // mov r3, #1; str r3, [r0]; mov r2, #2; strb r2, [r1]; str r4, [r5]; ldr r6, [r7]; bx lr
        let code = "0130a0e3003080e50220a0e30020c1e5004085e5006097e51eff2fe1";
        let project = Project::new(snapshot("arm", &[(0x1000, "r-x", code)], &[0x1000]));
        let valued = |value: u64| {
            let kind = CodeSearchKind::Field { offset: 0, access: SearchFieldAccess::Any, value: Some(value) };
            project.search_code(&CodeSearchQuery::new(kind).unwrap()).unwrap()
        };
        let one = valued(1);
        assert_eq!(one.hits.len(), 1, "{one:?}");
        assert_eq!(one.hits[0].site, 0x1004);
        assert_eq!(field_summary(&one), (0, 1, 0), "only the store of 1 is counted");
        assert!(one.limitations.iter().any(|text| text.starts_with("1 stores to the field were left out")), "{one:?}");
        assert!(one.unknown_value_stores.is_empty() && one.unknown_value_stores_total == 1);
        // Twelfth field run: asked, the store of an unfixed value is listed as a candidate.
        let kind = CodeSearchKind::Field { offset: 0, access: SearchFieldAccess::Any, value: Some(1) };
        let candidates = project.search_code(&CodeSearchQuery::new(kind).unwrap().with_unknown_values(true)).unwrap();
        assert_eq!(candidates.hits.len(), 1, "the matches are unchanged");
        let sites: Vec<u64> = candidates.unknown_value_stores.iter().map(|store| store.site).collect();
        assert_eq!(sites, [0x1010], "{candidates:?}");
        // A byte store matches a value that fits a byte, never one whose higher bits it would drop.
        let two = valued(2);
        assert_eq!(two.hits.first().map(|hit| hit.site), Some(0x100c), "{two:?}");
        assert!(valued(0x102).hits.is_empty());
        assert!(valued(7).hits.is_empty());
        assert!(stored_matches(u64::MAX, 0xff, 1) && stored_matches(0xff, 0xff, 1));
        assert!(!stored_matches(0x101, 1, 1) && !stored_matches(u64::MAX, 0x7f, 1));
        assert!(stored_matches(u64::MAX, u64::MAX, 8));
        // A conditional store reports the value it stores when it runs, and mvn's complement is known.
        // mov r3, #1; cmp r1, #0; strne r3, [r0]; mvn r2, #0; str r2, [r0]; bx lr
        let arm = Project::new(snapshot(
            "arm",
            &[(0x1000, "r-x", "0130a0e3000051e3003080150020e0e3002080e51eff2fe1")],
            &[0x1000],
        ));
        let site = |value: u64| {
            let kind = CodeSearchKind::Field { offset: 0, access: SearchFieldAccess::Any, value: Some(value) };
            let report = arm.search_code(&CodeSearchQuery::new(kind).unwrap()).unwrap();
            report.hits.iter().map(|hit| hit.site).collect::<Vec<_>>()
        };
        assert_eq!(site(1), [0x1008]);
        assert_eq!(site(u64::MAX), [0x1010]);
        // A pair writes two words: which one lies at the offset is not known, so it is counted, not matched.
        // mov x1, #1; stp x0, x1, [x19]; ret
        let pair = Project::new(snapshot("aarch64", &[(0x1000, "r-x", "210080d2600600a9c0035fd6")], &[0x1000]));
        let kind = CodeSearchKind::Field { offset: 0, access: SearchFieldAccess::Any, value: Some(1) };
        let report = pair.search_code(&CodeSearchQuery::new(kind).unwrap()).unwrap();
        assert!(report.hits.is_empty(), "{report:?}");
        assert!(report.limitations.iter().any(|text| text.starts_with("1 stores to the field")), "{report:?}");
        let all = project.search_code(&field(0, SearchFieldAccess::Any)).unwrap();
        assert_eq!(field_summary(&all), (1, 3, 0), "{all:?}");
    }

    #[test]
    fn a64_field_search_covers_pairs_writeback_fp_acquire_and_atomics() {
        // str w0, [x19, #0x30]; ldr w0, [x19, #0x30]; stp x0, x1, [x19, #0x30]!; ldp x0, x1, [x19], #0x30;
        // ldr d0, [x19, #0x30]; stadd w1, [x19]; ldar w0, [x19]; add x0, x19, #0x30; add x19, x19, #0x30;
        // ldr x0, [x29, #0x30]; ret
        let code = "603200b9".to_owned()
            + "603240b9"
            + "600683a9"
            + "6006c3a8"
            + "601a40fd"
            + "7f0221b8"
            + "60fedf88"
            + "60c20091"
            + "73c20091"
            + "a01b40f9"
            + "c0035fd6";
        let project = Project::new(snapshot("aarch64", &[(0x1000, "r-x", &code)], &[0x1000]));
        let report = project.search_code(&field(0x30, SearchFieldAccess::Any)).unwrap();
        assert_eq!(field_summary(&report), (2, 2, 1), "{report:?}");
        assert_eq!(report.hits[0].evidence.kind, "field_access");
        // Every instruction is read from the rendering: nothing is missing operand evidence.
        assert_eq!(report.stop_reason, SearchStopReason::Complete, "{:?}", report.limitations);
        let at_base = project.search_code(&field(0, SearchFieldAccess::Any)).unwrap();
        assert_eq!(field_summary(&at_base), (3, 1, 0), "{at_base:?}");
        let sites: Vec<(u64, FieldAccess)> =
            at_base.hits[0].field.as_ref().unwrap().sites.iter().map(|site| (site.site, site.access)).collect();
        assert_eq!(sites, [(0x100c, FieldAccess::Read), (0x1014, FieldAccess::ReadWrite), (0x1018, FieldAccess::Read)]);
    }

    #[test]
    fn operand_patterns_match_hex_and_decimal_immediates() {
        assert!(CodePattern::new("*#0x5c0*").unwrap().matches("r0, [r4, #1472]"));
        assert!(CodePattern::new("*#1472]").unwrap().matches("r0, [r4, #0x5c0]"));
        assert!(CodePattern::new("*+ 1472]").unwrap().matches("dword ptr [rdi + 0x5c0]"));
        assert!(!CodePattern::new("*0xa*").unwrap().matches("r10, r1"));
        // A scale is not a number to rewrite, in the text or in the pattern.
        assert!(!CodePattern::new("*0x8*").unwrap().matches("qword ptr [rbx + rcx*8]"));
        assert!(CodePattern::new("*rcx*8]").unwrap().matches("qword ptr [rbx + rcx*8]"));
        // Each number is compared in hex on both sides, so a pattern mixing radixes still matches.
        assert!(CodePattern::new("*#0x5c0*lsl #2*").unwrap().matches("r0, [r4, #1472, lsl #2]"));
        assert_eq!(canonical_numbers("r10, [r4, #-16]", false), "r10, [r4, #-0x10]");
        assert_eq!(canonical_numbers("*1472*", true), "*0x5c0*");
        assert!(CodePattern::new("eax, *").unwrap().1.is_none(), "a pattern without digits is matched as written");
    }

    #[test]
    fn budgets_and_query_validation_are_explicit() {
        let project = constants();
        let query = immediate(constant(CodeValue::Unsigned(42))).with_bounds(1, 10).unwrap();
        let report = project.search_code(&query).unwrap();
        assert_eq!(sites(&report), [0x1000]);
        assert!(!report.scan_complete);
        assert!(report.total_is_lower_bound);
        assert_eq!(report.decoded_instructions, 1);
        assert!(query.clone().with_bounds(MAX_INSTRUCTIONS + 1, 10).is_err());
        assert!(query.clone().with_page(usize::MAX, 1).is_err());
        assert!(query.with_range(Some(5..5)).is_err());
        let mut value = constant(CodeValue::Unsigned(256));
        value.width_bits = Some(8);
        assert!(CodeSearchQuery::new(CodeSearchKind::Immediate(value)).is_err());
        assert!(CodePattern::new(&"*".repeat(513)).is_err());
        assert!(SourceString::new("世界 🦀", SourceStringEncoding::Utf16Le).is_ok());
    }
}
