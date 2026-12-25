//! Read-only, bounded searches of retained image bytes and native analysis evidence.
//!
//! Ranges are half-open virtual addresses. Pagination never limits the scan: `total` describes all observed
//! unique hit addresses, and is a lower bound whenever `total_is_exact` is false. Context is opt-in because
//! native function discovery can initialize the program-analysis cache. No annotation or source is changed.

mod bytes;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use crate::{ApiError, Project};

pub const MAX_SEARCH_SCAN_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_SEARCH_MATCH_WORK: u64 = 64 * 1024 * 1024;
pub const MAX_SEARCH_INSTRUCTIONS: u64 = 1_000_000;
/// A field search's instruction budget (default and most): it tests each instruction's text only, about 4.5 s per
/// million instructions on a 32-bit ARM image, so a whole large image fits one call.
pub const MAX_FIELD_SEARCH_INSTRUCTIONS: u64 = 8_000_000;
/// A field search's byte and match-work budgets (default and most): each instruction is charged its decoder window
/// (up to 32 bytes plus one unit), so these let [`MAX_FIELD_SEARCH_INSTRUCTIONS`] be reached on every architecture.
pub const MAX_FIELD_SEARCH_SCAN_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_FIELD_SEARCH_MATCH_WORK: u64 = 512 * 1024 * 1024;
pub const MAX_SEARCH_RESULTS: usize = 100_000;
pub const MAX_SEARCH_PAGE: usize = 1000;
pub const MAX_SEARCH_PATTERN_BYTES: usize = rampage_detect::MAX_PATTERN_BYTES;
pub const MAX_SEARCH_REGEX_SIZE: usize = 1024 * 1024;
pub const MAX_SEARCH_MAPPINGS: usize = 16_384;
pub const MAX_SEARCH_TEXT_RUN_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SearchMode {
    Bytes {
        pattern: String,
    },
    Text {
        pattern: String,
        encoding: SearchTextEncoding,
        #[serde(default)]
        regex: bool,
    },
    Immediate {
        immediate: SearchImmediate,
    },
    Instruction {
        mnemonic: Option<String>,
        operands: Option<String>,
    },
    References {
        target: u64,
    },
    FunctionsReferencing {
        reference: SearchReference,
    },
    Field {
        offset: i64,
        #[serde(default)]
        access: SearchFieldAccess,
        /// Only stores of this constant (two's complement for a negative one).
        #[serde(default)]
        value: Option<u64>,
        /// With `value`: also list stores whose stored value is not fixed in their block, as candidates.
        #[serde(default)]
        unknown_values: bool,
        /// Only one class's functions.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        class: Option<crate::virtual_calls::ClassScope>,
    },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SearchFieldAccess {
    #[default]
    Any,
    Read,
    Write,
    Address,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case", deny_unknown_fields)]
pub enum SearchValue {
    Unsigned(u64),
    Signed(i64),
}

// Deserialized from the object form, from a bare number or numeric string (`"0x3f800000"`, `-1`) standing for the
// object's `value`, and with `value` itself given bare; a wrong shape names the fields and an example. (A `//`
// comment: a doc comment would land in the tool schema.)
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchImmediate {
    pub value: SearchValue,
    pub width_bits: Option<u16>,
    #[serde(default)]
    pub include_displacements: bool,
    #[serde(default)]
    pub include_addresses: bool,
}

const IMMEDIATE_SHAPE: &str = "immediate is {\"value\": {\"kind\": \"unsigned\" or \"signed\", \"value\": N}, \
     \"width_bits\"?: 8/16/32/64, \"include_displacements\"?: bool, \"include_addresses\"?: bool} or a bare value, e.g. \
     {\"value\": {\"kind\": \"unsigned\", \"value\": 1000}, \"width_bits\": 32}, \"0x3e8\" or -1";

/// A number, or a decimal, `0x` hex or negative numeric string, as a [`SearchValue`]: none for anything else, an
/// error for a number that does not fit 64 bits.
pub(crate) fn bare_search_value(value: &serde_json::Value) -> Result<Option<SearchValue>, String> {
    let out_of_range = |text: &dyn std::fmt::Display| format!("immediate {text} is out of range for 64 bits");
    match value {
        serde_json::Value::Number(number) => number
            .as_u64()
            .map(SearchValue::Unsigned)
            .or_else(|| number.as_i64().map(SearchValue::Signed))
            .map(Some)
            .ok_or_else(|| out_of_range(number)),
        serde_json::Value::String(text) => {
            let text = text.trim();
            let (negative, digits) = match text.strip_prefix('-') {
                Some(rest) => (true, rest),
                None => (false, text),
            };
            let digits = digits.replace('_', "");
            let (radix, digits) = match digits.strip_prefix("0x").or_else(|| digits.strip_prefix("0X")) {
                Some(hex) => (16, hex),
                None => (10, digits.as_str()),
            };
            if digits.is_empty() || !digits.chars().all(|digit| digit.is_digit(radix)) {
                return Ok(None);
            }
            let magnitude = u64::from_str_radix(digits, radix).map_err(|_| out_of_range(&text))?;
            if !negative {
                return Ok(Some(SearchValue::Unsigned(magnitude)));
            }
            let signed = if magnitude == 1 << 63 {
                i64::MIN
            } else {
                -i64::try_from(magnitude).map_err(|_| out_of_range(&text))?
            };
            Ok(Some(SearchValue::Signed(signed)))
        }
        _ => Ok(None),
    }
}

impl<'de> Deserialize<'de> for SearchImmediate {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Form {
            value: serde_json::Value,
            width_bits: Option<u16>,
            #[serde(default)]
            include_displacements: bool,
            #[serde(default)]
            include_addresses: bool,
        }
        let bare = |value: SearchValue| Self {
            value,
            width_bits: None,
            include_displacements: false,
            include_addresses: false,
        };
        let input = serde_json::Value::deserialize(deserializer)?;
        if let Some(value) = bare_search_value(&input).map_err(D::Error::custom)? {
            return Ok(bare(value));
        }
        // The value object itself (`{"kind": "unsigned", "value": 1000}`) given as the immediate.
        if input.get("kind").is_some() {
            return serde_json::from_value(input)
                .map(bare)
                .map_err(|error| D::Error::custom(format!("immediate value: {error}; {IMMEDIATE_SHAPE}")));
        }
        let form: Form =
            serde_json::from_value(input).map_err(|error| D::Error::custom(format!("{error}; {IMMEDIATE_SHAPE}")))?;
        let value = match bare_search_value(&form.value).map_err(D::Error::custom)? {
            Some(value) => value,
            None => serde_json::from_value(form.value)
                .map_err(|error| D::Error::custom(format!("immediate value: {error}; {IMMEDIATE_SHAPE}")))?,
        };
        Ok(Self {
            value,
            width_bits: form.width_bits,
            include_displacements: form.include_displacements,
            include_addresses: form.include_addresses,
        })
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SearchStringEncoding {
    #[default]
    Utf8,
    Utf16Le,
    Utf16Be,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SearchReference {
    Address {
        target: u64,
    },
    String {
        text: String,
        #[serde(default)]
        encoding: SearchStringEncoding,
    },
    Import {
        name: String,
        library: Option<String>,
    },
    Constant {
        immediate: SearchImmediate,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SearchTextEncoding {
    Ascii,
    Utf16Le,
    Utf16Be,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchRange {
    pub start: u64,
    pub end: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SearchBudget {
    pub scan_bytes: u64,
    // Conservative byte comparisons for literal/wildcard search; regex charges haystack bytes per search.
    pub match_work: u64,
    pub instructions: u64,
    pub results: usize,
}

impl Default for SearchBudget {
    fn default() -> Self {
        Self {
            scan_bytes: MAX_SEARCH_SCAN_BYTES,
            match_work: MAX_SEARCH_MATCH_WORK,
            instructions: MAX_SEARCH_INSTRUCTIONS,
            results: MAX_SEARCH_RESULTS,
        }
    }
}

impl SearchBudget {
    /// The defaults, and the most a search in `mode` may use.
    pub fn most(mode: &SearchMode) -> Self {
        match mode {
            SearchMode::Field { .. } => Self {
                scan_bytes: MAX_FIELD_SEARCH_SCAN_BYTES,
                match_work: MAX_FIELD_SEARCH_MATCH_WORK,
                instructions: MAX_FIELD_SEARCH_INSTRUCTIONS,
                results: MAX_SEARCH_RESULTS,
            },
            _ => Self::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchQuery {
    pub mode: SearchMode,
    #[serde(default)]
    pub range: Option<SearchRange>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_page_limit")]
    pub limit: usize,
    #[serde(default)]
    pub include_context: bool,
    #[serde(default)]
    pub budget: SearchBudget,
}

fn default_page_limit() -> usize {
    100
}

impl SearchQuery {
    pub fn new(mode: SearchMode) -> Self {
        Self {
            mode,
            range: None,
            offset: 0,
            limit: default_page_limit(),
            include_context: false,
            budget: SearchBudget::default(),
        }
    }
}

#[derive(Default, Clone, Copy)]
pub struct SearchControl<'a> {
    pub cancel: Option<&'a AtomicBool>,
    /// When an instruction scan stops with `time_budget` (and `resume_at`); a field search sets one
    /// ([`FIELD_SEARCH_DEADLINE`]) when none is given.
    pub deadline: Option<std::time::Instant>,
}

impl SearchControl<'_> {
    pub fn cancelled(&self) -> bool {
        self.cancel.is_some_and(|cancel| cancel.load(Ordering::Relaxed))
    }

    pub fn expired(&self) -> bool {
        self.deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline)
    }
}

/// The wall-clock time a field search scans before it stops with `resume_at`, inside the tool-call time a client
/// waits.
pub const FIELD_SEARCH_DEADLINE: std::time::Duration = std::time::Duration::from_secs(40);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchStopReason {
    Complete,
    ScanByteBudget,
    MatchWorkBudget,
    InstructionBudget,
    /// The scan's wall-clock deadline passed.
    TimeBudget,
    ResultCap,
    Cancelled,
    IncompleteEvidence,
    TextRunBudget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchSymbolSource {
    Annotation,
    LoaderName,
    Synthetic,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchFunctionContext {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    pub name: String,
    pub name_truncated: bool,
    pub symbol_source: SearchSymbolSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchHitEvidence {
    BytePattern,
    Text,
    Immediate,
    Instruction,
    Reference,
    ReferencingFunction,
    FieldAccess,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchHit {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    /// Matching byte extent at `address`; zero for reference/function rows. Instruction-site bytes are in `code`.
    pub size: u64,
    /// Backing offset of the first byte; a virtual match may cross discontiguous image pieces.
    pub image_offset: Option<u64>,
    /// Absent for owned captures: their packed image offsets are not offsets in a source document.
    pub file_offset: Option<u64>,
    pub function: Option<SearchFunctionContext>,
    pub evidence: SearchHitEvidence,
    #[serde(serialize_with = "rampage_arch::hex::optional_address")]
    pub target: Option<u64>,
    pub code: Option<SearchCodeEvidence>,
    pub reference_kinds: Vec<rampage_analysis::discover::XrefKind>,
    /// For a reference row whose site reads or writes `target` through a base register plus an offset (a structure
    /// field): where the base came from, as on `xrefs` rows.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base: Option<crate::BaseEvidence>,
    /// For a byte or text hit outside every function (a literal-pool word, a constant in data): the function whose
    /// code reads the word holding it, or a doubleword or quadword load covering it (`vldr d16` of two equal
    /// floats), when discovery recorded one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loaded_by: Option<SearchFunctionContext>,
    /// For a field search: the function's reads, writes and address formations of the field, with sample sites.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<crate::search_code::FieldAccessSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchCodeEvidence {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub site: u64,
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub native_function: u64,
    pub bytes: String,
    pub text: String,
    pub text_truncated: bool,
    pub flow: rampage_arch::Flow,
    pub native: crate::search_code::CodeSearchEvidence,
    /// For a functions_referencing row with several referencing instructions: how many, and the first ones.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sites: Option<crate::search_code::ReferenceSites>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchSource {
    /// Only the loader's actual retained backing path; never target-reported provenance or module paths.
    pub backing_path: Option<PathBuf>,
    pub mapped_source_checked: bool,
    pub owned_image: bool,
    pub selected_image_file_offset: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchScope {
    pub kind: &'static str,
    pub requested_range: Option<SearchRange>,
    pub eligible_bytes: u64,
    pub mapped_spans: usize,
    pub excludes_unmapped_overlay_and_zero_fill: bool,
    pub joins_virtual_gaps: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchBudgetEvidence {
    pub limits: SearchBudget,
    pub match_work: u64,
}

/// Unscanned ranges listed in one report; the rest are counted.
pub const MAX_UNSCANNED_RANGES: usize = 32;

fn is_zero<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

/// A half-open mapped range a stopped scan did not search.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct UnscannedRange {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub start: u64,
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub end: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchReport {
    pub source: SearchSource,
    pub scope: SearchScope,
    pub hits: Vec<SearchHit>,
    pub offset: usize,
    pub limit: usize,
    /// Exact on complete scans; an observed lower bound on any interrupted scan.
    pub total: usize,
    pub total_is_exact: bool,
    /// Charged byte inspection; native scopes include decoder overfetch and may repeat inspected bytes.
    pub scanned_bytes: u64,
    pub scanned_instructions: u64,
    pub scanned_references: u64,
    /// The scan stopped early (budget, cancellation, hit cap); an instruction scan that reached every block with
    /// some evidence missing is not truncated (`total_is_exact` false, `stop_reason` incomplete_evidence).
    pub truncated: bool,
    pub cancelled: bool,
    pub stop_reason: SearchStopReason,
    pub budget: SearchBudgetEvidence,
    pub invalid_utf16_units: u64,
    pub utf16_trailing_bytes: u64,
    /// When a budget or cancellation stopped a scan: the first address whose matches were not searched (for an
    /// instruction scan, the first instruction site; hits in blocks overlapping it may repeat). Searching again
    /// with `range.start` here (and the same end) continues the scan.
    #[serde(serialize_with = "rampage_arch::hex::optional_address", skip_serializing_if = "Option::is_none")]
    pub resume_at: Option<u64>,
    /// The first [`MAX_UNSCANNED_RANGES`] mapped ranges, from `resume_at` on, that the stopped scan left
    /// unsearched; `unscanned_range_count` and `unscanned_bytes` cover all of them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unscanned_ranges: Vec<UnscannedRange>,
    #[serde(skip_serializing_if = "is_zero")]
    pub unscanned_range_count: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub unscanned_bytes: u64,
    /// For an immediate search no instruction matched: the aligned words of mapped bytes holding the value (a
    /// literal-pool constant is loaded, not encoded).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_words: Option<DataWords>,
    /// A field search with `value` and `unknown_values`: stores to the field whose block does not fix the value
    /// stored, after the matches, as candidates.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_unknown: Option<ValueUnknownStores>,
    /// A field search kept to one class: the class and vtables it resolved to and how many functions it visits.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class_scope: Option<ClassScopeSummary>,
    /// A search for the users of an import the image does not have: that the name is not imported, or why the import
    /// table cannot tell, and where the image defines it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub import_note: Option<String>,
    pub limitations: Vec<String>,
}

/// Characters of an unknown-value store's instruction text listed.
const MAX_VALUE_UNKNOWN_TEXT: usize = 96;
/// JSON bytes the unknown-value candidates take at most, well inside the search page's 60,000.
pub(crate) const MAX_VALUE_UNKNOWN_BYTES: usize = 14_000;

/// The first unknown-value stores of `code`, as many as fit [`MAX_VALUE_UNKNOWN_BYTES`], with names cut short.
fn value_unknown_stores(project: &Project, code: &crate::search_code::CodeSearchReport) -> ValueUnknownStores {
    let mut stores = Vec::new();
    let mut bytes = 0;
    for store in &code.unknown_value_stores {
        let mut text = store.text.clone();
        crate::search_code::truncate_text(&mut text, MAX_VALUE_UNKNOWN_TEXT);
        let mut function = function_context_for_owner(project, store.function);
        let name = crate::graph::reach_name(function.name.clone());
        function.name_truncated |= name != function.name;
        function.name = name;
        let row = ValueUnknownStore { site: store.site, function, text, value: "unknown" };
        bytes += serde_json::to_string(&row).map_or(usize::MAX, |json| json.len() + 1);
        if bytes > MAX_VALUE_UNKNOWN_BYTES {
            break;
        }
        stores.push(row);
    }
    ValueUnknownStores { total: code.unknown_value_stores_total, stores }
}

#[derive(Debug, Clone, Serialize)]
pub struct ValueUnknownStores {
    /// Every such store the scan reached; `stores` lists the first by address (at most 100, and about 14 KB).
    pub total: usize,
    pub stores: Vec<ValueUnknownStore>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ValueUnknownStore {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub site: u64,
    pub function: SearchFunctionContext,
    pub text: String,
    /// Always `unknown`: the block does not fix it (an argument, a load, another block, a condition).
    pub value: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct DataWords {
    /// Bytes per word: 4, or 8 for a value wider than 32 bits.
    pub width: u8,
    /// The word's bytes in the image's byte order, as a `bytes` search pattern.
    pub pattern: String,
    pub total: usize,
    pub total_is_exact: bool,
    /// Words of those checked that code loads.
    pub loaded: usize,
    /// The first words code loads (or, when none is, the first words), with the loading function.
    pub words: Vec<DataWord>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DataWord {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loaded_by: Option<SearchFunctionContext>,
}

impl Project {
    pub fn search(&self, query: &SearchQuery) -> Result<SearchReport, ApiError> {
        self.search_controlled(query, &SearchControl::default())
    }

    pub fn search_controlled(
        &self,
        query: &SearchQuery,
        control: &SearchControl<'_>,
    ) -> Result<SearchReport, ApiError> {
        validate_query(query)?;
        match &query.mode {
            SearchMode::Bytes { .. } | SearchMode::Text { .. } => bytes::search(self, query, control),
            _ => search_native(self, query, control),
        }
    }
}

pub(crate) fn validate_query(query: &SearchQuery) -> Result<(), ApiError> {
    if query.range.is_some_and(|range| range.start >= range.end) {
        return Err(invalid("search range must have start < end (exclusive)"));
    }
    if query.limit == 0 || query.limit > MAX_SEARCH_PAGE || query.offset > MAX_SEARCH_RESULTS {
        return Err(invalid("search pagination exceeds the page/result bound"));
    }
    let budget = query.budget;
    let most = SearchBudget::most(&query.mode);
    if budget.scan_bytes == 0
        || budget.scan_bytes > most.scan_bytes
        || budget.match_work == 0
        || budget.match_work > most.match_work
        || budget.instructions == 0
        || budget.instructions > most.instructions
        || budget.results == 0
        || budget.results > MAX_SEARCH_RESULTS
    {
        return Err(ApiError::Invalid(format!(
            "search budget fields must be at least 1 and at most: scan_bytes {}, match_work {}, instructions {}, \
             results {} (the defaults in this mode); a scan stopped at a budget gives resume_at to continue from",
            most.scan_bytes, most.match_work, most.instructions, most.results
        )));
    }
    Ok(())
}

pub(crate) fn invalid(message: &str) -> ApiError {
    ApiError::Invalid(message.to_owned())
}

/// The function containing `address`, looked up in an analysis the caller already checked once for all its hits.
pub(crate) fn function_context(
    project: &Project,
    analysis: &crate::project::Analysis,
    address: u64,
) -> Option<SearchFunctionContext> {
    let address = analysis.function_containing(address)?;
    Some(function_context_for_owner(project, address))
}

/// The function whose code reads the word holding `address` (at it, or at the 4-byte word it falls in, or on a
/// 64-bit image the 8-byte one): never a neighbouring word's user.
pub(crate) fn loading_function(
    project: &Project,
    analysis: &crate::project::Analysis,
    address: u64,
) -> Option<SearchFunctionContext> {
    let wide = project.binary.arch.default_pointer_size() == Some(8);
    let word = address & !3;
    let words = [address, word, if wide { address & !7 } else { word }];
    let owner_of = |word: u64, covers: &dyn Fn(u64) -> bool| {
        analysis
            .program
            .xrefs_to(word)
            .iter()
            .filter(|xref| covers(xref.from))
            .find_map(|xref| analysis.function_containing(xref.from))
    };
    let direct = words
        .iter()
        .enumerate()
        .filter(|&(index, word)| !words[..index].contains(word))
        .find_map(|(_, &word)| owner_of(word, &|_| true));
    // A later word of a doubleword or quadword literal load (`vldr d16`, `ldrd`, `ldr q0`), whose reference is to
    // its first word: a pool of two equal floats is two hits of the same constant.
    let owner = direct.or_else(|| {
        (1..=3u64).find_map(|back| {
            let first = word.checked_sub(4 * back)?;
            owner_of(first, &|from| literal_load_width(project, from) > 4 * back)
        })
    })?;
    Some(function_context_for_owner(project, owner))
}

/// The bytes the PC-relative literal load at `at` reads, from its disassembly: 8 for an ARM `vldr dN` or `ldrd`
/// and an AArch64 `ldr dN`/`ldr xN`, 16 for an AArch64 `ldr qN`, else 4.
fn literal_load_width(project: &Project, at: u64) -> u64 {
    let Ok(lines) = project.disassemble(Some(&format!("{at:#x}")), 1) else { return 4 };
    let Some(line) = lines.first() else { return 4 };
    let mut parts = line.text.split_whitespace();
    let mnemonic = parts.next().unwrap_or_default().to_ascii_lowercase();
    let register = parts.next().unwrap_or_default().to_ascii_lowercase();
    let mnemonic = mnemonic.split('.').next().unwrap_or_default();
    match (mnemonic, register.chars().next()) {
        ("ldrd", _) | ("vldr" | "ldr", Some('d')) | ("ldr", Some('x')) => 8,
        ("ldr", Some('q')) => 16,
        _ => 4,
    }
}

fn function_context_for_owner(project: &Project, address: u64) -> SearchFunctionContext {
    let annotations = project.annotations();
    let symbol_source = if annotations.name(address).is_some() {
        SearchSymbolSource::Annotation
    } else if project.inventory_function_name_in(&annotations, address).is_some() {
        SearchSymbolSource::LoaderName
    } else {
        SearchSymbolSource::Synthetic
    };
    let mut name = project.function_name_in(&annotations, address);
    let name_truncated = name.len() > 512;
    if name_truncated {
        let mut end = 512;
        while !name.is_char_boundary(end) {
            end -= 1;
        }
        name.truncate(end);
    }
    SearchFunctionContext { address, name, name_truncated, symbol_source }
}

pub(crate) fn bytes_source_check(binary: &rampage_loaders::Binary) -> Result<(), ApiError> {
    binary
        .validate_available_backing_source()
        .map_err(|error| ApiError::Unavailable(format!("search source validation: {error}")))?;
    Ok(())
}

fn native_immediate(immediate: &SearchImmediate) -> crate::search_code::CodeImmediate {
    crate::search_code::CodeImmediate {
        value: match immediate.value {
            SearchValue::Unsigned(value) => crate::search_code::CodeValue::Unsigned(value),
            SearchValue::Signed(value) => crate::search_code::CodeValue::Signed(value),
        },
        width_bits: immediate.width_bits,
        include_displacements: immediate.include_displacements,
        include_addresses: immediate.include_addresses,
    }
}

fn native_kind(mode: &SearchMode) -> Result<crate::search_code::CodeSearchKind, ApiError> {
    use crate::search_code::{CodePattern, CodeReference, CodeSearchKind, SourceString, SourceStringEncoding};
    Ok(match mode {
        SearchMode::Immediate { immediate } => CodeSearchKind::Immediate(native_immediate(immediate)),
        SearchMode::Instruction { mnemonic, operands } => {
            if mnemonic.is_none() && operands.is_none() {
                return Err(invalid("instruction search needs a mnemonic or operand glob"));
            }
            CodeSearchKind::Instruction {
                mnemonic: CodePattern::new(mnemonic.as_deref().unwrap_or("*"))?,
                operands: operands.as_deref().map(CodePattern::new).transpose()?,
            }
        }
        SearchMode::FunctionsReferencing { reference } => CodeSearchKind::FunctionsReferencing(match reference {
            SearchReference::Address { target } => CodeReference::Address(*target),
            SearchReference::Constant { immediate } => CodeReference::Constant(native_immediate(immediate)),
            SearchReference::Import { name, library } => {
                CodeReference::Import { name: name.clone(), library: library.clone() }
            }
            SearchReference::String { text, encoding } => CodeReference::String(SourceString::new(
                text,
                match encoding {
                    SearchStringEncoding::Utf8 => SourceStringEncoding::Utf8,
                    SearchStringEncoding::Utf16Le => SourceStringEncoding::Utf16Le,
                    SearchStringEncoding::Utf16Be => SourceStringEncoding::Utf16Be,
                },
            )?),
        }),
        SearchMode::Field { offset, access, value, unknown_values, .. } => {
            if value.is_some() && matches!(access, SearchFieldAccess::Read | SearchFieldAccess::Address) {
                return Err(invalid("a field value filter keeps stores: pass it with access write or any"));
            }
            if *unknown_values && value.is_none() {
                return Err(invalid("unknown_values lists the stores a value filter cannot decide: pass value too"));
            }
            CodeSearchKind::Field { offset: *offset, access: *access, value: *value }
        }
        _ => return Err(invalid("native backend needs immediate, instruction, field or function-reference mode")),
    })
}

fn hit_offsets(spans: &[bytes::ByteSpan], source: &SearchSource, address: u64) -> (Option<u64>, Option<u64>) {
    let image_offset = spans
        .iter()
        .find(|span| address >= span.address && address - span.address < span.size)
        .map(|span| span.image_offset + (address - span.address));
    let file_offset = image_offset.and_then(|offset| source.selected_image_file_offset?.checked_add(offset));
    (image_offset, file_offset)
}

fn native_report(project: &Project, query: &SearchQuery) -> Result<(SearchReport, Vec<bytes::ByteSpan>), ApiError> {
    let source = bytes::source(&project.binary)?;
    let spans = bytes::mapped_spans(&project.binary, None)?;
    let scoped = bytes::mapped_spans(&project.binary, query.range)?;
    let eligible_bytes = scoped.iter().map(|span| span.size).sum();
    Ok((
        SearchReport {
            source,
            scope: SearchScope {
                kind: "production_discovered_blocks_and_retained_xrefs",
                requested_range: query.range,
                eligible_bytes,
                mapped_spans: scoped.len(),
                excludes_unmapped_overlay_and_zero_fill: true,
                joins_virtual_gaps: false,
            },
            hits: vec![],
            offset: query.offset,
            limit: query.limit,
            total: 0,
            total_is_exact: true,
            scanned_bytes: 0,
            scanned_instructions: 0,
            scanned_references: 0,
            truncated: false,
            cancelled: false,
            stop_reason: SearchStopReason::Complete,
            budget: SearchBudgetEvidence { limits: query.budget, match_work: 0 },
            invalid_utf16_units: 0,
            utf16_trailing_bytes: 0,
            resume_at: None,
            unscanned_ranges: Vec::new(),
            unscanned_range_count: 0,
            unscanned_bytes: 0,
            data_words: None,
            value_unknown: None,
            class_scope: None,
            import_note: None,
            limitations: vec![
                "Only production-discovered instruction boundaries and retained references are searched.".into(),
                "Native discovery/cache initialization is not interruptible; cancellation is checked \
             before and after it."
                    .into(),
                "Native scanned bytes include charged decoder input windows, pointer reads and source text; \
             repeated inspections can count bytes again."
                    .into(),
                "Instruction/reference ranges filter sites, not the returned referencing-function entry address."
                    .into(),
                "Mnemonic and operand patterns are whole-field ASCII-case-insensitive globs, not regex; \
             omitted mnemonic means '*'."
                    .into(),
            ],
        },
        spans,
    ))
}

/// The class a field search was kept to, as the report states it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClassScopeSummary {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class: Option<String>,
    /// Slot-0 addresses, hex.
    pub vtables: Vec<String>,
    pub functions: usize,
    pub slots: usize,
    pub vptr_writers: usize,
}

fn search_native(
    project: &Project,
    query: &SearchQuery,
    control: &SearchControl<'_>,
) -> Result<SearchReport, ApiError> {
    if let SearchMode::References { target } = query.mode {
        return search_references(project, query, control, target);
    }
    let kind = native_kind(&query.mode)?;
    // A field search can scan a whole large image: a deadline keeps one call inside the time a client waits.
    let control = &SearchControl {
        deadline: control.deadline.or_else(|| {
            matches!(query.mode, SearchMode::Field { .. }).then(|| std::time::Instant::now() + FIELD_SEARCH_DEADLINE)
        }),
        ..*control
    };
    let native_query = crate::search_code::CodeSearchQuery::new(kind)?
        .with_range(query.range.map(|range| range.start..range.end))?
        .with_page(query.offset, query.limit)?
        .with_bounds(query.budget.instructions as usize, query.budget.results)?
        .with_scan_bounds(query.budget.scan_bytes, query.budget.match_work)?
        .with_unknown_values(matches!(query.mode, SearchMode::Field { unknown_values: true, .. }))
        .with_functions(match &query.mode {
            SearchMode::Field { class: Some(scope), .. } => Some(scope.functions.iter().copied().collect()),
            _ => None,
        });
    let (mut report, spans) = native_report(project, query)?;
    if let SearchMode::Field { class: Some(scope), .. } = &query.mode {
        report.limitations.insert(
            0,
            format!(
                "Only class {}'s code (class_scope): {} functions, {} vtable slots and {} more that reference a \
                 vtable (constructors, destructors); an inlined constructor elsewhere is not visited.",
                scope.class.as_deref().unwrap_or("?"),
                scope.functions.len(),
                scope.slots,
                scope.vptr_writers
            ),
        );
        report.class_scope = Some(ClassScopeSummary {
            class: scope.class.clone(),
            vtables: scope.vtables.iter().map(|vtable| format!("{vtable:#x}")).collect(),
            functions: scope.functions.len(),
            slots: scope.slots,
            vptr_writers: scope.vptr_writers,
        });
    }
    let code = project.search_code_controlled(&native_query, control)?;
    // The candidates ride in the page envelope: on the first page only, and fitted to their own byte budget.
    if query.offset == 0 && !code.unknown_value_stores.is_empty() {
        report.value_unknown = Some(value_unknown_stores(project, &code));
    }
    report.total = code.total;
    report.total_is_exact = !code.total_is_lower_bound;
    report.scanned_bytes = code.decoded_bytes + code.source_bytes;
    report.scanned_instructions = code.decoded_instructions as u64;
    report.scanned_references = code.examined_references;
    report.cancelled = code.cancelled;
    report.stop_reason = code.stop_reason;
    report.resume_at = code.resume_at;
    // Truncated means stopped early (a budget, cancellation or the hit cap): a scan that reached every block but
    // lacked some evidence (typed operands, a decodable block) is finished, its total a lower bound only.
    let finished = code.stop_reason == SearchStopReason::Complete
        || code.stop_reason == SearchStopReason::IncompleteEvidence && code.resume_at.is_none();
    report.truncated = !finished;
    report.budget.match_work = code.match_work;
    report.import_note = code.import_note;
    report.limitations.extend(code.limitations);
    if code.stop_reason == SearchStopReason::IncompleteEvidence && finished && report.import_note.is_none() {
        report.limitations.push(
            "The scan finished (truncated false, no resume_at): it reached every block in range, but the evidence \
             counted above was missing for some instructions, so the total is a lower bound; searching again does \
             not change it."
                .into(),
        );
    }
    for hit in code.hits {
        if control.cancelled() {
            report.cancelled = true;
            report.total_is_exact = false;
            report.truncated = true;
            report.stop_reason = SearchStopReason::Cancelled;
            break;
        }
        let (image_offset, file_offset) = hit_offsets(&spans, &report.source, hit.address);
        let function = query.include_context.then(|| function_context_for_owner(project, hit.function));
        report.hits.push(SearchHit {
            address: hit.address,
            size: if matches!(query.mode, SearchMode::FunctionsReferencing { .. } | SearchMode::Field { .. }) {
                0
            } else {
                (hit.bytes.len() / 2) as u64
            },
            image_offset,
            file_offset,
            function,
            evidence: match query.mode {
                SearchMode::Immediate { .. } => SearchHitEvidence::Immediate,
                SearchMode::Instruction { .. } => SearchHitEvidence::Instruction,
                SearchMode::Field { .. } => SearchHitEvidence::FieldAccess,
                _ => SearchHitEvidence::ReferencingFunction,
            },
            target: hit.evidence.target,
            reference_kinds: vec![],
            base: None,
            field: hit.field,
            code: Some(SearchCodeEvidence {
                site: hit.site,
                native_function: hit.function,
                bytes: hit.bytes,
                text: hit.text,
                text_truncated: hit.text_truncated,
                flow: hit.flow,
                native: hit.evidence,
                sites: hit.sites,
            }),
            loaded_by: None,
        });
    }
    // Only a scan that reached every discovered block says no instruction encodes the value.
    if let SearchMode::Immediate { immediate } = &query.mode
        && report.total == 0
        && matches!(report.stop_reason, SearchStopReason::Complete | SearchStopReason::IncompleteEvidence)
        && report.resume_at.is_none()
    {
        report.data_words = data_words(project, query.range, immediate, &spans, control)?;
    }
    bytes_source_check(&project.binary)?;
    Ok(report)
}

/// How many of `checked` some code loads, and the words to list: the first loaded ones, or (when no code loads
/// any) the first unloaded ones.
fn listed_words(checked: Vec<DataWord>) -> (usize, Vec<DataWord>) {
    let (loaded, unloaded): (Vec<DataWord>, Vec<DataWord>) =
        checked.into_iter().partition(|word| word.loaded_by.is_some());
    let count = loaded.len();
    let mut words = if loaded.is_empty() { unloaded } else { loaded };
    words.truncate(MAX_DATA_WORDS_LISTED);
    (count, words)
}

/// Aligned data words an immediate search without instruction hits still checks.
const MAX_DATA_WORD_SCAN_BYTES: u64 = 256 * 1024 * 1024;
/// Data words listed, and words a loading function is looked up for.
const MAX_DATA_WORDS_LISTED: usize = 8;
const MAX_DATA_WORDS_CHECKED: usize = 4096;

/// The aligned words of mapped image bytes that hold an immediate no instruction encodes: on a load-store target
/// a constant that does not fit an instruction (a float, an address) sits in a literal pool and is loaded.
fn data_words(
    project: &Project,
    range: Option<SearchRange>,
    immediate: &SearchImmediate,
    spans: &[bytes::ByteSpan],
    control: &SearchControl<'_>,
) -> Result<Option<DataWords>, ApiError> {
    let (value, fits_32) = match immediate.value {
        SearchValue::Unsigned(value) => (value, value <= u64::from(u32::MAX)),
        SearchValue::Signed(value) => (value as u64, i32::try_from(value).is_ok()),
    };
    let width: usize = match immediate.width_bits {
        Some(64) => 8,
        Some(bits) if bits <= 32 && fits_32 => 4,
        Some(_) => return Ok(None),
        None if fits_32 => 4,
        None => 8,
    };
    // Zero and other tiny values fill data everywhere, and all-ones words fill erased flash; neither says anything
    // about a constant.
    let word_mask = if width == 4 { u64::from(u32::MAX) } else { u64::MAX };
    if value & word_mask < 0x100 || value & word_mask == word_mask {
        return Ok(None);
    }
    let big_endian = project.binary.big_endian;
    let word: Vec<u8> = match (width, big_endian) {
        (4, false) => (value as u32).to_le_bytes().to_vec(),
        (4, true) => (value as u32).to_be_bytes().to_vec(),
        (_, false) => value.to_le_bytes().to_vec(),
        (_, true) => value.to_be_bytes().to_vec(),
    };
    let image = project.binary.loaded_bytes();
    let mut found = Vec::new();
    let mut total = 0usize;
    let mut scanned = 0u64;
    let mut complete = true;
    'spans: for span in spans {
        let (start, end) = match range {
            Some(range) => (span.address.max(range.start), (span.address + span.size).min(range.end)),
            None => (span.address, span.address + span.size),
        };
        let mut address = start.next_multiple_of(width as u64);
        while address + width as u64 <= end {
            if scanned >= MAX_DATA_WORD_SCAN_BYTES {
                complete = false;
                break 'spans;
            }
            if scanned.is_multiple_of(1 << 20) && control.cancelled() {
                return Ok(None);
            }
            scanned += width as u64;
            let offset = (span.image_offset + (address - span.address)) as usize;
            if image.get(offset..offset + width) == Some(&word[..]) {
                total += 1;
                if found.len() < MAX_DATA_WORDS_CHECKED {
                    found.push(address);
                }
            }
            address += width as u64;
        }
    }
    if total == 0 {
        return Ok(None);
    }
    let analysis = project.analysis()?;
    let mut checked = Vec::with_capacity(found.len());
    for &address in &found {
        if control.cancelled() {
            return Ok(None);
        }
        checked.push(DataWord { address, loaded_by: loading_function(project, analysis, address) });
    }
    let (loaded, words) = listed_words(checked);
    let pattern = rampage_arch::hex::bytes(&word);
    Ok(Some(DataWords {
        width: width as u8,
        pattern: pattern.clone(),
        total,
        total_is_exact: complete,
        loaded,
        words,
        note: format!(
            "no instruction encodes this value, but {total} aligned data word{} hold{} it ({loaded} read by code: a \
             literal-pool constant is loaded, not encoded); search mode {{\"kind\": \"bytes\", \"pattern\": \
             \"{pattern}\"}} lists every copy with loaded_by",
            if total == 1 { "" } else { "s" },
            if total == 1 { "s" } else { "" },
        ),
    }))
}

fn search_references(
    project: &Project,
    query: &SearchQuery,
    control: &SearchControl<'_>,
    target: u64,
) -> Result<SearchReport, ApiError> {
    use std::collections::BTreeMap;
    let (mut report, spans) = native_report(project, query)?;
    report.scope.kind = "retained_xref_sites_to_exact_address";
    if control.cancelled() {
        report.stop_reason = SearchStopReason::Cancelled;
    } else {
        let analysis = project.analysis()?;
        if control.cancelled() {
            report.stop_reason = SearchStopReason::Cancelled;
        }
        let mut hits: BTreeMap<u64, Vec<rampage_analysis::discover::XrefKind>> = BTreeMap::new();
        // The same retained target index used by Project::xrefs(To(target)); never an immediate search.
        for xref in project.references_to(&analysis.program, target) {
            if control.cancelled() {
                report.stop_reason = SearchStopReason::Cancelled;
                break;
            }
            if report.budget.match_work == query.budget.match_work {
                report.stop_reason = SearchStopReason::MatchWorkBudget;
                break;
            }
            report.scanned_references += 1;
            report.budget.match_work += 1;
            if query.range.is_some_and(|range| xref.from < range.start || xref.from >= range.end) {
                continue;
            }
            let kinds = hits.entry(xref.from).or_default();
            if !kinds.contains(&xref.kind) {
                kinds.push(xref.kind);
            }
            if hits.len() > query.budget.results {
                report.stop_reason = SearchStopReason::ResultCap;
                break;
            }
        }
        report.total = hits.len();
        for (address, mut kinds) in hits.into_iter().take(query.budget.results).skip(query.offset).take(query.limit) {
            if control.cancelled() {
                report.stop_reason = SearchStopReason::Cancelled;
                break;
            }
            kinds.sort_unstable();
            let base = analysis.program.field_ref(address, target).map(crate::BaseEvidence::of);
            let (image_offset, file_offset) = hit_offsets(&spans, &report.source, address);
            report.hits.push(SearchHit {
                address,
                size: 0,
                image_offset,
                file_offset,
                function: if query.include_context { function_context(project, analysis, address) } else { None },
                evidence: SearchHitEvidence::Reference,
                target: Some(target),
                code: None,
                reference_kinds: kinds,
                base,
                loaded_by: None,
                field: None,
            });
        }
    }
    report.total_is_exact = report.stop_reason == SearchStopReason::Complete;
    report.truncated = !report.total_is_exact;
    report.cancelled = report.stop_reason == SearchStopReason::Cancelled;
    bytes_source_check(&project.binary)?;
    Ok(report)
}

#[cfg(test)]
#[path = "search/bytes_tests.rs"]
mod bytes_tests;
