//! Queries and the rows they return.

use rampage_arch::Arch;
use rampage_loaders::{Format, Section, Segment};
use serde::{Deserialize, Serialize};

use crate::ApiError;
use crate::annotations::Field;

#[derive(Debug, Clone, Default, Deserialize, schemars::JsonSchema)]
pub struct FunctionsQuery {
    /// Only functions whose name contains this text (case-insensitive).
    pub name_contains: Option<String>,
    /// Lowest start address.
    pub from: Option<String>,
    /// Start addresses below this.
    pub to: Option<String>,
    /// Rows to skip.
    pub offset: Option<usize>,
    /// Most rows to return.
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Default, Deserialize, schemars::JsonSchema)]
pub struct ListQuery {
    /// Only entries whose name or library contains this text (case-insensitive).
    pub contains: Option<String>,
    /// Rows to skip.
    pub offset: Option<usize>,
    /// Most rows to return.
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Default, Deserialize, schemars::JsonSchema)]
pub struct StringsQuery {
    /// Minimum length in characters (default 4).
    pub min_len: Option<usize>,
    /// Only strings containing this text or any of a list (case-insensitive).
    pub contains: Option<Fragments>,
    /// Only strings of this shape; device: names a /dev/ node.
    pub kind: Option<rampage_capabilities::text_kinds::TextKind>,
    /// Rows to skip.
    pub offset: Option<usize>,
    /// Most rows to return.
    pub limit: Option<usize>,
    /// Add referencing functions (4, counted).
    #[serde(default)]
    pub refs: bool,
}

#[derive(Debug, Serialize)]
pub struct Page<T> {
    pub total: usize,
    pub offset: usize,
    pub items: Vec<T>,
}

impl<T> Page<T> {
    /// The `limit` items after the first `offset`, out of everything `items` yields.
    pub(crate) fn of(items: impl IntoIterator<Item = T>, offset: Option<usize>, limit: Option<usize>) -> Self {
        let offset = offset.unwrap_or(0);
        let limit = limit.unwrap_or(usize::MAX);
        let mut total = 0;
        let mut window = Vec::new();
        for item in items {
            if total >= offset && window.len() < limit {
                window.push(item);
            }
            total += 1;
        }
        Page { total, offset: offset.min(total), items: window }
    }

    pub(crate) fn map<U>(self, convert: impl FnMut(T) -> U) -> Page<U> {
        Page { total: self.total, offset: self.offset, items: self.items.into_iter().map(convert).collect() }
    }
}

/// A page of a list fitted to the tool-result JSON budget as well as to `limit`: whole items only, and always at
/// least the first one (a first item too large for the budget is an error, so paging always progresses).
#[derive(Debug, Serialize)]
pub struct FittedPage<T> {
    pub total: usize,
    pub offset: usize,
    pub items: Vec<T>,
    /// Where the next page starts; `None` on the last page.
    pub next_offset: Option<usize>,
    /// Whether the JSON byte budget, not `limit`, ended the page.
    pub byte_capped: bool,
}

impl<T: Serialize> FittedPage<T> {
    /// An empty page, standing in for the real one while the rest of a result is measured.
    pub(crate) fn empty() -> Self {
        Self { total: 0, offset: 0, items: Vec::new(), next_offset: None, byte_capped: false }
    }

    /// The items after the first `offset` of `items`, as many as `limit` allows and fit `budget` JSON bytes.
    pub(crate) fn of(
        items: Vec<T>,
        offset: Option<usize>,
        limit: Option<usize>,
        budget: usize,
    ) -> Result<Self, ApiError> {
        let total = items.len();
        let offset = offset.unwrap_or(0).min(total);
        Self::fit(total, offset, limit, budget, items.into_iter().skip(offset))
    }

    /// Like [`FittedPage::of`] for `rest`, the items of a `total`-long list from `offset` on, produced lazily.
    pub(crate) fn fit(
        total: usize,
        offset: usize,
        limit: Option<usize>,
        budget: usize,
        rest: impl IntoIterator<Item = T>,
    ) -> Result<Self, ApiError> {
        let window = fit_window(rest, limit.unwrap_or(usize::MAX), budget)?;
        let next = offset.saturating_add(window.items.len());
        Ok(Self {
            total,
            offset,
            next_offset: (next < total).then_some(next),
            items: window.items,
            byte_capped: window.byte_capped,
        })
    }
}

/// The items of one page and whether the byte budget ended it.
pub(crate) struct Window<T> {
    pub items: Vec<T>,
    pub byte_capped: bool,
}

/// Bytes kept free beside a measured header for the paging numbers it does not hold yet.
const PAGING_SLACK: usize = 96;

/// The JSON bytes a result's list items may take once `header` (the result without them) is in it.
pub(crate) fn item_budget(header: &impl Serialize) -> Result<usize, ApiError> {
    crate::tools::MAX_RESULT_CHARS
        .checked_sub(json_size(header)? + PAGING_SLACK)
        .ok_or_else(|| ApiError::Invalid("the result's fixed fields exceed its JSON byte budget".to_owned()))
}

/// At most `limit` items from the start of `items`, as many whole ones as fit `budget` JSON bytes. A first item
/// that cannot fit is an error rather than an empty page, so paging always progresses.
pub(crate) fn fit_window<T: Serialize>(
    items: impl IntoIterator<Item = T>,
    limit: usize,
    budget: usize,
) -> Result<Window<T>, ApiError> {
    let mut window = Window { items: Vec::new(), byte_capped: false };
    let mut used = 0;
    for item in items.into_iter().take(limit) {
        // One more byte for the separating comma.
        let size = json_size(&item)? + 1;
        if used + size > budget {
            if window.items.is_empty() {
                return Err(ApiError::Invalid(format!(
                    "one item is {size} JSON bytes, over the {budget} this result has room for"
                )));
            }
            window.byte_capped = true;
            break;
        }
        used += size;
        window.items.push(item);
    }
    Ok(window)
}

/// The compact JSON length of `value`, as a tool result is sent.
pub(crate) fn json_size(value: &impl Serialize) -> Result<usize, ApiError> {
    serde_json::to_vec(value)
        .map(|bytes| bytes.len())
        .map_err(|error| ApiError::Invalid(format!("result is not JSON-serializable: {error}")))
}

/// How a unit enum variant (a kind, a confidence) reads in JSON, so text output uses the same words.
pub fn label(value: &impl Serialize) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(text)) => text,
        Ok(other) => other.to_string(),
        Err(_) => "?".to_owned(),
    }
}

/// A case-insensitive substring filter matching any of its needles; without needles it matches everything.
pub(crate) struct Matcher(Option<Vec<String>>);

impl Matcher {
    pub(crate) fn new(needle: Option<&str>) -> Self {
        Self(needle.map(|needle| vec![needle.to_lowercase()]))
    }

    /// Matches text containing any of `fragments`.
    pub(crate) fn any(fragments: Option<&Fragments>) -> Self {
        Self(fragments.map(|fragments| fragments.0.iter().map(|needle| needle.to_lowercase()).collect()))
    }

    pub(crate) fn is_everything(&self) -> bool {
        self.0.is_none()
    }

    pub(crate) fn matches(&self, text: &str) -> bool {
        let Some(needles) = &self.0 else { return true };
        let text = text.to_lowercase();
        needles.iter().any(|needle| text.contains(needle.as_str()))
    }

    /// Where in `text` (a byte offset into its lowercase form) a needle first matches.
    pub(crate) fn first_match(&self, text: &str) -> Option<usize> {
        let text = text.to_lowercase();
        self.0
            .as_ref()?
            .iter()
            .filter(|needle| !needle.is_empty())
            .filter_map(|needle| text.find(needle.as_str()))
            .min()
    }
}

/// One text fragment or several: a filter keeps text containing any of them (case-insensitive).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fragments(pub Vec<String>);

impl From<&str> for Fragments {
    fn from(text: &str) -> Self {
        Self(vec![text.to_owned()])
    }
}

impl From<String> for Fragments {
    fn from(text: String) -> Self {
        Self(vec![text])
    }
}

impl<'de> Deserialize<'de> for Fragments {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum OneOrMany {
            One(String),
            Many(Vec<String>),
        }
        let fragments = match OneOrMany::deserialize(deserializer)
            .map_err(|_| serde::de::Error::custom("contains is a string or a list of strings"))?
        {
            OneOrMany::One(text) => vec![text],
            OneOrMany::Many(texts) => {
                if texts.is_empty() || texts.len() > MAX_FRAGMENTS {
                    return Err(serde::de::Error::custom(format!("contains lists 1..={MAX_FRAGMENTS} fragments")));
                }
                // An empty fragment would match every string, hiding the others.
                if texts.iter().any(String::is_empty) {
                    return Err(serde::de::Error::custom("a contains fragment is empty"));
                }
                texts
            }
        };
        Ok(Self(fragments))
    }
}

/// Fragments one `contains` list holds at most.
pub const MAX_FRAGMENTS: usize = 32;

impl schemars::JsonSchema for Fragments {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Fragments".into()
    }

    fn inline_schema() -> bool {
        true
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({"type": ["string", "array"], "items": {"type": "string"}, "minItems": 1, "maxItems": 32})
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn labels_match_the_json() {
        assert_eq!(super::label(&rampage_loaders::dotnet::BodyKind::Il), "il");
        assert_eq!(super::label(&rampage_detect::Kind::Packer), "packer");
        assert_eq!(super::label(&rampage_detect::Kind::Runtime), "runtime");
        assert_eq!(super::label(&3), "3");
    }

    #[test]
    fn fitted_pages_hold_whole_items_within_the_budget() {
        let items: Vec<String> = (0..10).map(|index| format!("{index}{}", "x".repeat(98))).collect();
        // Each item is 101 JSON bytes plus a comma.
        let page = super::FittedPage::of(items.clone(), Some(2), Some(5), 350).unwrap();
        assert_eq!((page.items.len(), page.byte_capped, page.next_offset, page.total), (3, true, Some(5), 10));
        assert!(page.items[0].starts_with('2'));
        let page = super::FittedPage::of(items.clone(), Some(8), None, 10_000).unwrap();
        assert_eq!((page.items.len(), page.byte_capped, page.next_offset), (2, false, None));
        let page = super::FittedPage::of(items.clone(), Some(20), None, 10_000).unwrap();
        assert_eq!((page.offset, page.items.len(), page.next_offset), (10, 0, None));
        let error = super::FittedPage::of(items, None, None, 50).unwrap_err();
        assert!(error.to_string().contains("one item is 102 JSON bytes"), "{error}");
    }
}

#[derive(Debug, Serialize)]
pub struct Summary<'a> {
    pub format: Format,
    pub arch: Arch,
    pub slices: &'a [Arch],
    /// Where the image lies in the outer file, when it was opened at an offset.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub embedded: Option<rampage_loaders::Embedded>,
    /// The static archive member this image is (opened as `libfoo.a(member.o)`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archive_member: Option<&'a rampage_loaders::ar::Member>,
    /// A relocatable object's layout: where its sections start, its externs, and the relocations applied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relocatable: Option<RelocatableSummary<'a>>,
    /// A MIPS ELF's ISA revision, ABI, floating point and extensions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mips: Option<rampage_loaders::MipsIsa>,
    #[serde(serialize_with = "rampage_arch::hex::optional_address")]
    pub entry: Option<u64>,
    pub segments: &'a [Segment],
    pub sections: &'a [Section],
    pub symbols: usize,
    pub imports: usize,
    pub exports: usize,
    pub function_starts: usize,
    pub warnings: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provenance: Option<&'a str>,
    #[serde(skip_serializing_if = "<[rampage_loaders::snapshot::SnapshotModule]>::is_empty")]
    pub snapshot_modules: &'a [rampage_loaders::snapshot::SnapshotModule],
    #[serde(skip_serializing_if = "<[rampage_loaders::snapshot::SnapshotRegister]>::is_empty")]
    pub snapshot_registers: &'a [rampage_loaders::snapshot::SnapshotRegister],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot_target: Option<&'a rampage_loaders::snapshot::SnapshotTarget>,
    /// A Raw Project's asserted interpretation, with vector-table evidence when seeding was requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw: Option<RawSummary<'a>>,
    /// The persistent analysis store's part in this project's analysis (hit, miss, pending, disabled, ...).
    pub analysis_store: crate::AnalysisStoreStatus,
    /// Code regions judged encrypted or packed (high entropy and a poor decode), which discovery does not explore.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub encrypted_or_packed_code: Vec<rampage_analysis::code_integrity::CodeRegion>,
    /// Raw projects whose base looks wrong (`raw.base_check`), or whose discovery found very few functions for
    /// their code: what to try next.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

/// How a relocatable object was laid out and relocated (see `rampage_loaders::relocatable`).
#[derive(Debug, Serialize)]
pub struct RelocatableSummary<'a> {
    /// The address the first allocated section starts at; sections follow in file order, each aligned.
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub base: u64,
    /// Undefined symbols, each given a slot in the `extern` segment.
    pub externs: usize,
    /// Relocations applied into the loaded bytes.
    pub relocations_applied: usize,
    /// Relocation types left unapplied, once per type: their fields hold the file's bytes.
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    pub unsupported: &'a [rampage_loaders::relocatable::UnsupportedRelocation],
    /// COMDAT sections (COFF `IMAGE_SCN_LNK_COMDAT`, ELF groups), laid out like any other section.
    #[serde(skip_serializing_if = "is_zero")]
    pub comdats: usize,
    /// A COFF object's linker directives (`.drectve`: `/DEFAULTLIB:...`, `/EXPORT:...`).
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    pub directives: &'a [String],
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

/// A page of [`FunctionRow`]s, with the code regions discovery did not explore because they are judged encrypted
/// or packed: no function in the page lies in one.
#[derive(Debug, Serialize)]
pub struct FunctionsPage {
    #[serde(flatten)]
    pub page: Page<FunctionRow>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unexplored_code: Vec<UnexploredCode>,
    /// Raw projects whose discovery found very few functions for their code: what to try next.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
    /// Code in an instruction set rampage does not decode (microMIPS, 64-bit MIPS16e), and Raw projects whose
    /// pointer-table scan ran automatically because discovery was sparse: what ran and why.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// A code region judged encrypted or packed, and the metadata entry points (symbols, exports, the entry point,
/// function starts) that lie in it, which are real starts whose bytes are not yet code.
#[derive(Debug, Serialize)]
pub struct UnexploredCode {
    #[serde(flatten)]
    pub region: rampage_analysis::code_integrity::CodeRegion,
    /// How many lie in the region.
    pub known_entry_points: usize,
    /// The first of those the query selects, by address.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub entry_points: Vec<UnexploredEntry>,
    pub note: String,
}

/// An entry point whose code cannot be read yet.
#[derive(Debug, Serialize)]
pub struct UnexploredEntry {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    pub name: String,
}

#[derive(Debug, Serialize)]
pub struct RawSummary<'a> {
    pub profile: rampage_loaders::RawProfile,
    /// Base address and byte count of the primary code region, `regions[0]`.
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub base_address: u64,
    pub length: u64,
    /// Discovery seeds, supplied, vector-table handlers and pointer-table targets together (the entry is counted
    /// separately).
    pub seed_count: usize,
    /// Every mapped region, the primary code region first: kind, mapping, SHA-256 of its bytes and where they came
    /// from (a file range, a decoder provider's receipt, record data, or nothing for unbacked RAM).
    pub regions: std::borrow::Cow<'a, [rampage_loaders::RawRegionInfo]>,
    /// Intel HEX or S-record input: the format, data records read and the verdict on the start-address record.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub records: Option<&'a rampage_loaders::RawRecordsEvidence>,
    /// An ESP32/ESP8266 app image (`format: esp`): chip, ABI, flash settings, every segment with the memory it
    /// loads into, the checksum and appended SHA-256 checks, and esp_app_desc (project, version, IDF version, build
    /// date).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub esp: Option<&'a rampage_loaders::esp::EspImage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vector_table: Option<&'a rampage_loaders::raw_vectors::VectorTable>,
    /// A/R profiles with `vector_table`: the eight exception vector slots, each with its branch, handler, state and
    /// verdict.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exception_vectors: Option<&'a rampage_loaders::raw_exceptions::ExceptionVectors>,
    /// A/R profiles without `vector_table`: that no vectors were read, and how to read them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exception_vectors_note: Option<&'static str>,
    /// Pointer tables found when seeding from them was requested, or ran automatically (`automatic`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pointer_tables: Option<RawPointerTables<'a>>,
    /// Cortex-M: the copies and zero fills the reset code makes, and which were mapped at their run addresses.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scatter_load: Option<&'a rampage_loaders::raw_scatter::ScatterLoad>,
    /// Cortex-M, from a byte range: whether `base_address` fits the image (pointer words and reset-code constants
    /// that land inside under it, compared with the best load-address candidates), and the better base when it
    /// looks wrong.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_check: Option<&'a rampage_loaders::raw_base::BaseCheck>,
    /// Cortex-M: CRC routines integrity_checks inferred from their polynomial literal loads outside every discovered
    /// function, seeded into discovery so they are functions (decompile, lock_mechanisms); each with its evidence.
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    pub inferred_seeds: &'a [InferredSeed],
    /// Cortex-M, once discovery has run: the first functions worth reading, each with why (the reset handler, the
    /// copied code scatter-load jumps into, find_main's candidate, the largest init routines, inferred CRC routines).
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    pub starting_points: &'a [StartingPoint],
    /// Cortex-M, once discovery has run: what the record pass seeded from code pointers in data records (`seeds`,
    /// `rounds`), its work (record words read and instructions decoded) and whether its budget ran out.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record_seeds: Option<RecordSeedsRow>,
    /// Why the reopen with inferred CRC seeds could not be admitted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inferred_seeds_refused: Option<&'a str>,
}

/// `exception_vectors_note` of an A/R-profile Raw image opened without `vector_table`.
pub const EXCEPTION_VECTORS_NOT_READ: &str = "no exception vectors read: pass vector_table in raw (true for the table \
                                              at the base, or its address) to read the eight slots and seed their \
                                              handlers";

/// The note for a Raw image whose A/R exception vectors were not read; none on other profiles or when they were.
pub fn exception_vectors_note(raw: &rampage_loaders::RawCodeImage) -> Option<&'static str> {
    (raw.profile().a_profile() && raw.exception_vectors().is_none()).then_some(EXCEPTION_VECTORS_NOT_READ)
}

/// The record pass of a Raw Cortex-M discovery, summarised.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecordSeedsRow {
    pub seeds: usize,
    pub rounds: u8,
    pub work: u64,
    pub truncated: bool,
}

/// A function worth reading first, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StartingPoint {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    pub name: String,
    pub reasons: Vec<String>,
}

/// A function start seeded from evidence in the code rather than from the selector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InferredSeed {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    pub kind: InferredSeedKind,
    pub reason: String,
}

/// What evidence seeded an [`InferredSeed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InferredSeedKind {
    /// A CRC routine around a polynomial literal no discovered code references.
    CrcRoutine,
    /// Code that calls an inferred routine with a Thumb `bl`.
    CrcCaller,
}

/// A Raw project's pointer tables, with why they were scanned when the selector left `pointer_tables` unset.
#[derive(Debug, Serialize)]
pub struct RawPointerTables<'a> {
    /// Absent when an automatic scan was refused or accepted no table (`automatic` says which).
    #[serde(flatten)]
    pub tables: Option<&'a rampage_loaders::raw_pointers::PointerTables>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub automatic: Option<&'a PointerTablesAuto>,
}

/// A sparse Raw discovery: the functions found, the bytes of backed code, and the bytes their bodies cover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawCoverage {
    pub functions: usize,
    pub code_bytes: u64,
    pub covered_bytes: u64,
}

/// Why a Cortex-M Raw project whose selector left `pointer_tables` unset scanned for pointer tables: discovery
/// from the entry, seeds, vector table, scatter-load jump and data records found fewer than one function per 16 KiB
/// of code, or bodies covering under a quarter of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PointerTablesAuto {
    /// Functions discovery found before the scan.
    pub functions_before: usize,
    /// Bytes of code in backed code regions.
    pub code_bytes: u64,
    /// Bytes of that code the functions found before the scan cover.
    pub covered_bytes: u64,
    /// Whether the scan's seeds were used: false when it accepted no table or admitting its seeds failed, and the
    /// project kept the sparse discovery (the interpretation of `pointer_tables` false).
    pub applied: bool,
    /// `applied`, `found_none` (the scan ran and accepted no table) or `refused` (`refused` says why).
    pub outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct FunctionRow {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    pub name: String,
    /// Bytes covered by the function's blocks.
    pub size: u64,
    pub blocks: usize,
    pub instructions: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportRow {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub library: Option<String>,
    pub name: String,
    /// Where the loader stores the import's address, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(serialize_with = "rampage_arch::hex::optional_address")]
    pub slot: Option<u64>,
    /// The stub code calls the import through (an ELF PLT entry), when there is one: `xrefs` `to` it, or to the
    /// import's name, lists the callers.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(serialize_with = "rampage_arch::hex::optional_address")]
    pub stub: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Annotation {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    pub text: String,
}

/// The user's names and comments.
#[derive(Debug, Clone, Serialize)]
pub struct AnnotationList {
    /// Why the annotations may not fit this image, such as having been made on another build of it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub names: Vec<Annotation>,
    pub comments: Vec<Annotation>,
    pub signatures: Vec<Annotation>,
    pub types: Vec<Annotation>,
    pub globals: Vec<Annotation>,
    pub local_names: Vec<Annotation>,
    pub local_types: Vec<Annotation>,
    pub type_library: Vec<Annotation>,
    pub data_types: Vec<Annotation>,
    pub operand_types: Vec<Annotation>,
    pub type_hints: Vec<Annotation>,
    pub debug_types: Vec<Annotation>,
}

/// The outcome of a rename or comment.
#[derive(Debug, Clone, Serialize)]
pub struct EditResult {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    pub field: Field,
    /// The value now set, or `None` when it was removed.
    pub value: Option<String>,
    /// False when the value was already set.
    pub changed: bool,
}
