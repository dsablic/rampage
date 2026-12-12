//! Typed transport selectors for the native search API. Immediates are never resolved as addresses.

use std::path::Path;

use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

use crate::search::{
    SearchBudget, SearchFieldAccess, SearchImmediate, SearchMode, SearchQuery, SearchRange, SearchReference,
    SearchStringEncoding, SearchTextEncoding,
};
use crate::{ApiError, Project};

pub const MAX_SEARCH_REQUEST_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum SearchAddress {
    Number(u64),
    Name(String),
}

impl SearchAddress {
    fn resolve(&self, project: &Project) -> Result<u64, ApiError> {
        match self {
            Self::Number(address) => Ok(*address),
            Self::Name(name) => project.resolve(name),
        }
    }
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchRequestRange {
    pub start: SearchAddress,
    pub end: SearchAddress,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SearchRequestReference {
    Address {
        target: SearchAddress,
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

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum SearchFieldOffset {
    Number(i64),
    Text(String),
}

impl SearchFieldOffset {
    /// A stored value: as an offset, or an unsigned number past `i64::MAX` ("0xffffffffffffffff"); a negative
    /// one in two's complement.
    fn value(&self) -> Result<u64, ApiError> {
        if let Self::Text(text) = self
            && let Ok(Some(crate::search::SearchValue::Unsigned(value))) =
                crate::search::bare_search_value(&Value::String(text.clone()))
        {
            return Ok(value);
        }
        self.offset().map(|value| value as u64)
    }

    /// A number, or a decimal, `0x` or negative string (never a name).
    fn offset(&self) -> Result<i64, ApiError> {
        let text = match self {
            Self::Number(offset) => return Ok(*offset),
            Self::Text(text) => text,
        };
        let refused = || ApiError::Invalid(format!("field {text:?} is not a number such as \"0x5c0\" or -8"));
        let parsed = crate::search::bare_search_value(&Value::String(text.clone())).map_err(|_| refused())?;
        match parsed.ok_or_else(refused)? {
            crate::search::SearchValue::Unsigned(value) => i64::try_from(value).map_err(|_| refused()),
            crate::search::SearchValue::Signed(value) => Ok(value),
        }
    }
}

/// A minimal `mode` of each kind, for an error that names a kind but misshapes it.
const MODE_EXAMPLES: [(&str, &str); 7] = [
    ("bytes", r#"{"kind": "bytes", "pattern": "00 00 7a 44"} (hex, ?? or nibble wildcards)"#),
    ("text", r#"{"kind": "text", "pattern": "hello", "encoding": "ascii"} (or utf16_le, utf16_be; "regex": true)"#),
    (
        "immediate",
        concat!(
            r#"{"kind": "immediate", "immediate": "0x3e8"} or "#,
            r#"{"kind": "immediate", "immediate": {"value": 1000, "width_bits": 32}}"#
        ),
    ),
    ("instruction", r#"{"kind": "instruction", "mnemonic": "bl*", "operands": "*"}"#),
    ("references", r#"{"kind": "references", "target": "0x1000"}"#),
    (
        "functions_referencing",
        concat!(
            r#"{"kind": "functions_referencing", "reference": {"kind": "string", "text": "hello"}} "#,
            r#"(encoding utf8 by default; or utf16_le, utf16_be); reference kinds: address {"target"}, "#,
            r#"string {"text", "encoding"?}, import {"name", "library"?}, constant {"immediate"}"#
        ),
    ),
    (
        "field",
        concat!(
            r#"{"kind": "field", "offset": "0x5c0", "access": "write"} (access any, read, write or address; "#,
            r#""value": 1 keeps stores of 1)"#
        ),
    ),
];

/// `mode`, with a misshaped one refused naming a minimal example of its kind (or the kinds, when the kind is
/// missing or unknown).
fn mode_with_example<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<SearchRequestMode, D::Error> {
    use serde::de::Error;
    let value = Value::deserialize(deserializer)?;
    let kind = value.get("kind").and_then(Value::as_str).map(str::to_owned);
    serde_json::from_value(value).map_err(|error| {
        let example = MODE_EXAMPLES.iter().find(|(name, _)| Some(*name) == kind.as_deref());
        match example {
            Some((_, example)) => D::Error::custom(format!("mode: {error}; e.g. {example}")),
            None => D::Error::custom(format!(
                "mode: {error}; mode.kind is one of {}, e.g. {}",
                MODE_EXAMPLES.map(|(name, _)| name).join(", "),
                MODE_EXAMPLES[2].1
            )),
        }
    })
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SearchRequestMode {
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
        target: SearchAddress,
    },
    FunctionsReferencing {
        reference: SearchRequestReference,
    },
    Field {
        /// Bytes from the base register, a number or string; decimal unless 0x (-8, "0x5c0").
        offset: SearchFieldOffset,
        /// any, read, write or address (add/lea forming it).
        #[serde(default)]
        access: SearchFieldAccess,
        /// Keep only stores of this constant.
        #[serde(default)]
        #[schemars(with = "SearchFieldOffset")]
        value: Option<SearchFieldOffset>,
        /// With value: unfixed stores too.
        #[serde(default)]
        unknown_values: bool,
        /// Only one class: its vtable or name.
        #[serde(default)]
        class: Option<String>,
    },
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchRequest {
    #[serde(deserialize_with = "mode_with_example")]
    pub mode: SearchRequestMode,
    /// Half-open; numbers, addresses or names.
    #[serde(default)]
    pub range: Option<SearchRequestRange>,
    /// Hit rows to skip, not a scan limit.
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_limit")]
    #[schemars(range(min = 1, max = 1000))]
    pub limit: usize,
    // Defaults true for transports; context names preserve native symbol provenance and truncation markers.
    #[serde(default = "default_context")]
    pub include_context: bool,
    #[serde(default)]
    pub budget: SearchRequestBudget,
}

/// A search's budgets; each left out takes its mode's default (a field search's are larger).
#[derive(Debug, Clone, Copy, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchRequestBudget {
    pub scan_bytes: Option<u64>,
    pub match_work: Option<u64>,
    pub instructions: Option<u64>,
    pub results: Option<usize>,
}

impl SearchRequestBudget {
    /// The budget for `mode`: the fields given, the mode's defaults for the rest.
    pub fn resolve(&self, mode: &SearchMode) -> SearchBudget {
        let most = SearchBudget::most(mode);
        SearchBudget {
            scan_bytes: self.scan_bytes.unwrap_or(most.scan_bytes),
            match_work: self.match_work.unwrap_or(most.match_work),
            instructions: self.instructions.unwrap_or(most.instructions),
            results: self.results.unwrap_or(most.results),
        }
    }
}

fn default_limit() -> usize {
    100
}

fn default_context() -> bool {
    true
}

impl SearchRequest {
    pub fn from_json(bytes: &[u8]) -> Result<Self, ApiError> {
        if bytes.len() > MAX_SEARCH_REQUEST_BYTES {
            return Err(ApiError::Invalid("search request exceeds 1 MiB".to_owned()));
        }
        serde_json::from_slice(bytes).map_err(|error| ApiError::Invalid(format!("invalid search request: {error}")))
    }

    /// Read a complete, stable bounded regular file using checked source descriptors, never target metadata.
    /// Platforms without the checked RangeSource reader can use an inline JSON request instead.
    pub fn from_file(path: &Path) -> Result<Self, ApiError> {
        let size = crate::range_source::RangeSource::open(path, 0, 0)?.size();
        if size > MAX_SEARCH_REQUEST_BYTES as u64 {
            return Err(ApiError::Invalid("search request exceeds 1 MiB".to_owned()));
        }
        let source = crate::range_source::RangeSource::open(path, 0, size as usize)?;
        if source.size() != size {
            return Err(ApiError::Unavailable("search request size changed while opening".to_owned()));
        }
        let bytes = source.read()?;
        source.revalidate()?;
        Self::from_json(&bytes)
    }

    pub fn resolve(&self, project: &Project) -> Result<SearchQuery, ApiError> {
        let mode = match &self.mode {
            SearchRequestMode::Bytes { pattern } => SearchMode::Bytes { pattern: pattern.clone() },
            SearchRequestMode::Text { pattern, encoding, regex } => {
                SearchMode::Text { pattern: pattern.clone(), encoding: *encoding, regex: *regex }
            }
            SearchRequestMode::Immediate { immediate } => SearchMode::Immediate { immediate: immediate.clone() },
            SearchRequestMode::Instruction { mnemonic, operands } => {
                SearchMode::Instruction { mnemonic: mnemonic.clone(), operands: operands.clone() }
            }
            SearchRequestMode::References { target } => SearchMode::References { target: target.resolve(project)? },
            SearchRequestMode::Field { offset, access, value, unknown_values, class } => SearchMode::Field {
                offset: offset.offset()?,
                access: *access,
                value: value.as_ref().map(SearchFieldOffset::value).transpose()?,
                unknown_values: *unknown_values,
                class: class.as_deref().map(|class| project.class_scope(class)).transpose()?,
            },
            SearchRequestMode::FunctionsReferencing { reference } => SearchMode::FunctionsReferencing {
                reference: match reference {
                    SearchRequestReference::Address { target } => {
                        SearchReference::Address { target: target.resolve(project)? }
                    }
                    SearchRequestReference::String { text, encoding } => {
                        SearchReference::String { text: text.clone(), encoding: *encoding }
                    }
                    SearchRequestReference::Import { name, library } => {
                        SearchReference::Import { name: name.clone(), library: library.clone() }
                    }
                    SearchRequestReference::Constant { immediate } => {
                        SearchReference::Constant { immediate: immediate.clone() }
                    }
                },
            },
        };
        let range = self
            .range
            .as_ref()
            .map(|range| {
                Ok::<_, ApiError>(SearchRange {
                    start: range.start.resolve(project)?,
                    end: range.end.resolve(project)?,
                })
            })
            .transpose()?;
        // A field search tests instruction text only: its default budgets cover a large image.
        let budget = self.budget.resolve(&mode);
        Ok(SearchQuery {
            mode,
            range,
            offset: self.offset,
            limit: self.limit,
            include_context: self.include_context,
            budget,
        })
    }
}

impl Project {
    /// Resolve typed transport selectors and return a complete byte-bounded page from one native search.
    pub fn search_page(&self, request: &SearchRequest) -> Result<Value, ApiError> {
        crate::tools::search_page::page(self, request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_field_mode_takes_hex_decimal_or_negative_offsets_and_defaults_to_any_access() {
        let request =
            SearchRequest::from_json(br#"{"mode": {"kind": "field", "offset": "0x5c0", "access": "write"}}"#).unwrap();
        let SearchRequestMode::Field { offset, access, .. } = &request.mode else { panic!("{request:?}") };
        assert_eq!((offset.offset().unwrap(), *access), (0x5c0, SearchFieldAccess::Write));
        let request = SearchRequest::from_json(br#"{"mode": {"kind": "field", "offset": 72}}"#).unwrap();
        let SearchRequestMode::Field { offset, access, .. } = &request.mode else { panic!("{request:?}") };
        assert_eq!((offset.offset().unwrap(), *access), (72, SearchFieldAccess::Any));
        assert_eq!(SearchFieldOffset::Text("-8".into()).offset().unwrap(), -8);
        assert_eq!(SearchFieldOffset::Text("16".into()).offset().unwrap(), 16);
        assert!(SearchFieldOffset::Text("this".into()).offset().is_err());
        let request = SearchRequest::from_json(br#"{"mode": {"kind": "field", "offset": -8}}"#).unwrap();
        let SearchRequestMode::Field { offset, .. } = &request.mode else { panic!("{request:?}") };
        assert_eq!(offset.offset().unwrap(), -8);
        let refused = SearchRequest::from_json(br#"{"mode": {"kind": "field", "offset": 8, "access": "both"}}"#)
            .unwrap_err()
            .to_string();
        assert!(refused.contains(r#""kind": "field""#), "{refused}");
        let request = SearchRequest::from_json(br#"{"mode": {"kind": "field", "offset": 0, "value": "0x1"}}"#).unwrap();
        let SearchRequestMode::Field { value, .. } = &request.mode else { panic!("{request:?}") };
        assert_eq!(value.as_ref().unwrap().value().unwrap(), 1);
        assert_eq!(SearchFieldOffset::Text("0xffffffffffffffff".into()).value().unwrap(), u64::MAX);
        assert_eq!(SearchFieldOffset::Number(-1).value().unwrap(), u64::MAX);
    }

    /// Twelfth field run: a field search stopped at a million instructions on a large app. Its own default budget
    /// is larger; other modes keep theirs, and the field maximum is enforced.
    #[test]
    fn a_field_search_defaults_to_its_own_larger_instruction_budget() {
        use crate::search::{MAX_FIELD_SEARCH_INSTRUCTIONS, MAX_SEARCH_INSTRUCTIONS, SearchBudget, validate_query};
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin/hello-x64.elf");
        let project = Project::new(rampage_loaders::Binary::open(path).unwrap());
        let resolve = |json: &str| SearchRequest::from_json(json.as_bytes()).unwrap().resolve(&project).unwrap();
        let field = resolve(r#"{"mode": {"kind": "field", "offset": 0, "value": 1, "unknown_values": true}}"#);
        assert_eq!(field.budget.instructions, MAX_FIELD_SEARCH_INSTRUCTIONS);
        assert!(matches!(field.mode, SearchMode::Field { unknown_values: true, .. }));
        assert!(validate_query(&field).is_ok());
        let chosen = resolve(r#"{"mode": {"kind": "field", "offset": 0}, "budget": {"instructions": 5}}"#);
        assert_eq!(chosen.budget.instructions, 5);
        // An explicit million is kept, not taken for the default.
        let million = resolve(r#"{"mode": {"kind": "field", "offset": 0}, "budget": {"instructions": 1000000}}"#);
        assert_eq!(million.budget.instructions, 1_000_000);
        assert_eq!(field.budget.match_work, crate::search::MAX_FIELD_SEARCH_MATCH_WORK);
        let other = resolve(r#"{"mode": {"kind": "instruction", "mnemonic": "ret"}}"#);
        assert_eq!(other.budget.instructions, MAX_SEARCH_INSTRUCTIONS);
        let over = SearchBudget { instructions: MAX_FIELD_SEARCH_INSTRUCTIONS + 1, ..SearchBudget::default() };
        assert!(validate_query(&SearchQuery { budget: over, ..field.clone() }).is_err());
        assert!(
            validate_query(&SearchQuery { budget: SearchBudget { instructions: 2_000_000, ..over }, ..other }).is_err()
        );
    }
}
