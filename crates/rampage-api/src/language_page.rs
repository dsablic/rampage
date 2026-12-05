//! `language_metadata`'s result: the language report, with its Swift part reduced to counts and one byte-bounded
//! page of one list, so a large Swift binary's metadata never overruns the result cap.

use rampage_loaders::swift::{SwiftConformance, SwiftField, SwiftProtocol, SwiftReport, SwiftRequirement, SwiftType};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ApiError;
use crate::rows::{fit_window, json_size};

/// Items per page by default, and at most.
const DEFAULT_LIMIT: usize = 50;
const MAX_LIMIT: usize = 200;
/// JSON bytes the Swift page's items may take.
const PAGE_BUDGET: usize = 24_000;
/// Fields of a type and requirements of a protocol listed in one page row; the rest are counted.
const MAX_ROW_ENTRIES: usize = 32;
/// Swift warnings listed; the rest are counted.
const MAX_WARNINGS: usize = 16;

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct LanguageMetadataArgs {
    /// Swift list (default types).
    swift: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
}

#[derive(Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum SwiftList {
    Types,
    Conformances,
    Protocols,
}

#[derive(Serialize)]
struct SwiftPage {
    types_total: usize,
    conformances_total: usize,
    protocols_total: usize,
    /// Functions the metadata names (accessors and witnesses); they appear as function names.
    named_functions: usize,
    list: SwiftList,
    offset: usize,
    items: Vec<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_offset: Option<usize>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    byte_capped: bool,
    warnings: Vec<String>,
    warnings_total: usize,
}

/// A type row: at most [`MAX_ROW_ENTRIES`] fields.
#[derive(Serialize)]
struct TypeRow<'a> {
    #[serde(flatten)]
    ty: &'a SwiftType,
    #[serde(skip_serializing_if = "Option::is_none")]
    fields_total: Option<usize>,
}

/// A protocol row: at most [`MAX_ROW_ENTRIES`] requirements.
#[derive(Serialize)]
struct ProtocolRow<'a> {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    address: u64,
    name: &'a str,
    requirements: &'a [SwiftRequirement],
    #[serde(skip_serializing_if = "Option::is_none")]
    requirements_total: Option<usize>,
    associated_types: &'a [String],
}

pub(crate) fn language_metadata(
    binary: &rampage_loaders::Binary,
    args: LanguageMetadataArgs,
) -> Result<Value, ApiError> {
    let mut metadata = rampage_analysis::language::metadata(binary);
    let report = std::mem::take(&mut metadata.swift);
    let page = swift_page(report, &args)?;
    let mut value = serde_json::to_value(&metadata).map_err(|error| ApiError::Invalid(error.to_string()))?;
    value["swift"] = serde_json::to_value(page).map_err(|error| ApiError::Invalid(error.to_string()))?;
    fit_result(&mut value);
    Ok(value)
}

/// The lists outside the Swift page that a large binary can fill past the result cap, in the order they are cut.
const CUT_LISTS: &[&[&str]] =
    &[&["selectors"], &["symbols"], &["objc", "classes"], &["objc", "categories"], &["objc", "warnings"]];

/// Cuts [`CUT_LISTS`] from their ends until the result fits [`crate::tools::MAX_RESULT_CHARS`], recording each cut
/// list's full length as `<list>_total` beside it and `truncated: true`, so the Swift page is never cut off.
fn fit_result(value: &mut Value) {
    let budget = crate::tools::MAX_RESULT_CHARS - 512;
    let mut size = value.to_string().len();
    for path in CUT_LISTS {
        if size <= budget {
            return;
        }
        let (parent, key) = path.split_at(path.len() - 1);
        let Some(object) = parent.iter().try_fold(&mut *value, |node, part| node.get_mut(*part)) else { continue };
        let Some(list) = object.get_mut(key[0]).and_then(Value::as_array_mut) else { continue };
        let total = list.len();
        let mut excess = size - budget;
        while excess > 0
            && let Some(last) = list.pop()
        {
            excess = excess.saturating_sub(last.to_string().len() + 1);
        }
        if list.len() < total {
            object[format!("{}_total", key[0])] = total.into();
            value["truncated"] = true.into();
        }
        size = value.to_string().len();
    }
}

fn swift_page(mut report: SwiftReport, args: &LanguageMetadataArgs) -> Result<SwiftPage, ApiError> {
    let list = match args.swift.as_deref() {
        None | Some("types") => SwiftList::Types,
        Some("conformances") => SwiftList::Conformances,
        Some("protocols") => SwiftList::Protocols,
        Some(other) => {
            return Err(ApiError::Invalid(format!(
                "language_metadata swift must be types, conformances or protocols, not {other:?}"
            )));
        }
    };
    let offset = args.offset.unwrap_or(0);
    let limit = args.limit.unwrap_or(DEFAULT_LIMIT);
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(ApiError::Invalid(format!("language_metadata limit must be 1..={MAX_LIMIT}")));
    }
    let named_functions = report.function_names().len();
    let warnings_total = report.warnings.len();
    report.warnings.truncate(MAX_WARNINGS);
    let (items, total, byte_capped) = match list {
        SwiftList::Types => {
            let rows = report.types.iter_mut().skip(offset).take(limit).map(|ty| {
                let total = ty.fields.len();
                ty.fields.truncate(MAX_ROW_ENTRIES);
                type_row(ty, total)
            });
            let window = fit_window(rows.collect::<Result<Vec<_>, _>>()?, limit, PAGE_BUDGET)?;
            (window.items, report.types.len(), window.byte_capped)
        }
        SwiftList::Conformances => {
            let rows = report.conformances.iter().skip(offset).take(limit).map(conformance_row);
            let window = fit_window(rows.collect::<Result<Vec<_>, _>>()?, limit, PAGE_BUDGET)?;
            (window.items, report.conformances.len(), window.byte_capped)
        }
        SwiftList::Protocols => {
            let rows = report.protocols.iter().skip(offset).take(limit).map(protocol_row);
            let window = fit_window(rows.collect::<Result<Vec<_>, _>>()?, limit, PAGE_BUDGET)?;
            (window.items, report.protocols.len(), window.byte_capped)
        }
    };
    let next = offset.saturating_add(items.len());
    Ok(SwiftPage {
        types_total: report.types.len(),
        conformances_total: report.conformances.len(),
        protocols_total: report.protocols.len(),
        named_functions,
        list,
        offset,
        next_offset: (next < total).then_some(next),
        items,
        byte_capped,
        warnings: report.warnings,
        warnings_total,
    })
}

fn to_value(row: &impl Serialize) -> Result<Value, ApiError> {
    serde_json::to_value(row).map_err(|error| ApiError::Invalid(error.to_string()))
}

/// A row no bigger than a fraction of the page, so every page holds at least one: a type whose fields would not
/// fit lists none (its `fields_total` says how many it has).
fn type_row(ty: &mut SwiftType, total: usize) -> Result<Value, ApiError> {
    let fields_total = (total > ty.fields.len()).then_some(total);
    let row = TypeRow { ty, fields_total };
    if json_size(&row)? <= PAGE_BUDGET / 4 {
        return to_value(&row);
    }
    let fields: Vec<SwiftField> = std::mem::take(&mut ty.fields);
    let value = to_value(&TypeRow { ty, fields_total: Some(total) });
    ty.fields = fields;
    value
}

fn conformance_row(conformance: &SwiftConformance) -> Result<Value, ApiError> {
    to_value(conformance)
}

fn protocol_row(protocol: &SwiftProtocol) -> Result<Value, ApiError> {
    let shown = protocol.requirements.len().min(MAX_ROW_ENTRIES);
    let associated = if protocol.associated_types.len() > MAX_ROW_ENTRIES {
        &protocol.associated_types[..MAX_ROW_ENTRIES]
    } else {
        &protocol.associated_types[..]
    };
    to_value(&ProtocolRow {
        address: protocol.address,
        name: &protocol.name,
        requirements: &protocol.requirements[..shown],
        requirements_total: (protocol.requirements.len() > shown).then_some(protocol.requirements.len()),
        associated_types: associated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: Option<&str>, offset: Option<usize>, limit: Option<usize>) -> LanguageMetadataArgs {
        LanguageMetadataArgs { swift: list.map(str::to_owned), offset, limit }
    }

    fn big_report() -> SwiftReport {
        let field = |index: usize| SwiftField {
            name: format!("field{index}"),
            type_name: Some("Swift.Dictionary<Swift.String, Swift.Array<Swift.Int>>".repeat(20)),
            var: true,
            indirect: false,
        };
        let ty = |index: usize| SwiftType {
            address: 0x1000 + index as u64,
            kind: "struct",
            name: format!("Main.Type{index}"),
            local: false,
            generic_params: 0,
            superclass: None,
            fields: (0..200).map(field).collect(),
            metadata_accessor: None,
        };
        SwiftReport {
            types: (0..400).map(ty).collect(),
            warnings: (0..256).map(|index| format!("warning {index}")).collect(),
            ..SwiftReport::default()
        }
    }

    #[test]
    fn long_lists_beside_the_swift_page_are_cut_to_fit() {
        let selectors: Vec<Value> =
            (0..20_000).map(|index| serde_json::json!({ "name": format!("sel{index}") })).collect();
        let mut value = serde_json::json!({
            "symbols": [], "selectors": selectors, "objc": { "classes": [], "categories": [], "warnings": [] },
            "swift": { "types_total": 1 }, "limitations": [],
        });
        fit_result(&mut value);
        assert!(value.to_string().len() <= crate::tools::MAX_RESULT_CHARS);
        assert_eq!((value["selectors_total"].as_u64(), value["truncated"].as_bool()), (Some(20_000), Some(true)));
        assert_eq!(value["swift"]["types_total"], 1);
    }

    #[test]
    fn pages_stay_within_the_budget_and_continue() {
        let page = swift_page(big_report(), &args(None, None, None)).unwrap();
        assert!(json_size(&page).unwrap() < PAGE_BUDGET + 2_000);
        assert_eq!((page.types_total, page.warnings.len(), page.warnings_total), (400, MAX_WARNINGS, 256));
        assert!(!page.items.is_empty());
        assert_eq!(page.items[0]["fields_total"], 200);
        let next = page.next_offset.unwrap();
        let later = swift_page(big_report(), &args(Some("types"), Some(next), Some(200))).unwrap();
        assert_eq!(later.offset, next);
        assert_eq!(later.items[0]["name"], format!("Main.Type{next}"));
        let past = swift_page(big_report(), &args(Some("protocols"), Some(5), None)).unwrap();
        assert!(past.items.is_empty() && past.next_offset.is_none());
        assert!(swift_page(big_report(), &args(None, None, Some(0))).is_err());
        assert!(swift_page(big_report(), &args(Some("fields"), None, None)).is_err());
    }
}
