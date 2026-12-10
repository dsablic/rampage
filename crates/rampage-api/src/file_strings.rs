//! `list_strings` on a file with no executable header (a decompressed kernel, a bootloader blob, a data dump): the
//! printable runs of the file's own bytes, by file offset, since nothing maps them to addresses.

use std::io::Read;
use std::path::Path;

use rampage_analysis::strings::{Encoding, scan_bytes};
use serde_json::{Value, json};

use crate::rows::{Matcher, Page, StringsQuery};

/// The most bytes read from the start of the file: past a decompressed kernel's size, short of what would hold
/// tens of millions of strings in memory at once.
pub const MAX_FILE_STRINGS_BYTES: u64 = 64 << 20;

/// Whether `list_strings` on `path`, which has no executable header, reads the file's bytes: when no format of its
/// own has better tools, or for a device tree or FIT image, whose strings (and a FIT's kernel's) are worth having
/// beside `fs_list`'s nodes.
pub fn reads_file_bytes(path: &Path) -> bool {
    !crate::headerless_format_known(path) || rampage_unpack::sniff(path) == Some(rampage_unpack::Format::DeviceTree)
}

const DEFAULT_MIN_LEN: usize = 4;

/// The strings of the file at `path` for a `list_strings` call with `arguments`, its open error `reason` kept as
/// the note's first sentence.
pub fn file_strings(path: &Path, arguments: &Value, reason: &str) -> Result<Value, String> {
    if let Some(unknown) = arguments.as_object().and_then(|fields| {
        fields.keys().find(|key| !["min_len", "contains", "kind", "offset", "limit"].contains(&key.as_str()))
    }) {
        return Err(format!("invalid arguments for list_strings: unknown field `{unknown}`"));
    }
    let mut query: StringsQuery = serde_json::from_value(arguments.clone())
        .map_err(|error| format!("invalid arguments for list_strings: {error}"))?;
    query.limit = crate::tools::page_limit(query.limit);
    let file = std::fs::File::open(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let size = file.metadata().map_err(|error| format!("{}: {error}", path.display()))?.len();
    let mut bytes = Vec::new();
    file.take(MAX_FILE_STRINGS_BYTES)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    let min_len = query.min_len.unwrap_or(DEFAULT_MIN_LEN);
    let matcher = Matcher::new(query.contains.as_deref());
    let needle = query.contains.as_deref().map(str::to_lowercase);
    let found = scan_bytes(&bytes, 0, min_len)
        .into_iter()
        .filter(|string| matcher.matches(&string.text) && query.kind.is_none_or(|kind| kind.matches(&string.text)));
    let page = Page::of(found, query.offset, query.limit);
    let items: Vec<Value> = page
        .items
        .iter()
        .map(|string| {
            let unit = if string.encoding == Encoding::Utf16Le { 2 } else { 1 };
            let mut text = string.text.clone();
            let chars = crate::project::cap_string_text(&mut text);
            let mut row = json!({
                "file_offset": string.address,
                "encoding": string.encoding,
                "text": text,
            });
            if let Some(chars) = chars {
                row["text_chars"] = json!(chars);
            }
            // Strings are ASCII here, so a character index is a byte (or UTF-16 unit) index.
            if let Some(at) = needle.as_deref().and_then(|needle| string.text.to_lowercase().find(needle)) {
                row["match_offset"] = json!(string.address + (at * unit) as u64);
            }
            row
        })
        .collect();
    let mut notes = vec![format!(
        "{reason}. Read as the file's own bytes instead: offsets are file offsets, not addresses, and nothing says \
         which runs are code or data. A Raw project over it (`raw`, or --raw-json in the CLI) gives addresses, xrefs and \
         decompilation."
    )];
    if size > MAX_FILE_STRINGS_BYTES {
        notes.push(format!(
            "Only the first {} MiB of the {size}-byte file were read; carve or decode_file_range a smaller range.",
            MAX_FILE_STRINGS_BYTES >> 20
        ));
    }
    Ok(json!({
        "source": "file_bytes",
        "file_size": size,
        "scanned_bytes": bytes.len(),
        "total": page.total,
        "offset": page.offset,
        "items": items,
        "notes": notes,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_of_a_headerless_file_are_found_by_file_offset() {
        let directory = std::env::temp_dir().join(format!("rampage-file-strings-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("kernel.bin");
        let mut bytes = vec![0u8; 0x40];
        bytes.extend(b"Linux version 4.18\0");
        bytes.extend([0u8; 8]);
        bytes.extend(b"dm-verity disabled\0");
        std::fs::write(&path, &bytes).unwrap();
        let all = file_strings(&path, &json!({}), "no header").unwrap();
        assert_eq!(all["total"], 2);
        assert_eq!(all["items"][0]["file_offset"], 0x40);
        let found = file_strings(&path, &json!({ "contains": "VERITY" }), "no header").unwrap();
        assert_eq!(found["total"], 1);
        assert_eq!(found["items"][0]["match_offset"], 0x40 + 19 + 8 + 3);
        assert!(found["notes"][0].as_str().unwrap().starts_with("no header. Read as the file's own bytes"));
        assert!(file_strings(&path, &json!({ "bogus": 1 }), "x").is_err());
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A string longer than one result (an embedded HTML page) keeps its first 16,384 characters and says how long
    /// it is, and long strings page by `next_offset` as valid JSON, so paging always advances.
    #[test]
    fn long_strings_are_capped_and_their_pages_fitted() {
        let directory = std::env::temp_dir().join(format!("rampage-file-strings-long-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("pages.bin");
        let mut bytes = Vec::new();
        for _ in 0..8 {
            bytes.extend(b"<html>".repeat(70_000 / 6));
            bytes.push(0);
        }
        std::fs::write(&path, &bytes).unwrap();
        let text = crate::tools::result_text(file_strings(&path, &json!({}), "no header").unwrap());
        assert!(text.len() <= crate::tools::MAX_RESULT_CHARS, "{}", text.len());
        let page: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(page["total"], 8);
        let rows = page["items"].as_array().unwrap();
        assert!(!rows.is_empty() && rows.len() < 8, "{}", rows.len());
        assert_eq!(rows[0]["text"].as_str().unwrap().len(), crate::project::MAX_STRING_ROW_CHARS);
        assert_eq!(rows[0]["text_chars"], 70_000 / 6 * 6);
        assert_eq!(
            (page["byte_capped"].as_bool(), page["next_offset"].as_u64()),
            (Some(true), Some(rows.len() as u64))
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
