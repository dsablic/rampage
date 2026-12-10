//! Flattened device trees (`.dtb`, and U-Boot FIT images, which are device trees): each node is a directory and each
//! property a file holding its raw value, as Linux shows a live tree under `/proc/device-tree`. Each property's
//! note gives its value decoded (strings, cells or bytes), so a listing reads `model`, `chosen/bootargs` and the
//! rest without extracting anything.

use crate::error::{Result, UnpackError};
use crate::image::{Entry, EntryKind, Format, Image};
use crate::limits::{Budget, Limits};
use crate::source::Source;

const FORMAT: &str = "device tree";
pub(crate) const MAGIC: u32 = 0xd00d_feed;
const HEADER: usize = 40;
/// The largest tree read whole: FIT images carry kernels and ramdisks as property values.
const MAX_TREE: u64 = 256 << 20;

const BEGIN_NODE: u32 = 1;
const END_NODE: u32 = 2;
const PROP: u32 = 3;
const NOP: u32 = 4;
const END: u32 = 9;

/// The longest node or property name, as a filesystem name may be.
const MAX_NAME: usize = 255;
/// The longest path, and the most path bytes all entries may hold together: names are copied into every path below
/// them, so a crafted tree must not turn a small file into gigabytes of paths.
const MAX_PATH: usize = 4096;
const MAX_PATH_BYTES: usize = 64 << 20;

/// The most characters of a decoded value a property's note shows.
const MAX_NOTE_CHARS: usize = 240;

fn malformed(reason: impl Into<String>) -> UnpackError {
    UnpackError::malformed(FORMAT, reason)
}

pub struct DeviceTree {
    source: Source,
    entries: Vec<Entry>,
    /// Each entry's value: (offset in the source, length); directories have none.
    data: Vec<(u64, u64)>,
    notes: Vec<String>,
}

fn be32(bytes: &[u8], at: usize) -> Result<u32> {
    bytes
        .get(at..at + 4)
        .map(|word| u32::from_be_bytes(word.try_into().expect("4 bytes")))
        .ok_or_else(|| malformed(format!("truncated at {at:#x}")))
}

/// The NUL-terminated name at `at`, at most [`MAX_NAME`] bytes.
fn c_string(bytes: &[u8], at: usize) -> Result<&[u8]> {
    let rest = bytes.get(at..).ok_or_else(|| malformed(format!("string offset {at:#x} out of range")))?;
    let end = rest
        .iter()
        .take(MAX_NAME + 1)
        .position(|&byte| byte == 0)
        .ok_or_else(|| malformed(format!("a name at {at:#x} is unterminated or over {MAX_NAME} bytes")))?;
    Ok(&rest[..end])
}

/// A property value as text: quoted strings for a NUL-terminated list of printable strings, `<cells>` for a
/// multiple of four bytes, `[bytes]` otherwise.
pub fn describe_value(value: &[u8]) -> String {
    let printable =
        |part: &[u8]| !part.is_empty() && part.iter().all(|&byte| (0x20..0x7f).contains(&byte) || byte == b'\t');
    let mut text = if value.is_empty() {
        "(empty)".to_owned()
    } else if value.last() == Some(&0) && value[..value.len() - 1].split(|&byte| byte == 0).all(printable) {
        value[..value.len() - 1]
            .split(|&byte| byte == 0)
            .map(|part| format!("\"{}\"", String::from_utf8_lossy(part)))
            .collect::<Vec<_>>()
            .join(", ")
    } else if value.len().is_multiple_of(4) {
        let cells: Vec<String> =
            value.as_chunks::<4>().0.iter().take(64).map(|cell| format!("{:#x}", u32::from_be_bytes(*cell))).collect();
        format!("<{}{}>", cells.join(" "), if value.len() > 256 { " ..." } else { "" })
    } else {
        let bytes: Vec<String> = value.iter().take(64).map(|byte| format!("{byte:02x}")).collect();
        format!("[{}{}]", bytes.join(" "), if value.len() > 64 { " ..." } else { "" })
    };
    if text.chars().count() > MAX_NOTE_CHARS {
        text = text.chars().take(MAX_NOTE_CHARS).collect::<String>() + "...";
    }
    text
}

impl DeviceTree {
    pub fn open(source: Source, limits: &Limits) -> Result<Self> {
        let mut header = [0u8; HEADER];
        source.read_at(0, &mut header).map_err(|_| malformed("truncated header"))?;
        let field = |index: usize| be32(&header, index * 4);
        if field(0)? != MAGIC {
            return Err(malformed("no magic"));
        }
        let total = u64::from(field(1)?);
        if total < HEADER as u64 || total > source.size() || total > MAX_TREE {
            return Err(malformed(format!("total size {total} does not fit the {}-byte file", source.size())));
        }
        let mut tree = vec![0u8; total as usize];
        source.read_at(0, &mut tree).map_err(|_| malformed("truncated tree"))?;
        let (structure, strings, version) = (field(2)? as usize, field(3)? as usize, field(5)?);
        if version < 16 {
            return Err(malformed(format!("version {version} (16 or later is read)")));
        }
        let strings_size = field(8)? as usize;
        let strings_end = strings.checked_add(strings_size).filter(|&end| end <= tree.len());
        let strings =
            tree.get(strings..strings_end.ok_or_else(|| malformed("strings block out of range"))?).unwrap_or(&[]);

        let mut entries = Vec::new();
        let mut data = Vec::new();
        // The path of each open node; the root's is empty.
        let mut stack: Vec<String> = Vec::new();
        let mut at = structure;
        let mut nodes = 0usize;
        let mut path_bytes = 0usize;
        let mut charge = |path: &str| {
            path_bytes += path.len();
            if path.len() > MAX_PATH || path_bytes > MAX_PATH_BYTES {
                return Err(malformed(format!("paths over {MAX_PATH} bytes, or over {MAX_PATH_BYTES} in all")));
            }
            Ok(())
        };
        loop {
            if entries.len() > limits.max_entries {
                return Err(UnpackError::Limit(format!("more than {} nodes and properties", limits.max_entries)));
            }
            let token = be32(&tree, at)?;
            at += 4;
            match token {
                BEGIN_NODE => {
                    let name = c_string(&tree, at)?;
                    at = (at + name.len() + 1 + 3) & !3;
                    let name = String::from_utf8_lossy(name).replace('/', "_");
                    let path = match stack.last() {
                        None => String::new(),
                        Some(parent) if parent.is_empty() => name,
                        Some(parent) => format!("{parent}/{name}"),
                    };
                    if stack.len() >= limits.max_path_depth {
                        return Err(malformed(format!("nodes nested deeper than {}", limits.max_path_depth)));
                    }
                    if !path.is_empty() {
                        charge(&path)?;
                        nodes += 1;
                        entries.push(entry(path.clone(), EntryKind::Dir, 0, None));
                        data.push((0, 0));
                    }
                    stack.push(path);
                }
                END_NODE => {
                    stack.pop().ok_or_else(|| malformed(format!("unbalanced node end at {:#x}", at - 4)))?;
                }
                PROP => {
                    let len = be32(&tree, at)? as usize;
                    let name_offset = be32(&tree, at + 4)? as usize;
                    let start = at + 8;
                    let end = start.checked_add(len).filter(|&end| end <= tree.len());
                    let end = end.ok_or_else(|| malformed("property value out of range"))?;
                    let value = &tree[start..end];
                    at = (end + 3) & !3;
                    let parent = stack.last().ok_or_else(|| malformed("property outside a node"))?;
                    let name = String::from_utf8_lossy(c_string(strings, name_offset)?).replace('/', "_");
                    let path = if parent.is_empty() { name } else { format!("{parent}/{name}") };
                    charge(&path)?;
                    entries.push(entry(path, EntryKind::File, len as u64, Some(describe_value(value))));
                    data.push((start as u64, len as u64));
                }
                NOP => {}
                END => break,
                other => return Err(malformed(format!("unknown token {other:#x} at {:#x}", at - 4))),
            }
        }
        if !stack.is_empty() {
            return Err(malformed("the tree ends inside a node"));
        }
        let value = |path: &str| entries.iter().find(|entry| entry.path == path).and_then(|entry| entry.note.clone());
        let mut notes = vec![format!(
            "device tree version {version}, {nodes} nodes and {} properties; nodes are directories and properties \
             files holding their raw values, each property's note its decoded value",
            entries.len() - nodes
        )];
        for path in ["model", "compatible", "chosen/bootargs", "chosen/stdout-path", "description"] {
            if let Some(value) = value(path) {
                notes.push(format!("{path} = {value}"));
            }
        }
        if entries.iter().any(|entry| entry.path == "images" && entry.kind == EntryKind::Dir) {
            notes.push("a FIT image: `images/*/data` hold the kernel, device trees and ramdisks".to_owned());
        }
        Ok(Self { source, entries, data, notes })
    }
}

fn entry(path: String, kind: EntryKind, size: u64, note: Option<String>) -> Entry {
    let mode = if kind == EntryKind::Dir { 0o555 } else { 0o444 };
    Entry { path, kind, size, mode, uid: 0, gid: 0, link: None, note }
}

impl Image for DeviceTree {
    fn format(&self) -> Format {
        Format::DeviceTree
    }

    fn entries(&self) -> &[Entry] {
        &self.entries
    }

    fn read(&self, index: usize, budget: &mut Budget, sink: &mut dyn FnMut(&[u8]) -> Result<()>) -> Result<()> {
        let &(offset, len) = self.data.get(index).ok_or_else(|| UnpackError::Invalid("no such entry".to_owned()))?;
        crate::sparse::copy_range(&*self.source, offset, len, budget, sink)
    }

    fn notes(&self) -> Vec<String> {
        self.notes.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_read_as_strings_cells_or_bytes() {
        assert_eq!(describe_value(b"vendor,board\0vendor,soc\0"), "\"vendor,board\", \"vendor,soc\"");
        assert_eq!(describe_value(&[0, 0, 0, 1, 0x10, 0, 0, 0]), "<0x1 0x10000000>");
        assert_eq!(describe_value(&[1, 2, 3]), "[01 02 03]");
        assert_eq!(describe_value(b""), "(empty)");
        // An empty string in the list is no string list.
        assert_eq!(describe_value(b"a\0\0"), "[61 00 00]");
    }
}
