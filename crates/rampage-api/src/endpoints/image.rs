//! `endpoint_inventory` on a filesystem image (ext2/3/4, SquashFS, UBIFS, cpio, tar, ZIP, ...) without extracting
//! it: every file member's head is read to classify it, and the members worth scanning are copied, one at a time,
//! to a private temporary file the loaders open. Pages, cursors and limits are a directory scan's.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use rampage_unpack::{EntryKind, UnpackError};

use super::{
    FileKind, HEAD_BYTES, Inventory, InventoryQuery, MAX_EXECUTABLE_BYTES, MAX_TEXT_BYTES, NOT_SCANNED, escape_path,
    file_kind, scan_file, unescape_path,
};

/// A private directory for staged members, removed with everything in it when dropped.
struct Staging(PathBuf);

impl Staging {
    fn new() -> Result<Self, String> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        // A directory left by a killed process whose id came round again is passed over.
        for _ in 0..16 {
            let path = std::env::temp_dir().join(format!(
                "rampage-endpoints-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match builder.create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(format!("staging directory {}: {error}", path.display())),
            }
        }
        Err("no free staging directory name in the temporary directory".to_owned())
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Bytes read from a member: enough to classify it ([`HEAD_BYTES`]) and to find an image's magic, which for ext2/3/4
/// lies at 1080.
const MEMBER_HEAD_BYTES: usize = 1088;

/// The member's first [`MEMBER_HEAD_BYTES`] bytes (all of a shorter one): the read stops once they are in.
fn head(image: &dyn rampage_unpack::Image, index: usize, budget: &mut rampage_unpack::Budget) -> Option<Vec<u8>> {
    let mut head = Vec::with_capacity(MEMBER_HEAD_BYTES);
    let result = image.read(index, budget, &mut |chunk| {
        head.extend_from_slice(&chunk[..chunk.len().min(MEMBER_HEAD_BYTES - head.len())]);
        if head.len() >= MEMBER_HEAD_BYTES { Err(UnpackError::Invalid("head read".to_owned())) } else { Ok(()) }
    });
    (result.is_ok() || head.len() >= MEMBER_HEAD_BYTES).then_some(head)
}

/// Copies the member to `target`, a new file.
fn stage(
    image: &dyn rampage_unpack::Image,
    index: usize,
    budget: &mut rampage_unpack::Budget,
    target: &Path,
) -> Result<(), String> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(target)
        .map_err(|error| format!("staging: {error}"))?;
    image
        .read(index, budget, &mut |chunk| {
            file.write_all(chunk).map_err(|error| UnpackError::Invalid(error.to_string()))
        })
        .map_err(|error| error.to_string())
}

/// The staged file's name: the member's index, then the end of its file name (its extension kept).
fn staged_name(index: usize, key: &[u8]) -> String {
    let name = key.rsplit(|&byte| byte == b'/').next().unwrap_or_default();
    let name = String::from_utf8_lossy(&name[name.len().saturating_sub(64)..]).replace(['/', '\\'], "_");
    format!("{index}-{name}")
}

/// Scans the image's file members into `inventory`, or returns false, with nothing scanned, for an image that does
/// not open or has no plain file members, so that the caller scans the file itself.
pub(super) fn scan(
    query: &InventoryQuery,
    deadline: Instant,
    max_files: usize,
    inventory: &mut Inventory,
) -> Result<bool, String> {
    let staging = Staging::new()?;
    let cursor = query.cursor.as_deref().map(unescape_path).transpose()?;
    let limits = rampage_unpack::Limits::default();
    let mut format = None;
    let embedded = query.at != rampage_unpack::At::default();
    let outcome = rampage_unpack::with_image(&query.path, query.at, &query.inner, limits, |image, budget| {
        format = Some(image.format());
        let entries = image.entries();
        let mut members: Vec<(Vec<u8>, usize)> = entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.kind == EntryKind::File)
            .map(|(index, entry)| (rampage_unpack::normalize(&entry.path).as_bytes().to_vec(), index))
            .collect();
        // Partitions and volumes (OTA, UBI) are images to name for `inner`, on the first page only.
        if cursor.is_none() {
            for entry in entries.iter().filter(|entry| entry.kind == EntryKind::Image) {
                inventory.add_nested(&query.inner, &entry.path, "image");
            }
        }
        if members.is_empty() {
            // A nested image that holds only images answers with them; the outer file falls back to its bytes.
            return (!query.inner.is_empty() || embedded) && !inventory.nested_images.is_empty();
        }
        inventory.image = Some(image.format().name());
        inventory.symlinks = entries.iter().filter(|entry| entry.kind == EntryKind::Symlink).count();
        // One row per path, the last copy (as extraction leaves it), so that a cursor names one member.
        members.sort();
        members.reverse();
        members.dedup_by(|later, earlier| later.0 == earlier.0);
        members.reverse();
        let start = cursor.as_ref().map_or(0, |cursor| members.partition_point(|(key, _)| key < cursor));
        let mut scanned = 0;
        for (key, index) in &members[start..] {
            let relative = escape_path(key);
            if scanned > 0 && Instant::now() >= deadline {
                inventory.next_cursor = Some(relative);
                inventory.stopped = Some("timeout_ms");
                break;
            }
            let entry = &entries[*index];
            // Each member is read on its own: the page's earlier reads do not use up its byte or ratio budget. A
            // head that will not read (a sparse member metered as a bomb) is skipped below.
            budget.restart();
            let head = head(image, *index, budget);
            // An image inside the image, however large, is named, so that a call with it in `inner` scans its
            // members.
            let nested = head
                .as_deref()
                .filter(|head| {
                    matches!(file_kind(Path::new(&relative), &head[..head.len().min(HEAD_BYTES)]), FileKind::Other)
                })
                .and_then(|head| rampage_unpack::detect_entry(image, *index, head, budget))
                .filter(|format| *format != rampage_unpack::Format::DeviceTree);
            if let Some(nested) = nested {
                inventory.add_nested(&query.inner, &entry.path, nested.name());
                inventory.ignore(&relative, "an image: listed under nested_images with the inner to scan it");
                continue;
            }
            // No other member this large is scanned.
            if entry.size > MAX_EXECUTABLE_BYTES {
                inventory.skip(&relative, format!("over {} MiB", MAX_EXECUTABLE_BYTES >> 20));
                continue;
            }
            let Some(head) = head else {
                inventory.skip(&relative, "unreadable in the image");
                continue;
            };
            let kind = file_kind(Path::new(&relative), &head[..head.len().min(HEAD_BYTES)]);
            if matches!(kind, FileKind::Other) {
                inventory.ignore(&relative, NOT_SCANNED);
                continue;
            }
            if scanned > 0 && inventory.files >= max_files {
                inventory.next_cursor = Some(relative);
                inventory.stopped = Some("max_files");
                break;
            }
            let member = Member { image, index: *index, size: entry.size, relative: &relative, kind };
            scanned += usize::from(scan_member(query, &member, budget, &staging, deadline, inventory));
        }
        true
    });
    match outcome {
        Ok(true) => {}
        Ok(false) => return Ok(false),
        // A page after the first cannot fall back: the earlier pages were the image's members; nor can a nested
        // image, which is no file to scan.
        Err(error) if query.cursor.is_some() || !query.inner.is_empty() || embedded => {
            return Err(format!("{}: {error}", query.path.display()));
        }
        Err(_) => return Ok(false),
    }
    let format = format.map_or("filesystem", |format| format.name());
    let mut at = if query.at.offset == 0 { String::new() } else { format!(" at offset {}", query.at.offset) };
    if !query.inner.is_empty() {
        at += &format!(" at inner {:?}", query.inner);
    }
    if !at.is_empty() {
        at += " of";
    }
    inventory.limitations.insert(format!(
        "The {format} image{at} {} was read member by member, one at a time, without extracting it; components are \
         paths inside the image.",
        query.path.display(),
    ));
    Ok(true)
}

struct Member<'a> {
    image: &'a dyn rampage_unpack::Image,
    index: usize,
    size: u64,
    relative: &'a str,
    kind: FileKind,
}

/// Stages `member` and scans it; whether it was scanned (not skipped). A member over its kind's size limit is
/// passed to [`scan_file`] unread, which records the skip.
fn scan_member(
    query: &InventoryQuery,
    member: &Member<'_>,
    budget: &mut rampage_unpack::Budget,
    staging: &Staging,
    deadline: Instant,
    inventory: &mut Inventory,
) -> bool {
    let limit = if matches!(member.kind, FileKind::Text) { MAX_TEXT_BYTES } else { MAX_EXECUTABLE_BYTES };
    let staged = staging.0.join(staged_name(member.index, member.relative.as_bytes()));
    if member.size <= limit
        && let Err(error) = stage(member.image, member.index, budget, &staged)
    {
        inventory.skip(member.relative, error);
        let _ = std::fs::remove_file(&staged);
        return false;
    }
    let before = inventory.files;
    let xrefs = query.xrefs.unwrap_or(false);
    scan_file(&staged, member.relative, member.size, member.kind, xrefs, query.decode, deadline, inventory);
    let _ = std::fs::remove_file(&staged);
    inventory.files > before
}
