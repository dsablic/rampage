//! `fs_list` and `fs_extract`: firmware filesystem images (SquashFS, ext2/3/4, Android sparse, OTA payloads, cpio,
//! tar, ZIP, UBI, UBIFS, device trees, Inno Setup installers) listed and extracted through `rampage-unpack`, with JSON pages bounded like the other file tools.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use rampage_unpack::{Format, Limits};
use serde_json::{Value, json};

/// Entries a page holds at most, and the JSON bytes its entries may take.
pub const MAX_FS_PAGE: usize = 1000;
const DEFAULT_FS_PAGE: usize = 200;
const PAGE_BYTES: usize = 50_000;
/// `inner` chain links and `paths` selections a call may give.
const MAX_INNER: usize = 8;
const MAX_SELECTION: usize = 1000;

pub struct FsListQuery {
    pub path: PathBuf,
    pub at: rampage_unpack::At,
    pub inner: Vec<String>,
    /// Only entries at or below this path.
    pub prefix: Option<String>,
    pub offset: usize,
    pub limit: Option<usize>,
    /// A summary of the matching entries in place of a page of them.
    pub summary: bool,
}

pub struct FsExtractQuery {
    pub path: PathBuf,
    pub at: rampage_unpack::At,
    pub inner: Vec<String>,
    pub output_dir: PathBuf,
    pub paths: Vec<String>,
    pub max_bytes: Option<u64>,
    pub max_files: Option<u64>,
    pub max_file_bytes: Option<u64>,
    pub max_ratio: Option<u64>,
}

fn check_inner(inner: &[String]) -> Result<(), String> {
    if inner.len() > MAX_INNER || inner.iter().any(|path| path.len() > 4096) {
        return Err(format!("inner takes at most {MAX_INNER} paths of at most 4096 bytes"));
    }
    Ok(())
}

fn under(path: &str, prefix: &str) -> bool {
    let prefix = rampage_unpack::normalize(prefix);
    let path = rampage_unpack::normalize(path);
    prefix.is_empty() || path == prefix || path.strip_prefix(prefix).is_some_and(|rest| rest.starts_with('/'))
}

/// A page of the entries of the image `query` selects, with the layers that lead to it and counts by type.
pub fn fs_list(query: &FsListQuery) -> Result<Value, String> {
    check_inner(&query.inner)?;
    let limit = query.limit.unwrap_or(DEFAULT_FS_PAGE);
    if !(1..=MAX_FS_PAGE).contains(&limit) {
        return Err(format!("limit must be in 1..={MAX_FS_PAGE}"));
    }
    let listing = rampage_unpack::list(&query.path, query.at, &query.inner, Limits::default())
        .map_err(|error| error.to_string())?;
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for entry in &listing.entries {
        let kind = serde_json::to_value(entry.kind).map_err(|error| error.to_string())?;
        *counts.entry(kind.as_str().unwrap_or("other").to_owned()).or_default() += 1;
    }
    let matching: Vec<_> = match &query.prefix {
        Some(prefix) => listing.entries.iter().filter(|entry| under(&entry.path, prefix)).collect(),
        None => listing.entries.iter().collect(),
    };
    if query.summary {
        let mut summary = summarize(&matching, query.prefix.as_deref().unwrap_or(""));
        let object = summary.as_object_mut().expect("a summary is an object");
        object.insert("path".to_owned(), json!(query.path));
        object.insert("image_offset".to_owned(), json!(query.at.offset));
        object.insert("layers".to_owned(), json!(listing.layers));
        object.insert("counts".to_owned(), json!(counts));
        object.insert("total".to_owned(), json!(matching.len()));
        return Ok(summary);
    }
    let mut entries = Vec::new();
    let mut bytes = 0usize;
    let mut byte_capped = false;
    for entry in matching.iter().skip(query.offset).take(limit) {
        let value = serde_json::to_value(entry).map_err(|error| error.to_string())?;
        let size = value.to_string().len() + 1;
        if bytes + size > PAGE_BYTES && !entries.is_empty() {
            byte_capped = true;
            break;
        }
        bytes += size;
        entries.push(value);
    }
    let end = query.offset.saturating_add(entries.len());
    let next_offset = (end < matching.len()).then_some(end);
    let last = listing.layers.last().map(|layer| layer.format);
    let hint = match last {
        Some(Format::OtaPayload) => "partitions (type image) open with inner: [\"<name>.img\"]; fs_extract writes them",
        Some(Format::Ubi) => "volumes (type image) open with inner: [\"<name>.img\"]; fs_extract writes them",
        Some(Format::InnoSetup) => {
            "paths are install destinations ({app} and the other constants first); fs_extract writes the files (calls \
             in executables restored, checksums checked), or open one in place as `<installer>::<path>`"
        }
        _ if listing.entries.iter().any(|entry| entry.kind == rampage_unpack::EntryKind::Image) => {
            "type image entries open with inner: [path]"
        }
        _ => "fs_extract writes files to a new output_dir and returns the executables to open by path",
    };
    Ok(json!({
        "path": query.path,
        "image_offset": query.at.offset,
        "layers": listing.layers,
        "counts": counts,
        "total": matching.len(),
        "offset": query.offset,
        "entries": entries,
        "next_offset": next_offset,
        "byte_capped": byte_capped,
        "hint": hint,
    }))
}

/// Rows each summary list holds at most.
const SUMMARY_ROWS: usize = 25;

/// Where the bytes are in `entries` (all at or below `prefix`): files and bytes per directory one level below the
/// prefix, the largest files, file extensions, and setuid or setgid files.
fn summarize(entries: &[&rampage_unpack::Entry], prefix: &str) -> Value {
    use rampage_unpack::EntryKind;
    let prefix = rampage_unpack::normalize(prefix);
    let files: Vec<_> = entries.iter().filter(|entry| entry.kind == EntryKind::File).collect();
    // (files, bytes) per child directory of the prefix; files directly in it count under the prefix itself ("." at
    // the root). Sizes come from the image, so the sums saturate.
    let mut directories: BTreeMap<String, (usize, u64)> = BTreeMap::new();
    let mut extensions: BTreeMap<String, (usize, u64)> = BTreeMap::new();
    for file in &files {
        let path = rampage_unpack::normalize(&file.path);
        let relative = path.strip_prefix(prefix).unwrap_or(path).trim_start_matches('/');
        let child = match relative.split_once('/') {
            Some((directory, _)) if prefix.is_empty() => directory.to_owned(),
            Some((directory, _)) => format!("{prefix}/{directory}"),
            None if prefix.is_empty() => ".".to_owned(),
            None => prefix.to_owned(),
        };
        let row = directories.entry(child).or_default();
        *row = (row.0 + 1, row.1.saturating_add(file.size));
        let name = relative.rsplit('/').next().unwrap_or(relative);
        let extension = match name.rsplit_once('.') {
            Some((stem, extension)) if !stem.is_empty() && extension.len() <= 12 => extension.to_ascii_lowercase(),
            _ => String::new(),
        };
        let row = extensions.entry(extension).or_default();
        *row = (row.0 + 1, row.1.saturating_add(file.size));
    }
    let ranked = |rows: BTreeMap<String, (usize, u64)>, key: &str| {
        let total = rows.len();
        let mut rows: Vec<_> = rows.into_iter().collect();
        rows.sort_by(|a, b| b.1.1.cmp(&a.1.1).then_with(|| a.0.cmp(&b.0)));
        let rows: Vec<Value> = rows
            .into_iter()
            .take(SUMMARY_ROWS)
            .map(|(name, (count, bytes))| json!({ key: name, "files": count, "bytes": bytes }))
            .collect();
        (rows, total)
    };
    let (directories, directories_total) = ranked(directories, "path");
    let (extensions, extensions_total) = ranked(extensions, "extension");
    let mut largest: Vec<_> = files.iter().map(|file| (file.size, file.path.as_str())).collect();
    largest.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(b.1)));
    let largest: Vec<Value> =
        largest.into_iter().take(SUMMARY_ROWS).map(|(size, path)| json!({"path": path, "size": size})).collect();
    let privileged: Vec<_> = files.iter().filter(|file| file.mode & 0o6000 != 0).collect();
    let setuid: Vec<Value> = privileged
        .iter()
        .take(SUMMARY_ROWS)
        .map(|file| {
            json!({
                "path": file.path,
                "mode": format!("{:o}", file.mode),
                "setuid": file.mode & 0o4000 != 0,
                "setgid": file.mode & 0o2000 != 0,
                "uid": file.uid,
            })
        })
        .collect();
    json!({
        "summary": true,
        "files": files.len(),
        "file_bytes": files.iter().fold(0, |sum: u64, file| sum.saturating_add(file.size)),
        "directories": directories,
        "directories_total": directories_total,
        "largest": largest,
        "extensions": extensions,
        "extensions_total": extensions_total,
        "setuid_setgid": setuid,
        "setuid_setgid_total": privileged.len(),
        "hint": "page the entries with offset and limit, narrowing with prefix (a directory above); summary under a \
                 prefix breaks that directory down",
    })
}

/// Extracts the image `query` selects into its output directory.
pub fn fs_extract(query: &FsExtractQuery) -> Result<Value, String> {
    check_inner(&query.inner)?;
    if query.paths.len() > MAX_SELECTION {
        return Err(format!("paths takes at most {MAX_SELECTION} entries"));
    }
    let defaults = Limits::default();
    let limits = Limits {
        max_total_bytes: query.max_bytes.unwrap_or(defaults.max_total_bytes),
        max_files: query.max_files.unwrap_or(defaults.max_files),
        max_file_bytes: query.max_file_bytes.unwrap_or(defaults.max_file_bytes),
        max_ratio: query.max_ratio.unwrap_or(defaults.max_ratio),
        ..defaults
    }
    .clamped();
    if !query.output_dir.is_absolute() {
        return Err("output_dir must be an absolute path".to_owned());
    }
    if std::fs::symlink_metadata(&query.output_dir).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
        return Err("output_dir is a symlink; name the real directory (it must be new or empty)".to_owned());
    }
    let extraction =
        rampage_unpack::extract(&query.path, query.at, &query.inner, &query.output_dir, &query.paths, limits).map_err(
            |error| format!("{error} (files written before the refusal stay in {})", query.output_dir.display()),
        )?;
    let report = extraction.report;
    let root: &Path = &report.output_dir;
    let executables: Vec<Value> = report
        .executables
        .iter()
        .map(|executable| json!({"path": root.join(&executable.path), "format": executable.format}))
        .collect();
    let boot_images: Vec<Value> = report
        .boot_images
        .iter()
        .map(|image| {
            json!({"path": root.join(&image.path), "format": image.format, "read_with": boot_image_reader(image.format)})
        })
        .collect();
    let mut result = json!({
        "output_dir": report.output_dir,
        "layers": extraction.layers,
        "files": report.files,
        "dirs": report.dirs,
        "symlinks": report.symlinks,
        "bytes": report.bytes,
        "executables": executables,
        "executables_total": report.executables_total,
        "skipped": report.skipped,
        "skipped_total": report.skipped_total,
        "limits": {
            "max_bytes": limits.max_total_bytes,
            "max_files": limits.max_files,
            "max_file_bytes": limits.max_file_bytes,
            "max_ratio": limits.max_ratio,
            "max_depth": limits.max_depth,
        },
        "hint": "open an executable by its path with triage_report or any binary tool",
    });
    // Boot images are no executables to open, but each has the tool that reads it.
    if !boot_images.is_empty() {
        result["boot_images"] = json!(boot_images);
        result["boot_images_total"] = json!(report.boot_images_total);
    }
    Ok(result)
}

/// The tool that reads a boot image [`rampage_unpack::boot_image_format`] names.
fn boot_image_reader(format: &str) -> &'static str {
    match format {
        "imx_boot_image" => {
            "binary_info gives its load address, entry, DCD and HAB state and the raw selector for its code (an A32 \
             image that fills the file opens without one)"
        }
        "arm_zimage" => {
            "file_layout gives the compression and the decode selector for the kernel; write_decoded_range writes it out"
        }
        "device_tree" => "fs_list lists its nodes and properties (model, chosen/bootargs), each with its decoded value",
        "uimage" => {
            "carve reads its header (name, load address, entry) and gives decode_file_range arguments for a gzip, \
             xz, zlib or LZMA payload"
        }
        _ => "carve and file_layout read its header: name, load address, entry and payload",
    }
}

/// A sentence for a file that is a filesystem image rather than an executable, naming the tools that read it.
pub fn filesystem_guidance(path: &Path) -> Option<String> {
    let format = rampage_unpack::sniff(path)?;
    if format == Format::Zip {
        return Some(
            "The file is a ZIP archive. An APK, AAB or JAR opens with dex_metadata (group `android`); fs_list and \
             fs_extract (group `carve`) list and extract any ZIP, and any tool reads a member in place as \
             `<zip>::<member path>` (fs_list's paths)."
                .to_owned(),
        );
    }
    let what = match format {
        Format::Squashfs => "a SquashFS filesystem image",
        Format::Ext => "an ext2/3/4 filesystem image",
        Format::AndroidSparse => "an Android sparse image",
        Format::OtaPayload => "an Android OTA payload",
        Format::Cpio => "a cpio archive",
        Format::Tar => "a tar archive",
        Format::InnoSetup => "an Inno Setup installer",
        Format::Gzip => "a gzip-compressed filesystem image or archive",
        Format::Xz => "an xz-compressed filesystem image or archive",
        Format::Bzip2 => "a bzip2-compressed filesystem image or archive",
        Format::Zstd => "a zstd-compressed filesystem image or archive",
        Format::Ubi => "a UBI flash image",
        Format::Ubifs => "a UBIFS filesystem image",
        Format::Zip => return None,
        // A tree that does not parse (cut short, or a carved blob) keeps the byte-level fallbacks.
        Format::DeviceTree => {
            rampage_unpack::list(path, rampage_unpack::At::default(), &[], Limits::default()).ok()?;
            return Some(
                "The file is a device tree (or FIT image): fs_list (group `carve`) lists its nodes as directories and \
                 properties as files, each property's note its decoded value (model, chosen/bootargs, ...); \
                 fs_extract writes the values out."
                    .to_owned(),
            );
        }
    };
    Some(format!(
        "The file is {what}: list it with fs_list and extract it with fs_extract (group `carve`), or give any tool a \
         member in place as `<image>::<member path>` (fs_list's paths)."
    ))
}

/// Member files one `fs_list` `read` call returns at most.
pub const MAX_READ_FILES: usize = 16;
/// Lines per file a read returns by default.
const DEFAULT_READ_LINES: usize = 400;
/// The largest member a read takes into memory; a larger one is left to fs_extract.
const MAX_READ_FILE_BYTES: u64 = 4 << 20;
/// Characters of one line kept; the rest is counted.
const MAX_LINE_CHARS: usize = 2000;
/// Bytes of a binary member's start shown in hex.
const HEX_HEAD_BYTES: usize = 64;
/// Symbolic links followed for one path.
const MAX_READ_LINKS: usize = 8;
/// Paths a directory read names among the subdirectories it did not enter, and among the links that lead nowhere.
const MAX_SKIPPED_PATHS: usize = 16;
/// Files one directory in `read` (with `contains`) expands to at most.
const MAX_DIRECTORY_READ_FILES: usize = 64;

/// `fs_list`'s `read`: member files of an image returned as text.
pub struct FsReadQuery {
    pub path: PathBuf,
    pub at: rampage_unpack::At,
    pub inner: Vec<String>,
    /// Member paths; symbolic links inside the image are followed.
    pub paths: Vec<String>,
    /// First line (0-based) of each file to return.
    pub offset: usize,
    /// Lines per file.
    pub limit: Option<usize>,
    /// Lines without their numbers.
    pub raw: bool,
    /// Only lines containing any of these (case-insensitive), still numbered by their place in the file; a
    /// directory in `paths` then reads the files directly in it, listing those with a matching line.
    pub contains: Option<crate::Fragments>,
}

/// The entry a read path names and the links followed to it, or why there is none.
type Resolved = Result<(usize, Vec<String>), String>;

/// An image's entries by path, with the directories only longer paths name (a tar need not hold an entry for each).
struct Tree<'a> {
    entries: &'a [rampage_unpack::Entry],
    /// Normalized path to entry, the first of several with one path; none for a directory without an entry. The
    /// root is the empty path.
    nodes: std::collections::HashMap<&'a str, Option<usize>>,
    /// Each directory's direct children, by path.
    children: std::collections::HashMap<&'a str, std::collections::BTreeSet<&'a str>>,
}

/// Where a path leads once its links are followed.
struct Found {
    path: String,
    /// None for a directory without an entry of its own.
    entry: Option<usize>,
    links: Vec<String>,
}

impl<'a> Tree<'a> {
    fn new(entries: &'a [rampage_unpack::Entry]) -> Self {
        let mut tree = Tree { entries, nodes: Default::default(), children: Default::default() };
        tree.nodes.insert("", None);
        for (index, entry) in entries.iter().enumerate() {
            let path = rampage_unpack::normalize(&entry.path);
            tree.nodes.entry(path).or_default().get_or_insert(index);
            // Up to a directory already linked to its parent: each is linked once.
            let mut child = path;
            while !child.is_empty() {
                let holder = parent(child);
                tree.nodes.entry(holder).or_default();
                if !tree.children.entry(holder).or_default().insert(child) {
                    break;
                }
                child = holder;
            }
        }
        tree
    }

    /// The kind of the node with exactly this path.
    fn kind(&self, path: &str) -> Option<rampage_unpack::EntryKind> {
        let entry = self.nodes.get(path)?;
        Some(entry.map_or(rampage_unpack::EntryKind::Dir, |index| self.entries[index].kind))
    }

    /// The node of any kind `path` names, following symbolic links at every component (a link's target relative to
    /// the directory holding it, or from the root when absolute) and collapsing `.` and `..` (clamped at the root),
    /// with the links followed, or why there is none.
    fn resolve(&self, path: &str) -> Result<Found, String> {
        use rampage_unpack::EntryKind;
        let mut pending: std::collections::VecDeque<String> =
            path.split('/').filter(|part| !part.is_empty()).map(str::to_owned).collect();
        let mut resolved: Vec<String> = Vec::new();
        let mut links = Vec::new();
        while let Some(part) = pending.pop_front() {
            match part.as_str() {
                "." => continue,
                ".." => {
                    resolved.pop();
                    continue;
                }
                _ => resolved.push(part),
            }
            let current = resolved.join("/");
            let Some(&Some(index)) = self.nodes.get(current.as_str()) else { continue };
            let entry = &self.entries[index];
            if entry.kind != EntryKind::Symlink {
                continue;
            }
            if links.len() == MAX_READ_LINKS {
                return Err(format!("`{path}`: more than {MAX_READ_LINKS} links to follow"));
            }
            let Some(target) = &entry.link else { return Err(format!("`{current}` is a link with no target")) };
            links.push(format!("{current} -> {target}"));
            resolved.pop();
            if target.starts_with('/') {
                resolved.clear();
            }
            for part in target.split('/').filter(|part| !part.is_empty()).rev() {
                pending.push_front(part.to_owned());
            }
        }
        let path = resolved.join("/");
        match self.nodes.get(path.as_str()) {
            Some(&entry) => Ok(Found { path, entry, links }),
            None => Err(format!("no entry `{path}` in the image (fs_list lists them)")),
        }
    }

    /// The file `path` names, links followed, or why there is none to read.
    fn file(&self, path: &str) -> Resolved {
        use rampage_unpack::EntryKind;
        let Found { path, entry, links } = self.resolve(path)?;
        match (self.kind(&path), entry) {
            (Some(EntryKind::File), Some(index)) => Ok((index, links)),
            (Some(EntryKind::Dir) | None, _) | (_, None) => Err(format!(
                "`{path}` is a directory: list it with prefix, read its files by path (with contains, a directory \
                 reads its files)"
            )),
            (Some(kind), _) => {
                let kind = serde_json::to_value(kind).ok();
                let kind = kind.as_ref().and_then(Value::as_str).unwrap_or("special entry");
                Err(format!("`{path}` is a {kind}, which holds no content"))
            }
        }
    }

    /// With `contains`: what is directly in the directory `path` names (the path's links and `..` followed as a
    /// read follows them, and each child's links too), by path; none when `path` is no directory.
    fn directory(&self, path: &str) -> Option<DirectoryFiles> {
        use rampage_unpack::EntryKind;
        let path = self.resolve(path).ok()?.path;
        if self.kind(&path) != Some(EntryKind::Dir) {
            return None;
        }
        let mut found = DirectoryFiles::default();
        for &child in self.children.get(path.as_str()).into_iter().flatten() {
            // Only a link needs following: the directory's own path holds none.
            let target = if self.kind(child) == Some(EntryKind::Symlink) {
                match self.resolve(child) {
                    Ok(target) => target,
                    Err(_) => {
                        found.unresolved_links.push(child.to_owned());
                        continue;
                    }
                }
            } else {
                let entry = self.nodes.get(child).copied().flatten();
                Found { path: child.to_owned(), entry, links: Vec::new() }
            };
            match (self.kind(&target.path), target.entry) {
                (Some(EntryKind::File), Some(_)) if found.files.len() == MAX_DIRECTORY_READ_FILES => found.more += 1,
                (Some(EntryKind::File), Some(index)) => found.files.push((index, target.links)),
                (Some(EntryKind::Dir), _) => found.subdirectories.push(target.path),
                _ => found.special.push(child.to_owned()),
            }
        }
        found.path = path;
        Some(found)
    }

    /// The directories in `subdirectories` that are not among those `read`, by path, and the files anywhere under
    /// them, leaving out those directly in a directory that was read.
    fn skipped(
        &self,
        read: &std::collections::BTreeSet<String>,
        subdirectories: &std::collections::BTreeSet<String>,
    ) -> (Vec<String>, usize) {
        let skipped: Vec<String> = subdirectories.difference(read).cloned().collect();
        let mut pending: Vec<&str> = skipped.iter().map(String::as_str).collect();
        let mut seen: std::collections::HashSet<&str> = pending.iter().copied().collect();
        let mut files = 0;
        while let Some(directory) = pending.pop() {
            let entered = read.contains(directory);
            for &child in self.children.get(directory).into_iter().flatten() {
                match self.kind(child) {
                    Some(rampage_unpack::EntryKind::File) => files += usize::from(!entered),
                    Some(rampage_unpack::EntryKind::Dir) if seen.insert(child) => pending.push(child),
                    _ => {}
                }
            }
        }
        (skipped, files)
    }
}

/// What a directory in `read` gives (with `contains`).
#[derive(Default)]
struct DirectoryFiles {
    /// The directory, links followed.
    path: String,
    /// Each file's entry and the links followed to it, by path, at most [`MAX_DIRECTORY_READ_FILES`].
    files: Vec<(usize, Vec<String>)>,
    /// Files past that cap.
    more: usize,
    /// The directories directly in it (links followed), which a read does not enter.
    subdirectories: Vec<String>,
    /// Links in it that lead nowhere: a missing target, a loop, too many links.
    unresolved_links: Vec<String>,
    /// Entries in it with no text to read: devices, pipes, sockets, or links to one.
    special: Vec<String>,
}

/// The path holding `path`, empty at the root.
fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(parent, _)| parent)
}

/// Whether `bytes` look like a binary file rather than text: in the first 8 KiB, more than 1% NUL bytes or more than
/// 10% other control bytes (tab, newlines, form feed and escape are text).
fn looks_binary(bytes: &[u8]) -> bool {
    let sample = &bytes[..bytes.len().min(8192)];
    let nul = sample.iter().filter(|&&byte| byte == 0).count();
    let control = sample
        .iter()
        .filter(|&&byte| byte != 0 && byte < 0x20 && !matches!(byte, b'\t' | b'\n' | b'\r' | 0x0c | 0x1b))
        .count();
    nul * 100 > sample.len() || control * 10 > sample.len()
}

/// One line as returned: lossy UTF-8, NUL bytes shown as `␀`, a carriage return before the newline dropped, and
/// cut at [`MAX_LINE_CHARS`] characters with the rest counted.
fn shown_line(line: &[u8]) -> String {
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let text = String::from_utf8_lossy(line).replace('\0', "\u{2400}");
    match text.char_indices().nth(MAX_LINE_CHARS) {
        Some((cut, _)) => format!("{}... [{} more bytes]", &text[..cut], text.len() - cut),
        None => text,
    }
}

/// Reads the member files `query` names as text: each file's lines from `offset`, numbered unless `raw`, within the
/// page's byte budget (a file that does not fit whole gives `next_offset`), and a refusal with a hex head for a
/// binary file. Several small files (init scripts, configuration) read in one call.
pub fn fs_read(query: &FsReadQuery) -> Result<Value, String> {
    check_inner(&query.inner)?;
    if query.paths.is_empty() || query.paths.len() > MAX_READ_FILES {
        return Err(format!("read takes 1..={MAX_READ_FILES} member paths"));
    }
    let limit = query.limit.unwrap_or(DEFAULT_READ_LINES);
    // With `contains`, limit 0 reads no line: offset then pages the paths a directory read left out.
    let paths_only = limit == 0 && query.contains.is_some();
    if !(1..=MAX_FS_PAGE).contains(&limit) && !paths_only {
        return Err(format!("limit must be in 1..={MAX_FS_PAGE} (0 with contains: only the paths not read)"));
    }
    // Each path's entry (or why there is none), decided once the entries are known: the path asked for, and
    // whether the file came from a directory it named (with `contains`).
    let mut resolved: Vec<(String, Resolved, bool)> = Vec::new();
    let filtered = query.contains.is_some();
    // Files past the cap of the directories read.
    let mut files_more = 0usize;
    // The directories in those read that were not, the files under them, and what else in them holds no text.
    let (mut skipped, mut files_below) = (Vec::new(), 0usize);
    let mut unresolved_links = std::collections::BTreeSet::new();
    let mut special = std::collections::BTreeSet::new();
    // Each file read, by entry index, formatted as it is read: reading stops once the page's bytes are spent.
    let mut read: std::collections::HashMap<usize, Value> = std::collections::HashMap::new();
    let mut budget = PAGE_BYTES;
    let (layers, entries) = rampage_unpack::read_each(
        &query.path,
        query.at,
        &query.inner,
        Limits::default(),
        &mut |entries| {
            let tree = Tree::new(entries);
            let mut directories_read = std::collections::BTreeSet::new();
            let mut subdirectories = std::collections::BTreeSet::new();
            for path in &query.paths {
                match filtered.then(|| tree.directory(path)).flatten() {
                    Some(directory) => {
                        files_more += directory.more;
                        directories_read.insert(directory.path);
                        subdirectories.extend(directory.subdirectories);
                        unresolved_links.extend(directory.unresolved_links);
                        special.extend(directory.special);
                        resolved.extend(directory.files.into_iter().map(|file| (path.clone(), Ok(file), true)));
                    }
                    None => resolved.push((path.clone(), tree.file(path), false)),
                }
            }
            (skipped, files_below) = tree.skipped(&directories_read, &subdirectories);
            if paths_only {
                return Vec::new();
            }
            let mut chosen = Vec::new();
            for (_, found, _) in &resolved {
                if let Ok((index, _)) = found
                    && entries[*index].size <= MAX_READ_FILE_BYTES
                    && !chosen.contains(index)
                {
                    chosen.push(*index);
                }
            }
            chosen
        },
        &mut |index, outcome| {
            let file = match outcome {
                Ok(bytes) => text_file(&bytes, query, limit, &mut budget, !read.is_empty()),
                Err(error) => json!({ "error": format!("reading it failed: {error}") }),
            };
            read.insert(index, file);
            budget > 0
        },
    )
    .map_err(|error| error.to_string())?;
    if paths_only {
        // A path that names nothing is an error on every page.
        resolved.retain(|(_, outcome, _)| outcome.is_err());
    }
    let mut files = Vec::new();
    // A file named itself is listed as named; a directory read listing it too would repeat it.
    let mut listed: std::collections::HashSet<usize> = resolved
        .iter()
        .filter(|(_, _, from_directory)| !from_directory)
        .filter_map(|(_, outcome, _)| outcome.as_ref().ok().map(|(index, _)| *index))
        .collect();
    // Files a directory gave that hold no matching line, and binary ones, which are not searched: counted, not
    // listed.
    let (mut without_match, mut binary) = (0usize, 0usize);
    for (path, outcome, from_directory) in resolved {
        let (index, links) = match outcome {
            Ok(found) => found,
            Err(error) => {
                files.push(json!({"path": path, "error": error}));
                continue;
            }
        };
        if from_directory && !listed.insert(index) {
            continue;
        }
        let entry = &entries[index];
        if from_directory && let Some(file) = read.get(&index) {
            if file["binary"] == true {
                binary += 1;
                continue;
            }
            if file["matched"] == 0 {
                without_match += 1;
                continue;
            }
        }
        let mut file = json!({"path": entry.path, "size": entry.size});
        if from_directory {
            file["in"] = json!(path);
        } else if !links.is_empty() {
            file["requested"] = json!(path);
            file["links"] = json!(links);
        }
        match read.get(&index) {
            Some(Value::Object(fields)) => {
                for (key, value) in fields {
                    file[key] = value.clone();
                }
            }
            _ if entry.size > MAX_READ_FILE_BYTES => {
                file["error"] = json!(format!(
                    "{} bytes is more than a read takes ({MAX_READ_FILE_BYTES}); fs_extract writes it",
                    entry.size
                ));
            }
            _ => {
                file["not_read"] = json!("the page's bytes were spent before this file: read it in another call");
            }
        }
        files.push(file);
    }
    let mut result = json!({
        "path": query.path,
        "image_offset": query.at.offset,
        "layers": layers,
        "files": files,
        "hint": "next_offset continues a file (offset applies to every file read); lines are numbered from 1 unless \
                 line_numbers is false",
    });
    if paths_only {
        result["hint"] = json!("limit 0: no file was read; offset pages the paths a directory read leaves out");
    } else if filtered {
        result["hint"] = json!(
            "only lines containing a contains fragment, numbered by their line in the file; offset and limit count \
             those lines"
        );
    }
    if without_match != 0 {
        result["files_without_match"] = json!(without_match);
    }
    if binary != 0 {
        result["files_binary_not_searched"] = json!(binary);
    }
    if !skipped.is_empty() {
        result["subdirectories_not_read"] = json!({
            "total": skipped.len(),
            "files_below": files_below,
            // The root (a link can lead there) is the empty path.
            "note": "a directory in read gives only the files directly in it: name these in read to search them",
        });
        let paths = skipped.iter().map(|path| if path.is_empty() { "/" } else { path.as_str() });
        page_paths(&mut result["subdirectories_not_read"], paths, paths_only.then_some(query.offset));
    }
    if !unresolved_links.is_empty() {
        result["links_not_resolved"] = json!({
            "total": unresolved_links.len(),
        });
        let paths = unresolved_links.iter().map(String::as_str);
        page_paths(&mut result["links_not_resolved"], paths, paths_only.then_some(query.offset));
    }
    if !special.is_empty() {
        result["special_entries_not_read"] = json!(special.len());
    }
    if files_more != 0 {
        result["files_more"] = json!(files_more);
        result["truncated"] = json!(true);
    }
    Ok(result)
}

/// Adds to `list` its `paths`: the first [`MAX_SKIPPED_PATHS`], or, with `offset` (a `limit` 0 read), the page from
/// there; `next_offset` says where the rest starts and `more` how to get it.
fn page_paths<'a>(list: &mut Value, paths: impl ExactSizeIterator<Item = &'a str>, offset: Option<usize>) {
    let total = paths.len();
    let (start, most) = offset.map_or((0, MAX_SKIPPED_PATHS), |offset| (offset.min(total), MAX_FS_PAGE));
    let mut budget = PAGE_BYTES / 2;
    let mut shown: Vec<&str> = Vec::new();
    for path in paths.skip(start).take(most) {
        let cost = serde_json::to_string(path).map_or(path.len(), |quoted| quoted.len()) + 1;
        if cost > budget && !shown.is_empty() {
            break;
        }
        budget = budget.saturating_sub(cost);
        shown.push(path);
    }
    let end = start + shown.len();
    list["paths"] = json!(shown);
    if end < total {
        list["next_offset"] = json!(end);
        list["more"] = json!(format!("the same call with limit 0 and offset {end} lists the next paths"));
    }
}

/// One file's text as `fs_read` returns it (`lines_total`, `offset`, `text`, `next_offset`, `byte_capped`), its
/// lines charged to `budget` at their JSON size, or a refusal with a hex head for binary content. `shared` says an
/// earlier file already took part of the page, so this one may come back with no line.
fn text_file(bytes: &[u8], query: &FsReadQuery, limit: usize, budget: &mut usize, shared: bool) -> Value {
    if looks_binary(bytes) {
        let head = &bytes[..bytes.len().min(HEX_HEAD_BYTES)];
        return json!({
            "binary": true,
            "hex_head": head.iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
            "error": "binary content, not text: open it as `<image>::<path>` with binary_info or inspect_data, or \
                      write it with fs_extract",
        });
    }
    let mut lines: Vec<&[u8]> =
        if bytes.is_empty() { Vec::new() } else { bytes.split(|&byte| byte == b'\n').collect() };
    if bytes.ends_with(b"\n") {
        lines.pop();
    }
    let total = lines.len();
    let matcher = crate::rows::Matcher::any(query.contains.as_ref());
    // Each kept line with its 0-based number in the file.
    let kept: Vec<(usize, &[u8])> = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| matcher.is_everything() || matcher.matches(&String::from_utf8_lossy(line)))
        .map(|(number, line)| (number, *line))
        .collect();
    let mut text = String::new();
    let mut shown = 0;
    let mut byte_capped = false;
    for &(number, line) in kept.iter().skip(query.offset).take(limit) {
        let line = shown_line(line);
        let row = if query.raw { format!("{line}\n") } else { format!("{:>5}\t{line}\n", number + 1) };
        // The row's size inside the JSON string, escapes included.
        let cost = serde_json::to_string(&row).map_or(row.len() * 6, |quoted| quoted.len() - 2);
        if cost > *budget && (shown > 0 || shared) {
            byte_capped = true;
            break;
        }
        *budget = budget.saturating_sub(cost);
        text.push_str(&row);
        shown += 1;
    }
    let end = query.offset.saturating_add(shown);
    let mut file = json!({
        "lines_total": total,
        "offset": query.offset,
        "text": text,
        "next_offset": (end < kept.len()).then_some(end),
    });
    if !matcher.is_everything() {
        file["matched"] = json!(kept.len());
    }
    if byte_capped {
        file["byte_capped"] = json!(true);
        *budget = 0;
    }
    file
}

#[cfg(test)]
mod tests {
    use super::*;
    use rampage_unpack::{Entry, EntryKind};

    fn entry(path: &str, kind: EntryKind, link: Option<&str>) -> Entry {
        Entry {
            path: path.to_owned(),
            kind,
            size: 1,
            mode: 0o644,
            uid: 0,
            gid: 0,
            link: link.map(str::to_owned),
            note: None,
        }
    }

    #[test]
    fn a_read_path_follows_links_at_every_component_and_collapses_dot_dot() {
        let entries = [
            entry("etc", EntryKind::Dir, None),
            entry("etc/real", EntryKind::File, None),
            entry("lnk", EntryKind::Symlink, Some("etc")),
            entry("abs", EntryKind::Symlink, Some("/etc/real")),
            entry("etc/up", EntryKind::Symlink, Some("../lnk/real")),
            entry("loop", EntryKind::Symlink, Some("loop")),
        ];
        let tree = Tree::new(&entries);
        let found = |path: &str| tree.file(path).map(|(index, _)| entries[index].path.clone());
        for path in ["etc/real", "lnk/real", "etc/../etc/real", "../../etc/real", "abs", "etc/up", "/lnk/./real"] {
            assert_eq!(found(path).as_deref(), Ok("etc/real"), "{path}");
        }
        assert_eq!(tree.file("etc/up").unwrap().1.len(), 2);
        assert!(found("lnk").unwrap_err().contains("directory"));
        assert!(found("loop").unwrap_err().contains("links to follow"));
        assert!(found("etc/missing").unwrap_err().contains("no entry"));
    }

    #[test]
    fn text_lines_count_an_empty_file_as_none_and_charge_escapes() {
        let query = FsReadQuery {
            path: PathBuf::new(),
            at: rampage_unpack::At::default(),
            inner: Vec::new(),
            paths: Vec::new(),
            offset: 0,
            limit: None,
            raw: true,
            contains: None,
        };
        let mut budget = 1000;
        assert_eq!(text_file(b"", &query, 10, &mut budget, false)["lines_total"], 0);
        // Escape bytes take six JSON bytes each: 200 of them do not fit 1000 bytes beside another file's text.
        let escapes = vec![0x1b; 200];
        let mut budget = 1000;
        let file = text_file(&[b"a\n".as_slice(), &escapes].concat(), &query, 10, &mut budget, true);
        assert_eq!((file["next_offset"].as_u64(), file["byte_capped"].as_bool()), (Some(1), Some(true)), "{file}");
    }

    /// Thirteenth field run: 16 init scripts came back as 34 KB for a few lines each. `contains` keeps the matching
    /// lines, numbered by their place in the file, and a directory then reads the files directly in it.
    #[test]
    fn contains_keeps_matching_lines_numbered_and_a_directory_reads_its_files() {
        let query = FsReadQuery {
            path: PathBuf::new(),
            at: rampage_unpack::At::default(),
            inner: Vec::new(),
            paths: Vec::new(),
            offset: 0,
            limit: None,
            raw: false,
            contains: Some(crate::Fragments(vec!["start=".into(), "PROG=".into()])),
        };
        let script = b"#!/bin/sh\nSTART=19\nSTOP=50\n\nPROG=/usr/sbin/daemon\nstart() { :; }\n";
        let mut budget = 10_000;
        let file = text_file(script, &query, 10, &mut budget, false);
        assert_eq!(file["text"], "    2\tSTART=19\n    5\tPROG=/usr/sbin/daemon\n", "{file}");
        assert_eq!((file["matched"].as_u64(), file["lines_total"].as_u64()), (Some(2), Some(6)));
        let second = FsReadQuery { offset: 1, ..query };
        let file = text_file(script, &second, 10, &mut budget, false);
        assert_eq!(
            (file["text"].as_str(), file["next_offset"].is_null()),
            (Some("    5\tPROG=/usr/sbin/daemon\n"), true)
        );
        let entries = [
            entry("etc", EntryKind::Dir, None),
            entry("etc/init.d", EntryKind::Dir, None),
            entry("etc/init.d/b", EntryKind::File, None),
            entry("etc/init.d/a", EntryKind::Symlink, Some("../real")),
            entry("etc/init.d/sub", EntryKind::Dir, None),
            entry("etc/init.d/sub/deep", EntryKind::File, None),
            entry("etc/real", EntryKind::File, None),
        ];
        let tree = Tree::new(&entries);
        let directory = tree.directory("/etc/init.d/").unwrap();
        assert_eq!(directory.subdirectories, ["etc/init.d/sub"]);
        let files: Vec<&str> = directory.files.into_iter().map(|(index, _)| entries[index].path.as_str()).collect();
        assert_eq!(files, ["etc/real", "etc/init.d/b"]);
        assert!(tree.directory("etc/real").is_none());
        // Fourteenth field run: a directory holding only directories came back as no files and nothing else.
        let skipped = |read: &[&str], below: &[&str]| {
            let set = |paths: &[&str]| paths.iter().map(|path| path.to_string()).collect();
            tree.skipped(&set(read), &set(below))
        };
        let (init, sub) = ("etc/init.d", "etc/init.d/sub");
        assert_eq!(skipped(&[init], &[sub]), (vec![sub.to_owned()], 1));
        assert_eq!(skipped(&["etc"], &[init]), (vec![init.to_owned()], 2), "files at any depth below");
        assert_eq!(skipped(&["etc", init], &[init, sub]), (vec![sub.to_owned()], 1), "one also read is entered");
        assert_eq!(skipped(&["etc", sub], &[init]), (vec![init.to_owned()], 1), "its read directory's files are not");
        // Past the cap, the files left are counted.
        let names: Vec<String> = (0..MAX_DIRECTORY_READ_FILES + 3).map(|number| format!("d/f{number:03}")).collect();
        let mut many = vec![entry("d", EntryKind::Dir, None)];
        many.extend(names.iter().map(|name| entry(name, EntryKind::File, None)));
        let capped = Tree::new(&many).directory("d").unwrap();
        assert_eq!((capped.files.len(), capped.more), (MAX_DIRECTORY_READ_FILES, 3));
    }

    /// A tar holding `members` (path, type flag, link target or text) in a file of its own, removed on drop.
    struct Tar(PathBuf);

    impl Tar {
        fn new(name: &str, members: &[(&str, u8, &str)]) -> Self {
            let mut bytes = Vec::new();
            for &(path, kind, value) in members {
                let (link, text) = if kind == b'2' { (value, "") } else { ("", value) };
                let mut header = [0u8; 512];
                header[..path.len()].copy_from_slice(path.as_bytes());
                header[100..107].copy_from_slice(b"0000644");
                header[108..115].copy_from_slice(b"0000000");
                header[116..123].copy_from_slice(b"0000000");
                header[124..135].copy_from_slice(format!("{:011o}", text.len()).as_bytes());
                header[136..147].copy_from_slice(b"00000000000");
                header[156] = kind;
                header[157..157 + link.len()].copy_from_slice(link.as_bytes());
                header[257..265].copy_from_slice(b"ustar\x0000");
                header[148..156].fill(b' ');
                let sum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
                header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
                bytes.extend(header);
                bytes.extend(text.as_bytes());
                bytes.resize(bytes.len().next_multiple_of(512), 0);
            }
            bytes.resize(bytes.len() + 1024, 0);
            let path = std::env::temp_dir().join(format!("rampage-fs-read-{}-{name}.tar", std::process::id()));
            std::fs::write(&path, bytes).unwrap();
            Self(path)
        }

        fn read(&self, paths: &[&str]) -> Value {
            self.page(paths, 0, None)
        }

        fn page(&self, paths: &[&str], offset: usize, limit: Option<usize>) -> Value {
            fs_read(&FsReadQuery {
                path: self.0.clone(),
                at: rampage_unpack::At::default(),
                inner: Vec::new(),
                paths: paths.iter().map(|path| path.to_string()).collect(),
                offset,
                limit,
                raw: false,
                contains: Some(crate::Fragments(vec!["needle".into()])),
            })
            .unwrap()
        }
    }

    impl Drop for Tar {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// Review: a directory only its files' paths name (a tar need not hold an entry for it) was left out of
    /// `subdirectories_not_read`; it is counted, and can be read by the path given there.
    #[test]
    fn directories_without_an_entry_are_counted_and_read() {
        let tar = Tar::new(
            "implicit",
            &[("etc/", b'5', ""), ("etc/a", b'0', "nothing\n"), ("etc/sub/deep/x.conf", b'0', "needle\n")],
        );
        let read = tar.read(&["etc"]);
        assert_eq!(read["subdirectories_not_read"]["paths"], json!(["etc/sub"]), "{read}");
        assert_eq!(read["subdirectories_not_read"]["files_below"], 1, "{read}");
        let read = tar.read(&["etc/sub"]);
        assert_eq!(read["subdirectories_not_read"]["paths"], json!(["etc/sub/deep"]), "{read}");
        let read = tar.read(&["etc/sub/deep"]);
        assert_eq!(read["files"][0]["matched"], 1, "{read}");
        assert_eq!(tar.read(&["/"])["subdirectories_not_read"]["paths"], json!(["etc"]));
    }

    /// Fifteenth field run: the list of directories not read stopped at 16 with no way to the rest. Limit 0 reads no
    /// file and pages the whole list.
    #[test]
    fn every_directory_left_out_can_be_listed() {
        let names: Vec<String> = (0..1100).map(|index| format!("etc/d{index:04}/")).collect();
        let mut entries = vec![("etc/", b'5', "")];
        entries.extend(names.iter().map(|name| (name.as_str(), b'5', "")));
        entries.push(("etc/a", b'0', "needle\n"));
        let tar = Tar::new("many", &entries);
        let first = tar.read(&["etc"]);
        let skipped = &first["subdirectories_not_read"];
        assert_eq!((&skipped["total"], &skipped["next_offset"]), (&json!(1100), &json!(16)), "{skipped}");
        assert!(skipped["more"].as_str().unwrap().contains("limit 0 and offset 16"), "{skipped}");
        let mut listed: Vec<String> = serde_json::from_value(skipped["paths"].clone()).unwrap();
        while let offset @ 1.. = listed.len()
            && offset < 1100
        {
            let page = tar.page(&["etc"], offset, Some(0));
            assert_eq!(page["files"], json!([]), "{page}");
            let skipped = &page["subdirectories_not_read"];
            let paths: Vec<String> = serde_json::from_value(skipped["paths"].clone()).unwrap();
            assert!(!paths.is_empty(), "{skipped}");
            listed.extend(paths);
            assert_eq!(skipped["next_offset"].as_u64(), (listed.len() < 1100).then_some(listed.len() as u64));
        }
        let wanted: Vec<&str> = names.iter().map(|name| name.trim_end_matches('/')).collect();
        assert_eq!(listed, wanted);
    }

    /// Review: paging the paths left out dropped the error of a path that does not exist: a clean empty answer.
    #[test]
    fn a_path_only_read_keeps_the_errors_of_paths() {
        let tar = Tar::new("errors", &[("etc/", b'5', ""), ("etc/sub/", b'5', ""), ("etc/a", b'0', "needle\n")]);
        let page = tar.page(&["etcc", "etc", "etc/a"], 0, Some(0));
        assert_eq!(page["files"].as_array().unwrap().len(), 1, "{page}");
        assert_eq!(page["files"][0]["path"], "etcc", "{page}");
        assert!(page["files"][0]["error"].as_str().unwrap().contains("no entry"), "{page}");
        assert_eq!(page["subdirectories_not_read"]["paths"], json!(["etc/sub"]), "{page}");
    }

    /// Review: a link that leads nowhere, or an entry with no content, was in no count.
    #[test]
    fn links_that_lead_nowhere_and_special_entries_are_counted() {
        let tar = Tar::new(
            "links",
            &[
                ("etc/", b'5', ""),
                ("etc/a", b'0', "needle\n"),
                ("etc/dangling", b'2', "/nope"),
                ("etc/loop", b'2', "loop"),
                ("etc/fine", b'2', "a"),
                ("etc/top", b'2', ".."),
                ("etc/pipe", b'6', ""),
            ],
        );
        let read = tar.read(&["etc"]);
        assert_eq!(read["files"].as_array().map(Vec::len), Some(1), "{read}");
        assert_eq!(read["links_not_resolved"]["total"], 2, "{read}");
        assert_eq!(read["links_not_resolved"]["paths"], json!(["etc/dangling", "etc/loop"]), "{read}");
        assert_eq!(read["special_entries_not_read"], 1, "{read}");
        assert_eq!(read["subdirectories_not_read"]["paths"], json!(["/"]), "{read}");
    }

    /// Review: a directory read looked every child up by a scan of all entries. 20,000 subdirectories take well
    /// under a second here with a lookup, and minutes without one.
    #[test]
    fn a_directory_read_is_not_quadratic_in_the_entries() {
        let names: Vec<String> = (0..20_000).map(|number| format!("d/s{number}/")).collect();
        let mut members = vec![("d/", b'5', "")];
        members.extend(names.iter().map(|name| (name.as_str(), b'5', "")));
        let tar = Tar::new("many", &members);
        let started = std::time::Instant::now();
        let read = tar.read(&["d"]);
        assert_eq!(read["subdirectories_not_read"]["total"], 20_000);
        assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());
    }
}
