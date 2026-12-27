//! What a file that is no executable holds, for a client that shows it to a person: the files of a filesystem image or
//! archive as a tree, an Android package's summary, and the ways the file opens as raw firmware.

use std::cmp::Ordering;
use std::path::Path;

use rampage_unpack::{At, Limits};
use serde_json::{Value, json};

use crate::member_path::{EmbeddedAt, embedded_filesystem};
use crate::raw_project;

pub use rampage_unpack::{Entry as FsEntry, EntryKind as FsEntryKind, Layer as FsLayer};

/// The entries of an image, listed once and read directory by directory.
#[derive(Debug)]
pub struct FsTree {
    /// Where in the file the image starts.
    pub offset: u64,
    pub layers: Vec<FsLayer>,
    /// By path, component by component, so that everything below a directory follows it.
    entries: Vec<(String, FsEntry)>,
}

/// One name in a directory of an [`FsTree`].
#[derive(Debug, Clone, Copy)]
pub struct FsChild<'a> {
    pub name: &'a str,
    /// The whole path, as [`MemberPath`](crate::MemberPath) takes it.
    pub path: &'a str,
    /// `None` for a directory known only from the paths below it.
    pub entry: Option<&'a FsEntry>,
    /// Whether other entries are below it.
    pub directory: bool,
}

fn by_component(a: &str, b: &str) -> Ordering {
    a.split('/').cmp(b.split('/'))
}

impl FsTree {
    /// Lists the image in the file at `path`, or the one `inner` names inside it: at `offset`, or without one at the
    /// file's start or at the one filesystem carving finds in it. `None` when the file holds no image.
    pub fn read(path: &Path, offset: Option<u64>, inner: &[String]) -> Result<Option<Self>, String> {
        let offset = match offset {
            Some(offset) => offset,
            None if rampage_unpack::sniff(path).is_some() => 0,
            None => match embedded_filesystem(path)? {
                EmbeddedAt::Carved(offset) => offset,
                EmbeddedAt::AsGiven | EmbeddedAt::Mention(_) => return Ok(None),
            },
        };
        let listing = rampage_unpack::list(path, At { offset, length: None }, inner, Limits::default())
            .map_err(|error| error.to_string())?;
        let mut entries: Vec<_> = listing
            .entries
            .into_iter()
            .map(|entry| (rampage_unpack::normalize(&entry.path).to_owned(), entry))
            .filter(|(path, _)| !path.is_empty())
            .collect();
        entries.sort_by(|a, b| by_component(&a.0, &b.0));
        Ok(Some(Self { offset, layers: listing.layers, entries }))
    }

    /// Every entry with its path, sorted.
    pub fn entries(&self) -> &[(String, FsEntry)] {
        &self.entries
    }

    pub fn holds(&self, path: &str) -> bool {
        self.entries.binary_search_by(|(entry, _)| by_component(entry, path)).is_ok()
    }

    /// The first `limit` names directly in `directory` (`""` for the root), and whether there are more.
    pub fn children(&self, directory: &str, limit: usize) -> (Vec<FsChild<'_>>, bool) {
        let depth = if directory.is_empty() { 0 } else { directory.split('/').count() };
        let below = |path: &str| {
            let mut parts = path.split('/');
            directory.is_empty() || directory.split('/').all(|part| parts.next() == Some(part))
        };
        let mut at = if directory.is_empty() {
            0
        } else {
            self.entries.partition_point(|(path, _)| by_component(path, directory) != Ordering::Greater)
        };
        let mut children = Vec::new();
        while let Some((path, entry)) = self.entries.get(at).filter(|(path, _)| below(path)) {
            if children.len() == limit {
                return (children, true);
            }
            let Some(name) = path.split('/').nth(depth) else {
                at += 1;
                continue;
            };
            let end = (name.as_ptr() as usize - path.as_ptr() as usize) + name.len();
            // Everything of this name is one run: the entry itself, repeated entries, then what is below it.
            let run = self.entries[at..]
                .partition_point(|(other, _)| below(other) && other.split('/').nth(depth) == Some(name));
            let directory = self.entries[at + run - 1].0.len() > end;
            children.push(FsChild { name, path: &path[..end], entry: (path.len() == end).then_some(entry), directory });
            at += run;
        }
        (children, false)
    }
}

/// The manifest, permissions, components, native libraries and DEX files of an APK, or the counts of a bare DEX file
/// (see [`dex_metadata`](crate::dex_metadata)); `None` for any other file.
pub fn android_summary(path: &Path) -> Result<Option<Value>, String> {
    let package = || {
        rampage_unpack::sniff(path) == Some(rampage_unpack::Format::Zip)
            && FsTree::read(path, Some(0), &[]).is_ok_and(|tree| {
                tree.is_some_and(|tree| tree.holds("AndroidManifest.xml") || tree.holds("classes.dex"))
            })
    };
    if !raw_project::is_dex(path) && !package() {
        return Ok(None);
    }
    let query = crate::DexMetadataQuery {
        path: path.to_owned(),
        list: Some("components".to_owned()),
        prefix: None,
        package: None,
        offset: None,
        limit: None,
        cursor: None,
        max_files: None,
    };
    crate::dex_metadata(&query).map(Some)
}

/// A way to open a headerless file as raw firmware that its own bytes suggest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirmwareOpening {
    pub title: String,
    pub reason: String,
    /// The `raw` selector ([`RawProjectRequest`](crate::RawProjectRequest) as JSON).
    pub selector: Value,
}

/// The ways the file at `path` opens as raw firmware: as the boot image, update or record file it is, as the ESP
/// images it holds, or as Cortex-M code at the address its vector table and pointers fit. Empty when the bytes name
/// no processor; nothing is opened.
pub fn firmware_openings(path: &Path) -> Vec<FirmwareOpening> {
    if let Some((selector, reason, _)) = raw_project::container_file_selector(path) {
        return vec![FirmwareOpening { title: "Firmware in this boot or update file".to_owned(), reason, selector }];
    }
    if let Some(selector) = raw_project::record_file_selector(path) {
        return vec![FirmwareOpening {
            title: "Cortex-M firmware in these records".to_owned(),
            reason: "the lowest record starts with a vector table whose stack pointer and reset handler fit".to_owned(),
            selector,
        }];
    }
    let images = raw_project::esp_images(path);
    if !images.is_empty() {
        return images
            .into_iter()
            .map(|(title, offset)| FirmwareOpening {
                title,
                reason: format!("an Espressif image header at file offset {offset:#x}"),
                selector: json!({"profile": "xtensa", "format": "esp", "offset": format!("{offset:#x}")}),
            })
            .collect();
    }
    let known = crate::headerless_format_known(path);
    let length = std::fs::metadata(path).map_or(0, |metadata| metadata.len());
    let suggestion = (!known).then(|| raw_project::cortex_m_base_suggestion(path, 0, length)).flatten();
    suggestion
        .map(|(base, evidence)| FirmwareOpening {
            title: format!("Cortex-M firmware at {base:#x}"),
            reason: format!("the address {evidence} fits best; it is inferred, not stated by the file"),
            selector: json!({"profile": "cortex-m", "base_address": format!("{base:#x}"), "vector_table": true}),
        })
        .into_iter()
        .collect()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn fixture(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures").join(name)
    }

    fn entry(path: &str) -> (String, FsEntry) {
        let entry = FsEntry {
            path: path.to_owned(),
            kind: FsEntryKind::File,
            size: 0,
            mode: 0,
            uid: 0,
            gid: 0,
            link: None,
            note: None,
        };
        (path.to_owned(), entry)
    }

    fn names(tree: &FsTree, directory: &str) -> Vec<(String, bool, bool)> {
        let (children, more) = tree.children(directory, 100);
        assert!(!more);
        children.iter().map(|child| (child.path.to_owned(), child.entry.is_some(), child.directory)).collect()
    }

    #[test]
    fn a_tree_reads_directory_by_directory() {
        let mut entries: Vec<_> =
            ["a", "a/b/c", "a-b/x", "a/b.txt", "d", "d", "a/b/c/deep", "é/ü"].map(entry).into_iter().collect();
        entries.sort_by(|a, b| by_component(&a.0, &b.0));
        let tree = FsTree { offset: 0, layers: Vec::new(), entries };
        let row = |path: &str, entry, directory| (path.to_owned(), entry, directory);
        assert_eq!(
            names(&tree, ""),
            [row("a", true, true), row("a-b", false, true), row("d", true, false), row("é", false, true)]
        );
        // `a-b` and `a/b.txt` sort beside `a/b` as text, but are not in it.
        assert_eq!(names(&tree, "a"), [row("a/b", false, true), row("a/b.txt", true, false)]);
        assert_eq!(names(&tree, "a/b"), [row("a/b/c", true, true)]);
        assert_eq!(names(&tree, "a/b/c"), [row("a/b/c/deep", true, false)]);
        assert_eq!(names(&tree, "é"), [row("é/ü", true, false)]);
        assert!(names(&tree, "d").is_empty() && names(&tree, "missing").is_empty());
        let (first, more) = tree.children("", 2);
        assert_eq!((first.len(), more), (2, true));
        assert!(tree.holds("a/b/c") && !tree.holds("a/b"));
    }

    #[test]
    fn images_are_listed_and_other_files_are_not() {
        let tree = FsTree::read(&fixture("fsimages/squashfs-gzip.img"), None, &[]).unwrap().unwrap();
        assert_eq!(names(&tree, "bin"), [("bin/hello".to_owned(), true, false), ("bin/sh".to_owned(), true, false)]);
        assert!(FsTree::read(&fixture("firmware/raw-cortex-m-crc.bin"), None, &[]).unwrap().is_none());
        // Nested thousands of directories deep: read one directory at a time, never by recursion.
        let deep = FsTree::read(&fixture("fsimages/deep-8000.sqfs"), None, &[]);
        assert!(deep.is_err() || deep.is_ok_and(|tree| tree.unwrap().children("", 10).0.len() <= 10));
    }

    #[test]
    fn only_android_files_have_an_android_summary() {
        let summary = android_summary(&fixture("android/recorder.apk")).unwrap().unwrap();
        assert_eq!(summary["package"], "com.example.recorder");
        assert_eq!(summary["page"]["total"], 4);
        assert!(android_summary(&fixture("android/recorder.dex")).unwrap().is_some());
        assert!(android_summary(&fixture("fsimages/rootfs.tar")).unwrap().is_none());
    }

    #[test]
    fn firmware_opens_as_its_bytes_suggest() {
        let of = |name: &str| firmware_openings(&fixture(name));
        for name in ["firmware/raw-cortex-m-crc.bin", "firmware/raw-cortex-m-crc.hex", "xtensa/esp32-flash.bin"] {
            let found = of(name);
            assert!(!found.is_empty(), "{name}");
            for opening in found {
                let request: crate::RawProjectRequest = serde_json::from_value(opening.selector.clone()).unwrap();
                let project = crate::Session::default().open_raw(&fixture(name), &request);
                assert!(project.is_ok(), "{name}: {opening:?}: {:?}", project.err());
            }
        }
        assert_eq!(of("firmware/raw-cortex-m-crc.bin")[0].selector["base_address"], "0x8000000");
        assert!(of("fsimages/rootfs.tar").is_empty());
        assert!(of("bin/hello-x64.elf").is_empty());
    }
}
