//! A `path` naming a file inside a filesystem image: `image::inner::...::member`, the image file, the nested images
//! `inner` would name (zero or more), then the member's path, joined by `::`. Any tool given such a path reads the
//! member staged once under the private cache directory, so that the analysis tools reach a binary inside a nested
//! image without an `fs_extract` first, and its annotations stay with the staged copy. An image file that does not
//! start with a filesystem (a vendor header, then a kernel, then the filesystem) is read at the filesystem `carve`
//! finds in it, when that is one filesystem, or the one of several the member resolves in.

use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// The separator between the image file, its nested images and the member.
pub const MEMBER_SEPARATOR: &str = "::";

/// Links followed inside an image for one member.
const MAX_LINKS: usize = 8;
/// Bytes the staged members may hold together; the least recently used are removed past it.
const MAX_STAGED_BYTES: u64 = 4 << 30;
/// Age after which a scratch directory left by a killed process is removed.
const STALE_SCRATCH_SECONDS: u64 = 3600;
/// Filesystems found by carving an image file that are tried for a member.
const MAX_CARVED_IMAGES: usize = 8;
/// Suffix of the file beside a staged member's directory (`<key>.offset`) that holds the offset of the filesystem
/// inside the image file it was read from. Beside it, not in it, so that no member's name can collide with it.
const OFFSET_SUFFIX: &str = "offset";
/// Suffix of the file (`<image identity>.carved`) that caches the filesystem offsets carving an image file found.
const CARVED_SUFFIX: &str = "carved";
/// Age after which an unused cache of carved offsets is removed.
const STALE_CARVED_SECONDS: u64 = 30 * 24 * 3600;

/// A member path, parsed but not staged: the image file, the nested images and the member.
#[derive(Debug, Clone)]
pub struct MemberPath {
    pub image: PathBuf,
    pub inner: Vec<String>,
    pub member: String,
}

/// The member path `spec` spells, or `None` when it is none (it exists as a file, has no separator, or its first part
/// is no file), so that it is opened as given. Nothing is read from the image.
pub fn parse_member(spec: &str) -> Option<Result<MemberPath, String>> {
    if !spec.contains(MEMBER_SEPARATOR) || Path::new(spec).exists() {
        return None;
    }
    let parts: Vec<&str> = spec.split(MEMBER_SEPARATOR).collect();
    let image = Path::new(parts[0]);
    std::fs::metadata(image).ok().filter(std::fs::Metadata::is_file)?;
    let (member, inner) = parts[1..].split_last()?;
    Some(MemberPath::new(image, inner, member))
}

impl MemberPath {
    /// `member` in the image file `image`, or in the image the steps `inner` lead to. A step that is empty or leaves
    /// the image is refused.
    pub fn new<S: AsRef<str>>(image: &Path, inner: &[S], member: &str) -> Result<Self, String> {
        let safe = |step: &str| -> Result<String, String> {
            let components = rampage_unpack::safe_components(step)
                .map_err(|reason| format!("`{step}` in a member path: {reason}"))?;
            Ok(components.join("/"))
        };
        let inner = inner.iter().map(|step| safe(step.as_ref())).collect::<Result<Vec<_>, _>>()?;
        Ok(Self { image: image.to_owned(), inner, member: safe(member)? })
    }
}

/// The member `path` names, staged (or the copy staged before), with what it was staged from.
pub fn stage_member(path: &MemberPath) -> Result<(PathBuf, Value), String> {
    let image = path.image.canonicalize().map_err(|error| format!("{}: {error}", path.image.display()))?;
    let metadata = std::fs::metadata(&image).map_err(|error| format!("{}: {error}", image.display()))?;
    let identity = identity(&image, &metadata);
    let image_key = key(&identity, None);
    let key = key(&identity, Some((&path.inner, &path.member)));
    let root = members_root().ok_or("no cache directory to stage the member in ($HOME or $XDG_CACHE_HOME)")?;
    let name = path.member.rsplit('/').next().unwrap_or(&path.member);
    let directory = root.join(&key);
    let staged = directory.join(name);
    let mut from = json!({ "image": image, "inner": path.inner, "member": path.member, "staged": staged });
    if std::fs::symlink_metadata(&staged).is_ok_and(|metadata| metadata.is_file()) {
        touch(&staged);
        // The key names the image's identity, so the offset found when it was staged still holds.
        let offset_file = root.join(format!("{key}.{OFFSET_SUFFIX}"));
        if let Some(offset) = std::fs::read_to_string(offset_file).ok().and_then(|text| text.parse::<u64>().ok()) {
            from["image_offset"] = json!(offset);
        }
        return Ok((staged, from));
    }
    create_private(&root)?;
    let carved = carved_cache(&root, &image_key);
    let at = image_at(&image, Some(&carved), &path.inner, &path.member)?;
    if at.offset != 0 {
        from["image_offset"] = json!(at.offset);
    }
    tidy(&root);
    let scratch = scratch_dir(&root, &key)?;
    // A link inside the image is followed inside it (it cannot be swapped from outside), a few links deep.
    let mut current = path.member.clone();
    let mut links = Vec::new();
    let outcome = loop {
        let _ = std::fs::remove_dir_all(&scratch);
        match extract_one(&image, at, &path.inner, &current, &scratch) {
            Ok(Written::File(written)) => {
                if at.offset != 0 {
                    let _ = std::fs::write(root.join(format!("{key}.{OFFSET_SUFFIX}")), at.offset.to_string());
                }
                break place(&written, &directory, &staged);
            }
            Ok(Written::Link(target)) if links.len() < MAX_LINKS => {
                links.push(format!("{current} -> {target}"));
                current = resolve_link(&current, &target);
            }
            Ok(Written::Link(_)) => {
                break Err(format!("`{}`: more than {MAX_LINKS} symbolic links to follow", path.member));
            }
            Err(error) => break Err(error),
        }
    };
    let _ = std::fs::remove_dir_all(&scratch);
    if !links.is_empty() {
        from["links"] = json!(links);
    }
    outcome.map(|()| (staged, from))
}

/// The file caching the filesystem offsets carving the image keyed `image_key` found.
fn carved_cache(root: &Path, image_key: &str) -> PathBuf {
    root.join(format!("{image_key}.{CARVED_SUFFIX}"))
}

/// [`carved_cache`] for the canonical `image`, its cache directory created; `None` without a cache directory (each
/// call then carves again).
fn carved_cache_of(image: &Path, metadata: &std::fs::Metadata) -> Option<PathBuf> {
    let root = members_root().filter(|root| create_private(root).is_ok())?;
    Some(carved_cache(&root, &key(&identity(image, metadata), None)))
}

/// When `path` names a directory of its image rather than a file: the offset of the filesystem in the image file
/// (`offset` when the caller gave one, else as staging the member would read it), so that `fs_list` lists the
/// directory and `fs_extract` writes it in place of staging it. A directory is an entry of that type or a prefix of
/// other entries' paths (archives that store no directories).
pub fn member_directory(path: &MemberPath, offset: Option<u64>) -> Option<u64> {
    let image = path.image.canonicalize().ok()?;
    let metadata = std::fs::metadata(&image).ok()?;
    let at = match offset {
        Some(offset) => rampage_unpack::At { offset, length: None },
        None => image_at(&image, carved_cache_of(&image, &metadata).as_deref(), &path.inner, &path.member).ok()?,
    };
    let listing = rampage_unpack::list(&image, at, &path.inner, rampage_unpack::Limits::default()).ok()?;
    let below = format!("{}/", path.member);
    let directory = listing.entries.iter().any(|entry| {
        let name = rampage_unpack::normalize(&entry.path);
        (name == path.member && entry.kind == rampage_unpack::EntryKind::Dir) || name.starts_with(&below)
    });
    directory.then_some(at.offset)
}

/// The offset in its image file of the filesystem holding `path`'s member, as staging it would read it (cached
/// carve offsets reused), for a tool that reads the member in place.
pub fn member_offset(path: &MemberPath) -> Result<u64, String> {
    let image = path.image.canonicalize().map_err(|error| format!("{}: {error}", path.image.display()))?;
    let metadata = std::fs::metadata(&image).map_err(|error| format!("{}: {error}", image.display()))?;
    image_at(&image, carved_cache_of(&image, &metadata).as_deref(), &path.inner, &path.member).map(|at| at.offset)
}

/// Where in `image` the filesystem holding the member is: its start when a filesystem starts there; else the one
/// filesystem `carve` finds in it, or the one of several (the first [`MAX_CARVED_IMAGES`] by offset) whose listing
/// has the member (or the first `inner` step). Device trees are not candidates. The offsets carving found are cached
/// in `carved` (named by the image's identity), so that the next member of the same image costs no carve.
fn image_at(image: &Path, carved: Option<&Path>, inner: &[String], member: &str) -> Result<rampage_unpack::At, String> {
    if rampage_unpack::sniff(image).is_some() {
        return Ok(rampage_unpack::At::default());
    }
    let offsets = cached_carve(image, carved)?;
    let at = |offset| rampage_unpack::At { offset, length: None };
    match offsets.as_slice() {
        // Extraction then gives the usual refusal for a file that holds no filesystem.
        [] => Ok(rampage_unpack::At::default()),
        [offset] => Ok(at(*offset)),
        _ => {
            let step = inner.first().map_or(member, String::as_str);
            let holding: Vec<u64> = offsets
                .iter()
                .copied()
                .filter(|&offset| {
                    rampage_unpack::list(image, at(offset), &[], rampage_unpack::Limits::default()).is_ok_and(
                        |listing| listing.entries.iter().any(|entry| rampage_unpack::normalize(&entry.path) == step),
                    )
                })
                .collect();
            match holding.as_slice() {
                [offset] => Ok(at(*offset)),
                _ => Err(format!(
                    "{} starts with no filesystem, and `{step}` is in {} of the {} filesystems carve finds in it (at \
                     offsets {}): fs_list and fs_extract take image_offset to read one",
                    image.display(),
                    holding.len(),
                    offsets.len(),
                    offsets.iter().map(u64::to_string).collect::<Vec<_>>().join(", ")
                )),
            }
        }
    }
}

/// The offsets [`carved_filesystems`] gives for `image`, read from (and written to) the cache file `carved` when
/// one is given.
fn cached_carve(image: &Path, carved: Option<&Path>) -> Result<Vec<u64>, String> {
    let cached = carved.and_then(|carved| std::fs::read_to_string(carved).ok()).and_then(|text| {
        text.split(',').filter(|part| !part.is_empty()).map(|part| part.parse::<u64>().ok()).collect()
    });
    if let Some(offsets) = cached {
        carved.inspect(|carved| touch(carved));
        return Ok(offsets);
    }
    let offsets = carved_filesystems(image)?;
    if let Some(carved) = carved {
        // Written beside it and renamed, so that a concurrent reader never parses a list cut short.
        let text = offsets.iter().map(u64::to_string).collect::<Vec<_>>().join(",");
        let temporary = carved.with_extension(format!("{CARVED_SUFFIX}.{}.tmp", std::process::id()));
        if std::fs::write(&temporary, text).is_err() || std::fs::rename(&temporary, carved).is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
    }
    Ok(offsets)
}

/// Where `fs_list` and `fs_extract` given no `image_offset` read a file, see [`embedded_filesystem`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EmbeddedAt {
    /// At its start: it starts with an image, carving finds none, or it cannot be read (the listing says why).
    AsGiven,
    /// At the one filesystem carving validates in it.
    Carved(u64),
    /// At its start, for an executable (whose refusal stays): a sentence naming the filesystems carving finds in it,
    /// for the refusal to add.
    Mention(String),
}

/// For `fs_list` and `fs_extract` given no `image_offset`: where to read `image`. A file that starts with no image
/// is read at the one top-level filesystem `carve` validates in it (as a member path reads it); an executable (an
/// installer, a binary with an archive appended) is read as given, the carved offsets only mentioned. An error
/// naming each offset and format when carving finds several.
pub fn embedded_filesystem(image: &Path) -> Result<EmbeddedAt, String> {
    if rampage_unpack::sniff(image).is_some() {
        return Ok(EmbeddedAt::AsGiven);
    }
    let Ok(canonical) = image.canonicalize() else { return Ok(EmbeddedAt::AsGiven) };
    let Ok(metadata) = std::fs::metadata(&canonical) else { return Ok(EmbeddedAt::AsGiven) };
    if !metadata.is_file() {
        return Ok(EmbeddedAt::AsGiven);
    }
    let carved = carved_cache_of(&canonical, &metadata);
    let Ok(offsets) = cached_carve(&canonical, carved.as_deref()) else { return Ok(EmbeddedAt::AsGiven) };
    let named = || -> Vec<String> {
        offsets
            .iter()
            .map(|&offset| {
                let format = read_head(&canonical, offset).and_then(|head| rampage_unpack::detect_bytes(&head));
                format.map_or_else(|| offset.to_string(), |format| format!("{offset} ({})", format.name()))
            })
            .collect()
    };
    let executable = read_head(&canonical, 0).and_then(|head| rampage_unpack::executable_format(&head));
    if let Some(format) = executable {
        if offsets.is_empty() {
            return Ok(EmbeddedAt::AsGiven);
        }
        return Ok(EmbeddedAt::Mention(format!(
            "the file is a{} {format} executable; carve finds {} in it at offset{} {}: give image_offset to read one",
            if format == "elf" { "n" } else { "" },
            if offsets.len() == 1 { "a filesystem" } else { "filesystems" },
            if offsets.len() == 1 { "" } else { "s" },
            named().join(", ")
        )));
    }
    match offsets.as_slice() {
        [] => Ok(EmbeddedAt::AsGiven),
        [offset] => Ok(EmbeddedAt::Carved(*offset)),
        _ => Err(format!(
            "{} starts with no filesystem, and carve finds {} in it, at offsets {}: give one as image_offset",
            image.display(),
            offsets.len(),
            named().join(", ")
        )),
    }
}

/// The offsets of the top-level filesystems (the first [`MAX_CARVED_IMAGES`]; no device trees) `carve` validates in
/// `image` with an extent inside the file. A filesystem starting inside one kept before it (a ZIP in an ext image,
/// the UBIFS in a UBI image) is that one's content, not another candidate.
fn carved_filesystems(image: &Path) -> Result<Vec<u64>, String> {
    let limits = rampage_loaders::carve::Limits::default();
    let carving =
        rampage_loaders::carve::carve_file(image, &limits).map_err(|error| format!("{}: {error}", image.display()))?;
    let mut candidates: Vec<_> = carving
        .candidates
        .iter()
        .filter(|candidate| {
            candidate.offset != 0 && candidate.confidence == rampage_loaders::carve::Confidence::Validated
        })
        .filter_map(|candidate| {
            let end = candidate.offset.checked_add(candidate.extent?)?;
            (end <= carving.file_size).then_some(candidate.offset..end)
        })
        .collect();
    candidates.sort_by_key(|range| (range.start, std::cmp::Reverse(range.end)));
    let mut kept: Vec<std::ops::Range<u64>> = Vec::new();
    for range in candidates {
        if kept.len() >= MAX_CARVED_IMAGES {
            break;
        }
        if kept.iter().any(|outer| outer.contains(&range.start)) {
            continue;
        }
        let filesystem = read_head(image, range.start)
            .and_then(|head| rampage_unpack::detect_bytes(&head))
            .is_some_and(|format| format != rampage_unpack::Format::DeviceTree);
        if filesystem {
            kept.push(range);
        }
    }
    Ok(kept.into_iter().map(|range| range.start).collect())
}

/// The bytes at `offset` of `image` a filesystem's magic is looked for in.
fn read_head(image: &Path, offset: u64) -> Option<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(image).ok()?;
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut head = Vec::new();
    file.take(1088).read_to_end(&mut head).ok()?;
    Some(head)
}

/// The image's identity: path, size, modification and change times, inode (the last two are not settable, so an
/// image replaced in place under a kept timestamp gets a new identity).
fn identity(image: &Path, metadata: &std::fs::Metadata) -> [Vec<u8>; 5] {
    let modified = metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |elapsed| elapsed.as_nanos());
    #[cfg(unix)]
    let (inode, changed) = {
        use std::os::unix::fs::MetadataExt;
        (metadata.ino(), (i128::from(metadata.ctime()) << 32) | i128::from(metadata.ctime_nsec()))
    };
    #[cfg(not(unix))]
    let (inode, changed) = (0u64, 0i128);
    [
        image.to_string_lossy().as_bytes().to_vec(),
        metadata.len().to_le_bytes().to_vec(),
        modified.to_le_bytes().to_vec(),
        inode.to_le_bytes().to_vec(),
        changed.to_le_bytes().to_vec(),
    ]
}

/// The staging key: the image's identity and the steps, or (with no steps) the key of the image alone.
fn key(identity: &[Vec<u8>], steps: Option<(&[String], &str)>) -> String {
    let mut digest = Sha256::new();
    let steps: Vec<&[u8]> = match steps {
        Some((inner, member)) => inner.iter().map(String::as_bytes).chain([member.as_bytes()]).collect(),
        None => vec![b"(image)".as_slice()],
    };
    for part in identity.iter().map(Vec::as_slice).chain(steps) {
        digest.update((part.len() as u64).to_le_bytes());
        digest.update(part);
    }
    digest.finalize().iter().take(16).map(|byte| format!("{byte:02x}")).collect()
}

/// A new scratch directory name of this call's own (calls staging one key at once each get theirs).
fn scratch_dir(root: &Path, key: &str) -> Result<PathBuf, String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    for _ in 0..16 {
        let scratch =
            root.join(format!(".staging-{key}-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        if !scratch.exists() {
            return Ok(scratch);
        }
    }
    Err("no free staging directory name".to_owned())
}

/// Moves the extracted `written` file to `staged`, private; a copy another call staged first is kept.
fn place(written: &Path, directory: &Path, staged: &Path) -> Result<(), String> {
    create_private(directory)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(written, std::fs::Permissions::from_mode(0o600));
    }
    match std::fs::rename(written, staged) {
        Ok(()) => Ok(()),
        Err(_) if std::fs::symlink_metadata(staged).is_ok_and(|metadata| metadata.is_file()) => Ok(()),
        Err(error) => Err(format!("staging {}: {error}", staged.display())),
    }
}

enum Written {
    File(PathBuf),
    /// A symbolic link, with its target as written.
    Link(String),
}

/// The image path a link at `link` with `target` names: an absolute target from the image's root, a relative one
/// from the link's directory, `..` and `.` resolved (never above the root).
fn resolve_link(link: &str, target: &str) -> String {
    let mut parts: Vec<&str> = if target.starts_with('/') {
        Vec::new()
    } else {
        let mut parts: Vec<&str> = link.split('/').filter(|part| !part.is_empty()).collect();
        parts.pop();
        parts
    };
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    parts.join("/")
}

/// Extracts `member` (traversal-free) of the image `inner` selects in `image` under `scratch`, returning what was
/// written there; nothing outside `scratch` is ever taken.
fn extract_one(
    image: &Path,
    at: rampage_unpack::At,
    inner: &[String],
    member: &str,
    scratch: &Path,
) -> Result<Written, String> {
    let place = || {
        let mut place = image.display().to_string();
        if at.offset != 0 {
            place.push_str(&format!(" (the filesystem at offset {})", at.offset));
        }
        for step in inner {
            place.push_str(MEMBER_SEPARATOR);
            place.push_str(step);
        }
        place
    };
    let missing = || {
        let mut text =
            format!("no file `{member}` in {}: fs_list (with `inner` for a nested image) lists its paths", place());
        if let Some(suggestion) = nested_suggestion(image, at, inner, member) {
            text.push_str(&suggestion);
        }
        text
    };
    let components = rampage_unpack::safe_components(member).map_err(|reason| format!("`{member}`: {reason}"))?;
    if components.is_empty() {
        return Err(missing());
    }
    let selection = [components.join("/")];
    if let Err(error) =
        rampage_unpack::extract(image, at, inner, scratch, &selection, rampage_unpack::Limits::default())
    {
        let text = error.to_string();
        return Err(if text.contains("no entry matches") { missing() } else { format!("{}: {text}", place()) });
    }
    let written = components.iter().fold(scratch.to_owned(), |path, component| path.join(component));
    if !written.starts_with(scratch) {
        return Err(missing());
    }
    match std::fs::symlink_metadata(&written) {
        Ok(metadata) if metadata.is_file() => Ok(Written::File(written)),
        Ok(metadata) if metadata.file_type().is_symlink() => std::fs::read_link(&written)
            .map(|target| Written::Link(target.to_string_lossy().into_owned()))
            .map_err(|error| format!("`{member}` in {}: {error}", place())),
        Ok(_) => {
            let mut steps = vec![image.display().to_string()];
            steps.extend(inner.iter().cloned());
            steps.push(member.to_owned());
            Err(format!(
                "`{member}` in {} is a directory: name a file (fs_list with path={} lists the directory)",
                place(),
                quoted(&steps.join(MEMBER_SEPARATOR))
            ))
        }
        Err(_) => Err(missing()),
    }
}

/// File members whose first bytes are read to find the filesystem images in a container a member is missing from.
const MAX_HEADS_FOR_SUGGESTION: usize = 64;
/// Nested images opened in one container to look for a missing member; each is copied once, so the largest is
/// capped too.
const MAX_IMAGES_SEARCHED: usize = 4;
const MAX_SEARCHED_IMAGE_BYTES: u64 = 256 << 20;
/// Levels of nested images below the container that are searched (an ext4 in a ZIP in the container is two).
const MAX_SEARCH_LEVELS: usize = 3;
/// Nested images opened, and file heads read, over every level of one search.
const MAX_IMAGES_SEARCHED_TOTAL: usize = 8;
const MAX_HEADS_TOTAL: usize = 128;

/// What one search for a missing member has spent, and the step chains (below the container) found to hold it.
#[derive(Default)]
struct NestedSearch {
    heads: usize,
    opened: usize,
    holding: Vec<Vec<String>>,
}

/// The nested images one level below the searched container, opened and not holding the member, with their steps.
type Level = Vec<(rampage_unpack::Opened, Vec<String>)>;

/// Opens the images nested in `container` (reached by `trail` below the searched container): those holding
/// `wanted` are recorded, the others pushed to `next` for the level below. Candidates are partitions and file
/// members whose first bytes start an image (inside a filesystem, only disk-image formats, so that the archives a
/// root filesystem holds, such as `.jar` files, are not opened); at most [`MAX_IMAGES_SEARCHED`] per container and
/// [`MAX_IMAGES_SEARCHED_TOTAL`] in all, of at most [`MAX_SEARCHED_IMAGE_BYTES`] each, are opened, once each, and at
/// most [`MAX_HEADS_FOR_SUGGESTION`] heads per container and [`MAX_HEADS_TOTAL`] in all are read, all charged to one
/// `budget`.
fn scan_container(
    container: &dyn rampage_unpack::Image,
    trail: &[String],
    wanted: &str,
    budget: &mut rampage_unpack::Budget,
    search: &mut NestedSearch,
    next: &mut Level,
) {
    use rampage_unpack::{EntryKind, Format};
    const HEAD: usize = 4096;
    let in_filesystem = matches!(container.format(), Format::Squashfs | Format::Ext | Format::Ubifs);
    let disk_image = |format: Format| {
        !in_filesystem
            || matches!(format, Format::Squashfs | Format::Ext | Format::Ubi | Format::Ubifs | Format::AndroidSparse)
    };
    let (mut heads, mut searched) = (0, 0);
    for (index, entry) in container.entries().iter().enumerate() {
        if searched >= MAX_IMAGES_SEARCHED || search.opened >= MAX_IMAGES_SEARCHED_TOTAL {
            break;
        }
        if entry.size > MAX_SEARCHED_IMAGE_BYTES {
            continue;
        }
        let nested = match entry.kind {
            EntryKind::Image => true,
            EntryKind::File if heads < MAX_HEADS_FOR_SUGGESTION && search.heads < MAX_HEADS_TOTAL => {
                heads += 1;
                search.heads += 1;
                let mut head = Vec::with_capacity(HEAD);
                let _ = container.read(index, budget, &mut |chunk| {
                    head.extend_from_slice(&chunk[..chunk.len().min(HEAD - head.len())]);
                    if head.len() >= HEAD {
                        Err(rampage_unpack::UnpackError::Invalid("head read".to_owned()))
                    } else {
                        Ok(())
                    }
                });
                rampage_unpack::detect_entry(container, index, &head, budget)
                    .is_some_and(|format| format != Format::DeviceTree && disk_image(format))
            }
            _ => false,
        };
        if !nested {
            continue;
        }
        searched += 1;
        search.opened += 1;
        let Ok(opened) = rampage_unpack::open_entry(container, index, budget) else { continue };
        let mut steps = trail.to_vec();
        steps.push(rampage_unpack::normalize(&entry.path).to_owned());
        if rampage_unpack::find(&*opened.image, wanted).is_some() {
            search.holding.push(steps);
        } else {
            next.push((opened, steps));
        }
    }
}

/// Looks for `wanted` in the images nested in `container`, breadth first: a level of nested images (all of them,
/// within the budgets of [`scan_container`]) is searched before the one below it, and the first level with images
/// holding the member is the answer, at most [`MAX_SEARCH_LEVELS`] deep.
fn search_nested(
    container: &dyn rampage_unpack::Image,
    wanted: &str,
    budget: &mut rampage_unpack::Budget,
) -> Vec<Vec<String>> {
    let mut search = NestedSearch::default();
    let mut next = Level::new();
    scan_container(container, &[], wanted, budget, &mut search, &mut next);
    let mut level = 1;
    while search.holding.is_empty() && level < MAX_SEARCH_LEVELS && !next.is_empty() {
        let current = std::mem::take(&mut next);
        for (opened, steps) in &current {
            if search.opened >= MAX_IMAGES_SEARCHED_TOTAL {
                break;
            }
            scan_container(&*opened.image, steps, wanted, budget, &mut search, &mut next);
        }
        level += 1;
    }
    search.holding
}

/// For a member missing from the container `inner` selects: the paths through the filesystem images nested in that
/// container (breadth first, up to [`MAX_SEARCH_LEVELS`] deep, see [`search_nested`]) that hold it, as "; did you mean
/// `image::...::<those images>::member`" (layers of the path were left out, as in `image::member` for
/// `image::inner.zip::rootfs.ext4::member`). `None` when none holds the member.
fn nested_suggestion(image: &Path, at: rampage_unpack::At, inner: &[String], member: &str) -> Option<String> {
    let wanted = rampage_unpack::safe_components(member).ok()?.join("/");
    let limits = rampage_unpack::Limits::default();
    let holding = rampage_unpack::with_image(image, at, inner, limits, |container, budget| {
        search_nested(container, &wanted, budget)
    })
    .ok()?;
    if holding.is_empty() {
        return None;
    }
    let path_through = |nested: &[String]| {
        let mut steps = vec![image.display().to_string()];
        steps.extend(inner.iter().cloned());
        steps.extend(nested.iter().cloned());
        steps.push(wanted.clone());
        quoted(&steps.join(MEMBER_SEPARATOR))
    };
    Some(format!(
        "; {} nested image{} hold{} it: did you mean {}",
        holding.len(),
        if holding.len() == 1 { "" } else { "s" },
        if holding.len() == 1 { "s" } else { "" },
        holding.iter().map(|nested| path_through(nested)).collect::<Vec<_>>().join(" or ")
    ))
}

/// `text` in backticks, with backticks and control characters (a hostile entry name's newlines) escaped.
fn quoted(text: &str) -> String {
    let mut out = String::from("`");
    for c in text.chars() {
        match c {
            '`' => out.push_str("\\`"),
            c if c.is_control() => out.extend(c.escape_default()),
            c => out.push(c),
        }
    }
    out.push('`');
    out
}

/// Marks a staged member used now, for the least-recently-used removal.
fn touch(staged: &Path) {
    if let Ok(file) = std::fs::File::options().append(true).open(staged) {
        let _ = file.set_modified(std::time::SystemTime::now());
    }
}

/// Removes scratch directories a killed process left, and the least recently used members past
/// [`MAX_STAGED_BYTES`].
fn tidy(root: &Path) {
    let Ok(entries) = std::fs::read_dir(root) else { return };
    let now = std::time::SystemTime::now();
    let mut members: Vec<(std::time::SystemTime, u64, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(metadata) = std::fs::symlink_metadata(&path) else { continue };
        if !metadata.is_dir() {
            let age = metadata.modified().ok().and_then(|time| now.duration_since(time).ok());
            let carved = path.extension().is_some_and(|extension| extension == CARVED_SUFFIX);
            if carved && age.is_some_and(|age| age.as_secs() > STALE_CARVED_SECONDS) {
                let _ = std::fs::remove_file(&path);
            }
            continue;
        }
        if entry.file_name().to_string_lossy().starts_with(".staging-") {
            let age = metadata.modified().ok().and_then(|time| now.duration_since(time).ok());
            if age.is_some_and(|age| age.as_secs() > STALE_SCRATCH_SECONDS) {
                let _ = std::fs::remove_dir_all(&path);
            }
            continue;
        }
        let files: Vec<std::fs::Metadata> = std::fs::read_dir(&path)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|file| std::fs::symlink_metadata(file.path()).ok())
            .collect();
        let bytes = files.iter().map(std::fs::Metadata::len).sum();
        let used = files.iter().filter_map(|file| file.modified().ok()).max().unwrap_or(std::time::UNIX_EPOCH);
        members.push((used, bytes, path));
    }
    let mut total: u64 = members.iter().map(|(_, bytes, _)| bytes).sum();
    members.sort();
    for (_, bytes, path) in members {
        if total <= MAX_STAGED_BYTES {
            break;
        }
        if std::fs::remove_dir_all(&path).is_ok() {
            let _ = std::fs::remove_file(path.with_extension(OFFSET_SUFFIX));
            total = total.saturating_sub(bytes);
        }
    }
}

/// `rampage/members` beside the analysis store's directory.
fn members_root() -> Option<PathBuf> {
    Some(crate::analysis_cache::cache_root()?.join("members"))
}

/// Creates `path` (0700) when missing, and makes an existing one private.
fn create_private(path: &Path) -> Result<(), String> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path).map_err(|error| format!("{}: {error}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggested_paths_escape_backticks_and_control_characters() {
        assert_eq!(quoted("img::a`b\nc::x"), "`img::a\\`b\\nc::x`");
    }

    #[test]
    fn links_resolve_inside_the_image() {
        assert_eq!(resolve_link("opt/app/current/fw.bin", "fw_14.bin"), "opt/app/current/fw_14.bin");
        assert_eq!(resolve_link("opt/app/current/fw.bin", "../v2/fw.bin"), "opt/app/v2/fw.bin");
        assert_eq!(resolve_link("bin/sh", "/bin/busybox"), "bin/busybox");
        assert_eq!(resolve_link("a/b", "../../../../etc/x"), "etc/x");
    }

    /// Review: a member with `..` reached outside the scratch directory and moved a user's file into the cache.
    #[test]
    fn traversal_in_a_member_or_inner_step_is_refused_before_anything_is_read() {
        let root = std::env::temp_dir().join(format!("rampage-member-parse-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let image = root.join("image.tar");
        std::fs::write(&image, b"not read").unwrap();
        let image = image.display();
        for spec in [format!("{image}::../../etc/passwd"), format!("{image}::a/../../b::x"), format!("{image}::")] {
            let parsed = parse_member(&spec).expect("a member path");
            assert!(parsed.is_err(), "{spec}: {parsed:?}");
        }
        let ok = parse_member(&format!("{image}::./usr//bin/app")).unwrap().unwrap();
        assert_eq!(ok.member, "usr/bin/app");
        // A path that exists, or whose first part is no file, is no member path.
        assert!(parse_member(&image.to_string()).is_none());
        assert!(parse_member(&format!("{}/missing::x", root.display())).is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn an_image_changed_in_place_gets_a_new_key() {
        let root = std::env::temp_dir().join(format!("rampage-member-key-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let image = root.join("image.bin");
        std::fs::write(&image, b"aaaa").unwrap();
        let first = key(&identity(&image, &std::fs::metadata(&image).unwrap()), Some((&[], "x")));
        let modified = std::fs::metadata(&image).unwrap().modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(&image, b"bbbb").unwrap();
        std::fs::File::options().append(true).open(&image).unwrap().set_modified(modified).unwrap();
        let second = key(&identity(&image, &std::fs::metadata(&image).unwrap()), Some((&[], "x")));
        assert_ne!(first, second, "same size and mtime, new content: the change time differs");
        let _ = std::fs::remove_dir_all(&root);
    }
}
