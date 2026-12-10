//! The setup header of Inno Setup 6.x: the first header block holds the setup header record, then the language,
//! custom message, permission, type, component, task, directory and file entries (and more this reader does not
//! need); the second holds the file location (data) entries. Every record is a run of length-prefixed strings
//! (UTF-16 in 6.x, raw bytes for texts) followed by fixed fields.
//!
//! Some record widths moved between 6.x releases (Delphi sets grow with their options), so the header is read with
//! a few candidate layouts for the version, and the first one under which every entry up to the file entries parses
//! consistently is taken.

use crate::error::{Result, UnpackError};

use super::{FORMAT, Version};

fn malformed(reason: impl Into<String>) -> UnpackError {
    UnpackError::malformed(FORMAT, reason)
}

/// A bounds-checked little-endian reader over a header block. Every failure is a plain `None`: a candidate layout
/// that does not fit.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let slice = self.bytes.get(self.at..self.at.checked_add(len)?)?;
        self.at += len;
        Some(slice)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|bytes| bytes[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Option<u32> {
        self.take(4).map(|bytes| u32::from_le_bytes(bytes.try_into().expect("4 bytes")))
    }

    fn u64(&mut self) -> Option<u64> {
        self.take(8).map(|bytes| u64::from_le_bytes(bytes.try_into().expect("8 bytes")))
    }

    fn skip(&mut self, len: usize) -> Option<()> {
        self.take(len).map(|_| ())
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.at
    }

    /// A length-prefixed byte string.
    fn bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.u32()? as usize;
        self.take(len)
    }

    /// A length-prefixed UTF-16LE string: its byte length must be even.
    fn wide(&mut self) -> Option<&'a [u8]> {
        let bytes = self.bytes()?;
        (bytes.len() % 2 == 0).then_some(bytes)
    }

    fn skip_wide(&mut self, count: usize) -> Option<()> {
        for _ in 0..count {
            self.wide()?;
        }
        Some(())
    }

    fn skip_bytes(&mut self, count: usize) -> Option<()> {
        for _ in 0..count {
            self.bytes()?;
        }
        Some(())
    }

    /// An entry count, at most one entry per four remaining bytes (every entry holds a string length at least).
    fn count(&mut self) -> Option<usize> {
        let count = self.u32()? as usize;
        (count <= self.remaining() / 4).then_some(count)
    }
}

/// UTF-16LE bytes as a string, unpaired surrogates replaced.
pub(crate) fn utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
    String::from_utf16_lossy(&units)
}

/// The windows-version range records carry: minimum and only-below, each Windows and NT version and service pack.
const WINDOWS_VERSIONS: usize = 20;

/// Widths and fields that differ between 6.x releases.
#[derive(Debug, Clone, Copy)]
struct Layout {
    /// 6.3 and later: the architecture expressions are strings, not sets after the compression method.
    architecture_strings: bool,
    /// The close-applications exclusion filter string (6.4 or later).
    close_excludes: bool,
    /// Bytes of the password test and encryption parameters: 28 (SHA-1 and salt) before 6.4, more after.
    password: usize,
    /// Bytes of the setup options set.
    options: usize,
    /// Bytes of a file entry's options set.
    file_options: usize,
}

fn layouts(version: Version) -> Vec<Layout> {
    let architecture_strings = version >= Version(6, 3, 0);
    let newer = version >= Version(6, 4, 0);
    let mut layouts = Vec::new();
    // The usual widths first; the full parse decides.
    let option_widths = [7, 6, 8, 5, 9, 4, 10, 3, 11, 12, 2, 13, 14, 15, 16, 1];
    for close_excludes in if newer { &[true, false][..] } else { &[false][..] } {
        for password in if newer { &[48usize, 28][..] } else { &[28][..] } {
            for options in option_widths {
                for file_options in [4, 5, 3] {
                    layouts.push(Layout {
                        architecture_strings,
                        close_excludes: *close_excludes,
                        password: *password,
                        options,
                        file_options,
                    });
                }
            }
        }
    }
    layouts
}

/// Data compression, as the setup header names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Compression {
    Stored,
    Zlib,
    Bzip2,
    Lzma,
    Lzma2,
}

impl Compression {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Compression::Stored => "stored",
            Compression::Zlib => "zlib",
            Compression::Bzip2 => "bzip2",
            Compression::Lzma => "lzma",
            Compression::Lzma2 => "lzma2",
        }
    }
}

/// One `[Files]` entry: where it installs and which data it installs.
#[derive(Debug, Clone)]
pub(crate) struct FileEntry {
    pub(crate) destination: String,
    /// The Components, Tasks, Languages and Check conditions, as written.
    pub(crate) conditions: Vec<(&'static str, String)>,
    /// The data entry, or `None` (the uninstaller, or a file copied from outside the installer).
    pub(crate) location: Option<usize>,
    /// 0 a file of the script, 1 the uninstaller, 2 a registered server (old releases).
    pub(crate) kind: u8,
}

pub(crate) struct Setup {
    pub(crate) app_name: String,
    pub(crate) app_version: String,
    pub(crate) compression: Compression,
    pub(crate) files: Vec<FileEntry>,
    pub(crate) data_entries: usize,
    pub(crate) script_bytes: usize,
}

/// Reads the first header block of a 6.x installer, refusing more than `max_entries` file entries.
pub(crate) fn parse(block: &[u8], version: Version, max_entries: usize) -> Result<Setup> {
    let mut too_many = None;
    for layout in layouts(version) {
        if let Some(setup) = parse_with(block, layout, max_entries, &mut too_many) {
            return Ok(setup);
        }
    }
    if let Some(files) = too_many {
        return Err(UnpackError::Limit(format!("{files} file entries: more than {max_entries}")));
    }
    Err(UnpackError::Unsupported(format!(
        "the Inno Setup {version} setup header does not parse as any 6.x layout this reader knows (a newer or \
         modified compiler, or an encrypted header)"
    )))
}

/// Entries a file list reserves room for before it reads them.
const RESERVED_ENTRIES: usize = 4096;

/// The setup under `layout`, or `None` when the block does not parse under it. A file entry count over
/// `max_entries` is not read: it is left in `too_many`.
fn parse_with(block: &[u8], layout: Layout, max_entries: usize, too_many: &mut Option<usize>) -> Option<Setup> {
    let mut reader = Reader { bytes: block, at: 0 };
    let app_name = utf16(reader.wide()?);
    reader.skip_wide(8)?;
    let app_version = utf16(reader.wide()?);
    // DefaultDirName through ChangesAssociations, then the architecture expressions and the exclusion filter.
    let strings = 20 + if layout.architecture_strings { 2 } else { 0 } + usize::from(layout.close_excludes);
    reader.skip_wide(strings)?;
    // LicenseText, InfoBeforeText, InfoAfterText, CompiledCodeText.
    reader.skip_bytes(3)?;
    let script_bytes = reader.bytes()?.len();
    let mut counts = [0usize; 16];
    for count in &mut counts {
        *count = reader.count()?;
    }
    let [languages, messages, permissions, types, components, tasks, directories, files, data_entries, ..] = counts;
    if files > max_entries {
        *too_many = Some(files);
        return None;
    }
    reader.skip(WINDOWS_VERSIONS)?;
    // BackColor, BackColor2, WizardStyle, WizardSizePercentX/Y, WizardImageAlphaFormat.
    reader.skip(4 + 4 + 1 + 4 + 4 + 1)?;
    reader.skip(layout.password)?;
    // ExtraDiskSpaceRequired, SlicesPerDisk, then UninstallLogMode, DirExistsWarning, PrivilegesRequired,
    // PrivilegesRequiredOverridesAllowed, ShowLanguageDialog, LanguageDetectionMethod.
    reader.skip(8 + 4 + 6)?;
    let compression = match reader.u8()? {
        0 => Compression::Stored,
        1 => Compression::Zlib,
        2 => Compression::Bzip2,
        3 => Compression::Lzma,
        4 => Compression::Lzma2,
        _ => return None,
    };
    if !layout.architecture_strings {
        reader.skip(2)?;
    }
    // DisableDirPage, DisableProgramGroupPage, UninstallDisplaySize, Options.
    reader.skip(2 + 8 + layout.options)?;

    for _ in 0..languages {
        reader.skip_wide(6)?;
        reader.skip_bytes(4)?;
        reader.skip(5 * 4 + 1)?;
    }
    for _ in 0..messages {
        reader.skip_wide(2)?;
        reader.skip(4)?;
    }
    for _ in 0..permissions {
        reader.bytes()?;
    }
    for _ in 0..types {
        reader.skip_wide(4)?;
        reader.skip(WINDOWS_VERSIONS)?;
        let (custom, kind) = (reader.u8()?, reader.u8()?);
        if custom > 1 || kind > 1 {
            return None;
        }
        reader.skip(8)?;
    }
    for _ in 0..components {
        reader.skip_wide(5)?;
        reader.skip(8 + 4)?;
        if reader.u8()? > 1 {
            return None;
        }
        reader.skip(WINDOWS_VERSIONS + 1 + 8)?;
    }
    for _ in 0..tasks {
        reader.skip_wide(6)?;
        reader.skip(4)?;
        if reader.u8()? > 1 {
            return None;
        }
        reader.skip(WINDOWS_VERSIONS + 1)?;
    }
    for _ in 0..directories {
        reader.skip_wide(7)?;
        reader.skip(4 + WINDOWS_VERSIONS + 2 + 1)?;
    }
    let mut entries = Vec::with_capacity(files.min(RESERVED_ENTRIES));
    for _ in 0..files {
        let _source = reader.wide()?;
        let destination = utf16(reader.wide()?);
        // InstallFontName, StrongAssemblyName.
        reader.skip_wide(2)?;
        let mut conditions = Vec::new();
        for name in ["components", "tasks", "languages", "check"] {
            let value = utf16(reader.wide()?);
            if !value.is_empty() {
                conditions.push((name, value));
            }
        }
        // AfterInstall, BeforeInstall.
        reader.skip_wide(2)?;
        reader.skip(WINDOWS_VERSIONS)?;
        let location = reader.u32()?;
        // Attributes, ExternalSize, PermissionsEntry, Options.
        reader.skip(4 + 8 + 2 + layout.file_options)?;
        let kind = reader.u8()?;
        if kind > 2 {
            return None;
        }
        let location = match location {
            u32::MAX => None,
            index if (index as usize) < data_entries => Some(index as usize),
            _ => return None,
        };
        if location.is_some() && destination.is_empty() && kind == 0 {
            return None;
        }
        entries.push(FileEntry { destination, conditions, location, kind });
    }
    // The icon entries follow: each opens with a string, so a layout that ends the file entries off their end is
    // caught here.
    if counts[9] > 0 {
        let len = reader.u32()? as usize;
        if !len.is_multiple_of(2) || len > reader.remaining() {
            return None;
        }
    }
    Some(Setup { app_name, app_version, compression, files: entries, data_entries, script_bytes })
}

/// One file location entry: a file's bytes inside a compressed chunk.
#[derive(Debug, Clone)]
pub(crate) struct DataEntry {
    pub(crate) first_slice: u32,
    pub(crate) last_slice: u32,
    /// The chunk's offset from the start of the setup data.
    pub(crate) chunk_offset: u32,
    /// The file's offset inside the decompressed chunk.
    pub(crate) offset: u64,
    pub(crate) size: u64,
    pub(crate) chunk_size: u64,
    pub(crate) hash: Hash,
    pub(crate) call_filter: bool,
    pub(crate) encrypted: bool,
    pub(crate) compressed: bool,
}

#[derive(Debug, Clone)]
pub(crate) enum Hash {
    Sha1([u8; 20]),
    Sha256([u8; 32]),
}

const FLAG_CALL_FILTER: u16 = 1 << 4;
const FLAG_ENCRYPTED: u16 = 1 << 6;
const FLAG_COMPRESSED: u16 = 1 << 7;

/// Reads the second header block: `count` data entries of one width, whose hash (SHA-1 before 6.4, SHA-256 after)
/// and trailing sign-mode byte (6.3 and later) follow from that width.
pub(crate) fn data_entries(block: &[u8], count: usize) -> Result<Vec<DataEntry>> {
    if count == 0 {
        return Ok(Vec::new());
    }
    if !block.len().is_multiple_of(count) {
        return Err(malformed(format!("{} bytes of data entries do not divide into {count} entries", block.len())));
    }
    let width = block.len() / count;
    // Slices and chunk offset, three 64-bit sizes, the file time and version, the flags: 54 bytes besides the hash.
    let hash_len = match width.checked_sub(54) {
        Some(20 | 21) => 20,
        Some(32 | 33) => 32,
        _ => return Err(malformed(format!("data entries of {width} bytes match no 6.x layout"))),
    };
    let mut entries = Vec::with_capacity(count);
    for record in block.chunks_exact(width) {
        let mut reader = Reader { bytes: record, at: 0 };
        let entry = (|| {
            let (first_slice, last_slice, chunk_offset) = (reader.u32()?, reader.u32()?, reader.u32()?);
            let (offset, size, chunk_size) = (reader.u64()?, reader.u64()?, reader.u64()?);
            let digest = reader.take(hash_len)?;
            let hash = if hash_len == 20 {
                Hash::Sha1(digest.try_into().ok()?)
            } else {
                Hash::Sha256(digest.try_into().ok()?)
            };
            // Source time stamp, file version.
            reader.skip(8 + 8)?;
            let flags = reader.u16()?;
            Some(DataEntry {
                first_slice,
                last_slice,
                chunk_offset,
                offset,
                size,
                chunk_size,
                hash,
                call_filter: flags & FLAG_CALL_FILTER != 0,
                encrypted: flags & FLAG_ENCRYPTED != 0,
                compressed: flags & FLAG_COMPRESSED != 0,
            })
        })()
        .ok_or_else(|| malformed("truncated data entry"))?;
        entries.push(entry);
    }
    Ok(entries)
}
