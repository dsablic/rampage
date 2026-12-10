//! Inno Setup installers (6.0 to 6.4): the files a setup program installs, listed by their destination (`{app}`,
//! `{cf64}` and the other directory constants kept as the first path component) and read from its compressed data.
//!
//! The setup loader carries an offset table in its `RT_RCDATA` resource 11111: the table (`rDlPtS` and a magic,
//! checked by its CRC-32) gives the offsets of the setup header and of the file data. The header is a versioned
//! banner, then two CRC-checked blocks (4 KiB chunks, each with its CRC-32) of LZMA-compressed records: the setup
//! header and its entries, then the file location entries. Each file lies at an offset in a chunk of the data
//! (`zlb\x1a`, then the stream compressed as the header says), executables with the call-instruction filter
//! applied, and its SHA-1 (SHA-256 from 6.4) is checked as it is read. Older releases, encrypted data and data in
//! external slice files are refused, naming what was found.

mod filter;
mod header;

pub use filter::encode_call_instructions;

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::io::Read;

use sha2::Digest;

use crate::codec::{Codec, raw_lzma, raw_lzma2, stream};
use crate::error::{Result, UnpackError};
use crate::image::{Entry, EntryKind, Format, Image};
use crate::limits::{Budget, Limits, account};
use crate::source::{Cursor, ReadAt, Source, within};

use header::{Compression, DataEntry, Hash};

pub(crate) const FORMAT: &str = "Inno Setup";
/// The resource holding the loader's offset table, and its type (`RT_RCDATA`).
const TABLE_RESOURCE: u32 = 11111;
const RT_RCDATA: u32 = 10;
/// The table's signatures: the usual one, and an alternative some 5.1.5 and later loaders carry.
const TABLE_MAGICS: [&[u8; 12]; 2] = [b"rDlPtS\xcd\xe6\xd7\x7b\x0b\x2a", b"nS5W7dT\x83\xaa\x1b\x0f\x6a"];
/// The revision-1 table: signature, revision, total size, setup program offset, size and CRC, header and data
/// offsets, then the CRC-32 of all of that.
const TABLE_LEN: usize = 44;
/// The banner before the header blocks.
const BANNER_LEN: usize = 64;
/// The largest header block read, stored or decompressed.
const MAX_HEADER: u64 = 64 << 20;
const HEADER_CHUNK: usize = 4096;
/// The signature in front of every data chunk.
const CHUNK_MAGIC: &[u8; 4] = b"zlb\x1a";
/// The most PE sections and resource directory entries looked at.
const MAX_SECTIONS: usize = 96;
const MAX_RESOURCE_ENTRIES: usize = 4096;
/// The longest condition note on an entry.
const MAX_NOTE: usize = 240;

fn malformed(reason: impl Into<String>) -> UnpackError {
    UnpackError::malformed(FORMAT, reason)
}

/// An Inno Setup release, as its setup data banner names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Version(pub(crate) u8, pub(crate) u8, pub(crate) u8);

impl std::fmt::Display for Version {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}.{}.{}", self.0, self.1, self.2)
    }
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    bytes.get(at..at + 2).map(|word| u16::from_le_bytes([word[0], word[1]]))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    bytes.get(at..at + 4).map(|word| u32::from_le_bytes(word.try_into().expect("4 bytes")))
}

fn read(source: &dyn ReadAt, at: u64, len: usize) -> Option<Vec<u8>> {
    let mut buffer = vec![0; len];
    source.read_at(at, &mut buffer).ok()?;
    Some(buffer)
}

/// The file offset of the loader's offset table: the data of resource `RT_RCDATA`/11111 of a PE that starts
/// with one of the table signatures. `None` for anything else.
pub(crate) fn locate(source: &dyn ReadAt) -> Option<u64> {
    let dos = read(source, 0, 64)?;
    if &dos[..2] != b"MZ" {
        return None;
    }
    let pe = u64::from(u32_at(&dos, 0x3c)?);
    let coff = read(source, pe, 24)?;
    if &coff[..4] != b"PE\0\0" {
        return None;
    }
    let sections = usize::from(u16_at(&coff, 6)?).min(MAX_SECTIONS);
    let optional_len = usize::from(u16_at(&coff, 20)?);
    let optional = read(source, pe + 24, optional_len)?;
    let directories = match u16_at(&optional, 0)? {
        0x10b => 96,
        0x20b => 112,
        _ => return None,
    };
    if u32_at(&optional, directories - 4)? < 3 {
        return None;
    }
    let resource_rva = u32_at(&optional, directories + 16)?;
    let table = read(source, pe + 24 + optional_len as u64, sections * 40)?;
    let file_offset = |rva: u32| -> Option<u64> {
        table.as_chunks::<40>().0.iter().find_map(|section| {
            let address = u32_at(section, 12)?;
            let raw_size = u32_at(section, 16)?;
            let raw = u32_at(section, 20)?;
            (rva >= address && rva - address < raw_size).then(|| u64::from(raw) + u64::from(rva - address))
        })
    };
    let root = file_offset(resource_rva)?;
    // The entry with `id` in the resource directory at `directory` (relative to the root): its offset field.
    let find = |directory: u64, id: Option<u32>| -> Option<u32> {
        let head = read(source, root + directory, 16)?;
        let named = usize::from(u16_at(&head, 12)?);
        let ids = usize::from(u16_at(&head, 14)?);
        let total = (named + ids).min(MAX_RESOURCE_ENTRIES);
        let entries = read(source, root + directory + 16, total * 8)?;
        entries.as_chunks::<8>().0.iter().skip(named).find_map(|entry| {
            let name = u32_at(entry, 0)?;
            (id.is_none_or(|id| id == name)).then(|| u32_at(entry, 4)).flatten()
        })
    };
    let subdirectory = |offset: u32| (offset & 0x8000_0000 != 0).then_some(u64::from(offset & 0x7fff_ffff));
    let types = subdirectory(find(0, Some(RT_RCDATA))?)?;
    let languages = subdirectory(find(types, Some(TABLE_RESOURCE))?)?;
    let data = find(languages, None)?;
    if data & 0x8000_0000 != 0 {
        return None;
    }
    let record = read(source, root + u64::from(data), 8)?;
    let (rva, size) = (u32_at(&record, 0)?, u32_at(&record, 4)?);
    if (size as usize) < TABLE_LEN {
        return None;
    }
    let at = file_offset(rva)?;
    let magic = read(source, at, 12)?;
    TABLE_MAGICS.iter().any(|candidate| magic == candidate.as_slice()).then_some(at)
}

/// The version a setup data banner names (`Inno Setup Setup Data (6.3.0)`, maybe with a ` (u)` suffix).
fn banner_version(banner: &[u8]) -> Option<Version> {
    let text = banner.split(|&byte| byte == 0).next()?;
    let text = std::str::from_utf8(text).ok()?;
    let inner = text.strip_prefix("Inno Setup Setup Data (")?;
    let numbers = inner.split(')').next()?;
    let mut parts = numbers.split('.').map(|part| part.trim().parse::<u8>().ok());
    Some(Version(parts.next()??, parts.next()??, parts.next().flatten().unwrap_or(0)))
}

/// Where a readable installer's setup data is, and its release.
struct Located {
    version: Version,
    header_offset: u64,
    data_offset: u64,
}

/// The setup data of the installer in `source`: `None` when it has no loader offset table (no Inno Setup
/// installer), an error when the table or banner is damaged or names a release this reader does not take.
fn setup_data(source: &dyn ReadAt) -> Option<Result<Located>> {
    let at = locate(source)?;
    Some((|| {
        let table = read(source, at, TABLE_LEN).ok_or_else(|| malformed("the loader offset table is cut short"))?;
        let field = |at: usize| u32_at(&table, at).expect("44 bytes");
        let revision = field(12);
        if revision != 1 {
            return Err(UnpackError::Unsupported(format!(
                "Inno Setup loader offset table revision {revision} (a release after 6.4): not read"
            )));
        }
        if crc32fast::hash(&table[..40]) != field(40) {
            return Err(malformed("loader offset table checksum mismatch"));
        }
        let (header_offset, data_offset) = (u64::from(field(32)), u64::from(field(36)));
        let banner = read(source, header_offset, BANNER_LEN)
            .ok_or_else(|| malformed("the setup header offset is past the end of the file"))?;
        let version = banner_version(&banner).ok_or_else(|| {
            let shown = String::from_utf8_lossy(banner.split(|&byte| byte == 0).next().unwrap_or_default());
            let shown: String = shown.chars().take(64).collect();
            UnpackError::Unsupported(format!(
                "setup data banner `{shown}`: not an Inno Setup release this reader knows"
            ))
        })?;
        if version < Version(6, 0, 0) || version >= Version(6, 5, 0) {
            return Err(UnpackError::Unsupported(format!(
                "an Inno Setup {version} installer: only 6.0 to 6.4 setup data is read"
            )));
        }
        Ok(Located { version, header_offset, data_offset })
    })())
}

/// Whether `source` is an Inno Setup installer this reader opens: its table and banner check out and name 6.0 to
/// 6.4. Other installers stay executables to every format check.
pub(crate) fn readable(source: &dyn ReadAt) -> bool {
    matches!(setup_data(source), Some(Ok(_)))
}

/// Why `source`, an Inno Setup installer, is not read; `None` for a readable one or no installer.
pub(crate) fn refusal(source: &dyn ReadAt) -> Option<UnpackError> {
    setup_data(source)?.err()
}

/// Reads all of `reader`, refusing more than `limit` bytes and feeding the ratio meter.
fn read_limited(reader: &mut dyn Read, limit: u64, what: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let read = match reader.read(&mut buffer) {
            Ok(0) => return Ok(out),
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(malformed(format!("corrupt {what}: {error}"))),
        };
        if out.len() as u64 + read as u64 > limit {
            return Err(UnpackError::Limit(format!("{what} larger than {limit} bytes")));
        }
        account(0, read as u64)?;
        out.extend_from_slice(&buffer[..read]);
    }
}

/// The header block at `at`: its bytes, decompressed, and where the next one starts.
fn read_block(source: &Source, at: u64) -> Result<(Vec<u8>, u64)> {
    let head = read(&**source, at, 9).ok_or_else(|| malformed("a header block runs past the end of the file"))?;
    let crc = u32_at(&head, 0).expect("9 bytes");
    let stored = u64::from(u32_at(&head, 4).expect("9 bytes"));
    if crc32fast::hash(&head[4..9]) != crc {
        return Err(malformed("header block checksum mismatch"));
    }
    if stored > MAX_HEADER {
        return Err(UnpackError::Limit(format!("a header block of {stored} bytes")));
    }
    let start = at + 9;
    if !within(start, stored, source.size()) {
        return Err(malformed("a header block runs past the end of the file"));
    }
    let raw = read(&**source, start, stored as usize).ok_or_else(|| malformed("unreadable header block"))?;
    let mut payload = Vec::with_capacity(raw.len());
    let mut rest = raw.as_slice();
    while !rest.is_empty() {
        let len = rest.len().checked_sub(4).ok_or_else(|| malformed("a header block ends inside a chunk CRC"))?;
        let (crc, chunk) = (u32_at(rest, 0).expect("4 bytes"), &rest[4..4 + len.min(HEADER_CHUNK)]);
        if crc32fast::hash(chunk) != crc {
            return Err(malformed("header chunk checksum mismatch"));
        }
        payload.extend_from_slice(chunk);
        rest = &rest[4 + chunk.len()..];
    }
    let block = match head[8] {
        0 => payload,
        1 => {
            account(payload.len() as u64, 0)?;
            let mut reader = raw_lzma(payload.as_slice())?;
            read_limited(&mut reader, MAX_HEADER, "LZMA header block")?
        }
        other => return Err(malformed(format!("header block compression flag {other}"))),
    };
    Ok((block, start + stored))
}

/// A destination as an entry path: `\` separators become `/`, empty components go.
fn destination_path(destination: &str) -> String {
    destination.split(['\\', '/']).filter(|part| !part.is_empty()).collect::<Vec<_>>().join("/")
}

/// `path` with `~n` before its last extension, for the `n`th entry installing to one destination.
fn numbered(path: &str, n: usize) -> String {
    let (directory, name) = path.rsplit_once('/').map_or(("", path), |(directory, name)| (directory, name));
    let name = match name.rsplit_once('.') {
        Some((stem, extension)) if !stem.is_empty() => format!("{stem}~{n}.{extension}"),
        _ => format!("{name}~{n}"),
    };
    if directory.is_empty() { name } else { format!("{directory}/{name}") }
}

/// A data chunk as the data entries name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ChunkKey {
    offset: u32,
    size: u64,
    compressed: bool,
}

impl ChunkKey {
    fn of(data: &DataEntry) -> Self {
        Self { offset: data.chunk_offset, size: data.chunk_size, compressed: data.compressed }
    }
}

/// The decompressed stream of the chunk last read, kept so that the files of one solid chunk read in order cost one
/// pass.
struct Chunk {
    key: ChunkKey,
    position: u64,
    reader: Box<dyn Read>,
    /// The decoder failed: the stream is not read further.
    broken: bool,
}

impl Chunk {
    /// Fills some of `buffer`, failing at the end of the stream, on corrupt data, or once the image's decompressed
    /// bytes (`spent`) would pass `cap`.
    fn fill(&mut self, buffer: &mut [u8], compression: &str, spent: &mut u64, cap: u64) -> Result<usize> {
        loop {
            match self.reader.read(buffer) {
                Ok(0) => {
                    self.broken = true;
                    return Err(malformed("a data chunk ends before the files it holds"));
                }
                Ok(read) => {
                    *spent = spent.saturating_add(read as u64);
                    if *spent > cap {
                        return Err(UnpackError::Limit(format!(
                            "more than {cap} bytes decompressed from this installer's data (its chunks twice over, \
                             and 64 MiB): reads that restart its solid chunks again and again"
                        )));
                    }
                    account(0, read as u64)?;
                    self.position += read as u64;
                    return Ok(read);
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => {
                    self.broken = true;
                    return Err(malformed(format!("corrupt {compression} data chunk: {error}")));
                }
            }
        }
    }
}

/// The largest file kept in memory after a read, so that entries sharing its data read it again without
/// decompressing.
const MAX_REMEMBERED: u64 = 16 << 20;
/// Decompressed bytes an installer may produce beyond twice its chunks' declared extents.
const DECOMPRESSION_SLACK: u64 = 64 << 20;

/// What reads of one opened installer share.
#[derive(Default)]
struct State {
    chunk: Option<Chunk>,
    /// Chunks whose compressed input the ratio meter was credited with: a chunk decompressed again counts as output
    /// only.
    charged: HashSet<ChunkKey>,
    /// Bytes decompressed from the data so far.
    spent: u64,
    /// The last data entry read whole, and its bytes.
    last: Option<(usize, Vec<u8>)>,
}

enum Hasher {
    Sha1(sha1::Sha1),
    Sha256(sha2::Sha256),
}

impl Hasher {
    fn new(hash: &Hash) -> Self {
        match hash {
            Hash::Sha1(_) => Hasher::Sha1(sha1::Sha1::new()),
            Hash::Sha256(_) => Hasher::Sha256(sha2::Sha256::new()),
        }
    }

    fn update(&mut self, bytes: &[u8]) {
        match self {
            Hasher::Sha1(hasher) => hasher.update(bytes),
            Hasher::Sha256(hasher) => hasher.update(bytes),
        }
    }

    fn matches(self, hash: &Hash) -> bool {
        match (self, hash) {
            (Hasher::Sha1(hasher), Hash::Sha1(expected)) => hasher.finalize().as_slice() == expected,
            (Hasher::Sha256(hasher), Hash::Sha256(expected)) => hasher.finalize().as_slice() == expected,
            _ => false,
        }
    }
}

pub struct InnoSetup {
    source: Source,
    entries: Vec<Entry>,
    /// Each entry's data entry.
    locations: Vec<Option<usize>>,
    data: Vec<DataEntry>,
    data_offset: u64,
    compression: Compression,
    notes: Vec<String>,
    /// The most bytes all reads may decompress from the data: twice every chunk's declared extent, plus slack.
    cap: u64,
    state: RefCell<State>,
}

impl InnoSetup {
    pub fn open(source: Source, limits: &Limits) -> Result<Self> {
        let Located { version, header_offset, data_offset } =
            setup_data(&*source).ok_or_else(|| malformed("no loader offset table"))??;
        let (setup_block, next) = read_block(&source, header_offset + BANNER_LEN as u64)?;
        let (data_block, _) = read_block(&source, next)?;
        let setup = header::parse(&setup_block, version, limits.max_entries)?;
        let data = header::data_entries(&data_block, setup.data_entries)?;

        let mut entries = Vec::with_capacity(setup.files.len());
        let mut locations = Vec::with_capacity(setup.files.len());
        // Paths taken so far, compared as Windows does (case-insensitively).
        let mut used: HashSet<String> = HashSet::new();
        let (mut uninstallers, mut without_data) = (0usize, 0usize);
        for file in &setup.files {
            if file.kind == 1 {
                uninstallers += 1;
                continue;
            }
            let base = destination_path(&file.destination);
            if base.is_empty() {
                without_data += 1;
                continue;
            }
            let mut path = base.clone();
            let mut n = 1;
            while !used.insert(path.to_lowercase()) {
                n += 1;
                path = numbered(&base, n);
            }
            let mut note: Vec<String> =
                file.conditions.iter().map(|(name, value)| format!("{name}: {value}")).collect();
            if n > 1 {
                note.push(format!("installs to `{}`, as another entry does", file.destination));
            }
            let (kind, size) = match file.location {
                Some(index) => {
                    let entry = &data[index];
                    if entry.encrypted {
                        note.push("encrypted".to_owned());
                    }
                    if data_offset == 0 || entry.first_slice != 0 || entry.last_slice != 0 {
                        note.push("in an external slice file".to_owned());
                    }
                    (EntryKind::File, entry.size)
                }
                None => {
                    without_data += 1;
                    note.push("no data in the installer (copied from the source medium or the system)".to_owned());
                    (EntryKind::Other, 0)
                }
            };
            let mut note = note.join("; ");
            if note.len() > MAX_NOTE {
                let cut = (0..=MAX_NOTE).rev().find(|&at| note.is_char_boundary(at)).unwrap_or(0);
                note.truncate(cut);
                note.push_str("...");
            }
            entries.push(Entry {
                path,
                kind,
                size,
                mode: 0o644,
                uid: 0,
                gid: 0,
                link: None,
                note: (!note.is_empty()).then_some(note),
            });
            locations.push(file.location);
        }

        let hash = match data.first().map(|entry| &entry.hash) {
            Some(Hash::Sha256(_)) => "SHA-256",
            _ => "SHA-1",
        };
        let chunks: std::collections::BTreeSet<u32> = data.iter().map(|entry| entry.chunk_offset).collect();
        let clip = |text: &str| text.chars().take(80).collect::<String>();
        let mut notes = vec![
            format!("Inno Setup {version} setup data: `{}` {}", clip(&setup.app_name), clip(&setup.app_version)),
            format!(
                "{} files in {} {} chunks; each file's {hash} is checked as it is read",
                data.len(),
                chunks.len(),
                setup.compression.name()
            ),
        ];
        let filtered = data.iter().filter(|entry| entry.call_filter).count();
        if filtered > 0 {
            notes.push(format!(
                "{filtered} executables stored with the call-instruction filter, undone on read so their code and \
                 import thunks are as built"
            ));
        }
        let encrypted = data.iter().filter(|entry| entry.encrypted).count();
        if encrypted > 0 {
            notes.push(format!("{encrypted} files are encrypted (a password-protected installer): not read"));
        }
        if uninstallers > 0 {
            notes
                .push("the uninstaller entry (the setup program itself, written at install time) is not listed".into());
        }
        if without_data > 0 {
            notes.push(format!("{without_data} entries have no data in the installer"));
        }
        if setup.script_bytes > 0 {
            notes.push(format!("a compiled [Code] script of {} bytes (not listed)", setup.script_bytes));
        }
        let mut extents: HashMap<ChunkKey, u64> = HashMap::new();
        for entry in &data {
            let extent = extents.entry(ChunkKey::of(entry)).or_default();
            *extent = (*extent).max(entry.offset.saturating_add(entry.size));
        }
        let cap =
            extents.values().fold(DECOMPRESSION_SLACK, |cap, extent| cap.saturating_add(extent.saturating_mul(2)));
        Ok(Self {
            source,
            entries,
            locations,
            data,
            data_offset,
            compression: setup.compression,
            notes,
            cap,
            state: RefCell::new(State::default()),
        })
    }

    /// Opens a chunk's stream; its compressed input is credited to the ratio meter only when `credit` (its first
    /// opening).
    fn open_chunk(&self, data: &DataEntry, credit: bool) -> Result<Chunk> {
        let at = self.data_offset + u64::from(data.chunk_offset);
        let magic = read(&*self.source, at, 4).ok_or_else(|| malformed("a data chunk starts past the end"))?;
        if magic != CHUNK_MAGIC {
            return Err(malformed(format!("no data chunk signature at offset {at}")));
        }
        if !within(at + 4, data.chunk_size, self.source.size()) {
            return Err(malformed(format!("the data chunk at offset {at} runs past the end of the file")));
        }
        let input = Cursor::range(self.source.clone(), at + 4, data.chunk_size);
        if credit {
            account(data.chunk_size, 0)?;
        }
        let reader: Box<dyn Read> = match (data.compressed, self.compression) {
            (false, _) | (true, Compression::Stored) => Box::new(input),
            (true, Compression::Zlib) => stream(Codec::Zlib, Box::new(input))?,
            (true, Compression::Bzip2) => stream(Codec::Bzip2, Box::new(input))?,
            (true, Compression::Lzma) => raw_lzma(input)?,
            (true, Compression::Lzma2) => raw_lzma2(input)?,
        };
        Ok(Chunk { key: ChunkKey::of(data), position: 0, reader, broken: false })
    }

    fn read_data(
        &self,
        path: &str,
        location: usize,
        budget: &mut Budget,
        sink: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let data = &self.data[location];
        let mut state = self.state.borrow_mut();
        let State { chunk: cached, charged, spent, last } = &mut *state;
        // Another entry installing the same data, read just before: no decompression.
        if let Some((index, bytes)) = last.as_ref()
            && *index == location
        {
            for piece in bytes.chunks(64 * 1024) {
                budget.charge_bytes(piece.len() as u64)?;
                sink(piece)?;
            }
            return Ok(());
        }
        let compression = if data.compressed { self.compression.name() } else { "stored" };
        let key = ChunkKey::of(data);
        let reusable =
            cached.as_ref().is_some_and(|chunk| chunk.key == key && !chunk.broken && chunk.position <= data.offset);
        if !reusable {
            *cached = None;
            *cached = Some(self.open_chunk(data, charged.insert(key))?);
        }
        let chunk = cached.as_mut().expect("opened above");
        let mut buffer = vec![0u8; 64 * 1024];
        while chunk.position < data.offset {
            let want = (data.offset - chunk.position).min(buffer.len() as u64) as usize;
            chunk.fill(&mut buffer[..want], compression, spent, self.cap)?;
        }
        let mut hasher = Hasher::new(&data.hash);
        let mut kept = (data.size <= MAX_REMEMBERED).then(Vec::new);
        {
            let mut out = |bytes: &[u8]| -> Result<()> {
                hasher.update(bytes);
                if let Some(kept) = kept.as_mut() {
                    kept.extend_from_slice(bytes);
                }
                budget.charge_bytes(bytes.len() as u64)?;
                sink(bytes)
            };
            let mut decoder = data.call_filter.then(filter::CallDecoder::new);
            let mut remaining = data.size;
            while remaining > 0 {
                let want = remaining.min(buffer.len() as u64) as usize;
                let read = chunk.fill(&mut buffer[..want], compression, spent, self.cap)?;
                remaining -= read as u64;
                match &mut decoder {
                    Some(decoder) => decoder.push(&buffer[..read], &mut out)?,
                    None => out(&buffer[..read])?,
                }
            }
            if let Some(decoder) = decoder {
                decoder.finish(&mut out)?;
            }
        }
        if !hasher.matches(&data.hash) {
            let name = if matches!(data.hash, Hash::Sha1(_)) { "SHA-1" } else { "SHA-256" };
            return Err(malformed(format!("`{path}` does not match its {name}: the data is corrupt")));
        }
        *last = kept.map(|bytes| (location, bytes));
        Ok(())
    }
}

impl Image for InnoSetup {
    fn format(&self) -> Format {
        Format::InnoSetup
    }

    fn entries(&self) -> &[Entry] {
        &self.entries
    }

    fn notes(&self) -> Vec<String> {
        self.notes.clone()
    }

    fn read(&self, index: usize, budget: &mut Budget, sink: &mut dyn FnMut(&[u8]) -> Result<()>) -> Result<()> {
        let entry = self.entries.get(index).ok_or_else(|| UnpackError::Invalid("no such entry".to_owned()))?;
        let Some(location) = self.locations[index] else {
            return Err(UnpackError::Unsupported(format!("`{}` has no data in the installer", entry.path)));
        };
        let data = &self.data[location];
        if data.encrypted {
            return Err(UnpackError::Unsupported(format!(
                "`{}` is encrypted (a password-protected Inno Setup installer): not read",
                entry.path
            )));
        }
        if self.data_offset == 0 || data.first_slice != 0 || data.last_slice != 0 {
            return Err(UnpackError::Unsupported(format!(
                "`{}` is in an external slice file beside the installer (setup-N.bin): not read",
                entry.path
            )));
        }
        let limit = budget.limits.max_file_bytes;
        if data.size > limit {
            return Err(UnpackError::Limit(format!("{} bytes is more than max_file_bytes ({limit})", data.size)));
        }
        self.read_data(&entry.path, location, budget, sink)
    }

    /// Chunk by chunk and front to back within each, entries sharing one data entry together: every chunk is then
    /// decompressed once.
    fn read_order(&self, indexes: &mut [usize]) {
        indexes.sort_by_key(|&index| {
            let location = self.locations.get(index).copied().flatten();
            match location.map(|location| (location, &self.data[location])) {
                Some((location, data)) => (0, data.chunk_offset, data.offset, location),
                None => (1, 0, 0, index),
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banners_name_their_version() {
        assert_eq!(banner_version(b"Inno Setup Setup Data (6.3.0)\0\0"), Some(Version(6, 3, 0)));
        assert_eq!(banner_version(b"Inno Setup Setup Data (5.5.7) (u)\0"), Some(Version(5, 5, 7)));
        assert_eq!(banner_version(b"Inno Setup Setup Data (6.4)"), Some(Version(6, 4, 0)));
        assert_eq!(banner_version(b"My Inno Setup Extensions Setup Data (3.0.6.2)"), None);
        assert!(Version(6, 4, 3) < Version(6, 5, 0) && Version(5, 6, 1) < Version(6, 0, 0));
    }

    #[test]
    fn destinations_become_paths() {
        assert_eq!(destination_path("{app}\\bin\\\\tool.exe"), "{app}/bin/tool.exe");
        assert_eq!(numbered("{app}/a.dll", 2), "{app}/a~2.dll");
        assert_eq!(numbered("README", 3), "README~3");
        assert_eq!(numbered("{app}/.hidden", 2), "{app}/.hidden~2");
    }
}
