//! Bounded function-name reads from explicitly selected Microsoft PDB files. No sidecar is opened implicitly.
//! Corruption, exhausted limits and conflicting names reject the whole read rather than returning partial names.
//!
//! A Microsoft C++ PDB names most functions twice: the procedure record carries the undecorated qualified name
//! (`geo::Rect::area`, `Box<int>::get`) and the public record the decorated linkage name (`?area@Rect@geo@@...`),
//! often with several decorated aliases at one address (scalar and vector deleting destructors). Decorated
//! publics are therefore aliases, not conflicts. Each function gets the procedure name when it is a plain
//! identifier unique in the PDB, otherwise its smallest decorated alias, since templates and operators need
//! characters outside identifiers and overloads share one undecorated name. A function left with no usable
//! unique name (a name several functions share, or a local template or lambda without a public record) is
//! omitted with a warning rather than rejecting the PDB.

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use ::pdb::{FallibleIterator, PDB, SymbolData};
use object::Object;
use object::read::pe::{ImageNtHeaders, PeFile};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{Binary, LoadError};

mod types;
pub use types::matched_types_checked;

pub const MAX_PDB_BYTES: usize = 64 * 1024 * 1024;
const MAX_FUNCTIONS: usize = 100_000;
const MAX_MODULES: usize = 10_000;
const MAX_RECORDS: usize = 1_000_000;
const MAX_NAME_BYTES: usize = 4096;
const MAX_NAMES_BYTES: usize = 16 * 1024 * 1024;
const MAX_SOURCE_BYTES: usize = 4 * MAX_PDB_BYTES;
const MAX_DIRECTORY_BYTES: usize = 4 * 1024 * 1024;
const MAX_STREAMS: usize = 32_768;
const MAX_PAGE_REFERENCES: usize = 262_144;
const MAX_STRUCTURAL_WORK: usize = 4_000_000;
const MAX_SECTIONS: usize = 4096;

#[derive(Debug, Clone, Default, Serialize)]
pub struct PdbReport {
    pub functions: Vec<PdbFunction>,
    pub warnings: Vec<String>,
    pub identity: Option<PdbIdentity>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PdbIdentity {
    /// RSDS byte order, not the UUID's textual byte order.
    #[serde(serialize_with = "serialize_guid")]
    pub guid: [u8; 16],
    pub age: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PdbFunction {
    /// Relative virtual address. Only `matched_symbols` returns virtual addresses.
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    pub name: String,
}

/// A concrete producer procedure range; public-only name records never supply a size.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PdbProcedure {
    pub address: u64,
    pub size: u64,
    pub name: String,
    /// Producer global-procedure record, not a claim of strong library-object ownership.
    pub global: bool,
}

/// Observable provenance of one bounded, owned PDB read. This is not PDB authentication or a filesystem snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdbProvenance {
    path: PathBuf,
    stamp: Option<PdbStamp>,
    sha256: [u8; 32],
}

impl PdbProvenance {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }

    /// Rechecks the explicit file's current capped bytes and descriptor provenance, without parsing new names.
    pub fn validate_current(&self) -> Result<(), LoadError> {
        self.require_identity()?;
        let current = read_pdb_input(&self.path, open_pdb_file)?;
        current.provenance.require_identity()?;
        if current.provenance != *self {
            return Err(malformed("PDB bytes or provenance changed since preview"));
        }
        Ok(())
    }

    fn require_identity(&self) -> Result<(), LoadError> {
        self.stamp.ok_or_else(|| LoadError::Unsupported("PDB file identity unavailable".to_owned())).map(|_| ())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PdbStamp {
    length: u64,
    device: u64,
    inode: u64,
    modified_seconds: i64,
    modified_nanoseconds: i64,
    changed_seconds: i64,
    changed_nanoseconds: i64,
}

impl PdbStamp {
    fn from_metadata(metadata: &std::fs::Metadata) -> Option<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            metadata.is_file().then(|| Self {
                length: metadata.len(),
                device: metadata.dev(),
                inode: metadata.ino(),
                modified_seconds: metadata.mtime(),
                modified_nanoseconds: metadata.mtime_nsec(),
                changed_seconds: metadata.ctime(),
                changed_nanoseconds: metadata.ctime_nsec(),
            })
        }
        #[cfg(not(unix))]
        {
            let _ = metadata;
            None
        }
    }
}

struct PdbInput {
    bytes: Vec<u8>,
    provenance: PdbProvenance,
}

fn serialize_guid<S: serde::Serializer>(guid: &[u8; 16], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&rampage_arch::hex::bytes(guid))
}

fn malformed(message: impl std::fmt::Display) -> LoadError {
    LoadError::Malformed(format!("PDB: {message}"))
}

/// A conventional candidate path only; neither this helper nor binary loading trusts or opens it.
pub fn sidecar_pdb_path(image_path: &Path) -> PathBuf {
    image_path.with_extension("pdb")
}

/// Reads bounded function RVAs from an explicit regular file, without asserting that it matches an image.
/// Final-component symlinks are refused, and regular-file checks use the opened descriptor.
/// Path reads require macOS, Linux or Windows: other hosts can use `pdb_symbols_bytes`.
pub fn pdb_symbols(path: &Path) -> Result<PdbReport, LoadError> {
    read_pdb_file(path, open_pdb_file)
}

fn read_pdb_file(path: &Path, open: impl FnOnce(&Path) -> io::Result<std::fs::File>) -> Result<PdbReport, LoadError> {
    pdb_symbols_bytes(&read_pdb_input(path, open)?.bytes)
}

fn read_pdb_input(path: &Path, open: impl FnOnce(&Path) -> io::Result<std::fs::File>) -> Result<PdbInput, LoadError> {
    let io_error = |source| LoadError::Io { path: path.to_path_buf(), source };
    let path = std::path::absolute(path).map_err(io_error)?;
    let io_error = |source| LoadError::Io { path: path.clone(), source };
    let mut file = open(&path).map_err(io_error)?;
    let metadata = file.metadata().map_err(io_error)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > MAX_PDB_BYTES as u64 {
        return Err(malformed("requires a regular file within the size limit"));
    }
    let stamp = PdbStamp::from_metadata(&metadata);
    let mut bytes = Vec::new();
    (&mut file).take(MAX_PDB_BYTES as u64 + 1).read_to_end(&mut bytes).map_err(io_error)?;
    if bytes.len() > MAX_PDB_BYTES {
        return Err(malformed("file exceeds size limit"));
    }
    let after = file.metadata().map_err(io_error)?;
    let pathname = std::fs::symlink_metadata(&path).map_err(io_error)?;
    if !after.is_file()
        || !pathname.is_file()
        || after.len() != bytes.len() as u64
        || metadata.len() != after.len()
        || PdbStamp::from_metadata(&after) != stamp
        || PdbStamp::from_metadata(&pathname) != stamp
    {
        return Err(malformed("PDB file changed while reading"));
    }
    let sha256 = Sha256::digest(&bytes).into();
    Ok(PdbInput { bytes, provenance: PdbProvenance { path, stamp, sha256 } })
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn open_pdb_file(path: &Path) -> io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;

    #[cfg(target_os = "macos")]
    const FLAGS: i32 = 0x0004 | 0x0100;
    #[cfg(target_os = "linux")]
    const FLAGS: i32 = {
        let nonblock = if cfg!(any(
            target_arch = "mips",
            target_arch = "mips32r6",
            target_arch = "mips64",
            target_arch = "mips64r6"
        )) {
            0x0080
        } else if cfg!(any(target_arch = "sparc", target_arch = "sparc64")) {
            0x4000
        } else {
            0x0800
        };
        let nofollow = if cfg!(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        )) {
            0x8000
        } else {
            0x20000
        };
        nonblock | nofollow
    };
    // O_NONBLOCK prevents FIFO-open waits; O_NOFOLLOW refuses a swapped-in final-component symlink.
    std::fs::OpenOptions::new().read(true).custom_flags(FLAGS).open(path)
}

#[cfg(windows)]
fn open_pdb_file(path: &Path) -> io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        #[link_name = "GetFileType"]
        fn get_file_type(file: *mut std::ffi::c_void) -> u32;
    }
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x00200000;
    const FILE_TYPE_DISK: u32 = 1;
    const FILE_SHARE_READ: u32 = 1;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    // SAFETY: the handle belongs to the live File. Only disk objects, never pipes or character devices, are read.
    let kind = unsafe { get_file_type(file.as_raw_handle()) };
    if kind != FILE_TYPE_DISK {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "PDB input is not a disk file"));
    }
    Ok(file)
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn open_pdb_file(_path: &Path) -> io::Result<std::fs::File> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "safe PDB path reads require macOS, Linux or Windows"))
}

/// The same bounded reader over bytes; useful for callers that already have the explicitly selected file.
pub fn pdb_symbols_bytes(bytes: &[u8]) -> Result<PdbReport, LoadError> {
    let mut budget = Budget { bytes: MAX_SOURCE_BYTES, work: MAX_STRUCTURAL_WORK };
    let msf = preflight_msf(bytes, &mut budget)?;
    preflight_symbols(&msf, &mut budget)?;
    read_pdb(bytes, budget)
}

/// Reads explicit PDB names only after matching a unique PE RSDS GUID and age. Returns checked virtual addresses.
/// Missing identity, ambiguous CodeView records or any invalid code RVA reject the entire report.
pub fn matched_symbols(binary: &Binary, path: &Path) -> Result<PdbReport, LoadError> {
    match_report(binary, || pdb_symbols(path))
}

/// Matches names and hashes the same capped owned PDB buffer. Refuses unavailable source identity.
pub fn matched_symbols_checked(binary: &Binary, path: &Path) -> Result<(PdbReport, PdbProvenance), LoadError> {
    binary.validate_backing_source()?;
    let input = read_pdb_input(path, open_pdb_file)?;
    input.provenance.require_identity()?;
    let report = pdb_symbols_bytes(&input.bytes)?;
    let report = with_backing_source(binary, || match_report(binary, || Ok(report)))?;
    Ok((report, input.provenance))
}

/// Reads exact producer procedure lengths from an explicitly selected, identity-matched owned PDB. See
/// [`matched_procedures_reported`] for the warnings this drops.
pub fn matched_procedures_checked(
    binary: &Binary,
    path: &Path,
) -> Result<(Vec<PdbProcedure>, PdbProvenance), LoadError> {
    matched_procedures_reported(binary, path).map(|(procedures, _, provenance)| (procedures, provenance))
}

/// [`matched_procedures_checked`] with its warnings. Identical-code folding (`/OPT:ICF`) points several procedure
/// records at one body; an address whose procedure records disagree on name or length has no range that describes
/// it alone, so it is omitted and counted in a warning, as name import omits its name. The rest still import.
pub fn matched_procedures_reported(
    binary: &Binary,
    path: &Path,
) -> Result<(Vec<PdbProcedure>, Vec<String>, PdbProvenance), LoadError> {
    binary.validate_backing_source()?;
    let input = read_pdb_input(path, open_pdb_file)?;
    input.provenance.require_identity()?;
    let mut warnings = Vec::new();
    let procedures = with_backing_source(binary, || {
        let mut budget = Budget { bytes: MAX_SOURCE_BYTES, work: MAX_STRUCTURAL_WORK };
        let msf = preflight_msf(&input.bytes, &mut budget)?;
        preflight_symbols(&msf, &mut budget)?;
        let (report, mut procedures, folded) = read_pdb_full(&input.bytes, budget, PdbReadMode::Procedures)?;
        if folded != 0 {
            warnings.push(format!(
                "{folded} producer procedure addresses omitted: several procedure records with different names or \
                 lengths name each one (identical-code folding)"
            ));
        }
        match_report(binary, || Ok(report))?;
        let parsed = object::File::parse(binary.image_bytes())?;
        for procedure in &mut procedures {
            procedure.address = procedure
                .address
                .checked_add(parsed.relative_address_base())
                .ok_or_else(|| malformed("procedure VA overflows"))?;
            let end =
                procedure.address.checked_add(procedure.size).ok_or_else(|| malformed("procedure extent overflows"))?;
            let section = binary
                .segment_containing(procedure.address)
                .ok_or_else(|| malformed("procedure has no mapped section"))?;
            if !section.perms.execute
                || !section.perms.read
                || procedure.size == 0
                || binary.segment_containing(end - 1) != Some(section)
                || binary.read(procedure.address, procedure.size).is_none()
            {
                return Err(malformed("procedure range is not executable file-backed code"));
            }
        }
        Ok(procedures)
    })?;
    Ok((procedures, warnings, input.provenance))
}

/// Every name a PDB gives one function address, nothing chosen or omitted: the ground truth a PE+PDB twin gives
/// (the flywheel's Windows corpus). Identical-code folding (`/OPT:ICF`) leaves several procedure and public names
/// at one address; all of them are kept here, and the caller decides which spelling is canonical.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PdbFunctionRecord {
    /// Virtual address.
    pub address: u64,
    /// The longest procedure record's length at this address; `None` when only public records name it (code
    /// without debug records, such as assembly or import thunks).
    pub size: Option<u64>,
    /// Procedure (`S_GPROC32`/`S_LPROC32`) names, as the compiler spelled them: undecorated, C++ names qualified.
    pub procedures: std::collections::BTreeSet<String>,
    /// Public (`S_PUB32`, function flag) names: linkage names, decorated as the linker saw them.
    pub publics: std::collections::BTreeSet<String>,
    /// The module (object file path, as the linker recorded it) of each procedure record.
    pub modules: std::collections::BTreeSet<String>,
    /// The file each procedure record's module was linked from: the module's object itself, or the archive
    /// (`.lib`) it is a member of.
    pub objects: std::collections::BTreeSet<String>,
}

/// Reads every function record of an explicitly selected PDB after matching its GUID and age to `binary`'s RSDS
/// identity, grouped by virtual address (see [`PdbFunctionRecord`]). A procedure range must lie in executable,
/// file-backed code, or the whole read is refused; a public outside executable code is skipped.
pub fn matched_function_records(
    binary: &Binary,
    path: &Path,
) -> Result<(Vec<PdbFunctionRecord>, PdbProvenance), LoadError> {
    let (records, _, provenance) = matched_records(binary, path, false)?;
    Ok((records, provenance))
}

/// [`matched_function_records`] with the PDB's [placement](PdbPlacement): the section contributions that say
/// which module the linker took each range of code from, and the code labels (`S_LABEL32`) the modules name, such
/// as exception-handling funclets. Placement is read best effort: a malformed or missing contribution substream or
/// label leaves it empty or partial and never fails the read of the function records.
pub fn matched_function_records_and_placement(
    binary: &Binary,
    path: &Path,
) -> Result<(Vec<PdbFunctionRecord>, PdbPlacement, PdbProvenance), LoadError> {
    matched_records(binary, path, true)
}

fn matched_records(
    binary: &Binary,
    path: &Path,
    placement: bool,
) -> Result<(Vec<PdbFunctionRecord>, PdbPlacement, PdbProvenance), LoadError> {
    binary.validate_backing_source()?;
    let input = read_pdb_input(path, open_pdb_file)?;
    input.provenance.require_identity()?;
    let (records, placed) = with_backing_source(binary, || {
        let mut budget = Budget { bytes: MAX_SOURCE_BYTES, work: MAX_STRUCTURAL_WORK };
        let msf = preflight_msf(&input.bytes, &mut budget)?;
        preflight_symbols(&msf, &mut budget)?;
        // Placement reads the same file again, within what the preflight left of the budget.
        let left = Budget { bytes: budget.bytes, work: budget.work };
        let (identity, mut records) = read_function_records(&input.bytes, budget)?;
        match_report(binary, || {
            Ok(PdbReport { functions: Vec::new(), warnings: Vec::new(), identity: Some(identity) })
        })?;
        let parsed = object::File::parse(binary.image_bytes())?;
        let base = parsed.relative_address_base();
        let mut out = Vec::with_capacity(records.len());
        for (rva, mut record) in std::mem::take(&mut records) {
            record.address = rva.checked_add(base).ok_or_else(|| malformed("function VA overflows"))?;
            let section =
                binary.segment_containing(record.address).filter(|section| section.perms.execute && section.perms.read);
            let Some(section) = section else {
                if record.procedures.is_empty() {
                    continue;
                }
                return Err(malformed("procedure is not in executable code"));
            };
            if let Some(size) = record.size {
                let end = record.address.checked_add(size).ok_or_else(|| malformed("procedure extent overflows"))?;
                if binary.segment_containing(end - 1) != Some(section) || binary.read(record.address, size).is_none() {
                    return Err(malformed("procedure range is not executable file-backed code"));
                }
            } else if binary.read(record.address, 1).is_none() {
                continue;
            }
            out.push(record);
        }
        let placed = if placement { read_placement(&input.bytes, left, base) } else { PdbPlacement::default() };
        Ok((out, placed))
    })?;
    Ok((records, placed, input.provenance))
}

/// The PDB's identity and its function records by RVA (addresses not yet based).
fn read_function_records(
    bytes: &[u8],
    budget: Budget,
) -> Result<(PdbIdentity, BTreeMap<u64, PdbFunctionRecord>), LoadError> {
    let source = BoundedSource { bytes, remaining: budget.bytes, remaining_work: budget.work };
    let mut pdb = PDB::open(source).map_err(malformed)?;
    let info = pdb.pdb_information().map_err(malformed)?;
    let identity = PdbIdentity { guid: info.guid.to_bytes_le(), age: info.age };
    let sections = pdb.sections().map_err(malformed)?.ok_or_else(|| malformed("missing section table"))?;
    let debug = pdb.debug_information().map_err(malformed)?;
    if identity.age == 0 || debug.age() != Some(identity.age) {
        return Err(malformed("missing or conflicting PDB age"));
    }
    let mut records = BTreeMap::new();
    let mut names_bytes = 0usize;
    let mut modules = debug.modules().map_err(malformed)?;
    let mut count = 0usize;
    while let Some(module) = modules.next().map_err(malformed)? {
        count += 1;
        if count > MAX_MODULES {
            return Err(malformed("module count exceeds limit"));
        }
        let names = (module.module_name().into_owned(), module.object_file_name().into_owned());
        if let Some(info) = pdb.module_info(&module).map_err(malformed)? {
            collect_records(
                info.symbols().map_err(malformed)?,
                &sections,
                Some(&names),
                &mut records,
                &mut names_bytes,
            )?;
        }
    }
    let globals = pdb.global_symbols().map_err(malformed)?;
    collect_records(globals.iter(), &sections, None, &mut records, &mut names_bytes)?;
    Ok((identity, records))
}

/// Longest module, object or label name kept in a [`PdbPlacement`], in bytes; longer names are cut at a character
/// boundary.
const MAX_PLACEMENT_NAME_BYTES: usize = 512;
/// Most section contributions, and most labels, kept in a [`PdbPlacement`].
const MAX_PLACEMENTS: usize = 400_000;

/// Where a PDB says code came from (see [`matched_function_records_and_placement`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PdbPlacement {
    /// Each module's name and the file it was linked from (an object, or the archive it is a member of), by module
    /// index, as [`PdbFunctionRecord::modules`] and `objects` spell them, each cut to 512 bytes.
    pub modules: Vec<(String, String)>,
    /// Section contributions, sorted by address.
    pub contributions: Vec<PdbContribution>,
    /// Code labels (`S_LABEL32`) by virtual address: names the modules give code no procedure record covers.
    pub labels: BTreeMap<u64, std::collections::BTreeSet<String>>,
}

/// One section contribution: `size` bytes at `address` (virtual) placed from the module at index `module`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PdbContribution {
    pub address: u64,
    pub size: u64,
    pub module: u32,
}

impl PdbPlacement {
    /// The module (name, file) of the contribution holding `address`: of the 16 contributions starting last at or
    /// before it, the last that covers it. Overlapping contributions (a malformed PDB) give one of them.
    pub fn module_at(&self, address: u64) -> Option<&(String, String)> {
        let end = self.contributions.partition_point(|contribution| contribution.address <= address);
        let holder = self.contributions[..end]
            .iter()
            .rev()
            .take(16)
            .find(|contribution| address - contribution.address < contribution.size)?;
        self.modules.get(usize::try_from(holder.module).ok()?)
    }
}

fn capped(name: &str) -> String {
    let mut end = name.len().min(MAX_PLACEMENT_NAME_BYTES);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    name[..end].to_owned()
}

/// Reads a PDB's placement best effort, within the same byte and work budget as the records: whatever fails to read
/// is left out.
fn read_placement(bytes: &[u8], budget: Budget, base: u64) -> PdbPlacement {
    let mut placement = PdbPlacement::default();
    let source = BoundedSource { bytes, remaining: budget.bytes, remaining_work: budget.work };
    let Ok(mut pdb) = PDB::open(source) else { return placement };
    let Ok(Some(sections)) = pdb.sections() else { return placement };
    let address = |section: u16, offset: u32| {
        let header = usize::from(section).checked_sub(1).and_then(|index| sections.get(index))?;
        u64::from(header.virtual_address).checked_add(u64::from(offset))?.checked_add(base)
    };
    if let Ok(debug) = pdb.debug_information()
        && let Ok(mut modules) = debug.modules()
    {
        let mut labels = 0usize;
        while let Ok(Some(module)) = modules.next() {
            if placement.modules.len() >= MAX_MODULES {
                break;
            }
            placement.modules.push((capped(&module.module_name()), capped(&module.object_file_name())));
            let Ok(Some(info)) = pdb.module_info(&module) else { continue };
            let Ok(mut symbols) = info.symbols() else { continue };
            while labels < MAX_PLACEMENTS
                && let Ok(Some(symbol)) = symbols.next()
            {
                if let Ok(SymbolData::Label(label)) = symbol.parse()
                    && let Some(at) = address(label.offset.section, label.offset.offset)
                {
                    let name = capped(&label.name.to_string());
                    if !name.is_empty() && placement.labels.entry(at).or_default().insert(name) {
                        labels += 1;
                    }
                }
            }
        }
    }
    if let Ok(Some(stream)) = pdb.raw_stream(::pdb::StreamIndex(3)) {
        for (section, offset, size, module) in parse_contributions(stream.as_slice()) {
            if let Some(at) = address(section, offset) {
                placement.contributions.push(PdbContribution { address: at, size: u64::from(size), module });
            }
        }
    }
    placement.contributions.sort_by_key(|contribution| (contribution.address, contribution.size));
    placement
}

/// The section contributions of a DBI stream as (section, offset, size, module index), read without trusting it: a
/// missing, empty, truncated or unknown-version substream gives the whole entries before the damage, at most
/// [`MAX_PLACEMENTS`].
fn parse_contributions(dbi: &[u8]) -> Vec<(u16, u32, u32, u32)> {
    const HEADER: usize = 64;
    const V60: u32 = 0xeffe_0000 + 19_970_605;
    const V2: u32 = 0xeffe_0000 + 20_140_516;
    let word = |bytes: &[u8], at: usize| {
        bytes.get(at..at + 4).map(|bytes| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    };
    let (Some(modules), Some(size)) = (word(dbi, 24), word(dbi, 28)) else { return Vec::new() };
    let Some(substream) = HEADER
        .checked_add(modules as usize)
        .and_then(|start| Some((start, start.checked_add(size as usize)?)))
        .map(|(start, end)| &dbi[start.min(dbi.len())..end.min(dbi.len())])
    else {
        return Vec::new();
    };
    let entry = match word(substream, 0) {
        Some(V60) => 28,
        Some(V2) => 32,
        _ => return Vec::new(),
    };
    substream[4..]
        .chunks_exact(entry)
        .take(MAX_PLACEMENTS)
        .filter_map(|entry| {
            let section = u16::from_le_bytes([entry[0], entry[1]]);
            let module = u16::from_le_bytes([entry[16], entry[17]]);
            Some((section, word(entry, 4)?, word(entry, 8)?, u32::from(module)))
        })
        .collect()
}

fn collect_records(
    mut symbols: ::pdb::SymbolIter<'_>,
    sections: &[::pdb::ImageSectionHeader],
    module: Option<&(String, String)>,
    records: &mut BTreeMap<u64, PdbFunctionRecord>,
    names_bytes: &mut usize,
) -> Result<(), LoadError> {
    while let Some(symbol) = symbols.next().map_err(malformed)? {
        validate_numeric_symbol(symbol.raw_bytes())?;
        let (offset, name, length) = match symbol.parse() {
            Ok(SymbolData::Procedure(procedure)) => (procedure.offset, procedure.name, Some(procedure.len)),
            Ok(SymbolData::Public(public)) if public.function => (public.offset, public.name, None),
            Ok(_) | Err(::pdb::Error::UnimplementedSymbolKind(_)) => continue,
            Err(error) => return Err(malformed(error)),
        };
        let index = usize::from(offset.section).checked_sub(1).ok_or_else(|| malformed("null function section"))?;
        let section = sections.get(index).ok_or_else(|| malformed("unknown function section"))?;
        let extent = section.virtual_size.max(section.size_of_raw_data);
        if offset.offset >= extent {
            return Err(malformed("function offset is outside its section"));
        }
        let rva = u64::from(
            section
                .virtual_address
                .checked_add(offset.offset)
                .ok_or_else(|| malformed("function section RVA plus offset overflows"))?,
        );
        let name = std::str::from_utf8(name.as_bytes()).map_err(malformed)?;
        if name.is_empty() || name.len() > MAX_NAME_BYTES {
            return Err(malformed("empty or oversized function name"));
        }
        if !records.contains_key(&rva) && records.len() >= MAX_FUNCTIONS {
            return Err(malformed("function names exceed limit"));
        }
        let record = records.entry(rva).or_default();
        let fresh = match length {
            Some(length) => {
                if length == 0 {
                    return Err(malformed("producer procedure has no concrete length"));
                }
                if offset.offset.checked_add(length).is_none_or(|end| end > extent) {
                    return Err(malformed("producer procedure exceeds its section"));
                }
                record.size = Some(record.size.unwrap_or(0).max(u64::from(length)));
                if let Some((module, object)) = module {
                    if record.modules.insert(module.clone()) {
                        *names_bytes += module.len();
                    }
                    if record.objects.insert(object.clone()) {
                        *names_bytes += object.len();
                    }
                }
                record.procedures.insert(name.to_owned())
            }
            None => record.publics.insert(name.to_owned()),
        };
        if fresh {
            *names_bytes += name.len();
        }
        if *names_bytes > MAX_NAMES_BYTES {
            return Err(malformed("function names exceed limit"));
        }
    }
    Ok(())
}

/// The C name an MSVC x86 linkage name decorates: `_name` (cdecl), `_name@8` (stdcall), `@name@8` (fastcall) and
/// `name@@8` (vectorcall) read as `name`. Decorated C++ names (`?...`) and every name on other architectures,
/// whose C names are not decorated (x64 keeps even vectorcall's `name@@16`), are returned unchanged. Rows and
/// truth for 32-bit x86 PE binaries and COFF objects spell C names this way, as ELF and x64 binaries spell them.
pub fn undecorated_linkage_name(name: &str, x86: bool) -> &str {
    if !x86 || name.starts_with('?') {
        return name;
    }
    if let Some((stem, bytes)) = name.rsplit_once("@@")
        && !stem.is_empty()
        && !bytes.is_empty()
        && bytes.bytes().all(|b| b.is_ascii_digit())
    {
        return stem;
    }
    undecorated_c(name).filter(|name| !name.is_empty()).unwrap_or(name)
}

/// The most CodeView symbol bytes [`coff_local_procedure_names`] reads from one object.
const MAX_OBJECT_SYMBOL_BYTES: usize = 64 * 1024 * 1024;

/// The procedure names a COFF object's own CodeView records (`.debug$S`: `S_LPROC32`, `S_LPROC32_ID` and their
/// `_DPC` forms, which share the layout) give its static functions, by the symbol each record's code offset is
/// relocated against: `?hidden@?A0x1f@@YAHH@Z` reads
/// as `` `anonymous namespace'::hidden ``, `??$tail@PEAE@@YAXPEAE0@Z` as `tail<unsigned char *>`. A linker copies
/// these records into the PDB unchanged, so this is the name a PDB built from the object gives the function when no
/// public record names it, which is every static function's case. Only symbols that are not global are listed.
/// Anything malformed ends the read with what was found so far: the names are a spelling aid, never required.
pub fn coff_local_procedure_names(object_bytes: &[u8]) -> BTreeMap<String, String> {
    use object::{ObjectSection, ObjectSymbol, RelocationTarget};

    let mut names = BTreeMap::new();
    let Ok(file) = object::File::parse(object_bytes) else { return names };
    if file.format() != object::BinaryFormat::Coff {
        return names;
    }
    let mut budget = MAX_OBJECT_SYMBOL_BYTES;
    for section in file.sections() {
        if section.name() != Ok(".debug$S") {
            continue;
        }
        let Ok(data) = section.data() else { continue };
        let Some(rest) = budget.checked_sub(data.len()) else { break };
        budget = rest;
        // Symbols the section's relocations name, by the offset of the field they patch.
        let targets: BTreeMap<u64, object::SymbolIndex> = section
            .relocations()
            .filter_map(|(offset, relocation)| match relocation.target() {
                RelocationTarget::Symbol(index) => Some((offset, index)),
                _ => None,
            })
            .collect();
        if data.get(..4) != Some(&4u32.to_le_bytes()[..]) {
            continue;
        }
        let mut subsection = 4usize;
        while let (Ok(kind), Ok(length)) = (uint(data, subsection), uint(data, subsection + 4)) {
            let start = subsection + 8;
            let Some(end) = start.checked_add(length as usize).filter(|&end| end <= data.len()) else { break };
            if kind & 0x7fff_ffff == 0xf1 {
                let mut record = start;
                while record + 4 <= end {
                    let Ok(size) = ushort(data, record) else { break };
                    let next = record + 2 + usize::from(size);
                    if next > end || size < 2 {
                        break;
                    }
                    let local = matches!(ushort(data, record + 2), Ok(0x110f | 0x1146 | 0x1155 | 0x1156));
                    if local
                        && let Some(name) = data.get(record + 39..next).and_then(|tail| {
                            let tail = &tail[..tail.iter().position(|&byte| byte == 0)?];
                            std::str::from_utf8(tail)
                                .ok()
                                .filter(|name| !name.is_empty() && name.len() <= MAX_NAME_BYTES)
                        })
                        && let Some(symbol) =
                            targets.get(&((record + 32) as u64)).and_then(|&index| file.symbol_by_index(index).ok())
                        && !symbol.is_global()
                        && let Ok(linkage) = symbol.name()
                    {
                        names.entry(linkage.to_owned()).or_insert_with(|| name.to_owned());
                    }
                    record = next;
                }
            }
            subsection = end.next_multiple_of(4);
        }
    }
    names
}

fn with_backing_source<T>(binary: &Binary, work: impl FnOnce() -> Result<T, LoadError>) -> Result<T, LoadError> {
    binary.validate_backing_source()?;
    let result = work();
    binary.validate_backing_source()?;
    result
}

/// Reads the selected image's bounded RSDS linkage identity without opening any PDB or recorded debug path.
pub fn selected_image_identity(binary: &Binary) -> Result<PdbIdentity, LoadError> {
    with_backing_source(binary, || match object::File::parse(binary.image_bytes())? {
        object::File::Pe32(file) => image_identity(&file),
        object::File::Pe64(file) => image_identity(&file),
        _ => Err(LoadError::Unsupported("PDB identity requires a PE image".to_owned())),
    })
}

fn match_report(
    binary: &Binary,
    read_report: impl FnOnce() -> Result<PdbReport, LoadError>,
) -> Result<PdbReport, LoadError> {
    let parsed = object::File::parse(binary.image_bytes())?;
    let identity = match &parsed {
        object::File::Pe32(file) => image_identity(file)?,
        object::File::Pe64(file) => image_identity(file)?,
        _ => return Err(LoadError::Unsupported("PDB names require a PE image".to_owned())),
    };
    let image_base = parsed.relative_address_base();
    let mut report = read_report()?;
    if report.identity.as_ref() != Some(&identity) {
        return Err(malformed("GUID/age does not match the PE image"));
    }
    for function in &mut report.functions {
        function.address = function.address.checked_add(image_base).ok_or_else(|| malformed("VA overflows"))?;
        let executable = binary
            .segment_containing(function.address)
            .is_some_and(|segment| segment.perms.execute && segment.perms.read);
        if !executable || !binary.is_code(function.address) || binary.read(function.address, 1).is_none() {
            return Err(malformed("function RVA is not readable, executable file-backed code in the PE image"));
        }
    }
    Ok(report)
}

fn image_identity<Pe: ImageNtHeaders>(file: &PeFile<'_, Pe>) -> Result<PdbIdentity, LoadError> {
    let directory = file
        .data_directory(object::pe::IMAGE_DIRECTORY_ENTRY_DEBUG)
        .ok_or_else(|| malformed("PE image has no debug identity"))?;
    let bytes = directory.data(file.data(), &file.section_table())?;
    if bytes.len() > 64 * 28 || bytes.len() % 28 != 0 {
        return Err(malformed("invalid or oversized PE debug directory"));
    }
    let mut identity = None;
    for record in bytes.as_chunks::<28>().0 {
        if uint(record, 12)? != object::pe::IMAGE_DEBUG_TYPE_CODEVIEW.0 {
            continue;
        }
        if identity.is_some() {
            return Err(malformed("ambiguous PE CodeView identity"));
        }
        let length = uint(record, 16)? as usize;
        let offset = uint(record, 24)? as usize;
        if length > 24 + crate::MAX_CODEVIEW_PATH + 1 {
            return Err(malformed("PE CodeView record exceeds size limit"));
        }
        let end = offset.checked_add(length).ok_or_else(|| malformed("PE CodeView range overflows"))?;
        let info = file.data().get(offset..end).ok_or_else(|| malformed("truncated PE CodeView record"))?;
        if info.get(..4) != Some(b"RSDS") || info.get(24..).is_none_or(|path| !path.contains(&0)) {
            return Err(malformed("PE CodeView identity is not a complete RSDS record"));
        }
        let guid = info
            .get(4..20)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| malformed("truncated PE CodeView GUID"))?;
        identity = Some(PdbIdentity { guid, age: uint(info, 20)? });
    }
    identity.filter(|identity| identity.age > 0).ok_or_else(|| malformed("PE image has no usable RSDS identity"))
}

fn uint(bytes: &[u8], offset: usize) -> Result<u32, LoadError> {
    let value = bytes
        .get(offset..offset + 4)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| malformed("truncated header"))?;
    Ok(u32::from_le_bytes(value))
}

fn ushort(bytes: &[u8], offset: usize) -> Result<u16, LoadError> {
    let value = range(bytes, offset, 2)?.try_into().map_err(malformed)?;
    Ok(u16::from_le_bytes(value))
}

fn range(bytes: &[u8], offset: usize, length: usize) -> Result<&[u8], LoadError> {
    let end = offset.checked_add(length).ok_or_else(|| malformed("range overflows"))?;
    bytes.get(offset..end).ok_or_else(|| malformed("truncated stream"))
}

struct Budget {
    bytes: usize,
    work: usize,
}

impl Budget {
    fn bytes(&mut self, amount: usize) -> Result<(), LoadError> {
        self.bytes = self.bytes.checked_sub(amount).ok_or_else(|| malformed("read budget exceeded"))?;
        Ok(())
    }

    fn work(&mut self, amount: usize) -> Result<(), LoadError> {
        self.work = self.work.checked_sub(amount).ok_or_else(|| malformed("structural work budget exceeded"))?;
        Ok(())
    }
}

struct MsfStream {
    length: usize,
    pages: Vec<usize>,
}

struct Msf<'a> {
    bytes: &'a [u8],
    page_size: usize,
    streams: Vec<Option<MsfStream>>,
}

impl Msf<'_> {
    fn stream(&self, index: u16) -> Result<&MsfStream, LoadError> {
        self.streams
            .get(usize::from(index))
            .and_then(Option::as_ref)
            .ok_or_else(|| malformed("missing referenced stream"))
    }

    fn plan_read(&self, index: u16, budget: &mut Budget) -> Result<(), LoadError> {
        let stream = self.stream(index)?;
        budget.work(usize::from(index) + 1 + stream.pages.len())
    }

    fn read(&self, index: u16, budget: &mut Budget) -> Result<Vec<u8>, LoadError> {
        let stream = self.stream(index)?;
        // Account for both this preflight copy and the dependency's subsequent directory/page-list traversal.
        self.plan_read(index, budget)?;
        self.plan_read(index, budget)?;
        budget.bytes(stream.length)?;
        let mut bytes = Vec::with_capacity(stream.length);
        for &page in &stream.pages {
            let length = (stream.length - bytes.len()).min(self.page_size);
            bytes.extend_from_slice(range(self.bytes, page * self.page_size, length)?);
        }
        Ok(bytes)
    }
}

fn preflight_msf<'a>(bytes: &'a [u8], budget: &mut Budget) -> Result<Msf<'a>, LoadError> {
    if bytes.len() > MAX_PDB_BYTES {
        return Err(malformed("file exceeds size limit"));
    }
    if bytes.get(..32) != Some(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0") {
        return Err(malformed("not an MSF 7 PDB"));
    }
    let page_size = uint(bytes, 32)? as usize;
    let pages = uint(bytes, 40)? as usize;
    if !page_size.is_power_of_two()
        || !(256..=65536).contains(&page_size)
        || pages.checked_mul(page_size) != Some(bytes.len())
    {
        return Err(malformed("invalid or truncated MSF page layout"));
    }
    let directory_length = uint(bytes, 44)? as usize;
    if directory_length > MAX_DIRECTORY_BYTES || directory_length > bytes.len() {
        return Err(malformed("MSF directory exceeds size limit"));
    }
    let directory_pages = directory_length.div_ceil(page_size);
    let map_length = directory_pages * 4;
    let map_pages = map_length.div_ceil(page_size);
    if 52 + map_pages * 4 > 4096.min(bytes.len()) {
        return Err(malformed("MSF directory map exceeds header limit"));
    }
    budget.work(directory_pages + map_pages)?;
    budget.bytes(map_length + directory_length)?;
    let page = |number: u32| -> Result<usize, LoadError> {
        let number = number as usize;
        if number == 0 || number >= pages {
            return Err(malformed("MSF page reference is outside the file"));
        }
        Ok(number)
    };
    let mut map = Vec::with_capacity(map_length);
    for index in 0..map_pages {
        let at = page(uint(bytes, 52 + index * 4)?)? * page_size;
        map.extend_from_slice(range(bytes, at, (map_length - map.len()).min(page_size))?);
    }
    let mut directory = Vec::with_capacity(directory_length);
    for index in 0..directory_pages {
        let at = page(uint(&map, index * 4)?)? * page_size;
        directory.extend_from_slice(range(bytes, at, (directory_length - directory.len()).min(page_size))?);
    }
    let count = uint(&directory, 0)? as usize;
    if count > MAX_STREAMS {
        return Err(malformed("MSF stream count exceeds limit"));
    }
    let mut total_bytes = 0usize;
    let mut references = directory_pages + map_pages;
    for index in 0..count {
        let size = uint(&directory, 4 + index * 4)?;
        if size == u32::MAX {
            continue;
        }
        let size = size as usize;
        if size > MAX_PDB_BYTES {
            return Err(malformed("MSF stream size exceeds limit"));
        }
        total_bytes = total_bytes
            .checked_add(size)
            .filter(|&total| total <= MAX_PDB_BYTES)
            .ok_or_else(|| malformed("MSF aggregate stream bytes exceed limit"))?;
        references = references
            .checked_add(size.div_ceil(page_size))
            .filter(|&total| total <= MAX_PAGE_REFERENCES)
            .ok_or_else(|| malformed("MSF page-reference count exceeds limit"))?;
    }
    budget.work(references + count)?;
    let mut cursor = 4 + count * 4;
    let mut streams = Vec::with_capacity(count);
    for index in 0..count {
        let size = uint(&directory, 4 + index * 4)?;
        if size == u32::MAX {
            streams.push(None);
            continue;
        }
        let length = size as usize;
        let count = length.div_ceil(page_size);
        let serialized = range(&directory, cursor, count * 4)?;
        let mut stream_pages = Vec::with_capacity(count);
        for bytes in serialized.as_chunks::<4>().0 {
            stream_pages.push(page(uint(bytes, 0)?)?);
        }
        cursor += count * 4;
        streams.push(Some(MsfStream { length, pages: stream_pages }));
    }
    if cursor != directory.len() {
        return Err(malformed("MSF directory has unaccounted bytes"));
    }
    Ok(Msf { bytes, page_size, streams })
}

fn preflight_symbols(msf: &Msf<'_>, budget: &mut Budget) -> Result<(), LoadError> {
    let dbi = msf.read(3, budget)?;
    if uint(&dbi, 0)? != u32::MAX {
        return Err(malformed("unsupported DBI header"));
    }
    let mut extra = 64usize;
    for offset in [24, 28, 32, 36, 40, 52] {
        extra = extra
            .checked_add(uint(&dbi, offset)? as usize)
            .filter(|&extra| extra <= dbi.len())
            .ok_or_else(|| malformed("invalid DBI substream sizes"))?;
    }
    let debug = range(&dbi, extra, uint(&dbi, 48)? as usize)?;
    if debug.len() % 2 != 0 {
        return Err(malformed("invalid DBI debug-stream table"));
    }
    for index in [3, 4, 10] {
        if debug.len() >= (index + 1) * 2 && ushort(debug, index * 2)? != u16::MAX {
            return Err(LoadError::Unsupported("PDB OMAP/original-section address translation".to_owned()));
        }
    }
    let sections = ushort(debug, 5 * 2)?;
    let section_length = msf.stream(sections)?.length;
    if section_length == 0 || section_length % 40 != 0 || section_length / 40 > MAX_SECTIONS {
        return Err(malformed("invalid or oversized PDB section table"));
    }
    msf.plan_read(1, budget)?;
    msf.plan_read(sections, budget)?;
    msf.plan_read(3, budget)?;
    msf.plan_read(3, budget)?;
    let modules = range(&dbi, 64, uint(&dbi, 24)? as usize)?;
    let mut cursor = 0usize;
    let mut count = 0usize;
    let mut records = 0usize;
    while cursor < modules.len() {
        count += 1;
        if count > MAX_MODULES {
            return Err(malformed("module count exceeds limit"));
        }
        let header = range(modules, cursor, 64)?;
        let stream = ushort(header, 34)?;
        let size = uint(header, 36)? as usize;
        if stream != u16::MAX {
            if size == 0 {
                msf.plan_read(stream, budget)?;
            } else {
                let bytes = msf.read(stream, budget)?;
                let symbols = range(&bytes, 0, size)?;
                if uint(symbols, 0)? != 4 {
                    return Err(malformed("unsupported module symbol format"));
                }
                count_raw_symbols(&symbols[4..], &mut records, budget)?;
            }
        } else if size != 0 {
            return Err(malformed("missing module symbol stream"));
        }
        cursor += 64;
        for _ in 0..2 {
            let tail = range(modules, cursor, modules.len() - cursor)?;
            let end = tail.iter().position(|&byte| byte == 0).ok_or_else(|| malformed("unterminated module name"))?;
            cursor += end + 1;
        }
        cursor = cursor
            .checked_add(3)
            .map(|cursor| cursor & !3)
            .filter(|&cursor| cursor <= modules.len())
            .ok_or_else(|| malformed("truncated module padding"))?;
    }
    let globals = msf.read(ushort(&dbi, 20)?, budget)?;
    count_raw_symbols(&globals, &mut records, budget)
}

fn count_raw_symbols(bytes: &[u8], records: &mut usize, budget: &mut Budget) -> Result<(), LoadError> {
    let mut cursor = 0usize;
    while cursor < bytes.len() {
        *records += 1;
        if *records > MAX_RECORDS {
            return Err(malformed("raw symbol record count exceeds limit"));
        }
        budget.work(1)?;
        let length = usize::from(ushort(bytes, cursor)?);
        if length < 2 {
            return Err(malformed("raw symbol record is too short"));
        }
        let record = range(bytes, cursor, length + 2)?;
        cursor += record.len();
    }
    Ok(())
}

#[derive(Debug)]
struct BoundedSource<'a> {
    bytes: &'a [u8],
    remaining: usize,
    remaining_work: usize,
}

#[derive(Debug)]
struct View(Vec<u8>);

impl ::pdb::SourceView<'_> for View {
    fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl<'a> ::pdb::Source<'a> for BoundedSource<'a> {
    fn view(&mut self, slices: &[::pdb::SourceSlice]) -> io::Result<Box<dyn ::pdb::SourceView<'a>>> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "PDB source range or read budget exceeded");
        self.remaining_work = self.remaining_work.checked_sub(slices.len() + 1).ok_or_else(invalid)?;
        let mut length = 0usize;
        for slice in slices {
            let start = usize::try_from(slice.offset).map_err(|_| invalid())?;
            let end = start.checked_add(slice.size).ok_or_else(invalid)?;
            if end > self.bytes.len() {
                return Err(invalid());
            }
            length = length.checked_add(slice.size).filter(|&length| length <= self.bytes.len()).ok_or_else(invalid)?;
        }
        self.remaining = self.remaining.checked_sub(length).ok_or_else(invalid)?;
        let mut bytes = Vec::with_capacity(length);
        for slice in slices {
            let start = slice.offset as usize;
            bytes.extend_from_slice(&self.bytes[start..start + slice.size]);
        }
        Ok(Box::new(View(bytes)))
    }
}

fn read_pdb(bytes: &[u8], budget: Budget) -> Result<PdbReport, LoadError> {
    read_pdb_full(bytes, budget, PdbReadMode::Names).map(|(report, _, _)| report)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PdbReadMode {
    /// Strict combined PROCEDURE/PUBLIC names, including same-RVA ambiguity rejection.
    Names,
    /// Only PROCEDURE records supply names/ranges; PUBLIC aliases are still validated.
    Procedures,
}

/// The names, the producer procedures, and how many addresses were left without a procedure because their
/// procedure records disagree.
fn read_pdb_full(
    bytes: &[u8],
    budget: Budget,
    mode: PdbReadMode,
) -> Result<(PdbReport, Vec<PdbProcedure>, usize), LoadError> {
    let source = BoundedSource { bytes, remaining: budget.bytes, remaining_work: budget.work };
    let mut pdb = PDB::open(source).map_err(malformed)?;
    let info = pdb.pdb_information().map_err(malformed)?;
    let identity = PdbIdentity { guid: info.guid.to_bytes_le(), age: info.age };
    let sections = pdb.sections().map_err(malformed)?.ok_or_else(|| malformed("missing section table"))?;
    let debug = pdb.debug_information().map_err(malformed)?;
    if identity.age == 0 || debug.age() != Some(identity.age) {
        return Err(malformed("missing or conflicting PDB age"));
    }
    let mut functions = BTreeMap::new();
    let mut procedures = BTreeMap::new();
    let mut names_bytes = 0usize;
    let mut modules = debug.modules().map_err(malformed)?;
    let mut count = 0usize;
    while let Some(module) = modules.next().map_err(malformed)? {
        count += 1;
        if count > MAX_MODULES {
            return Err(malformed("module count exceeds limit"));
        }
        if let Some(info) = pdb.module_info(&module).map_err(malformed)? {
            collect_procedures(
                info.symbols().map_err(malformed)?,
                &sections,
                &mut functions,
                &mut names_bytes,
                &mut procedures,
                mode,
            )?;
        }
    }
    let globals = pdb.global_symbols().map_err(malformed)?;
    collect_procedures(globals.iter(), &sections, &mut functions, &mut names_bytes, &mut procedures, mode)?;
    let (functions, warnings) = choose_names(functions);
    let folded = procedures.values().filter(|procedure| procedure.is_none()).count();
    let procedures = procedures.into_values().flatten().collect();
    Ok((PdbReport { functions, identity: Some(identity), warnings }, procedures, folded))
}

/// The names recorded for one function address.
#[derive(Default)]
struct Names {
    /// The procedure record's name.
    procedure: Option<String>,
    /// Another procedure record named this address differently (identical-code folding); neither name is used.
    procedure_conflict: bool,
    /// Undecorated public names (extern "C" functions, folded aliases among them) other than the procedure's own
    /// linkage name.
    publics: std::collections::BTreeSet<String>,
    /// MSVC-decorated (`?`-prefixed) public names.
    decorated: std::collections::BTreeSet<String>,
}

impl Names {
    /// The name the record set proposes before uniqueness is considered: the procedure's, else the smallest
    /// undecorated public.
    fn primary(&self) -> Option<&String> {
        if self.procedure_conflict {
            return None;
        }
        self.procedure.as_ref().or_else(|| self.publics.first())
    }
}

/// Whether a name is usable as a label under the annotation layer's contract.
fn plain_identifier(name: &str) -> bool {
    crate::labels::check_name(name).is_ok()
}

/// The C name an x86 public decorates: `_name` (cdecl), `_name@8` (stdcall) and `@name@8` (fastcall).
fn undecorated_c(public: &str) -> Option<&str> {
    let rest = public.strip_prefix('_').or_else(|| public.strip_prefix('@'))?;
    Some(match rest.rsplit_once('@') {
        Some((name, bytes)) if !name.is_empty() && !bytes.is_empty() && bytes.bytes().all(|b| b.is_ascii_digit()) => {
            name
        }
        _ => rest,
    })
}

/// Picks one name per address (see the module documentation) and reports what could not be named uniquely.
fn choose_names(functions: BTreeMap<u64, Names>) -> (Vec<PdbFunction>, Vec<String>) {
    let mut primary_uses: BTreeMap<&str, usize> = BTreeMap::new();
    for names in functions.values() {
        if let Some(primary) = names.primary() {
            *primary_uses.entry(primary).or_default() += 1;
        }
    }
    let mut chosen: Vec<(u64, Option<String>)> = functions
        .iter()
        .map(|(&address, names)| {
            let primary =
                names.primary().filter(|name| plain_identifier(name) && primary_uses.get(name.as_str()) == Some(&1));
            let fallback = || names.decorated.first().or(names.primary());
            (address, primary.or_else(fallback).cloned())
        })
        .collect();
    let folded = chosen
        .iter()
        .zip(functions.values())
        .filter(|((_, name), names)| name.is_none() && names.procedure_conflict)
        .count();
    let mut uses: BTreeMap<String, usize> = BTreeMap::new();
    for name in chosen.iter().filter_map(|(_, name)| name.clone()) {
        *uses.entry(name).or_default() += 1;
    }
    let (mut shared, mut unusable) = (0usize, 0usize);
    for (_, name) in &mut chosen {
        if name.as_ref().is_some_and(|name| uses[name] > 1) {
            *name = None;
            shared += 1;
        } else if name.as_ref().is_some_and(|name| !plain_identifier(name)) {
            *name = None;
            unusable += 1;
        }
    }
    let mut warnings = Vec::new();
    if folded > 0 {
        warnings.push(format!(
            "{folded} addresses omitted: several procedure records with different names share each one \
             (identical-code folding) and no decorated public name stands in"
        ));
    }
    if shared > 0 {
        warnings.push(format!(
            "{shared} functions omitted: their names are shared by several addresses and no decorated public name \
             tells them apart"
        ));
    }
    if unusable > 0 {
        warnings.push(format!(
            "{unusable} functions omitted: their names are not identifiers (letters, digits and _.$@?:, not \
             address-shaped) and no decorated public name stands in"
        ));
    }
    let functions =
        chosen.into_iter().filter_map(|(address, name)| Some(PdbFunction { address, name: name? })).collect();
    (functions, warnings)
}

fn collect_procedures(
    mut symbols: ::pdb::SymbolIter<'_>,
    sections: &[::pdb::ImageSectionHeader],
    functions: &mut BTreeMap<u64, Names>,
    names_bytes: &mut usize,
    procedures: &mut BTreeMap<u64, Option<PdbProcedure>>,
    mode: PdbReadMode,
) -> Result<(), LoadError> {
    while let Some(symbol) = symbols.next().map_err(malformed)? {
        validate_numeric_symbol(symbol.raw_bytes())?;
        let (offset, name, procedure_range) = match symbol.parse() {
            Ok(SymbolData::Procedure(procedure)) => {
                (procedure.offset, procedure.name, Some((procedure.len, procedure.global)))
            }
            Ok(SymbolData::Public(public)) if public.function => (public.offset, public.name, None),
            Ok(_) | Err(::pdb::Error::UnimplementedSymbolKind(_)) => continue,
            Err(error) => return Err(malformed(error)),
        };
        let index = usize::from(offset.section).checked_sub(1).ok_or_else(|| malformed("null function section"))?;
        let section = sections.get(index).ok_or_else(|| malformed("unknown function section"))?;
        let rva = section
            .virtual_address
            .checked_add(offset.offset)
            .ok_or_else(|| malformed("function section RVA plus offset overflows"))?;
        if offset.offset >= section.virtual_size.max(section.size_of_raw_data) {
            return Err(malformed("function offset is outside its section"));
        }
        let name = std::str::from_utf8(name.as_bytes()).map_err(malformed)?;
        if name.is_empty() || name.len() > MAX_NAME_BYTES {
            return Err(malformed("empty or oversized function name"));
        }
        if mode == PdbReadMode::Procedures && procedure_range.is_none() {
            *names_bytes += name.len();
            if *names_bytes > MAX_NAMES_BYTES {
                return Err(malformed("function names exceed limit"));
            }
            continue;
        }
        if let Some((size, global)) = procedure_range.filter(|_| mode == PdbReadMode::Procedures) {
            if size == 0 {
                return Err(malformed("producer procedure has no concrete length"));
            }
            if offset
                .offset
                .checked_add(size)
                .is_none_or(|end| end > section.virtual_size.max(section.size_of_raw_data))
            {
                return Err(malformed("producer procedure exceeds its section"));
            }
            let procedure =
                PdbProcedure { address: u64::from(rva), size: u64::from(size), name: name.to_owned(), global };
            // Records that disagree at one address (identical-code folding) leave it with no procedure (`None`).
            match procedures.get(&procedure.address) {
                None => {
                    procedures.insert(procedure.address, Some(procedure));
                }
                Some(Some(previous)) if previous != &procedure => {
                    procedures.insert(procedure.address, None);
                }
                Some(_) => {}
            }
        }
        if !functions.contains_key(&u64::from(rva)) && functions.len() >= MAX_FUNCTIONS {
            return Err(malformed("function names exceed limit"));
        }
        let names = functions.entry(u64::from(rva)).or_default();
        let fresh = if procedure_range.is_none() && name.starts_with('?') {
            names.decorated.insert(name.to_owned())
        } else if procedure_range.is_some() {
            match &names.procedure {
                Some(previous) if previous == name => false,
                // Identical-code folding points several procedures at one body: no name describes it alone.
                Some(_) => {
                    names.procedure_conflict = true;
                    false
                }
                None => {
                    names.procedure = Some(name.to_owned());
                    // An undecorated public read earlier that decorates this name is its linkage name.
                    names.publics.retain(|public| undecorated_c(public) != Some(name));
                    true
                }
            }
        } else {
            // A public that is, or decorates, the procedure's name is its linkage name; any other undecorated public
            // at the address is a folded alias, never a conflict.
            let own = names
                .procedure
                .as_deref()
                .is_some_and(|procedure| procedure == name || undecorated_c(name) == Some(procedure));
            !own && names.publics.insert(name.to_owned())
        };
        if !fresh {
            continue;
        }
        *names_bytes += name.len();
        if *names_bytes > MAX_NAMES_BYTES {
            return Err(malformed("function names exceed limit"));
        }
    }
    Ok(())
}

fn validate_numeric_symbol(bytes: &[u8]) -> Result<(), LoadError> {
    if !matches!(ushort(bytes, 0)?, 0x1002 | 0x1107 | 0x112d) {
        return Ok(());
    }
    // pdb 0.8's Variant parser panics on other numeric leaves when debug assertions are enabled.
    let prefix = ushort(bytes, 6)?;
    match prefix {
        0..=0x7fff | 0x8000..=0x8004 | 0x8009 | 0x800a => Ok(()),
        _ => Err(malformed(format!("unsupported constant numeric prefix {prefix:#06x}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ::pdb::Source;

    #[allow(dead_code)]
    mod fixture_support {
        include!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/pdb/support.rs"));
    }

    /// The fixture's C++ object names its anonymous-namespace function by its procedure record; malformed input of
    /// any kind gives no names and never panics, and a truncated `.debug$S` keeps what was read before the damage.
    #[test]
    fn local_procedure_names_come_from_the_objects_codeview_and_refuse_malformed_input() {
        let object = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/flywheel/pe/pelibxx-x64.obj"),
        )
        .unwrap();
        let names = coff_local_procedure_names(&object);
        assert_eq!(names.len(), 1, "{names:?}");
        let (linkage, procedure) = names.first_key_value().unwrap();
        assert!(linkage.starts_with("?hidden_scale@?A0x"), "{linkage}");
        assert_eq!(procedure, "`anonymous namespace'::hidden_scale");

        assert!(coff_local_procedure_names(&[]).is_empty());
        assert!(coff_local_procedure_names(b"not an object at all").is_empty());
        assert!(coff_local_procedure_names(&object[..object.len() / 3]).is_empty(), "a truncated object");
        // Every byte of `.debug$S` overwritten in turn with 0xff: lengths and kinds become nonsense, never a panic,
        // and nothing but the real name is ever found.
        let file = object::File::parse(&*object).unwrap();
        let section = object::Object::section_by_name(&file, ".debug$S").unwrap();
        let (offset, size) = object::ObjectSection::file_range(&section).unwrap();
        for position in offset..offset + size {
            let mut damaged = object.clone();
            damaged[position as usize] = 0xff;
            let found = coff_local_procedure_names(&damaged);
            assert!(found.len() <= 1 && found.values().all(|name| name.ends_with("hidden_scale")), "{found:?}");
        }
    }

    #[test]
    fn x86_linkage_names_read_as_their_c_names() {
        for (decorated, plain) in [
            ("_pe_entry", "pe_entry"),
            ("_lib_std@8", "lib_std"),
            ("@lib_fast@12", "lib_fast"),
            ("lib_vector@@16", "lib_vector"),
            ("?scale@pe@@YAHH@Z", "?scale@pe@@YAHH@Z"),
            ("_", "_"),
            ("@", "@"),
            ("plain", "plain"),
            ("_name@", "name@"),
        ] {
            assert_eq!(undecorated_linkage_name(decorated, true), plain, "{decorated}");
        }
        for name in ["_pe_entry", "_lib_std@8", "@lib_fast@12", "lib_vector@@16", "?scale@pe@@YAHH@Z", "_"] {
            assert_eq!(undecorated_linkage_name(name, false), name, "x64 keeps {name}");
        }
    }

    #[test]
    fn malformed_inputs_are_clean_errors() {
        for bytes in [b"not a pdb file at all".as_slice(), b"Microsoft C/C++ MSF 7.00", b""] {
            assert!(matches!(pdb_symbols_bytes(bytes), Err(LoadError::Malformed(_))));
        }
    }

    #[test]
    fn missing_file_reports_io_error() {
        let error = pdb_symbols(Path::new("/nonexistent/does-not-exist.pdb")).unwrap_err();
        assert!(matches!(error, LoadError::Io { .. }));
    }

    #[test]
    fn matched_procedure_truth_keeps_producer_lengths_not_next_start_padding() {
        let binary = Binary::open(fixture_support::fixture("fixture.exe")).unwrap();
        let (procedures, provenance) =
            matched_procedures_checked(&binary, &fixture_support::fixture("fixture.pdb")).unwrap();
        // Concrete S_GPROC32/S_LPROC32 lengths in the owned fixture, independently inspectable with llvm-pdbutil.
        let expected =
            [("pdb_mix", 30, true), ("pdb_local", 15, false), ("pdb_export", 14, true), ("pdb_entry", 52, true)];
        for (name, size, global) in expected {
            let procedure = procedures.iter().find(|procedure| procedure.name == name).unwrap();
            assert_eq!(procedure.size, size);
            assert_eq!(procedure.global, global);
            assert!(binary.read(procedure.address, procedure.size).is_some());
        }
        provenance.validate_current().unwrap();
        let wrong = Binary::open(fixture_support::fixture("../bin/hello-x64.exe")).unwrap();
        assert!(matched_procedures_checked(&wrong, &fixture_support::fixture("fixture.pdb")).is_err());
    }

    #[test]
    fn global_procedure_admission_excludes_a_same_named_local_producer_range() {
        let mut bytes = std::fs::read(fixture_support::fixture("fixture.pdb")).unwrap();
        let module = fixture_support::module_stream(&bytes);
        let start = fixture_support::stream_offset(&bytes, module, 0);
        let name = bytes[start..start + 1024].windows(10).position(|name| name == b"pdb_local\0").unwrap();
        let record = start + name - 39;
        assert_eq!(ushort(&bytes, record + 2).unwrap(), 0x110f);
        bytes[start + name..start + name + 10].copy_from_slice(b"pdb_mix\0\0\0");
        let files = fixture_support::TempFiles::new();
        let path = files.write("same-named-local-and-global.pdb", &bytes);
        let names = pdb_symbols(&path).unwrap();
        // A name two functions share, with no decorated alias to tell them apart, names neither; the rest import.
        assert_eq!(names.functions.iter().filter(|function| function.name == "pdb_mix").count(), 0);
        assert!(names.functions.iter().any(|function| function.name == "pdb_entry"));
        assert!(
            names.warnings.iter().any(|warning| warning.starts_with("2 functions omitted")),
            "{:?}",
            names.warnings
        );
        let binary = Binary::open(fixture_support::fixture("fixture.exe")).unwrap();
        let (procedures, provenance) = matched_procedures_checked(&binary, &path).unwrap();
        let same_named: Vec<_> = procedures.iter().filter(|procedure| procedure.name == "pdb_mix").collect();
        assert_eq!(same_named.len(), 2);
        let local = same_named.iter().find(|procedure| !procedure.global).unwrap();
        assert_eq!((local.address, local.size), (0x140001020, 15));
        let admitted: Vec<_> =
            procedures.iter().filter(|procedure| procedure.global && procedure.name == "pdb_mix").collect();
        assert_eq!(admitted.len(), 1);
        assert_eq!((admitted[0].address, admitted[0].size), (0x140001000, 30));
        provenance.validate_current().unwrap();
    }

    #[test]
    fn conflicting_public_aliases_keep_procedure_names_and_ranges() {
        let original = std::fs::read(fixture_support::fixture("fixture.pdb")).unwrap();
        let globals = fixture_support::uint(&original, fixture_support::stream_offset(&original, 3, 20)) & 0xffff;
        let start = fixture_support::stream_offset(&original, globals, 0);
        let name = original[start..start + 512].windows(8).position(|name| name == b"pdb_mix\0").unwrap();
        let public = start + name - 14;
        assert_eq!(ushort(&original, public + 2).unwrap(), 0x110e);
        assert_eq!(uint(&original, public + 8).unwrap(), 0);
        assert_eq!(ushort(&original, public + 12).unwrap(), 1);
        let binary = Binary::open(fixture_support::fixture("fixture.exe")).unwrap();
        let (expected, _) = matched_procedures_checked(&binary, &fixture_support::fixture("fixture.pdb")).unwrap();
        let files = fixture_support::TempFiles::new();
        for alias in [b".weak.x\0", b"otherxx\0"] {
            let mut bytes = original.clone();
            bytes[start + name..start + name + 8].copy_from_slice(alias);
            let path = files.write(std::str::from_utf8(&alias[..7]).unwrap(), &bytes);
            // A different undecorated public at a procedure's address is a folded alias: the procedure keeps its
            // name and the alias is never chosen.
            for report in [pdb_symbols_bytes(&bytes).unwrap(), pdb_symbols(&path).unwrap()] {
                assert!(report.functions.iter().any(|function| function.name == "pdb_mix"));
                assert!(!report.functions.iter().any(|function| function.name.as_bytes() == &alias[..7]));
            }
            assert!(matched_symbols_checked(&binary, &path).is_ok());
            let (actual, provenance) = matched_procedures_checked(&binary, &path).unwrap();
            assert_eq!(actual, expected);
            assert!(!actual.iter().any(|procedure| procedure.name.as_bytes() == &alias[..7]));
            provenance.validate_current().unwrap();

            bytes[public + 12..public + 14].fill(0);
            let invalid = files.write(&format!("invalid-{}", std::str::from_utf8(&alias[..7]).unwrap()), &bytes);
            assert!(matched_procedures_checked(&binary, &invalid).is_err());
        }
    }

    #[test]
    fn typed_procedures_omit_conflicting_procedure_definitions_at_one_rva_with_a_warning() {
        let mut bytes = std::fs::read(fixture_support::fixture("fixture.pdb")).unwrap();
        let module = fixture_support::module_stream(&bytes);
        let start = fixture_support::stream_offset(&bytes, module, 0);
        let name = bytes[start..start + 1024].windows(10).position(|name| name == b"pdb_local\0").unwrap();
        let procedure = start + name - 39;
        bytes[procedure + 32..procedure + 36].fill(0);
        let files = fixture_support::TempFiles::new();
        let path = files.write("conflicting-procedure.pdb", &bytes);
        let binary = Binary::open(fixture_support::fixture("fixture.exe")).unwrap();
        let (expected, _) = matched_procedures_checked(&binary, &fixture_support::fixture("fixture.pdb")).unwrap();
        let conflicted = expected.iter().find(|procedure| procedure.address == 0x140001000).unwrap();
        let (procedures, warnings, _) = matched_procedures_reported(&binary, &path).unwrap();
        // Both records at the shared address go; every other procedure stays.
        let kept: Vec<_> = expected
            .iter()
            .filter(|procedure| procedure.address != conflicted.address && procedure.name != "pdb_local")
            .cloned()
            .collect();
        assert_eq!(procedures, kept);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].starts_with("1 producer procedure addresses omitted"), "{warnings:?}");
    }

    #[test]
    fn producer_range_overflow_is_rejected_without_changing_the_name_only_reader() {
        let mut bytes = std::fs::read(fixture_support::fixture("fixture.pdb")).unwrap();
        let module = fixture_support::module_stream(&bytes);
        let start = fixture_support::stream_offset(&bytes, module, 0);
        let name = bytes[start..start + 1024].windows(10).position(|name| name == b"pdb_local\0").unwrap();
        let procedure = start + name - 39;
        bytes[procedure + 16..procedure + 20].copy_from_slice(&u32::MAX.to_le_bytes());
        let files = fixture_support::TempFiles::new();
        let path = files.write("overflowing-procedure.pdb", &bytes);
        assert!(pdb_symbols(&path).is_ok());
        let binary = Binary::open(fixture_support::fixture("fixture.exe")).unwrap();
        assert!(matched_procedures_checked(&binary, &path).is_err());
    }

    #[test]
    fn typed_procedures_do_not_silently_discard_a_zero_length_procedure() {
        let mut bytes = std::fs::read(fixture_support::fixture("fixture.pdb")).unwrap();
        let module = fixture_support::module_stream(&bytes);
        let start = fixture_support::stream_offset(&bytes, module, 0);
        let name = bytes[start..start + 1024].windows(10).position(|name| name == b"pdb_local\0").unwrap();
        let procedure = start + name - 39;
        bytes[procedure + 16..procedure + 20].fill(0);
        let files = fixture_support::TempFiles::new();
        let path = files.write("zero-length-procedure.pdb", &bytes);
        assert!(pdb_symbols(&path).is_ok());
        let binary = Binary::open(fixture_support::fixture("fixture.exe")).unwrap();
        assert!(matched_procedures_checked(&binary, &path).is_err());
    }

    #[test]
    fn absent_provenance_identity_is_refused_without_substituting_a_new_file_read() {
        let provenance =
            PdbProvenance { path: PathBuf::from("/nonexistent/does-not-exist.pdb"), stamp: None, sha256: [0; 32] };
        let error = provenance.validate_current().unwrap_err();
        assert!(matches!(error, LoadError::Unsupported(_)), "{error}");
        assert!(error.to_string().contains("identity unavailable"), "{error}");
    }

    #[test]
    fn sidecar_path_swaps_the_extension() {
        assert_eq!(sidecar_pdb_path(Path::new("/tmp/app.exe")), PathBuf::from("/tmp/app.pdb"));
    }

    #[test]
    fn source_checks_ranges_and_cumulative_budget_before_allocating() {
        let mut source = BoundedSource { bytes: b"12345678", remaining: 8, remaining_work: 100 };
        let slice = ::pdb::SourceSlice { offset: 0, size: 8 };
        assert!(source.view(&[slice, slice]).is_err());
        assert!(source.view(&[::pdb::SourceSlice { offset: u64::MAX, size: usize::MAX }]).is_err());
        assert_eq!(source.view(&[slice]).unwrap().as_slice(), b"12345678");
        assert!(source.view(&[slice]).is_err());
    }

    #[test]
    fn corrupt_real_fixture_constant_numeric_prefix_is_an_error_not_a_debug_assertion_panic() {
        let original = std::fs::read(fixture_support::fixture("fixture.pdb")).unwrap();
        for kind in [0x1002, 0x1107, 0x112d] {
            let corrupt = fixture_support::corrupt_local_constant_numeric_prefix(&original, kind, 0xffff);
            let error = pdb_symbols_bytes(&corrupt).unwrap_err();
            assert!(error.to_string().contains("unsupported constant numeric prefix 0xffff"), "{error}");
        }
    }

    #[test]
    fn numeric_prefix_guard_accepts_only_the_dependency_supported_integer_encodings() {
        for kind in [0x1002u16, 0x1107, 0x112d] {
            let mut record = kind.to_le_bytes().to_vec();
            record.extend_from_slice(&0x74u32.to_le_bytes());
            record.extend_from_slice(&0u16.to_le_bytes());
            for prefix in [0u16, 0x7fff, 0x8000, 0x8001, 0x8002, 0x8003, 0x8004, 0x8009, 0x800a] {
                record[6..8].copy_from_slice(&prefix.to_le_bytes());
                assert!(validate_numeric_symbol(&record).is_ok());
            }
            for prefix in [0x8005u16, 0x8008, 0x8010, 0xffff] {
                record[6..8].copy_from_slice(&prefix.to_le_bytes());
                assert!(validate_numeric_symbol(&record).is_err());
            }
            assert!(validate_numeric_symbol(&record[..7]).is_err());
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn a_regular_path_swapped_to_fifo_or_fifo_symlink_at_open_cannot_block() {
        use std::sync::mpsc;
        use std::time::Duration;

        for symlink in [false, true] {
            let files = fixture_support::TempFiles::new();
            let fifo = files.fifo("hostile-fifo.pdb");
            let path = files.write("selected.pdb", b"previous regular file");
            assert!(std::fs::metadata(&path).unwrap().is_file());
            let worker_path = path.clone();
            let (ready_tx, ready_rx) = mpsc::sync_channel(0);
            let (tx, rx) = mpsc::channel();
            let worker = std::thread::spawn(move || {
                let result = read_pdb_file(&worker_path, |path| {
                    std::fs::remove_file(path)?;
                    if symlink {
                        std::os::unix::fs::symlink(&fifo, path)?;
                    } else {
                        std::fs::rename(&fifo, path)?;
                    }
                    ready_tx.send(()).unwrap();
                    open_pdb_file(path)
                });
                tx.send(result).unwrap();
            });
            ready_rx.recv().unwrap();
            let timely = rx.recv_timeout(Duration::from_secs(3));
            if timely.is_err() {
                // Pair a regressed blocking reader with a writer, then close it so the test can clean up and fail.
                drop(std::fs::OpenOptions::new().write(true).open(&path).unwrap());
                let _ = rx.recv_timeout(Duration::from_secs(3));
            }
            worker.join().unwrap();
            assert!(timely.is_ok(), "PDB open blocked on a FIFO after a path replacement");
            let error = timely.unwrap().unwrap_err();
            if symlink {
                assert!(matches!(error, LoadError::Io { .. }), "{error}");
            } else {
                assert!(error.to_string().contains("requires a regular file"), "{error}");
            }
        }
    }
}

#[cfg(test)]
mod placement_tests {
    use super::*;

    #[allow(dead_code)]
    mod fixture_support {
        include!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/pdb/support.rs"));
    }

    const V60: u32 = 0xeffe_0000 + 19_970_605;

    /// A DBI stream with no modules and the given contribution substream.
    fn dbi(substream: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; 64];
        bytes[28..32].copy_from_slice(&u32::try_from(substream.len()).unwrap().to_le_bytes());
        bytes.extend_from_slice(substream);
        bytes
    }

    fn entry(section: u16, offset: u32, size: u32, module: u16) -> Vec<u8> {
        let mut entry = vec![0; 28];
        entry[0..2].copy_from_slice(&section.to_le_bytes());
        entry[4..8].copy_from_slice(&offset.to_le_bytes());
        entry[8..12].copy_from_slice(&size.to_le_bytes());
        entry[16..18].copy_from_slice(&module.to_le_bytes());
        entry
    }

    #[test]
    fn hostile_contribution_substreams_give_what_precedes_the_damage() {
        assert!(parse_contributions(&[]).is_empty());
        assert!(parse_contributions(&dbi(&[])).is_empty(), "empty substream");
        assert!(parse_contributions(&dbi(&[1, 2, 3, 4])).is_empty(), "unknown version");
        let mut substream = V60.to_le_bytes().to_vec();
        substream.extend(entry(1, 0x10, 0x20, 0));
        substream.extend(entry(1, 0x18, 0x40, 1));
        substream.extend([0xff; 27]); // a ragged tail: one byte short of an entry
        assert_eq!(parse_contributions(&dbi(&substream)), [(1, 0x10, 0x20, 0), (1, 0x18, 0x40, 1)]);
        // A size field past the stream's end reads what is there.
        let mut truncated = dbi(&substream);
        truncated[28..32].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(parse_contributions(&truncated).len(), 2);
        let mut huge = dbi(&substream);
        huge[24..28].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse_contributions(&huge).is_empty(), "module substream past the end");
    }

    #[test]
    fn overlapping_contributions_and_unknown_modules_never_panic() {
        let placement = PdbPlacement {
            modules: vec![("a.obj".into(), "a.obj".into()), ("b.obj".into(), "libcmt.lib".into())],
            contributions: vec![
                PdbContribution { address: 0x1000, size: 0x100, module: 0 },
                PdbContribution { address: 0x1010, size: 0x10, module: 1 },
                PdbContribution { address: 0x1020, size: u64::MAX, module: 7 },
            ],
            labels: BTreeMap::new(),
        };
        assert_eq!(placement.module_at(0xfff), None);
        assert_eq!(placement.module_at(0x1000).unwrap().0, "a.obj");
        assert_eq!(placement.module_at(0x1015).unwrap().1, "libcmt.lib");
        assert_eq!(placement.module_at(0x101f).unwrap().1, "libcmt.lib");
        // The last contribution covers it but names no module.
        assert_eq!(placement.module_at(0x1050), None);
        assert_eq!(placement.module_at(u64::MAX), None);
    }

    #[test]
    fn long_names_are_cut_at_a_character_boundary() {
        assert_eq!(capped("short"), "short");
        let long = "é".repeat(MAX_PLACEMENT_NAME_BYTES);
        let cut = capped(&long);
        assert!(cut.len() <= MAX_PLACEMENT_NAME_BYTES && cut.len() >= MAX_PLACEMENT_NAME_BYTES - 1);
        assert!(long.starts_with(&cut));
    }

    /// A damaged contribution substream in a real PDB leaves placement without contributions and the records as the
    /// plain read gives them.
    #[test]
    fn a_damaged_contribution_substream_never_fails_the_records() {
        let binary = Binary::open(fixture_support::fixture("fixture.exe")).unwrap();
        let original = std::fs::read(fixture_support::fixture("fixture.pdb")).unwrap();
        let (expected, _) = matched_function_records(&binary, &fixture_support::fixture("fixture.pdb")).unwrap();
        let (_, placement, _) =
            matched_function_records_and_placement(&binary, &fixture_support::fixture("fixture.pdb")).unwrap();
        assert!(!placement.contributions.is_empty());
        assert!(!placement.modules.is_empty());
        let modules = fixture_support::uint(&original, fixture_support::stream_offset(&original, 3, 24));
        let version = fixture_support::stream_offset(&original, 3, 64 + modules);
        assert_eq!(fixture_support::uint(&original, version) as u32, V60);
        let mut bytes = original.clone();
        bytes[version..version + 4].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        let files = fixture_support::TempFiles::new();
        let path = files.write("damaged-contributions.pdb", &bytes);
        let (records, placement, _) = matched_function_records_and_placement(&binary, &path).unwrap();
        assert_eq!(records, expected);
        assert!(placement.contributions.is_empty());
        assert_eq!(matched_function_records(&binary, &path).unwrap().0, expected);
    }
}
