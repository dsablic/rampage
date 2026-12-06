//! The hashed arm: the deterministic arm's rows as a bundled database ships them, SHA-256 keys of masked bodies and
//! names, never the bodies (docs/flywheel.md, "Hashed rows").
//!
//! The pattern arm ([`super::arm`]) keeps the bytes of every row. Where the code the rows come from may not be
//! redistributed (the Windows corpus's MSVC runtime), only hashes may ship, so this arm builds a scheme-2 database
//! instead:
//!
//! - from the training archives (`arm_archives`): each member function's body, over its symbol size and over the
//!   extent discovery finds, hashed twice. Once as the object is loaded (what `function build-signatures` records),
//!   and once with every relocated field zero and an empty mask context. Scheme 2 zeroes the fields it masks, so a
//!   linked copy hashes like the zeroed object exactly where scheme 2 masks every field a relocation patched; where
//!   it does not (an x64 image-relative jump-table displacement), the row never matches, which costs recall, not
//!   precision;
//! - from the training binaries: each target-library truth function's discovered body, with its callee key from the
//!   truth names of what it calls.
//!
//! The arm's rules apply to the database as a whole:
//! - a masked hash seen with two names, across every source and version, is ambiguous and never answers (its bodies
//!   fall back to callee keys);
//! - with [`HashNames::External`], an answer whose name no training archive of its architecture defines as an
//!   external symbol (a static function's symbol, or a procedure name only a debug record carries) is dropped,
//!   after ambiguity is decided over every name;
//! - a body under [`SHORT_BODY`] bytes that branches out, and a deleting destructor, answer only through their callee
//!   keys (a deleting destructor whose callees are all [`is_delete_helper`] not at all); funclet names, names with
//!   compiler-made digits ([`has_build_specific_part`]) and header code in
//!   `std` are never given; answers only a runtime DLL's static library holds are listed per DLL (docs/flywheel.md,
//!   "Hashed rows");
//! - every answer it gives a training or negative binary's function that is not one of that function's truth names
//!   (or code outside the truth, or a negative's own code) is withheld, until identification of those binaries with
//!   this database alone names nothing wrongly;
//! - every key of a body that a given PAT namespace (the bundled databases' rows) names is left out: a bundled
//!   database consults its PAT rows only where its hash namespaces know nothing, so such a key would hide the PAT
//!   row's answer.
//!
//! Exact (scheme 1) answers are dropped: no bundled database ships them. The arm reads training and negative binaries
//! and training archives only.

use std::collections::{BTreeMap, BTreeSet};

use rampage_signatures::{
    BodyHashes, CURRENT_SCHEME, HashRows, PatternDb, PatternMatch, SignatureDb, identify_program_sources,
};
use serde::Serialize;

use super::FlywheelError;
use super::arm::{ArmSource, archive_hashes};
use super::corpus::{Role, Split};
use super::engine::{Engine, RUNTIME};

/// Most rounds of withholding answers that name other code; each round identifies every training and negative binary.
const MAX_WITHHOLD_ROUNDS: usize = 16;

/// Bodies shorter than this many bytes that branch to another function answer only through their callee keys. Such
/// a body is a call and a few instructions around it: a program's STL accessor built by cl
/// (`sub rsp,28h; call getter; add rax,8; add rsp,28h; ret`, 18 bytes) masks to the same bytes as the UCRT's
/// `__fpecode`, which calls `__acrt_getptd`, and only what it calls tells them apart. A check-and-abort wrapper is
/// another: the VC runtime's `__vcrt_getptd` (`sub rsp,28h; call __vcrt_getptd_noexit; test rax,rax; je; add
/// rsp,28h; ret; call abort`, 25 bytes) masks to the same bytes as a newer UCRT's `__acrt_getptd`, which calls the
/// UCRT's own getter. The bound is the gate's default `min_pattern_bytes`, under which the pattern arm makes no row for
/// the same reason. Short bodies that call nothing keep answering by their masked hash.
const SHORT_BODY: usize = super::evaluation::DEFAULT_MIN_PATTERN_BYTES;

/// Archives whose code a program linking the runtime dynamically reaches through a DLL instead, with the DLLs'
/// name prefixes: the UCRT, the VC runtime and the C++ library.
const DYNAMIC_LIBRARIES: [(&str, &[&str]); 3] = [
    ("libucrt.lib", &["ucrtbase", "api-ms-win-crt-"]),
    ("libvcruntime.lib", &["vcruntime140"]),
    ("libcpmt.lib", &["msvcp140"]),
];

/// Archives a program linking the runtime dynamically still links statically (startup code and import stubs).
const STATIC_UNDER_DYNAMIC: [&str; 3] = ["msvcrt.lib", "msvcprt.lib", "vcruntime.lib"];

/// Whether `name` is an exception funclet's: an x86 handler or unwind stub (`_ehhandler$f`, `_unwindfunclet$f$0`,
/// `_catch$f$0`) or an x64 funclet (`` `f'::`1'::dtor$0 ``, `f$fin$0`). A funclet's body is set by its parent's
/// frame layout, so it says which function it belongs to no more than a frame offset does.
pub fn is_funclet(name: &str) -> bool {
    // Decorated x64 funclets: `?dtor$0@?0??f@@YAXXZ@4HA`, `?catch$1@?0??f@@YAXXZ@4HA`.
    if let Some(rest) = name.strip_prefix('?')
        && let Some((kind, rest)) = rest.split_once('$')
        && ["dtor", "catch", "fin", "filt"].contains(&kind)
        && let Some((index, _)) = rest.split_once('@')
        && !index.is_empty()
        && index.bytes().all(|byte| byte.is_ascii_digit())
    {
        return true;
    }
    let name = name.trim_start_matches('_');
    if ["ehhandler$", "unwindfunclet$", "catch$", "filt$", "fin$"].iter().any(|prefix| name.starts_with(prefix)) {
        return true;
    }
    let Some((head, index)) = name.rsplit_once('$') else { return false };
    !index.is_empty()
        && index.bytes().all(|byte| byte.is_ascii_digit())
        && ["dtor", "catch", "filt", "fin", "except"]
            .iter()
            .any(|kind| head.strip_suffix(kind).is_some_and(|rest| rest.ends_with("::") || rest.ends_with('$')))
}

/// Whether `name` carries a part the compiler makes up from its translation unit: a lambda's closure type,
/// `<lambda_` and 32 hex digits (decorated and procedure names alike), or an anonymous namespace's scope, `?A0x` and
/// 8 hex digits. The digits change whenever the source file changes, so another version of the library may name the
/// same body with other digits, and a name the rows carry is right only where the digits held. The corpus holds one
/// UCRT build, so it cannot tell which ones held: such names are never given.
pub fn has_build_specific_part(name: &str) -> bool {
    let hex_run = |text: &str, digits: usize, end: char| {
        text.len() > digits
            && text.as_bytes()[..digits].iter().all(u8::is_ascii_hexdigit)
            && text[digits..].starts_with(end)
    };
    name.match_indices("<lambda_").any(|(at, prefix)| hex_run(&name[at + prefix.len()..], 32, '>'))
        || name.match_indices("?A0x").any(|(at, prefix)| hex_run(&name[at + prefix.len()..], 8, '@'))
}

/// Whether `name` is a C++ deleting destructor's (`??_G` scalar, `??_E` vector, or their procedure names): a
/// compiler-generated wrapper that calls its class's destructor and then `operator delete` with the object's size.
/// Its body says nothing of the class but through those calls, so two classes of one size give the same masked body.
/// Procedure names are matched in either spelling, with spaces or with `_` as rows and truth write them.
pub fn is_deleting_destructor(name: &str) -> bool {
    let name = name.replace(' ', "_");
    name.starts_with("??_G")
        || name.starts_with("??_E")
        || name.ends_with("`scalar_deleting_destructor'")
        || name.ends_with("`vector_deleting_destructor'")
}

/// Whether `name` is `operator delete`, `operator delete[]` or the array-destruction helper a vector deleting
/// destructor calls (`` `eh vector destructor iterator' `` `??_M`, `` `vector destructor iterator' `` `??_I`, or
/// `__ehvec_dtor`), in decorated or procedure spelling. A deleting destructor that calls nothing else had its class's destructor inlined, so what it
/// calls says nothing of its class.
pub fn is_delete_helper(name: &str) -> bool {
    let name = name.replace(' ', "_");
    ["??3@", "??_V@", "??_M@", "??_I@"].iter().any(|prefix| name.starts_with(prefix))
        || name == "operator_delete"
        || name == "operator_delete[]"
        || name == "__ehvec_dtor"
        || name.ends_with("`eh_vector_destructor_iterator'")
        || name.ends_with("`vector_destructor_iterator'")
}

/// Whether `name` mentions the C++ library's namespace `std`: a decorated name with a `std` scope anywhere (its own
/// scope or one of its template arguments' or parameters'), or a procedure name in `std`. Applied to header code
/// only, where both mean code a program's own instances of the library's templates share.
fn in_std(name: &str) -> bool {
    name.contains("@std@@") || name.starts_with("std::") || name.starts_with("`std::")
}

/// The DLL prefixes of one of [`DYNAMIC_LIBRARIES`] and the names only its static form holds.
type DynamicNames = (BTreeSet<String>, BTreeSet<String>);

/// Per architecture, the names of the bodies each of [`DYNAMIC_LIBRARIES`] holds that none of
/// [`STATIC_UNDER_DYNAMIC`] does. Header code (inline functions such as the UCRT's `printf`) is left out: a program
/// compiles it into itself whichever way it links the runtime, so no name a header body carries is listed.
fn dynamic_names<'h>(archives: impl Iterator<Item = &'h Hashed> + Clone) -> BTreeMap<String, Vec<DynamicNames>> {
    let header: BTreeSet<(&str, &str)> = archives
        .clone()
        .filter(|hashed| hashed.header)
        .map(|hashed| (hashed.arch.as_str(), hashed.name.as_str()))
        .collect();
    let mut by_library: BTreeMap<(&str, &str), BTreeSet<&str>> = BTreeMap::new();
    for hashed in archives.filter(|hashed| !header.contains(&(hashed.arch.as_str(), hashed.name.as_str()))) {
        if let Some(library) = &hashed.library {
            by_library.entry((hashed.arch.as_str(), library.as_str())).or_default().insert(hashed.name.as_str());
        }
    }
    let arches: BTreeSet<&str> = by_library.keys().map(|(arch, _)| *arch).collect();
    let mut out: BTreeMap<String, Vec<DynamicNames>> = BTreeMap::new();
    for arch in arches {
        let statics: BTreeSet<&str> = STATIC_UNDER_DYNAMIC
            .iter()
            .filter_map(|library| by_library.get(&(arch, library)))
            .flatten()
            .copied()
            .collect();
        for (library, dlls) in DYNAMIC_LIBRARIES {
            let Some(names) = by_library.get(&(arch, library)) else { continue };
            let names: BTreeSet<String> =
                names.iter().filter(|name| !statics.contains(*name)).map(|name| (*name).to_owned()).collect();
            if !names.is_empty() {
                let dlls = dlls.iter().map(|dll| (*dll).to_owned()).collect();
                out.entry(arch.to_owned()).or_default().push((dlls, names));
            }
        }
    }
    out
}

/// Which names the hashed arm's answers may carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum HashNames {
    /// Every name its sources give: the archives' external and static symbols, the procedure names of their debug
    /// records, and the training binaries' truth names.
    #[default]
    All,
    /// Only names some training archive of the same architecture defines as an external symbol.
    External,
}

impl HashNames {
    pub fn name(self) -> &'static str {
        match self {
            HashNames::All => "all",
            HashNames::External => "external",
        }
    }
}

impl std::str::FromStr for HashNames {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        match text {
            "all" => Ok(HashNames::All),
            "external" => Ok(HashNames::External),
            other => Err(format!("unknown hashed-arm names `{other}` (all or external)")),
        }
    }
}

/// How to generate a hashed arm.
#[derive(Debug, Clone)]
pub struct HashArmOptions {
    pub source: ArmSource,
    pub names: HashNames,
    /// Per architecture (as the corpus spells it), the PAT rows whose bodies get no key.
    pub patterns: BTreeMap<String, PatternDb>,
    /// Where to write every body hashed, before any rule, as JSON lines (architecture, masked hash, callee key, name,
    /// source, version, origin and length): for diagnosing which rows name what.
    pub provenance: Option<std::path::PathBuf>,
}

/// How the training binaries' linked target-library functions compare with the archives' hashes (one architecture):
/// whether hashing the archive's object body gives the linked body's scheme-2 hash.
#[derive(Debug, Clone, Default, Serialize)]
pub struct LinkedMatch {
    /// Discovered target-library truth functions of the training binaries whose body passes the confidence gate.
    pub functions: usize,
    /// Of those, an archive body of the same name hashes to the linked hash as the object is loaded.
    pub loaded: usize,
    /// ... with its relocated fields zeroed.
    pub zeroed: usize,
    /// ... either way.
    pub either: usize,
    /// Of those matching neither way: an archive body of another name only hashes to it.
    pub other_name_only: usize,
    /// Of those matching neither way: no archive body has the linked hash under any name.
    pub absent: usize,
}

/// What the hashed arm saw and kept.
#[derive(Debug, Clone, Default, Serialize)]
pub struct HashArmStats {
    pub source: String,
    pub names_kept: String,
    /// Archive function bodies read (each over its symbol size and its discovered extent).
    pub archive_bodies: usize,
    /// Of those, bodies the confidence gate rejects either way.
    pub archive_below_gate: usize,
    /// Training binaries' target-library truth functions hashed.
    pub binary_bodies: usize,
    /// Per architecture: archive hashes against linked ones.
    pub linked: BTreeMap<String, LinkedMatch>,
    /// With [`HashNames::External`], answers dropped because no training archive defines their name as an external
    /// symbol, per architecture.
    pub not_external: BTreeMap<String, usize>,
    /// Bodies a given PAT row names, per architecture.
    pub pattern_named: BTreeMap<String, usize>,
    /// Keys left out because a body a given PAT row names has them, per architecture.
    pub pattern_keys: BTreeMap<String, usize>,
    /// Masked-hash answers of bodies under [`SHORT_BODY`] bytes that branch out, turned into tombstones (their callee
    /// keys answer in their place), per architecture.
    pub short: BTreeMap<String, usize>,
    /// Masked-hash answers of deleting destructors that branch out (not counted in `short`), turned into tombstones,
    /// per architecture.
    pub deleting_destructors: BTreeMap<String, usize>,
    /// Callee-key answers of deleting destructors that call only `operator delete` or the array helpers, turned into
    /// tombstones, per architecture.
    pub deleting_destructors_delete_only: BTreeMap<String, usize>,
    /// Answers dropped because they name an exception funclet, per architecture.
    pub funclets: BTreeMap<String, usize>,
    /// Answers dropped because their name has a part made up for one build ([`has_build_specific_part`]), per
    /// architecture.
    pub build_specific: BTreeMap<String, usize>,
    /// Answers dropped because they name header code of the C++ library, per architecture.
    pub header: BTreeMap<String, usize>,
    /// Per architecture, how many names only each runtime DLL's static library holds, and how many keys of the
    /// shipped rows answer under them ([`rampage_signatures::DllKeys`]).
    pub dll_names: BTreeMap<String, Vec<usize>>,
    pub dll_keys: BTreeMap<String, Vec<usize>>,
    /// Answers withheld because they named other code in a training or negative binary, per architecture.
    pub withheld: BTreeMap<String, usize>,
    /// Rounds the withholding took.
    pub withhold_rounds: usize,
    /// Per architecture: masked-hash answers, callee-key answers, ambiguous hashes and names answered.
    pub entries: BTreeMap<String, usize>,
    pub calls: BTreeMap<String, usize>,
    pub ambiguous: BTreeMap<String, usize>,
    pub names: BTreeMap<String, usize>,
    pub elapsed_ms: u64,
}

/// The hashed arm of one corpus: per architecture (as the corpus spells it), its hash rows.
#[derive(Debug, Clone)]
pub struct HashArm {
    pub corpus_version: String,
    pub source: ArmSource,
    pub names: HashNames,
    pub stats: HashArmStats,
    pub rows: BTreeMap<String, HashRows>,
}

/// One hashed body with its name and architecture.
struct Hashed {
    arch: String,
    name: String,
    hashes: BodyHashes,
    /// A given PAT row names the body.
    pattern_named: bool,
    /// `binary`, `archive-loaded` or `archive-zeroed`.
    source: &'static str,
    /// The library version it came from (the CRT's, or the SDK's for the UCRT archives) and its origin.
    version: String,
    origin: String,
    /// The archive's file name, for an archive body.
    library: Option<String>,
    /// The archive defines the function as header code (see [`crate::signatures::LibraryBodyHashes::header`]).
    header: bool,
    /// The names its callee key was built from (empty without one).
    callees: Vec<String>,
}

/// Generates the hashed arm of `engine`'s corpus as `options` say (see the module documentation).
pub fn generate_hash_arm(engine: &Engine, options: &HashArmOptions) -> Result<HashArm, FlywheelError> {
    let started = std::time::Instant::now();
    let source = options.source;
    let mut stats = HashArmStats {
        source: source.name().to_owned(),
        names_kept: options.names.name().to_owned(),
        ..HashArmStats::default()
    };
    if options.names == HashNames::External && engine.corpus.manifest.arm_archives.is_empty() {
        return Err(FlywheelError::Corpus("keeping only external names needs the corpus's archives".to_owned()));
    }
    let train = engine.corpus.indices(Split::Train);
    let negative = engine.corpus.indices(Split::Negative);

    // The training binaries' target-library bodies, always (they also measure the archives' hashes).
    let found = engine.parallel(&train, |index| {
        let loaded = engine.get(index)?;
        let target = loaded.binary.target();
        let mut out = Vec::new();
        for (address, truth) in &loaded.truth {
            if truth.origin == RUNTIME || !loaded.discovered(*address) {
                continue;
            }
            let Some(body) = loaded.body(*address) else { continue };
            let called = std::cell::RefCell::new(Vec::new());
            let callee = |at: u64| {
                let name = loaded.truth.get(&at).map(|truth| truth.name.as_str());
                called.borrow_mut().extend(name.map(str::to_owned));
                name
            };
            let arch = &engine.binary(index).arch;
            if let Some(hashes) =
                rampage_signatures::body_hashes(CURRENT_SCHEME, &target, &loaded.image, body, *address, callee)
            {
                let callees = if hashes.callees.is_some() { called.into_inner() } else { Vec::new() };
                let pattern_named = options.patterns.get(arch).is_some_and(|patterns| {
                    matches!(patterns.match_in(&target, &loaded.image, body, *address), PatternMatch::Unique { .. })
                });
                out.push(Hashed {
                    arch: arch.clone(),
                    name: truth.name.clone(),
                    hashes,
                    pattern_named,
                    source: "binary",
                    version: engine.binary(index).library_version.clone(),
                    origin: truth.origin.clone(),
                    library: None,
                    header: false,
                    callees,
                });
            }
        }
        Ok(out)
    })?;
    let binaries: Vec<Hashed> = found.into_iter().flatten().collect();

    // The training archives' bodies, both ways.
    let mut loaded_hashes = Vec::new();
    let mut zeroed_hashes = Vec::new();
    let mut external: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    if !engine.corpus.manifest.arm_archives.is_empty() {
        for (archive, bodies, names) in archive_hashes(engine, &options.patterns)? {
            external.entry(archive.arch.clone()).or_default().extend(names);
            for body in bodies {
                stats.archive_bodies += 1;
                if body.loaded.is_none() && body.zeroed.is_none() {
                    stats.archive_below_gate += 1;
                }
                let name = rampage_signatures::canonical_name(&body.name).into_owned();
                let arch = archive.arch.clone();
                let pattern_named = body.pattern_named;
                let header = body.header;
                let callees = body.callees.clone();
                let hashed = |hashes, source| Hashed {
                    arch: arch.clone(),
                    name: name.clone(),
                    hashes,
                    pattern_named,
                    source,
                    version: archive.library_version.clone(),
                    origin: archive.origin.clone(),
                    library: Some(archive_file_name(&archive.path)),
                    header,
                    callees: callees.clone(),
                };
                if let Some(hashes) = body.loaded {
                    loaded_hashes.push(hashed(hashes, "archive-loaded"));
                }
                if let Some(hashes) = body.zeroed {
                    zeroed_hashes.push(hashed(hashes, "archive-zeroed"));
                }
            }
        }
        stats.linked = linked_matches(&binaries, &loaded_hashes, &zeroed_hashes);
    }

    if let Some(path) = &options.provenance {
        write_provenance(path, binaries.iter().chain(&loaded_hashes).chain(&zeroed_hashes))?;
    }

    // One database per architecture over every source and version together: ambiguity is decided across all.
    let mut databases: BTreeMap<String, SignatureDb> = BTreeMap::new();
    let mut add = |hashed: &Hashed| -> Result<(), FlywheelError> {
        let database = match databases.get_mut(&hashed.arch) {
            Some(database) => database,
            None => {
                let arch: rampage_arch::Arch = hashed.arch.parse().map_err(FlywheelError::Corpus)?;
                databases.entry(hashed.arch.clone()).or_insert_with(|| SignatureDb::empty_current(arch))
            }
        };
        database.add_hashes(&hashed.hashes, &hashed.name);
        Ok(())
    };
    if source != ArmSource::Binaries {
        for hashed in loaded_hashes.iter().chain(&zeroed_hashes) {
            add(hashed)?;
        }
    }
    if source != ArmSource::Archives {
        stats.binary_bodies = binaries.len();
        for hashed in &binaries {
            add(hashed)?;
        }
    }
    // A short body that branches to another function, and a deleting destructor, answer only through their callee
    // keys.
    let used: Vec<&Hashed> = match source {
        ArmSource::Binaries => binaries.iter().collect(),
        ArmSource::Archives => loaded_hashes.iter().chain(&zeroed_hashes).collect(),
        ArmSource::Both => binaries.iter().chain(&loaded_hashes).chain(&zeroed_hashes).collect(),
    };
    for hashed in used.iter().filter(|hashed| hashed.hashes.external_branches > 0) {
        let counter = if hashed.hashes.len < SHORT_BODY {
            &mut stats.short
        } else if is_deleting_destructor(&hashed.name) {
            &mut stats.deleting_destructors
        } else {
            continue;
        };
        if let Some(database) = databases.get_mut(&hashed.arch)
            && database.require_callees(&hashed.hashes.masked)
        {
            *counter.entry(hashed.arch.clone()).or_default() += 1;
        }
    }
    // A deleting destructor whose class destructor was inlined calls only `operator delete` (or the array helpers):
    // its callee key is the same for every class of that size, so it never answers.
    for hashed in used.iter().filter(|hashed| {
        is_deleting_destructor(&hashed.name)
            && !hashed.callees.is_empty()
            && hashed.callees.iter().all(|name| is_delete_helper(name))
    }) {
        if let Some(key) = &hashed.hashes.callees
            && let Some(database) = databases.get_mut(&hashed.arch)
            && database.refuse_callees(key)
        {
            *stats.deleting_destructors_delete_only.entry(hashed.arch.clone()).or_default() += 1;
        }
    }
    // Names of header code in the C++ library's namespace, which programs instantiate too.
    let mut header: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for hashed in loaded_hashes.iter().chain(&zeroed_hashes).filter(|hashed| hashed.header && in_std(&hashed.name)) {
        header.entry(hashed.arch.clone()).or_default().insert(hashed.name.clone());
    }
    let dynamic = dynamic_names(loaded_hashes.iter().chain(&zeroed_hashes));
    for (arch, database) in &mut databases {
        database.drop_exact();
        let funclets = database.retain_answers(|name| !is_funclet(name));
        stats.funclets.insert(arch.clone(), funclets);
        let build_specific = database.retain_answers(|name| !has_build_specific_part(name));
        stats.build_specific.insert(arch.clone(), build_specific);
        let names = header.get(arch);
        let dropped = database.retain_answers(|name| !names.is_some_and(|names| names.contains(name)));
        stats.header.insert(arch.clone(), dropped);
        if options.names == HashNames::External {
            let names = external.get(arch);
            let dropped = database.retain_answers(|name| names.is_some_and(|names| names.contains(name)));
            stats.not_external.insert(arch.clone(), dropped);
        }
        for (_, names) in dynamic.get(arch).into_iter().flatten() {
            stats.dll_names.entry(arch.clone()).or_default().push(names.len());
        }
    }

    let checked: Vec<usize> = train.iter().chain(&negative).copied().collect();
    withhold_until_clean(engine, &mut databases, &dynamic, &checked, &mut stats)?;

    // The keys of every body a given PAT row names, whichever source it came from.
    let mut shadowing: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for hashed in binaries.iter().chain(&loaded_hashes).chain(&zeroed_hashes).filter(|hashed| hashed.pattern_named) {
        *stats.pattern_named.entry(hashed.arch.clone()).or_default() += 1;
        let keys = shadowing.entry(hashed.arch.as_str()).or_default();
        keys.insert(rampage_arch::hex::bytes(&hashed.hashes.masked));
        keys.extend(hashed.hashes.callees.map(|key| rampage_arch::hex::bytes(&key)));
    }
    let mut rows: BTreeMap<String, HashRows> = BTreeMap::new();
    for (arch, database) in &databases {
        let all = database.hash_rows();
        let kept = shadowing.get(arch.as_str()).map_or_else(|| all.clone(), |keys| all.without(keys));
        stats.pattern_keys.insert(arch.clone(), all.len() - kept.len());
        rows.insert(arch.clone(), kept);
    }
    for (arch, rows) in &rows {
        stats.dll_keys.insert(arch.clone(), rows.dll_keys.iter().map(|list| list.keys.len()).collect());
        stats.entries.insert(arch.clone(), rows.entries.len());
        stats.calls.insert(arch.clone(), rows.calls.len());
        stats.ambiguous.insert(arch.clone(), rows.ambiguous.len());
        stats.names.insert(arch.clone(), rows.names().len());
    }
    stats.elapsed_ms = started.elapsed().as_millis() as u64;
    Ok(HashArm { corpus_version: engine.corpus.version().to_owned(), source, names: options.names, stats, rows })
}

/// Withholds every answer of `databases` that names other code in the binaries `checked`, round by round, until
/// identification of those binaries with the database of their architecture alone names nothing wrongly: an error
/// when [`MAX_WITHHOLD_ROUNDS`] rounds of withholding still leave a wrong name. Each round first lists the answers
/// under `dynamic`'s names as not given where their DLL is imported, so the check sees what identification gives
/// (withholding a masked hash promotes its callee keys, which the round after lists too).
fn withhold_until_clean(
    engine: &Engine,
    databases: &mut BTreeMap<String, SignatureDb>,
    dynamic: &BTreeMap<String, Vec<DynamicNames>>,
    checked: &[usize],
    stats: &mut HashArmStats,
) -> Result<(), FlywheelError> {
    for round in 0..=MAX_WITHHOLD_ROUNDS {
        for (arch, database) in databases.iter_mut() {
            for (dlls, names) in dynamic.get(arch).into_iter().flatten() {
                database.mark_dynamic(dlls, names);
            }
        }
        let wrong = engine.parallel(checked, |index| {
            let loaded = engine.get(index)?;
            let Some(database) = databases.get(&engine.binary(index).arch) else { return Ok(Vec::new()) };
            let target = loaded.binary.target();
            let names = identify_program_sources(&[database], &target, &loaded.image, &loaded.bodies());
            let negative = engine.binary(index).split == Role::Negative;
            let names: BTreeMap<u64, String> =
                names.into_iter().map(|(address, (_, name))| (address, name.into_owned())).collect();
            let wrong: Vec<u64> = names
                .iter()
                .filter(|(address, name)| {
                    let truth = loaded.truth.get(address).filter(|truth| !negative || truth.origin == RUNTIME);
                    !truth.is_some_and(|truth| truth.is_named(name))
                })
                .map(|(address, _)| *address)
                .collect();
            Ok(if wrong.is_empty() { Vec::new() } else { vec![(index, wrong, names)] })
        })?;
        let wrong: Vec<_> = wrong.into_iter().flatten().collect();
        if wrong.is_empty() {
            stats.withhold_rounds = round;
            return Ok(());
        }
        // The check after the last round still runs: a run that converges in it is accepted.
        if round == MAX_WITHHOLD_ROUNDS {
            break;
        }
        for (index, addresses, names) in wrong {
            let loaded = engine.get(index)?;
            let arch = engine.binary(index).arch.clone();
            let Some(database) = databases.get_mut(&arch) else { continue };
            let target = loaded.binary.target();
            for address in addresses {
                let Some(body) = loaded.body(address) else { continue };
                let callee = |at: u64| names.get(&at).map(String::as_str);
                if database.withhold(&target, &loaded.image, body, address, callee) {
                    *stats.withheld.entry(arch.clone()).or_default() += 1;
                }
            }
        }
    }
    Err(FlywheelError::Corpus(format!(
        "the hashed arm still names other code after {MAX_WITHHOLD_ROUNDS} rounds of withholding"
    )))
}

/// The file name of an archive's corpus path, lower case (`libucrt.lib`).
fn archive_file_name(path: &str) -> String {
    path.rsplit(['/', '\\']).next().unwrap_or(path).to_ascii_lowercase()
}

/// Writes `hashed` to `path` as JSON lines (see [`HashArmOptions::provenance`]).
fn write_provenance<'h>(path: &std::path::Path, hashed: impl Iterator<Item = &'h Hashed>) -> Result<(), FlywheelError> {
    use std::io::Write;
    let failed = |error: std::io::Error| FlywheelError::Corpus(format!("{}: {error}", path.display()));
    let mut out = std::io::BufWriter::new(std::fs::File::create(path).map_err(failed)?);
    for body in hashed {
        let line = serde_json::json!({
            "arch": body.arch,
            "hash": rampage_arch::hex::bytes(&body.hashes.masked),
            "callees": body.hashes.callees.map(|key| rampage_arch::hex::bytes(&key)),
            "name": body.name,
            "source": body.source,
            "version": body.version,
            "origin": body.origin,
            "library": body.library,
            "len": body.hashes.len,
        });
        writeln!(out, "{line}").map_err(failed)?;
    }
    out.flush().map_err(failed)
}

/// The names each (architecture, masked hash) of `hashed` carries.
fn hash_index(hashed: &[Hashed]) -> BTreeMap<(&str, [u8; 32]), BTreeSet<&str>> {
    let mut map: BTreeMap<(&str, [u8; 32]), BTreeSet<&str>> = BTreeMap::new();
    for body in hashed {
        map.entry((body.arch.as_str(), body.hashes.masked)).or_default().insert(body.name.as_str());
    }
    map
}

/// [`LinkedMatch`] per architecture: each linked body against the archives' hashes of the same name.
fn linked_matches(binaries: &[Hashed], loaded: &[Hashed], zeroed: &[Hashed]) -> BTreeMap<String, LinkedMatch> {
    let (loaded, zeroed) = (hash_index(loaded), hash_index(zeroed));
    let mut out: BTreeMap<String, LinkedMatch> = BTreeMap::new();
    for body in binaries {
        let key = (body.arch.as_str(), body.hashes.masked);
        let named = |map: &BTreeMap<(&str, [u8; 32]), BTreeSet<&str>>| {
            map.get(&key).is_some_and(|names| names.contains(body.name.as_str()))
        };
        let (by_loaded, by_zeroed) = (named(&loaded), named(&zeroed));
        let counts = out.entry(body.arch.clone()).or_default();
        counts.functions += 1;
        counts.loaded += usize::from(by_loaded);
        counts.zeroed += usize::from(by_zeroed);
        if by_loaded || by_zeroed {
            counts.either += 1;
        } else if loaded.contains_key(&key) || zeroed.contains_key(&key) {
            counts.other_name_only += 1;
        } else {
            counts.absent += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use rampage_signatures::canonical_name;

    use super::super::arm::archive_source_tests::{engine, engine_with_archive, root, scratch};
    use super::super::arm::generate_from;
    use super::*;

    fn options(source: ArmSource, names: HashNames) -> HashArmOptions {
        HashArmOptions { source, names, patterns: BTreeMap::new(), provenance: None }
    }

    fn corpus_arch(arch: &str) -> &'static str {
        if arch == "x64" { "x86_64" } else { "x86" }
    }

    /// A fixture library member hashed with its relocated fields zeroed and an empty mask context gives the scheme-2
    /// hash of the same function linked into the PE: the property the archive source rests on.
    #[test]
    fn a_zeroed_member_hashes_as_its_linked_copy() {
        for arch in ["x64", "x86"] {
            let cache = scratch(&format!("hash-linked-{arch}"));
            let engine = engine(arch, true, &cache);
            let parsed: rampage_arch::Arch = corpus_arch(arch).parse().unwrap();
            let library = root().join(format!("pelib-{arch}.lib"));
            let (_, members) = crate::signatures::library_body_hashes(&library, Some(parsed), None, &|| false).unwrap();
            let loaded = engine.get(0).unwrap();
            let target = loaded.binary.target();
            let mut checked = Vec::new();
            for (address, truth) in &loaded.truth {
                // The two byte-identical functions fold into one body under /OPT:ICF, which the PDB names either way.
                if truth.origin == RUNTIME || ["lib_twice", "lib_double"].contains(&truth.name.as_str()) {
                    continue;
                }
                let Some(body) = loaded.body(*address) else { continue };
                // Bodies too small for the confidence gate have no hash either way.
                let Some(linked) =
                    rampage_signatures::body_hashes(CURRENT_SCHEME, &target, &loaded.image, body, *address, |_| None)
                else {
                    continue;
                };
                let zeroed: Vec<_> = members
                    .iter()
                    .filter(|member| canonical_name(&member.name) == truth.name)
                    .filter_map(|member| member.zeroed)
                    .map(|hashes| hashes.masked)
                    .collect();
                assert!(zeroed.contains(&linked.masked), "{arch}: {} hashes differently in the archive", truth.name);
                checked.push(truth.name.clone());
            }
            assert!(checked.iter().any(|name| name == "lib_mix") && checked.len() >= 3, "{arch}: {checked:?}");
            let arm = generate_hash_arm(&engine, &options(ArmSource::Archives, HashNames::All)).unwrap();
            let linked = &arm.stats.linked[corpus_arch(arch)];
            assert!(linked.zeroed >= 3 && linked.zeroed <= linked.functions, "{arch}: {linked:?}");
            let _ = std::fs::remove_dir_all(&cache);
        }
    }

    /// One row added that names the program's own function: withholding takes out exactly that row, as a tombstone,
    /// and leaves every other row as it was.
    #[test]
    fn withholding_takes_out_exactly_the_row_that_names_other_code() {
        let cache = scratch("hash-withhold");
        let engine = engine("x64", true, &cache);
        let clean = generate_hash_arm(&engine, &options(ArmSource::Both, HashNames::All)).unwrap();
        let rows = &clean.rows["x86_64"];
        let loaded = engine.get(0).unwrap();
        let target = loaded.binary.target();
        // A body of the program's own code (no truth) that passes the gate and no row knows.
        let (address, hashes) = loaded
            .bodies()
            .into_iter()
            .filter(|(address, _)| !loaded.truth.contains_key(address))
            .filter_map(|(address, body)| {
                let hashes =
                    rampage_signatures::body_hashes(CURRENT_SCHEME, &target, &loaded.image, body, address, |_| None)?;
                let key = rampage_arch::hex::bytes(&hashes.masked);
                (!rows.entries.contains_key(&key) && !rows.ambiguous.contains(&key)).then_some((address, hashes))
            })
            .next()
            .expect("a program function the rows do not know");
        let mut database = SignatureDb::empty_current(rampage_arch::Arch::X86_64);
        database.insert_hash_rows(rows).unwrap();
        database.add_hashes(&BodyHashes { callees: None, ..hashes }, "lib_mix");
        database.drop_exact();
        let mut databases = BTreeMap::from([("x86_64".to_owned(), database)]);
        let mut stats = HashArmStats::default();
        withhold_until_clean(&engine, &mut databases, &BTreeMap::new(), &[0], &mut stats).unwrap();
        assert_eq!(stats.withheld.get("x86_64"), Some(&1), "{address:#x}: {stats:?}");
        assert_eq!(stats.withhold_rounds, 1);
        let mut expected = rows.clone();
        expected.ambiguous.insert(rampage_arch::hex::bytes(&hashes.masked));
        assert_eq!(databases["x86_64"].hash_rows(), expected);
    }

    /// Keeping only external names drops the answer naming the archive's static C++ function (by the procedure name
    /// of its debug record, its symbol being decorated and local) and keeps every external one.
    #[test]
    fn external_names_only_drops_static_and_procedure_names() {
        for arch in ["x64", "x86"] {
            let cache = scratch(&format!("hash-external-{arch}"));
            let engine = engine(arch, true, &cache);
            let all = generate_hash_arm(&engine, &options(ArmSource::Archives, HashNames::All)).unwrap();
            let external = generate_hash_arm(&engine, &options(ArmSource::Archives, HashNames::External)).unwrap();
            let all_names = all.rows[corpus_arch(arch)].names();
            let external_names = external.rows[corpus_arch(arch)].names();
            // `lib_hidden`, the static C function, is too small for the confidence gate, so it never has a row.
            let statics = ["lib_hidden", "`anonymous_namespace'::hidden_scale"];
            assert!(all_names.contains(statics[1]), "{arch}: {all_names:?}");
            let kept: BTreeSet<&str> = all_names.iter().copied().filter(|name| !statics.contains(name)).collect();
            assert!(kept.contains("lib_mix"), "{arch}: {kept:?}");
            assert_eq!(external_names, kept, "{arch}");
            assert!(external.stats.not_external[corpus_arch(arch)] >= 1, "{arch}: {:?}", external.stats);
            assert_eq!(external.stats.names_kept, "external");
            let _ = std::fs::remove_dir_all(&cache);
        }
    }

    #[test]
    fn funclet_names_are_recognised() {
        for name in [
            "_ehhandler$?getDecoratedName@UnDecorator@@CA?AVDName@@XZ",
            "__ehhandler$_wmain",
            "_unwindfunclet$??0?$basic_stringstream@DU?$char_traits@D@std@@QAE@XZ$0",
            "_catch$?f@@YAXXZ$0",
            "`std::locale::global'::`1'::dtor$0",
            "`dllmain_crt_process_attach'::`1'::fin$0",
            "_dup$fin$0",
            "`notify_debugger'::`1'::filt$0",
            "?dtor$0@?0??f@@YAXXZ@4HA",
            "?catch$1@?0??main@@YAHXZ@4HA",
            "?fin$0@?0??g@@YAXXZ@4HA",
            "?filt$2@?0??g@@YAXXZ@4HA",
        ] {
            assert!(is_funclet(name), "{name}");
        }
        for name in [
            "_ehhandler",
            "f$0",
            "printf",
            "?dtor@x@@QAEXXZ",
            "lambda$1",
            "__fpecode",
            "?dtor$x@f",
            "?dtor$@f",
            "?ctor$0@?0??f@@YAXXZ@4HA",
        ] {
            assert!(!is_funclet(name), "{name}");
        }
    }

    #[test]
    fn build_specific_names_are_recognised() {
        for name in [
            "??$?RV<lambda_5d4c3fee44080f75d5d9762853974fe0>@@AEAV<lambda_532e024f4337e6fc7ad266c2bef9f4ed>@@V<lambda_\
             c87bdc10097eb2402edb8ba9bdf0697b>@@@?$__crt_seh_guarded_call@_K@@QEAA_K$$QEAV<lambda_5d4c3fee44080f75d5d\
             9762853974fe0>@@AEAV<lambda_532e024f4337e6fc7ad266c2bef9f4ed>@@$$QEAV<lambda_c87bdc10097eb2402edb8ba9bdf0\
             697b>@@@Z",
            "__crt_seh_guarded_call<void>::operator()<<lambda_d80eeec6fff315bfe5c115232f3240e3>,<lambda_6e4b09c48022b\
             2350581041d5f6b0c4c>_&,<lambda_2358e3775559c9d000000000000000ff>_>",
            "<lambda_0123456789abcdef0123456789ABCDEF>::operator()",
            "?hidden_scale@?A0x1b2c3d4e@@YAHH@Z",
        ] {
            assert!(has_build_specific_part(name), "{name}");
        }
        for name in [
            "__acrt_getptd",
            "<lambda_invoker_cdecl>",
            "<lambda_0123>::operator()",
            "<lambda_0123456789abcdef0123456789abcdeg>",
            "<lambda_0123456789abcdef0123456789abcdef",
            "`anonymous_namespace'::hidden_scale",
            "?f@?A0x1b2c@@YAXXZ",
            "?A0x",
        ] {
            assert!(!has_build_specific_part(name), "{name}");
        }
    }

    /// Rules 1 and 2 through the arm, on owned archives: the fixture's anonymous-namespace function built without
    /// CodeView keeps its decorated `?A0x` name and gives no answer; a deleting destructor whose destructor is out of
    /// line answers only through its callee key; one whose destructor was inlined calls only `operator delete` and
    /// gives no answer at all.
    #[test]
    fn name_rules_apply_through_the_arm() {
        for arch in ["x64", "x86"] {
            // Without CodeView the anonymous namespace's classes are named only by their `?A0x` decorated names.
            let cache = scratch(&format!("hash-name-rules-{arch}"));
            let engine = engine_with_archive(arch, &format!("rules/rules-nodebug-{arch}.lib"), &cache);
            let arm = generate_hash_arm(&engine, &options(ArmSource::Archives, HashNames::All)).unwrap();
            let names = arm.rows[corpus_arch(arch)].names();
            assert!(names.iter().all(|name| !has_build_specific_part(name)), "{arch}: {names:?}");
            assert!(arm.stats.build_specific[corpus_arch(arch)] >= 1, "{arch}: {:?}", arm.stats);
            let _ = std::fs::remove_dir_all(&cache);

            // `Outlined`'s deleting destructor calls its destructor, so it answers by callee key only; `Inlined`'s
            // calls only `operator delete`, so it does not answer at all.
            let cache = scratch(&format!("hash-dtor-rules-{arch}"));
            let engine = engine_with_archive(arch, &format!("rules/rules-{arch}.lib"), &cache);
            let arm = generate_hash_arm(&engine, &options(ArmSource::Archives, HashNames::All)).unwrap();
            let rows = &arm.rows[corpus_arch(arch)];
            let of = |class: &str, map: &BTreeMap<String, String>| {
                let (scalar, vector) = (format!("??_G{class}@@"), format!("??_E{class}@@"));
                map.values().filter(|name| name.starts_with(&scalar) || name.starts_with(&vector)).count()
            };
            assert_eq!(of("Outlined", &rows.entries), 0, "{arch}: {rows:?}");
            assert_eq!(of("Outlined", &rows.calls), 1, "{arch}: {rows:?}");
            assert_eq!(of("Inlined", &rows.entries) + of("Inlined", &rows.calls), 0, "{arch}: {rows:?}");
            assert!(arm.stats.deleting_destructors_delete_only[corpus_arch(arch)] >= 1, "{arch}: {:?}", arm.stats);
            let _ = std::fs::remove_dir_all(&cache);
        }
    }

    #[test]
    fn deleting_destructors_are_recognised() {
        for name in [
            "??_GXMLElement@tinyxml2@@EEAAPEAXI@Z",
            "??_E?$basic_stringbuf@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@UEAAPEAXI@Z",
            "`anonymous_namespace'::_ExceptionPtr_normal::`scalar_deleting_destructor'",
            "type_info::`vector_deleting_destructor'",
            "std::bad_alloc::`scalar deleting destructor'",
        ] {
            assert!(is_deleting_destructor(name), "{name}");
        }
        for name in ["??1XMLElement@tinyxml2@@UEAA@XZ", "??_7type_info@@6B@", "??3@YAXPEAX_K@Z", "_free_base"] {
            assert!(!is_deleting_destructor(name), "{name}");
        }
        for name in [
            "??3@YAXPEAX_K@Z",
            "??3@YAXPAXI@Z",
            "??_V@YAXPEAX@Z",
            "??_M@YAXPEAX_K1P6AX0@Z@Z",
            "??_I@YGXPAXIIP6EX0@Z@Z",
            "__ehvec_dtor",
            "operator_delete",
            "operator delete[]",
            "`eh_vector_destructor_iterator'",
        ] {
            assert!(is_delete_helper(name), "{name}");
        }
        for name in ["??1type_info@@UEAA@XZ", "??2@YAPEAX_K@Z", "free", "_free_base", "operator_new"] {
            assert!(!is_delete_helper(name), "{name}");
        }
    }

    #[test]
    fn std_names_cover_decorated_and_procedure_spellings() {
        assert!(in_std("?eq_int_type@?$_Narrow_char_traits@DH@std@@SA_NAEBH0@Z"));
        assert!(in_std("std::_Tree_val<std::_Tree_simple_types<int>>::_Rrotate"));
        assert!(!in_std("?what@exception@@UBEPBDXZ"));
        assert!(!in_std("__acrt_getptd"));
    }

    /// A body a given PAT row names gets no key, so the row keeps answering for it in a bundled database.
    #[test]
    fn bodies_a_pat_row_names_get_no_key() {
        let cache = scratch("hash-pattern");
        let engine = engine("x64", true, &cache);
        let plain = generate_hash_arm(&engine, &options(ArmSource::Both, HashNames::All)).unwrap();
        assert!(plain.rows["x86_64"].names().contains("lib_mix"));
        assert_eq!(plain.stats.pattern_keys.get("x86_64"), Some(&0));

        let (arm, _) = generate_from(&engine, 1, &[], ArmSource::Archives).unwrap();
        let mut text = String::new();
        for row in arm.rows.iter().filter(|row| row.name == "lib_mix") {
            text.push_str(&row.pat_line().unwrap());
            text.push('\n');
        }
        assert!(!text.is_empty(), "the PAT arm has a lib_mix row");
        text.push_str("---\n");
        let patterns = PatternDb::parse(rampage_arch::Arch::X86_64, text.as_bytes()).unwrap();
        let shadowed = HashArmOptions {
            patterns: BTreeMap::from([("x86_64".to_owned(), patterns.clone())]),
            ..options(ArmSource::Both, HashNames::All)
        };
        let arm = generate_hash_arm(&engine, &shadowed).unwrap();
        let rows = &arm.rows["x86_64"];
        assert!(!rows.names().contains("lib_mix"), "{:?}", rows.names());
        assert!(arm.stats.pattern_keys["x86_64"] > 0, "{:?}", arm.stats);

        // In a database holding both, the PAT row answers for the linked lib_mix.
        let mut database = SignatureDb::empty_current(rampage_arch::Arch::X86_64);
        database.insert_hash_rows(rows).unwrap();
        database.set_patterns(Some(patterns)).unwrap();
        let loaded = engine.get(0).unwrap();
        let (address, _) = loaded.truth.iter().find(|(_, truth)| truth.name == "lib_mix").unwrap();
        let body = loaded.body(*address).unwrap();
        let target = loaded.binary.target();
        assert_eq!(database.identify_in(&target, &loaded.image, body, *address), Some("lib_mix"));
        let _ = std::fs::remove_dir_all(&cache);
    }
}
