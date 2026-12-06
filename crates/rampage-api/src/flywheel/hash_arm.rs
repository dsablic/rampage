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
//! - every answer it gives a training or negative binary's function that is not one of that function's truth names
//!   (or code outside the truth, or a negative's own code) is withheld, until identification of those binaries with
//!   this database alone names nothing wrongly.
//!
//! Exact (scheme 1) answers are dropped: no bundled database ships them. The arm reads training and negative binaries
//! and training archives only.

use std::collections::{BTreeMap, BTreeSet};

use rampage_signatures::{BodyHashes, CURRENT_SCHEME, HashRows, SignatureDb, identify_program_sources};
use serde::Serialize;

use super::FlywheelError;
use super::arm::{ArmSource, archive_hashes};
use super::corpus::{Role, Split};
use super::engine::{Engine, RUNTIME};

/// Most rounds of withholding answers that name other code; each round identifies every training and negative binary.
const MAX_WITHHOLD_ROUNDS: usize = 16;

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
    /// Archive function bodies read (each over its symbol size and its discovered extent).
    pub archive_bodies: usize,
    /// Of those, bodies the confidence gate rejects either way.
    pub archive_below_gate: usize,
    /// Training binaries' target-library truth functions hashed.
    pub binary_bodies: usize,
    /// Per architecture: archive hashes against linked ones.
    pub linked: BTreeMap<String, LinkedMatch>,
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
    pub stats: HashArmStats,
    pub rows: BTreeMap<String, HashRows>,
}

/// One hashed body with its name and architecture.
struct Hashed {
    arch: String,
    name: String,
    hashes: BodyHashes,
}

/// Generates the hashed arm of `engine`'s corpus from `source` (see the module documentation).
pub fn generate_hash_arm(engine: &Engine, source: ArmSource) -> Result<HashArm, FlywheelError> {
    let started = std::time::Instant::now();
    let mut stats = HashArmStats { source: source.name().to_owned(), ..HashArmStats::default() };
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
            let callee = |at: u64| loaded.truth.get(&at).map(|truth| truth.name.as_str());
            if let Some(hashes) =
                rampage_signatures::body_hashes(CURRENT_SCHEME, &target, &loaded.image, body, *address, callee)
            {
                out.push(Hashed { arch: engine.binary(index).arch.clone(), name: truth.name.clone(), hashes });
            }
        }
        Ok(out)
    })?;
    let binaries: Vec<Hashed> = found.into_iter().flatten().collect();

    // The training archives' bodies, both ways.
    let mut loaded_hashes = Vec::new();
    let mut zeroed_hashes = Vec::new();
    if !engine.corpus.manifest.arm_archives.is_empty() {
        for (archive, bodies) in archive_hashes(engine)? {
            for body in bodies {
                stats.archive_bodies += 1;
                if body.loaded.is_none() && body.zeroed.is_none() {
                    stats.archive_below_gate += 1;
                }
                let name = rampage_signatures::canonical_name(&body.name).into_owned();
                let arch = archive.arch.clone();
                if let Some(hashes) = body.loaded {
                    loaded_hashes.push(Hashed { arch: arch.clone(), name: name.clone(), hashes });
                }
                if let Some(hashes) = body.zeroed {
                    zeroed_hashes.push(Hashed { arch, name, hashes });
                }
            }
        }
        stats.linked = linked_matches(&binaries, &loaded_hashes, &zeroed_hashes);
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
    for database in databases.values_mut() {
        database.drop_exact();
    }

    // Withhold every answer that names other code, until identification with the database alone names nothing
    // wrongly in a training or negative binary.
    let checked: Vec<usize> = train.iter().chain(&negative).copied().collect();
    for round in 0..MAX_WITHHOLD_ROUNDS {
        stats.withhold_rounds = round + 1;
        let wrong = engine.parallel(&checked, |index| {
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
        if round + 1 == MAX_WITHHOLD_ROUNDS {
            return Err(FlywheelError::Corpus(format!(
                "the hashed arm still names other code after {MAX_WITHHOLD_ROUNDS} rounds of withholding"
            )));
        }
    }

    let rows: BTreeMap<String, HashRows> =
        databases.iter().map(|(arch, database)| (arch.clone(), database.hash_rows())).collect();
    for (arch, rows) in &rows {
        stats.entries.insert(arch.clone(), rows.entries.len());
        stats.calls.insert(arch.clone(), rows.calls.len());
        stats.ambiguous.insert(arch.clone(), rows.ambiguous.len());
        stats.names.insert(arch.clone(), rows.names().len());
    }
    stats.elapsed_ms = started.elapsed().as_millis() as u64;
    Ok(HashArm { corpus_version: engine.corpus.version().to_owned(), source, stats, rows })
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
