//! The deterministic baseline arm: every signature row a plain generator can make from the training split's truth,
//! with no AI. It is the bar a proposer must clear (docs/flywheel.md, "The deterministic arm").
//!
//! The arm takes each target-library truth function of the training split and its body as scheme 2 masks it (the
//! `masked_bytes` a `corpus_failures` group shows, and the form a proposer's `case` row takes), and keeps one row per
//! distinct (architecture, masked body) under the same rules a proposed row meets:
//! - the pattern is at least the gate's `min_pattern_bytes` and at most `MAX_PATTERN_BYTES`, and passes the row
//!   schema (enough fixed bytes to ever answer);
//! - collisions are handled as the signature builder handles them (`SignatureDb::add`): a body seen with more than
//!   one name is ambiguous and never answers. The arm drops it, which for its own answers is the same.
//! - a body that also matches a function with another name, or none, anywhere in the training or negative
//!   binaries is dropped: a proposed row matching one would fail the fast gate.
//!
//! Arm v2 also wildcards operand fields ([`OperandClass`]): each body's pattern with every byte of the chosen
//! classes wildcarded (by default all of them) is its widened pattern, so a row still matches when the next version
//! changes a constant, a structure offset or a stack slot. Bodies whose widened patterns agree form one widened
//! group, which becomes one row under the rules above. A widened group that is too short or long, ambiguous,
//! colliding or refused by the schema leaves its bodies to the next, narrower tier ([`tiers`]: relocations alone,
//! then exact rows), so with no classes the arm is v1.
//! The default is every class: choosing among class sets by held-out results would tune the baseline on the
//! held-out split.
//!
//! The arm is generated, not proposed: it reads only training and negative binaries, never the held-out split.
//!
//! **Bodies from archives.** A corpus may list training archives (`arm_archives`, the Windows corpus's CRT `.lib`
//! files) as a second body source ([`ArmSource`]). Each archive member's functions are read as
//! `rampage function build-signatures` reads them: relocation-exact bodies, every byte a relocation patches a
//! wildcard, named as those rows are named (x86 C names undecorated, static C++ functions by their procedure
//! names). They join the training binaries' bodies in the same groups and pass the same rules, so a body two
//! archives or versions name differently is ambiguous, and a row matching another name in any training or negative
//! binary is dropped. A corpus without archives has the arm it had before they existed.
//!
//! The two sources mask differently: a training binary's body as scheme 2 masks it, an archive's by its
//! relocations. The same function from both sources therefore usually forms two exact groups, which meet only
//! where their widened patterns agree at some tier. Ambiguity across the sources is seen there. Two exact groups
//! that never merge are not counted ambiguous against each other; a row from one that matches a training function
//! of another name is still dropped by the collision check, which reads the linked code itself.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use rampage_signatures::OperandClass;
use serde::{Deserialize, Serialize};

use super::candidate::{MAX_PATTERN_BYTES, Row, RowSource, format_pattern, rows_hash, write_pack};
use super::corpus::{ArmArchive, Corpus, Split};
use super::engine::{Engine, RUNTIME, TruthFunction, pattern_matches};
use super::{FlywheelError, build_id, read_bounded, sha256_text, write_atomic};

/// The arm's record inside its directory, beside the data pack holding its rows.
pub const ARM_FILE: &str = "arm.json";
/// Bumped when generation changes, so a stale arm is regenerated.
const ARM_FORMAT: &str = "flywheel-arm-v2";

/// The operand classes the arm wildcards unless told otherwise: all of them (see the module documentation).
pub const DEFAULT_WILDCARDS: [OperandClass; 7] = OperandClass::ALL;
const MAX_ARM_BYTES: u64 = 256 * 1024 * 1024;

/// The file beside the arm's record that lists, for archive bodies, why a name made no row (operator diagnostics).
pub const ARCHIVE_NAMES_FILE: &str = "archive-names.json";

/// Where the arm takes its bodies from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArmSource {
    /// The training binaries' truth functions, as scheme 2 masks them: the only source of a corpus without archives.
    #[default]
    Binaries,
    /// The corpus's training archives (`arm_archives`) alone: relocation-exact bodies.
    Archives,
    /// Both together, under one set of rules.
    Both,
}

impl ArmSource {
    pub fn name(self) -> &'static str {
        match self {
            ArmSource::Binaries => "binaries",
            ArmSource::Archives => "archives",
            ArmSource::Both => "both",
        }
    }

    /// The source an arm of `corpus` uses unless told otherwise: the archives and the binaries together when the
    /// corpus lists archives, else the binaries.
    pub fn default_for(corpus: &Corpus) -> ArmSource {
        if corpus.manifest.arm_archives.is_empty() { ArmSource::Binaries } else { ArmSource::Both }
    }

    fn binaries(self) -> bool {
        self != ArmSource::Archives
    }

    fn archives(self) -> bool {
        self != ArmSource::Binaries
    }

    fn is_binaries(&self) -> bool {
        *self == ArmSource::Binaries
    }
}

impl std::str::FromStr for ArmSource {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        match text {
            "binaries" => Ok(ArmSource::Binaries),
            "archives" => Ok(ArmSource::Archives),
            "both" => Ok(ArmSource::Both),
            other => Err(format!("unknown arm source `{other}` (binaries, archives or both)")),
        }
    }
}

fn is_zero(count: &usize) -> bool {
    *count == 0
}

/// What the generator saw and why bodies were left out.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArmStats {
    /// Target-library truth functions in the training split.
    pub training_functions: usize,
    /// Of those, discovery never found them, so no row can name them.
    pub undiscovered: usize,
    /// Bodies too small or uniform for the confidence gate.
    pub below_gate: usize,
    /// Distinct (architecture, masked body) groups.
    pub bodies: usize,
    pub too_short: usize,
    pub too_long: usize,
    /// Groups seen with more than one truth name.
    pub ambiguous: usize,
    /// Groups whose pattern also matches a training or negative function with another name or none.
    pub colliding: usize,
    /// Groups the row schema refuses (too few fixed bytes).
    pub refused: usize,
    pub rows: usize,
    /// Groups tried at a widened tier (bodies agreeing outside the wildcarded operand bytes) that differ from an
    /// exact body.
    pub widened_groups: usize,
    /// Of those, groups that became one widened row.
    pub widened_rows: usize,
    /// Exact bodies those widened rows cover, each counted at the first tier that covers it.
    pub widened_bodies: usize,
    /// Widened groups that fell back to the next tier, by tier and reason.
    pub widening_fallbacks: BTreeMap<String, usize>,
    /// Rows by the tier that made them (`exact`, or the wildcarded classes joined by `+`).
    pub rows_by_tier: BTreeMap<String, usize>,
    /// Archive bodies read (a function over its symbol size and over its discovered extent, when they differ).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub archive_bodies: usize,
    /// Distinct (architecture, relocation-exact body) groups holding an archive body.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub archive_groups: usize,
    /// Rows covering at least one archive body.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub archive_rows: usize,
}

/// The arm for one corpus, build and minimum pattern length.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Arm {
    pub schema_version: u32,
    pub family: String,
    pub corpus_version: String,
    pub corpus_identity: String,
    pub build_id: String,
    pub min_pattern_bytes: usize,
    /// The operand classes wildcarded (none for v1's exact rows).
    pub wildcards: Vec<OperandClass>,
    /// Where the bodies came from; absent for the training binaries alone.
    #[serde(default, skip_serializing_if = "ArmSource::is_binaries")]
    pub source: ArmSource,
    pub generated_unix_ms: u64,
    pub elapsed_ms: u64,
    pub stats: ArmStats,
    pub rows: Vec<Row>,
}

impl Arm {
    /// The SHA-256 of the arm's rows, part of every evaluation's baseline key when the arm is the baseline.
    pub fn hash(&self) -> String {
        rows_hash(&self.rows)
    }
}

/// The directory holding the arm for `engine`'s corpus, this build, `min_bytes`, `wildcards` and `source`:
/// `baseline/libid/<key>/`. The training binaries alone keep the key they had before archives existed.
pub fn directory(engine: &Engine, min_bytes: usize, wildcards: &[OperandClass], source: ArmSource) -> PathBuf {
    let classes = wildcard_set(wildcards).iter().map(|class| class.name()).collect::<Vec<_>>().join(",");
    let mut text = format!("{ARM_FORMAT}\0{}\0{}\0{min_bytes}\0{classes}", engine.corpus.identity(), build_id());
    if !source.is_binaries() {
        text.push_str(&format!("\0source={}", source.name()));
    }
    let key = sha256_text(&text);
    engine.paths.root().join("baseline").join(super::FAMILY).join(format!("{}-{}", engine.corpus.key(), &key[..12]))
}

/// [`load_or_generate_from`] with the corpus's default source ([`ArmSource::default_for`]).
pub fn load_or_generate(engine: &Engine, min_bytes: usize, wildcards: &[OperandClass]) -> Result<Arm, FlywheelError> {
    load_or_generate_from(engine, min_bytes, wildcards, ArmSource::default_for(&engine.corpus))
}

/// The arm, loaded when one was generated for this corpus, build, minimum length, wildcards and source, else
/// generated and saved (its record and a data pack of its rows).
pub fn load_or_generate_from(
    engine: &Engine,
    min_bytes: usize,
    wildcards: &[OperandClass],
    source: ArmSource,
) -> Result<Arm, FlywheelError> {
    if source.archives() && engine.corpus.manifest.arm_archives.is_empty() {
        return Err(FlywheelError::Invalid(format!(
            "the arm source `{}` needs archives, and corpus {} lists none",
            source.name(),
            engine.corpus.version()
        )));
    }
    let wildcards = wildcard_set(wildcards);
    let directory = directory(engine, min_bytes, &wildcards, source);
    let path = directory.join(ARM_FILE);
    let saved = || -> Result<Option<Arm>, FlywheelError> {
        if !path.is_file() {
            return Ok(None);
        }
        let text = read_bounded(&path, MAX_ARM_BYTES)?;
        Ok(serde_json::from_str::<Arm>(&text).ok().filter(|arm| {
            arm.corpus_identity == engine.corpus.identity()
                && arm.build_id == build_id()
                && arm.min_pattern_bytes == min_bytes
                && arm.wildcards == wildcards
                && arm.source == source
        }))
    };
    if let Some(arm) = saved()? {
        return Ok(arm);
    }
    // Another server may have generated it while this one waited for the lock.
    let _lock = super::FileLock::acquire(&directory.with_extension("lock"))?;
    if let Some(arm) = saved()? {
        return Ok(arm);
    }
    let (arm, archive_names) = generate_from(engine, min_bytes, &wildcards, source)?;
    if source.archives() {
        write_atomic(
            &directory.join(ARCHIVE_NAMES_FILE),
            serde_json::to_string(&archive_names).map_err(super::FlywheelError::json)?.as_bytes(),
        )?;
    }
    write_pack(
        &directory,
        "flywheel-arm-libid",
        &format!("0.0.0+{}", &arm.hash()[..12]),
        &engine.corpus.license(),
        &format!("rampage flywheel deterministic arm (corpus {}, training split)", engine.corpus.version()),
        "Every signature row a deterministic generator makes from the flywheel corpus's training truth: the \
         baseline an AI proposer must beat. Reference only.",
        &arm.rows,
    )?;
    write_atomic(&path, serde_json::to_string(&arm).map_err(super::FlywheelError::json)?.as_bytes())?;
    Ok(arm)
}

/// Discovered functions by (architecture, length): binary index, start and truth name (none outside the truth).
type ByShape = BTreeMap<(String, usize), Vec<(usize, u64, Option<String>)>>;

/// `wildcards` sorted and deduplicated, the form an arm records and keys on.
pub fn wildcard_set(wildcards: &[OperandClass]) -> Vec<OperandClass> {
    wildcards.iter().copied().collect::<BTreeSet<_>>().into_iter().collect()
}

/// `masked` with every byte whose class is in `wildcards` made a wildcard, or `masked` itself when the body's
/// architecture has no operand classes.
pub fn widen(
    masked: &[Option<u8>],
    classes: Option<&[Option<OperandClass>]>,
    wildcards: &[OperandClass],
) -> Vec<Option<u8>> {
    let Some(classes) = classes else { return masked.to_vec() };
    masked
        .iter()
        .enumerate()
        .map(|(position, byte)| match classes.get(position) {
            Some(Some(class)) if wildcards.contains(class) => None,
            _ => *byte,
        })
        .collect()
}

/// One training body under construction: a distinct (architecture, masked body).
struct Group {
    pattern: Vec<Option<u8>>,
    /// The pattern at each tier ([`tiers`]): wildcards wherever any member's form at that tier has one.
    tiers: Vec<Vec<Option<u8>>>,
    names: BTreeSet<String>,
    origins: BTreeSet<String>,
    /// Where one member was seen: a training binary's id or an archive member, and the address there.
    example: (String, u64),
    /// Whether an archive body is a member.
    archive: bool,
}

impl Group {
    fn new(pattern: Vec<Option<u8>>, tiers: Vec<Vec<Option<u8>>>, example: (String, u64)) -> Group {
        Group { pattern, tiers, names: BTreeSet::new(), origins: BTreeSet::new(), example, archive: false }
    }

    /// Adds one member's name, origin and pattern at each tier: a tier's pattern keeps a byte only where every
    /// member agrees.
    fn add(&mut self, widened: &[Vec<Option<u8>>], name: String, origin: String) {
        for (tier, pattern) in self.tiers.iter_mut().zip(widened) {
            for (slot, byte) in tier.iter_mut().zip(pattern) {
                if slot != byte {
                    *slot = None;
                }
            }
        }
        self.names.insert(name);
        self.origins.insert(origin);
    }
}

/// Why the archive bodies of each (architecture, name) made no row, by reason (`too_short`, `ambiguous`, ...),
/// with how many of its bodies each reason left out; a name some row covers is listed under `row`. For the
/// operator's residue report, never for a proposer.
pub type ArchiveNames = BTreeMap<String, BTreeMap<String, BTreeMap<String, usize>>>;

/// The wildcard sets the arm tries, widest first: `wildcards`, then relocations alone, then none (exact rows).
/// A widened row the schema refuses (too few fixed bytes), or that is ambiguous or colliding, leaves its bodies to
/// the next tier rather than dropping them to exact rows.
pub fn tiers(wildcards: &[OperandClass]) -> Vec<Vec<OperandClass>> {
    let mut tiers = vec![wildcard_set(wildcards)];
    for tier in [vec![OperandClass::Relocation], Vec::new()] {
        let tier: Vec<OperandClass> = tier.into_iter().filter(|class| wildcards.contains(class)).collect();
        if !tiers.contains(&tier) {
            tiers.push(tier);
        }
    }
    tiers
}

/// A tier's name in reports: its classes, or `exact`.
fn tier_name(tier: &[OperandClass]) -> String {
    if tier.is_empty() {
        "exact".to_owned()
    } else {
        tier.iter().map(|class| class.name()).collect::<Vec<_>>().join("+")
    }
}

/// Why a group makes no row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dropped {
    TooShort,
    TooLong,
    Ambiguous,
    Colliding,
    Refused,
}

impl Dropped {
    fn name(self) -> &'static str {
        match self {
            Dropped::TooShort => "too_short",
            Dropped::TooLong => "too_long",
            Dropped::Ambiguous => "ambiguous",
            Dropped::Colliding => "colliding",
            Dropped::Refused => "refused",
        }
    }

    fn count(self, stats: &mut ArmStats) {
        *match self {
            Dropped::TooShort => &mut stats.too_short,
            Dropped::TooLong => &mut stats.too_long,
            Dropped::Ambiguous => &mut stats.ambiguous,
            Dropped::Colliding => &mut stats.colliding,
            Dropped::Refused => &mut stats.refused,
        } += 1;
    }
}

/// Makes rows from patterns under the rules in the module documentation.
struct RowMaker<'a> {
    engine: &'a Engine,
    functions: ByShape,
    arches: BTreeSet<String>,
    min_bytes: usize,
}

impl RowMaker<'_> {
    fn row(
        &self,
        arch: &str,
        pattern: &[Option<u8>],
        names: &BTreeSet<String>,
        origins: &BTreeSet<String>,
        example: &(String, u64),
    ) -> Result<Result<Row, Dropped>, FlywheelError> {
        let length = pattern.len();
        if length < self.min_bytes {
            return Ok(Err(Dropped::TooShort));
        }
        if length > MAX_PATTERN_BYTES {
            return Ok(Err(Dropped::TooLong));
        }
        if names.len() != 1 || origins.len() != 1 {
            return Ok(Err(Dropped::Ambiguous));
        }
        let name = names.first().expect("one name");
        let candidates = self.functions.get(&(arch.to_owned(), length)).map(Vec::as_slice).unwrap_or_default();
        for (index, start, truth) in candidates {
            if truth.as_deref() == Some(name.as_str()) {
                continue;
            }
            let loaded = self.engine.get(*index)?;
            if loaded.body(*start).is_some_and(|body| collides(name, pattern, truth.as_deref(), body)) {
                return Ok(Err(Dropped::Colliding));
            }
        }
        let text = format_pattern(pattern);
        let row = Row {
            arch: arch.to_owned(),
            name: name.clone(),
            library: origins.first().cloned(),
            pattern: text.clone(),
            length: None,
            source: Some(RowSource {
                case: super::failures::case_id(arch, &text),
                binary: example.0.clone(),
                address: format!("{:#x}", example.1),
            }),
        };
        if row.validate(&self.arches, self.min_bytes).is_err() {
            return Ok(Err(Dropped::Refused));
        }
        Ok(Ok(row))
    }
}

/// The name a discovered function of a training or negative binary has in the collision check: its truth name,
/// except in a negative binary, where only runtime functions (the training CRT a negative links) keep theirs and its
/// own library's or program's code has none, so every row matching it collides.
///
/// Only the canonical name, not the truth's aliases (the address's other public names, which scoring accepts): a row
/// for a body folded under several names answers with one of them wherever the body links, and which names fold
/// together differs between images, so the arm keeps treating such a row as colliding.
fn collision_name(negative: bool, truth: Option<&TruthFunction>) -> Option<String> {
    truth.filter(|truth| !negative || truth.origin == RUNTIME).map(|truth| truth.name.clone())
}

/// Whether a row naming `name` with `pattern` collides with a function named `candidate` (none: not a target name)
/// whose bytes are `body`: it matches, and the function is not one of that name.
fn collides(name: &str, pattern: &[Option<u8>], candidate: Option<&str>, body: &[u8]) -> bool {
    candidate != Some(name) && pattern_matches(pattern, body)
}

/// Every function body of the corpus's training archives (`arm_archives`), with the archive it came from: read in
/// parallel, in manifest order.
pub(super) fn archive_bodies(
    engine: &Engine,
) -> Result<Vec<(&ArmArchive, Vec<crate::signatures::LibraryBody>)>, FlywheelError> {
    let archives = &engine.corpus.manifest.arm_archives;
    let indices: Vec<usize> = (0..archives.len()).collect();
    engine.parallel(&indices, |index| {
        let archive = &archives[index];
        let arch: rampage_arch::Arch = archive.arch.parse().map_err(FlywheelError::Corpus)?;
        let path = engine.corpus.path(&archive.path);
        let (read, bodies, _) = crate::signatures::library_bodies(&path, Some(arch), &|| false)
            .map_err(|error| FlywheelError::Corpus(format!("{}: {error}", path.display())))?;
        if read.is_some_and(|read| read != arch) {
            return Err(FlywheelError::Corpus(format!("{}: the archive is {read:?}, not {arch}", archive.path)));
        }
        Ok((archive, bodies))
    })
}

/// Every function body of the corpus's training archives, hashed as the hashed arm takes them
/// ([`crate::signatures::library_body_hashes`], each matched against `patterns` of its architecture), with the
/// archive it came from and the external symbols it defines: read in parallel, in manifest order.
#[allow(clippy::type_complexity)]
pub(super) fn archive_hashes<'e>(
    engine: &'e Engine,
    patterns: &BTreeMap<String, rampage_signatures::PatternDb>,
) -> Result<Vec<(&'e ArmArchive, Vec<crate::signatures::LibraryBodyHashes>, BTreeSet<String>)>, FlywheelError> {
    let archives = &engine.corpus.manifest.arm_archives;
    let indices: Vec<usize> = (0..archives.len()).collect();
    engine.parallel(&indices, |index| {
        let archive = &archives[index];
        let arch: rampage_arch::Arch = archive.arch.parse().map_err(FlywheelError::Corpus)?;
        let path = engine.corpus.path(&archive.path);
        let failed = |error: crate::ApiError| FlywheelError::Corpus(format!("{}: {error}", path.display()));
        let (read, bodies) =
            crate::signatures::library_body_hashes(&path, Some(arch), patterns.get(&archive.arch), &|| false)
                .map_err(failed)?;
        if read.is_some_and(|read| read != arch) {
            return Err(FlywheelError::Corpus(format!("{}: the archive is {read:?}, not {arch}", archive.path)));
        }
        let external = crate::signatures::library_external_names(&path, Some(arch)).map_err(failed)?;
        Ok((archive, bodies, external))
    })
}

/// Generates the arm from the training split's truth (see the module documentation) and `source`, with why each
/// archive name made no row ([`ArchiveNames`]; empty without archives).
pub fn generate_from(
    engine: &Engine,
    min_bytes: usize,
    wildcards: &[OperandClass],
    source: ArmSource,
) -> Result<(Arm, ArchiveNames), FlywheelError> {
    let started = std::time::Instant::now();
    let wildcards = wildcard_set(wildcards);
    let tiers = tiers(&wildcards);
    let train = engine.corpus.indices(Split::Train);
    let negative = engine.corpus.indices(Split::Negative);
    let mut stats = ArmStats::default();

    // Each training library body, by (architecture, masked pattern), with its pattern at every tier.
    let from_binaries = if source.binaries() { train.clone() } else { Vec::new() };
    let found = engine.parallel(&from_binaries, |index| {
        let loaded = engine.get(index)?;
        let target = loaded.binary.target();
        let mut bodies = Vec::new();
        let (mut functions, mut undiscovered, mut below_gate) = (0, 0, 0);
        for (address, truth) in &loaded.truth {
            if truth.origin == RUNTIME {
                continue;
            }
            functions += 1;
            let Some(body) = loaded.body(*address).filter(|_| loaded.discovered(*address)) else {
                undiscovered += 1;
                continue;
            };
            match rampage_signatures::masked_body_in(&target, &loaded.image, body, *address) {
                Some(masked) => {
                    let classes = (!wildcards.is_empty())
                        .then(|| rampage_signatures::operand_classes(&target, &loaded.image, body, *address))
                        .flatten();
                    let widened: Vec<_> = tiers.iter().map(|tier| widen(&masked, classes.as_deref(), tier)).collect();
                    bodies.push((*address, masked, widened, truth.name.clone(), truth.origin.clone()))
                }
                None => below_gate += 1,
            }
        }
        Ok((index, bodies, functions, undiscovered, below_gate))
    })?;
    let mut groups: BTreeMap<(String, String), Group> = BTreeMap::new();
    for (index, bodies, functions, undiscovered, below_gate) in found {
        stats.training_functions += functions;
        stats.undiscovered += undiscovered;
        stats.below_gate += below_gate;
        let arch = engine.binary(index).arch.clone();
        for (address, masked, widened, name, origin) in bodies {
            let example = (engine.binary(index).id.clone(), address);
            let group = groups
                .entry((arch.clone(), format_pattern(&masked)))
                .or_insert_with(|| Group::new(masked, widened.clone(), example));
            group.add(&widened, name, origin);
        }
    }
    // Each training archive's bodies, relocation-exact, joining the same groups under the same rules.
    if source.archives() {
        for (archive, bodies) in archive_bodies(engine)? {
            for body in bodies {
                stats.archive_bodies += 1;
                let widened: Vec<_> =
                    tiers.iter().map(|tier| widen(&body.pattern, body.classes.as_deref(), tier)).collect();
                let name = rampage_signatures::canonical_name(&body.name).into_owned();
                let example = (format!("{}:{}", archive.path, body.member), body.address);
                let group = groups
                    .entry((archive.arch.clone(), format_pattern(&body.pattern)))
                    .or_insert_with(|| Group::new(body.pattern, widened.clone(), example));
                group.add(&widened, name, archive.origin.clone());
                group.archive = true;
            }
        }
        stats.archive_groups = groups.values().filter(|group| group.archive).count();
    }
    stats.bodies = groups.len();

    // Every discovered function of the training and negative binaries, by (architecture, length), with its truth
    // name for the collision check: none for anything outside the truth, and in a negative binary none except for
    // its runtime functions, which keep theirs.
    let mut functions: ByShape = BTreeMap::new();
    for &index in train.iter().chain(&negative) {
        let loaded = engine.get(index)?;
        let negative = engine.binary(index).split == super::corpus::Role::Negative;
        for &(start, end) in &loaded.functions {
            let Some(length) = end.checked_sub(start) else { continue };
            let name = collision_name(negative, loaded.truth.get(&start));
            functions
                .entry((engine.binary(index).arch.clone(), length as usize))
                .or_default()
                .push((index, start, name));
        }
    }

    // Tier by tier, widest first: bodies agreeing at a tier form one group there, which becomes one row naming
    // every body it covers. A group whose bodies all have rows already is skipped; the exact tier counts drops.
    let maker = RowMaker { engine, functions, arches: engine.corpus.arches(), min_bytes };
    let mut rows = Vec::new();
    let mut covered: BTreeSet<(String, String)> = BTreeSet::new();
    // Why each exact group holding an archive body made no row (its exact-tier drop), for the archive names.
    let mut archive_drops: BTreeMap<(String, String), Dropped> = BTreeMap::new();
    // Widened patterns already tried: a narrower tier can produce the same pattern, with the same outcome.
    let mut tried: BTreeSet<(String, String)> = BTreeSet::new();
    for (level, tier) in tiers.iter().enumerate() {
        let exact = tier.is_empty();
        let mut agreeing: BTreeMap<(String, String), Vec<&(String, String)>> = BTreeMap::new();
        for (key, group) in &groups {
            agreeing.entry((key.0.clone(), format_pattern(&group.tiers[level]))).or_default().push(key);
        }
        for ((arch, text), members) in agreeing {
            if members.iter().all(|key| covered.contains(*key)) {
                continue;
            }
            let first = &groups[members[0]];
            let pattern = &first.tiers[level];
            let widens = !exact && (members.len() > 1 || *pattern != first.pattern);
            // Not widening, or a length no tier can row (widening keeps the length), or a pattern a wider tier
            // tried: leave it to the narrower tiers; the exact tier counts the drops.
            let rowable = (min_bytes..=MAX_PATTERN_BYTES).contains(&pattern.len());
            if !exact && (!widens || !rowable || !tried.insert((arch.clone(), text))) {
                continue;
            }
            let names: BTreeSet<String> = members.iter().flat_map(|key| groups[*key].names.iter().cloned()).collect();
            let origins: BTreeSet<String> =
                members.iter().flat_map(|key| groups[*key].origins.iter().cloned()).collect();
            if widens {
                stats.widened_groups += 1;
            }
            match maker.row(&arch, pattern, &names, &origins, &first.example)? {
                Ok(row) => {
                    if widens {
                        stats.widened_rows += 1;
                        stats.widened_bodies += members.iter().filter(|key| !covered.contains(**key)).count();
                    }
                    if members.iter().any(|key| groups[*key].archive) {
                        stats.archive_rows += 1;
                    }
                    *stats.rows_by_tier.entry(tier_name(tier)).or_default() += 1;
                    covered.extend(members.into_iter().cloned());
                    rows.push(row);
                }
                Err(dropped) if exact => {
                    dropped.count(&mut stats);
                    for key in members.into_iter().filter(|key| groups[*key].archive) {
                        archive_drops.insert(key.clone(), dropped);
                    }
                }
                Err(dropped) => {
                    *stats.widening_fallbacks.entry(format!("{}: {}", tier_name(tier), dropped.name())).or_default() +=
                        1
                }
            }
        }
    }
    stats.rows = rows.len();
    let mut archive_names = ArchiveNames::new();
    for (key, group) in groups.iter().filter(|(_, group)| group.archive) {
        let reason = if covered.contains(key) {
            "row"
        } else {
            archive_drops.get(key).map_or("not_tried", |dropped| dropped.name())
        };
        for name in &group.names {
            *archive_names
                .entry(key.0.clone())
                .or_default()
                .entry(name.clone())
                .or_default()
                .entry(reason.to_owned())
                .or_default() += 1;
        }
    }
    let arm = Arm {
        schema_version: 2,
        family: super::FAMILY.to_owned(),
        corpus_version: engine.corpus.version().to_owned(),
        corpus_identity: engine.corpus.identity().to_owned(),
        build_id: build_id().to_owned(),
        min_pattern_bytes: min_bytes,
        wildcards,
        source,
        generated_unix_ms: super::now_ms(),
        elapsed_ms: started.elapsed().as_millis() as u64,
        stats,
        rows,
    };
    Ok((arm, archive_names))
}

/// Why an arm with archives leaves held-out library functions unnamed: an operator's diagnosis, read from held-out
/// truth and never shown to a proposer (docs/flywheel.md, "Windows corpus").
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Residue {
    /// Held-out target-library functions the arm and the bundled databases leave unnamed.
    pub unnamed: usize,
    /// Of those, by class (see [`heldout_residue`]).
    pub classes: BTreeMap<String, usize>,
    /// The classes per origin.
    pub by_origin: BTreeMap<String, BTreeMap<String, usize>>,
    /// The most frequent names of each class, with how often each is unnamed.
    pub examples: BTreeMap<String, Vec<(String, usize)>>,
}

/// The archive names saved beside the arm in `directory`, when its source had archives.
pub fn read_archive_names(directory: &std::path::Path) -> Option<ArchiveNames> {
    let text = read_bounded(&directory.join(ARCHIVE_NAMES_FILE), MAX_ARM_BYTES).ok()?;
    serde_json::from_str(&text).ok()
}

/// Classifies every held-out target-library function `layers` (the arm's) leave unnamed:
///
/// - `not_discovered`: discovery found no function there, so no row can name it;
/// - `too_short` / `too_long`: its body is shorter than `min_bytes` or longer than a row allows;
/// - `present:matches_but_unnamed`: a row of its name matches the body, yet identification gave no name (another
///   row matches too);
/// - `present:bytes_differ:<n>`: rows of its name have its length but differ in `<n>` fixed bytes at least;
/// - `present:length_differs`: rows of its name exist, none of its length;
/// - `archive:<reason>`: archive bodies of its name made no row (`ambiguous`, `colliding`, `too_short`, ...);
/// - `absent:in_own_archives`: no training archive defines the name, while the binary's own (held-out) archives
///   do: new in that version, or named differently in training;
/// - `absent:no_archive`: no archive the binary was linked from lists the name: link-time or compiler-generated
///   code, or a name only a procedure record spells.
pub fn heldout_residue(
    engine: &Engine,
    layers: &[super::engine::Layer],
    rows: &[Row],
    archive_names: &ArchiveNames,
    min_bytes: usize,
) -> Result<Residue, FlywheelError> {
    let mut by_name: BTreeMap<(&str, &str), Vec<Vec<Option<u8>>>> = BTreeMap::new();
    for row in rows {
        by_name.entry((row.arch.as_str(), row.name.as_str())).or_default().push(row.matcher()?);
    }
    let indices = engine.corpus.indices(Split::Heldout);
    let proposals = engine.propose(&indices, layers)?;
    let mut residue = Residue::default();
    let mut names: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
    for &index in &indices {
        let loaded = engine.get(index)?;
        let entry = engine.binary(index);
        let arch = entry.arch.as_str();
        let own: BTreeSet<String> = match &entry.library_names {
            Some(file) => {
                let text = read_bounded(&engine.corpus.path(file), 64 * 1024 * 1024)?;
                let origins: Vec<serde_json::Value> = serde_json::from_str(&text).map_err(FlywheelError::json)?;
                let x86 = arch == "x86";
                origins
                    .iter()
                    .flat_map(|origin| origin["names"].as_array().cloned().unwrap_or_default())
                    .filter_map(|name| name.as_str().map(|name| undecorated(name, x86)))
                    .collect()
            }
            None => BTreeSet::new(),
        };
        let given = &proposals.names[&index];
        for (address, truth) in &loaded.truth {
            if truth.origin == super::engine::RUNTIME || given.contains_key(address) {
                continue;
            }
            let class = match loaded.body(*address) {
                None => "not_discovered".to_owned(),
                Some(body) if body.len() < min_bytes => "too_short".to_owned(),
                Some(body) if body.len() > MAX_PATTERN_BYTES => "too_long".to_owned(),
                Some(body) => match by_name.get(&(arch, truth.name.as_str())) {
                    Some(patterns) => {
                        let same: Vec<_> = patterns.iter().filter(|pattern| pattern.len() == body.len()).collect();
                        if same.is_empty() {
                            "present:length_differs".to_owned()
                        } else if same.iter().any(|pattern| pattern_matches(pattern, body)) {
                            "present:matches_but_unnamed".to_owned()
                        } else {
                            let differing = same
                                .iter()
                                .map(|pattern| {
                                    pattern
                                        .iter()
                                        .zip(body)
                                        .filter(|(want, have)| want.is_some_and(|w| w != **have))
                                        .count()
                                })
                                .min()
                                .unwrap_or(0);
                            let bucket = match differing {
                                1..=2 => "1-2",
                                3..=8 => "3-8",
                                9..=32 => "9-32",
                                _ => "33+",
                            };
                            format!("present:bytes_differ:{bucket}")
                        }
                    }
                    None => match archive_names.get(arch).and_then(|names| names.get(&truth.name)) {
                        Some(reasons) => {
                            let reason = ["ambiguous", "colliding", "refused", "too_short", "too_long", "row"]
                                .into_iter()
                                .find(|reason| reasons.contains_key(*reason))
                                .unwrap_or("not_tried");
                            format!("archive:{reason}")
                        }
                        None if own.contains(&truth.name) => "absent:in_own_archives".to_owned(),
                        None => "absent:no_archive".to_owned(),
                    },
                },
            };
            residue.unnamed += 1;
            *residue.classes.entry(class.clone()).or_default() += 1;
            *residue.by_origin.entry(truth.origin.clone()).or_default().entry(class.clone()).or_default() += 1;
            *names.entry(class).or_default().entry(truth.name.clone()).or_default() += 1;
        }
    }
    for (class, counts) in names {
        let mut ordered: Vec<(String, usize)> = counts.into_iter().collect();
        ordered.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        ordered.truncate(12);
        residue.examples.insert(class, ordered);
    }
    Ok(residue)
}

/// A name from an archive's symbol table in truth's spelling: x86 C decoration removed.
fn undecorated(name: &str, x86: bool) -> String {
    rampage_loaders::pdb::undecorated_linkage_name(name, x86).to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn widen_wildcards_only_the_chosen_classes_and_keeps_masked_wildcards() {
        use OperandClass::*;
        let masked = [Some(0x48), Some(0x8b), Some(0x47), Some(0x10), Some(0xe8), None, Some(0x00)];
        let classes = [None, None, None, Some(Disp8), None, Some(Relocation), Some(Relocation)];
        assert_eq!(
            widen(&masked, Some(&classes), &[Disp8, Relocation]),
            [Some(0x48), Some(0x8b), Some(0x47), None, Some(0xe8), None, None]
        );
        assert_eq!(widen(&masked, Some(&classes), &[Imm8]), masked, "no byte of an unchosen class changes");
        assert_eq!(widen(&masked, None, &[Disp8]), masked, "an unclassified architecture keeps the masked body");
    }

    #[test]
    fn wildcard_sets_are_sorted_and_deduplicated() {
        use OperandClass::*;
        assert_eq!(wildcard_set(&[Imm8, Relocation, Imm8]), [Relocation, Imm8]);
        assert_eq!(wildcard_set(&DEFAULT_WILDCARDS), OperandClass::ALL);
    }

    #[test]
    fn tiers_narrow_to_relocations_then_exact_rows() {
        use OperandClass::*;
        assert_eq!(tiers(&OperandClass::ALL), [OperandClass::ALL.to_vec(), vec![Relocation], vec![]]);
        assert_eq!(tiers(&[Relocation]), [vec![Relocation], vec![]]);
        assert_eq!(tiers(&[Imm8, Disp8]), [vec![Disp8, Imm8], vec![]], "relocations only when chosen");
        assert_eq!(tiers(&[]), [Vec::<OperandClass>::new()], "no classes: v1's exact rows");
    }

    /// In a negative binary a runtime function keeps its truth name, so a row of that name matching it is admitted
    /// and one of another name collides; the negative's own library code has no name and collides with any row.
    #[test]
    fn negative_runtime_functions_keep_their_names_in_the_collision_check() {
        let truth = |name: &str, origin: &str| TruthFunction {
            name: name.to_owned(),
            origin: origin.to_owned(),
            aliases: Vec::new(),
        };
        let body = [0x55, 0x48, 0x89, 0xe5, 0xc3];
        let pattern = [Some(0x55), Some(0x48), None, Some(0xe5), Some(0xc3)];

        let runtime = truth("strlen", RUNTIME);
        let named = collision_name(true, Some(&runtime));
        assert_eq!(named.as_deref(), Some("strlen"));
        assert!(!collides("strlen", &pattern, named.as_deref(), &body), "the row's own name is admitted");
        assert!(collides("strnlen", &pattern, named.as_deref(), &body), "another name collides");

        let library = truth("inflate", "zlib");
        let unnamed = collision_name(true, Some(&library));
        assert_eq!(unnamed, None, "negative library code is never a target name");
        assert!(collides("inflate", &pattern, unnamed.as_deref(), &body), "even a row of the same name collides");

        assert_eq!(collision_name(false, Some(&library)).as_deref(), Some("inflate"), "training keeps every name");
        assert_eq!(collision_name(true, None), None);
        assert!(!collides("strnlen", &pattern, None, &[0u8; 5]), "a body the pattern does not match never collides");
    }
}

#[cfg(test)]
pub(super) mod archive_source_tests {
    use super::*;
    use crate::flywheel::{CorpusManifest, Paths};

    pub(in crate::flywheel) fn root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/flywheel/pe").canonicalize().unwrap()
    }

    /// The owned PE fixture as a one-binary training corpus whose arm archive is the fixture library's `.lib`
    /// (tests/fixtures/flywheel/pe/build.sh), or none.
    pub(in crate::flywheel) fn engine(arch: &str, with_archive: bool, cache: &std::path::Path) -> Engine {
        engine_in(arch, "train", "1", with_archive, cache)
    }

    /// [`engine`] with the binary in `split` at library version `version`.
    fn engine_in(arch: &str, split: &str, version: &str, with_archive: bool, cache: &std::path::Path) -> Engine {
        let digest = |name: &str| crate::flywheel::sha256_file(&root().join(name)).unwrap();
        let name = if arch == "x64" { "x86_64" } else { "x86" };
        let mut manifest = serde_json::json!({
            "schema_version": 2, "family": "libid", "name": "pe", "version": format!("pe-{arch}"),
            "split": {"rule": "version", "fast_programs_per_library": 1},
            "binaries": [{
                "id": format!("pe-{arch}"), "program": "pelib/peprog", "library": "pelib", "library_version": version,
                "split": split, "arch": name, "compiler": "clang-cl", "opt": "O2",
                "stripped": format!("pe-{arch}.exe"), "twin": format!("pe-{arch}.exe"),
                "program_object": format!("peprog-{arch}.obj"),
                "stripped_sha256": digest(&format!("pe-{arch}.exe")), "twin_sha256": digest(&format!("pe-{arch}.exe")),
                "twin_pdb": format!("pe-{arch}.pdb"), "twin_pdb_sha256": digest(&format!("pe-{arch}.pdb")),
                "library_names": format!("pelib-{arch}.names.json"),
                "library_names_sha256": digest(&format!("pelib-{arch}.names.json")),
            }],
        });
        if with_archive {
            manifest["arm_archives"] = serde_json::json!([{
                "path": format!("pelib-{arch}.lib"), "sha256": digest(&format!("pelib-{arch}.lib")), "arch": name,
                "origin": "pelib", "library_version": "1",
            }]);
        }
        let manifest: CorpusManifest = serde_json::from_value(manifest).unwrap();
        let corpus = Corpus::from_manifest(root(), manifest).unwrap();
        Engine::new(corpus, Paths::new(cache.to_owned()), 1)
    }

    /// [`engine`] with the archive `path` (relative to the fixture's directory) as a second arm archive of the same
    /// origin and version.
    pub(in crate::flywheel) fn engine_with_archive(arch: &str, path: &str, cache: &std::path::Path) -> Engine {
        let base = engine(arch, true, cache);
        let mut manifest = base.corpus.manifest.clone();
        let mut extra = manifest.arm_archives[0].clone();
        extra.path = path.to_owned();
        extra.sha256 = crate::flywheel::sha256_file(&root().join(path)).unwrap();
        manifest.arm_archives.push(extra);
        let corpus = Corpus::from_manifest(root(), manifest).unwrap();
        Engine::new(corpus, Paths::new(cache.to_owned()), 1)
    }

    pub(in crate::flywheel) fn scratch(name: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!("rampage-arm-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        directory
    }

    /// Archive bodies are named as the PDB truth names them, static C++ included; the two byte-identical library
    /// functions are ambiguous across the archive and give no row; and every archive row names its own function in
    /// the training binary.
    #[test]
    fn archive_rows_follow_the_arm_rules_and_the_truth_spelling() {
        for arch in ["x64", "x86"] {
            let cache = scratch(&format!("rules-{arch}"));
            let engine = engine(arch, true, &cache);
            let (arm, names) = generate_from(&engine, 1, &[], ArmSource::Archives).unwrap();
            assert!(arm.stats.archive_bodies > 0 && arm.stats.archive_rows > 0, "{arch}: {:?}", arm.stats);
            assert_eq!(arm.stats.training_functions, 0, "{arch}: the archives alone");
            let names = &names[if arch == "x64" { "x86_64" } else { "x86" }];
            for folded in ["lib_twice", "lib_double"] {
                assert!(names[folded].contains_key("ambiguous"), "{arch}: {folded} {:?}", names[folded]);
            }
            assert!(names.contains_key("`anonymous_namespace'::hidden_scale"), "{arch}: {names:?}");
            assert!(!names.keys().any(|name| name.starts_with('?') && name.contains("hidden")), "{arch}: {names:?}");
            let loaded = engine.get(0).unwrap();
            for row in &arm.rows {
                let pattern = row.matcher().unwrap();
                let named: Vec<&str> = loaded
                    .truth
                    .iter()
                    .filter(|(address, _)| loaded.body(**address).is_some_and(|body| pattern_matches(&pattern, body)))
                    .map(|(_, truth)| truth.name.as_str())
                    .collect();
                assert!(named.iter().all(|name| *name == row.name), "{arch}: {} matches {named:?}", row.name);
            }
            let _ = std::fs::remove_dir_all(&cache);
        }
    }

    /// The source defaults to both when the corpus lists archives, and to the binaries (the arm before archives)
    /// otherwise, where asking for archives is an error.
    #[test]
    fn the_source_follows_the_corpus() {
        let cache = scratch("source");
        let with = engine("x64", true, &cache);
        let without = engine("x64", false, &cache);
        assert_eq!(ArmSource::default_for(&with.corpus), ArmSource::Both);
        assert_eq!(ArmSource::default_for(&without.corpus), ArmSource::Binaries);
        let error = load_or_generate_from(&without, 1, &[], ArmSource::Archives).unwrap_err();
        assert!(error.to_string().contains("needs archives"), "{error}");
        assert_ne!(
            directory(&with, 32, &DEFAULT_WILDCARDS, ArmSource::Both),
            directory(&with, 32, &DEFAULT_WILDCARDS, ArmSource::Binaries)
        );
        let _ = std::fs::remove_dir_all(&cache);
    }

    /// A held-out body counts as covered when the coverage includes the archives and a training archive's
    /// relocation-exact body matches it; against the training binaries alone (none here) nothing is covered.
    #[test]
    fn overlap_and_novelty_follow_the_coverage() {
        for arch in ["x64", "x86"] {
            let cache = scratch(&format!("coverage-{arch}"));
            let binaries = engine_in(arch, "heldout", "2", true, &cache).with_coverage(ArmSource::Binaries);
            let overlap = binaries.heldout_overlap().unwrap();
            assert!(overlap.heldout_bodies > 0, "{arch}: {overlap:?}");
            assert_eq!((overlap.in_training, overlap.coverage), (0, ArmSource::Binaries), "{arch}");
            assert!(binaries.novelty(0).unwrap().values().all(|novel| *novel), "{arch}");

            let archives = engine_in(arch, "heldout", "2", true, &cache);
            assert_eq!(archives.coverage(), ArmSource::Both, "{arch}: the arm's default source");
            let overlap = archives.heldout_overlap().unwrap();
            assert!(overlap.in_training > 0, "{arch}: {overlap:?}");
            let novelty = archives.novelty(0).unwrap();
            let covered = novelty.values().filter(|novel| !**novel).count();
            assert_eq!(covered, overlap.in_training, "{arch}: novelty and overlap agree");
            let _ = std::fs::remove_dir_all(&cache);
        }
    }
}
