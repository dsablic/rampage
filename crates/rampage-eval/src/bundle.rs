//! `rampage-eval bundle` (docs/flywheel.md, "Bundle a promotion"): moves promoted flywheel entries into the
//! repository's bundled signature databases, through review.
//!
//! The bundled-database source for flywheel promotions is `crates/rampage-signatures/data/flywheel/libid.json`:
//! every bundled entry with its provenance id (the revert id it was promoted under) and its rows. The bundled assets
//! (`data/corpus-<arch>.json.gz` and their `.index.json`) carry those rows as their PAT namespace, under a
//! `flywheel-libid-<arch>` provenance profile; their hash entries are never touched.
//!
//! `bundle --from <pack>` merges the selected entries into the source, regenerates the assets from it, and reruns
//! the gate on the flywheel corpus with the regenerated databases against the repository's current ones (both in
//! place of the compiled-in databases, so nothing is rebuilt), that is against the bundled baseline: the entries were gated against an older baseline (and the arm), so they must pass again. When
//! the gate passes it writes a commit-ready change (the files in the working tree, and `change.patch`) and a summary
//! under `target/flywheel/bundle/<label>/`; it never commits. When it fails, the working tree is restored.
//! `bundle --remove <id>` takes an entry out the same way, requiring only that no false positive is added.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Instant;

use rampage_api::flywheel::{
    ArmSource, Bundled, Corpus, Engine, FAMILY, GateCheck, GateConfig, HashArmOptions, HashNames, NOVEL_SLICE, Paths,
    PromotedSet, Row, SliceDelta, Split, SplitEvaluation, compare, generate_hash_arm,
};
use rampage_signatures::{BundledMetadata, BundledProfile, CallGraph, FLYWHEEL_PROFILE_PREFIX, HashRows, PatternDb};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The bundled source of flywheel promotions, relative to the repository root.
pub const SOURCE: &str = "crates/rampage-signatures/data/flywheel/libid.json";
const DATA: &str = "crates/rampage-signatures/data";
/// The bundled call graph's file in [`DATA`].
const CALL_GRAPH_FILE: &str = "callgraph.json.gz";
/// The architectures a bundled asset ships for.
const ARCHES: [&str; 4] = ["x86_64", "aarch64", "x86", "arm"];

#[derive(clap::Args)]
pub struct BundleArgs {
    /// A pack directory holding promoted flywheel entries (`entries.json`): the promoted pack, or one installed by
    /// `rampage packs import`.
    #[arg(
        long,
        conflicts_with_all = ["remove", "arm"],
        required_unless_present_any = ["remove", "arm", "call_graph", "hash_arm", "hashes_from", "refresh_index"]
    )]
    from: Option<PathBuf>,
    /// Bundle the deterministic arm for the corpus (its training rows, default operand wildcards) as one entry,
    /// gated like any other against the bundled baseline.
    #[arg(long, conflicts_with = "remove")]
    arm: bool,
    /// With `--arm`: leave out the arm's rows with these names (comma-separated or repeated), for rows a held-out
    /// diagnosis showed matching another library's function. The entry's id is the hash of the rows it keeps.
    #[arg(long, value_delimiter = ',', requires = "arm")]
    arm_exclude: Vec<String>,
    /// With `--arm`: keep only the arm's rows for these libraries, as an entry added beside the bundled arm instead
    /// of replacing it (for libraries the bundled arm does not cover).
    #[arg(long, value_delimiter = ',', requires = "arm")]
    arm_library: Vec<String>,
    /// Regenerate the bundled call graph (`data/callgraph.json.gz`) from the corpus's training split: each training
    /// library function's call sequence. Gated on its own like any other change; revert it with git.
    #[arg(long, conflicts_with_all = ["remove", "from", "arm"])]
    call_graph: bool,
    /// Bundle the corpus's hashed arm (docs/flywheel.md, "Hashed rows"): SHA-256 keys of masked training bodies and
    /// their names, never the bodies, added to the bundled databases' hash entries where they hold no such key. A
    /// hashed arm already bundled must be named with `--replace`. The entry is also written to `hash-entry.json` in
    /// the bundle's directory.
    #[arg(long, conflicts_with_all = ["remove", "from", "arm", "call_graph", "hashes_from"])]
    hash_arm: bool,
    /// With `--hash-arm`: the bodies the rows come from (default: the corpus's default arm source).
    #[arg(long, requires = "hash_arm")]
    hash_source: Option<ArmSource>,
    /// With `--hash-arm`: which names its answers may carry, `all` (every name the sources give: external and
    /// static symbols and debug-record procedure names) or `external` (only names a training archive defines as an
    /// external symbol).
    #[arg(long, requires = "hash_arm", default_value = "all")]
    hash_names: HashNames,
    /// With `--hash-arm`: also write every body the arm hashed, before its rules, to this file as JSON lines
    /// (architecture, masked hash, callee key, name, source, version, origin, length), to diagnose which rows name
    /// what. It holds hashes and names only.
    #[arg(long, requires = "hash_arm")]
    hash_provenance: Option<PathBuf>,
    /// Bundle the hashed-arm entry a previous `--hash-arm` wrote (`hash-entry.json`), gated on this corpus: the same
    /// rows measured on another corpus.
    #[arg(long, conflicts_with_all = ["remove", "from", "arm", "call_graph"])]
    hashes_from: Option<PathBuf>,
    /// Rewrite the bundled indexes' flywheel provenance profiles from the source, changing no rows (nothing is named
    /// differently, so there is no gate), and exit.
    #[arg(long, conflicts_with_all = ["remove", "from", "arm", "call_graph", "hash_arm", "hashes_from"])]
    refresh_index: bool,
    /// Bundle only these entries (revert ids, comma-separated or repeated); default: every entry of the pack.
    #[arg(long, value_delimiter = ',', requires = "from")]
    entries: Vec<String>,
    /// Remove the bundled entry with this provenance (revert) id.
    #[arg(long)]
    remove: Option<String>,
    /// With `--hash-arm` or `--hashes-from`: the bundled hashed arm the new one replaces, by its id. Removal and
    /// addition are one change, gated against the bundle that still holds the old entry, so a name the new rows
    /// give up counts as lost.
    #[arg(long, conflicts_with_all = ["remove", "from", "arm", "call_graph"])]
    replace: Option<String>,
    /// With `--replace`: bundle the replacement even though it fails gate rules that measure lost names (never a
    /// false-positive rule), recording this reason and the failed rules in the entry's provenance.
    #[arg(long, requires = "replace")]
    accept_loss: Option<String>,
    /// The flywheel corpus the gate reruns on (target/flywheel/corpus/<version>).
    #[arg(long, required_unless_present = "refresh_index")]
    corpus: Option<PathBuf>,
    /// The repository whose bundled sources change (default: this build's).
    #[arg(long)]
    repository_root: Option<PathBuf>,
    /// The flywheel working directory (default: two levels above the corpus).
    #[arg(long)]
    flywheel_dir: Option<PathBuf>,
    /// A gate settings file; the gate's defaults otherwise.
    #[arg(long)]
    gate: Option<PathBuf>,
    /// Also require a held-out F1 gain on novel bodies (default: not required against the bundled baseline).
    #[arg(long)]
    require_novel_gain: Option<bool>,
    #[arg(long, default_value_t = 2)]
    workers: usize,
    /// Write the patch and summary only, restoring the working tree afterwards.
    #[arg(long)]
    patch_only: bool,
    /// Also read the final split, recording the read with this reason in the corpus's final ledger: the claim
    /// check for what ships. It reports deltas only and never decides the gate.
    #[arg(long)]
    final_reason: Option<String>,
    /// A name for the output directory (default: bundle-<unix seconds>).
    #[arg(long)]
    label: Option<String>,
}

/// One bundled entry: a promotion's provenance id, where it came from, and its rows.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundledEntry {
    /// The revert id it was promoted under: its provenance id here too.
    pub id: String,
    pub family: String,
    pub candidate_hash: String,
    /// The pack it was bundled from (name and version).
    pub source_pack: String,
    pub corpus_version: String,
    /// What it was gated against when promoted: `arm:<hash>` or `bundled`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promoted_baseline: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposer_run: Option<String>,
    pub promoted_unix_ms: u64,
    /// The held-out change when it was promoted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promoted_heldout_delta: Option<SliceDelta>,
    /// The bundle gate's held-out change against the bundled baseline (for the whole bundle it went in with).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundled_heldout_delta: Option<SliceDelta>,
    pub bundled_unix_ms: u64,
    /// The licence of the code the rows were made from (SPDX), when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    pub rows: Vec<Row>,
    /// A hashed arm's rows, per architecture: hash keys and names only, added to the bundled databases' hash
    /// entries.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub hashes: BTreeMap<String, HashRows>,
    /// Where a hashed arm's rows come from, for the bundled index's provenance profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash_profile: Option<HashProfile>,
    /// The bundled entry this one replaced in the same change (`bundle --replace`), gated against the bundle that
    /// still held it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced: Option<String>,
    /// A loss the gate measured against the replaced entry, accepted with a reason (`bundle --accept-loss`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_loss: Option<AcceptedLoss>,
}

/// A loss a replacement was bundled with: the operator's reason and the gate rules it failed. Only rules that
/// measure lost names can be accepted; a false-positive rule never can.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptedLoss {
    pub reason: String,
    pub rules: Vec<String>,
    /// The held-out change against the bundle with the replaced entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heldout_delta: Option<SliceDelta>,
}

/// Gate rules that measure names lost (or F1 not gained), which `--accept-loss` may accept for a replacement. The
/// false-positive rules (`train_fp_increase`, `negative_matches`, `heldout_fp_increase`) must always pass.
const LOSS_RULES: [&str; 4] =
    ["train_slice_regression", "heldout_f1_gain", "heldout_slice_regression", "heldout_novel_f1_gain"];

/// A hashed arm's provenance, as the bundled index's profile records it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HashProfile {
    /// The target libraries and their training versions.
    pub library: String,
    /// The system the rows were built for, without the architecture (`pc-windows-msvc`): each architecture's profile
    /// prefixes its own.
    pub target: String,
    pub compiler: String,
    pub optimization: String,
}

/// The id prefix of a hashed-arm entry.
const HASH_ARM_PREFIX: &str = "hashes-";

/// The bundled index profile id of the hashed rows of `arch`.
fn hash_profile_id(arch: &str) -> String {
    format!("{FLYWHEEL_PROFILE_PREFIX}hashes-{arch}")
}

/// The bundled source file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundledSource {
    pub schema_version: u32,
    pub family: String,
    pub entries: Vec<BundledEntry>,
}

impl BundledSource {
    /// The licences of the code every entry's rows were made from, joined with `AND` (a compound expression in
    /// parentheses), `NOASSERTION` when any is unknown.
    pub fn license(&self) -> String {
        self.license_where(|entry| entry.hashes.is_empty())
    }

    /// The licences of the code the hashed arms' rows were made from, as [`BundledSource::license`] joins them.
    pub fn hash_license(&self) -> String {
        self.license_where(|entry| !entry.hashes.is_empty())
    }

    fn license_where(&self, wanted: impl Fn(&BundledEntry) -> bool) -> String {
        let mut licenses = std::collections::BTreeSet::new();
        for entry in self.entries.iter().filter(|entry| wanted(entry)) {
            match entry.license.as_deref().map(str::trim) {
                Some(license) if !license.is_empty() && license != "NOASSERTION" => {
                    if license.contains(" OR ") || license.contains('(') || license.contains(" WITH ") {
                        licenses.insert(format!("({license})"));
                    } else {
                        licenses.extend(license.split(" AND ").map(str::trim).map(str::to_owned));
                    }
                }
                _ => return "NOASSERTION".to_owned(),
            }
        }
        if licenses.is_empty() {
            "NOASSERTION".to_owned()
        } else {
            licenses.into_iter().collect::<Vec<_>>().join(" AND ")
        }
    }

    pub fn rows(&self, arch: &str) -> Vec<Row> {
        self.entries.iter().flat_map(|entry| entry.rows.iter().filter(|row| row.arch == arch).cloned()).collect()
    }

    /// Every entry's hash rows for `arch` together.
    pub fn hashes(&self, arch: &str) -> Result<HashRows, String> {
        let mut rows = HashRows::default();
        for entry in &self.entries {
            if let Some(more) = entry.hashes.get(arch) {
                rows = rows.union(more).map_err(|error| format!("{}: {error}", entry.id))?;
            }
        }
        Ok(rows)
    }

    fn text(&self) -> Result<String, String> {
        serde_json::to_string_pretty(self).map(|text| format!("{text}\n")).map_err(|error| error.to_string())
    }
}

/// The PAT namespace holding `rows` (all of one architecture), `None` when there are none.
fn patterns(arch: &str, rows: &[Row]) -> Result<Option<PatternDb>, String> {
    if rows.is_empty() {
        return Ok(None);
    }
    let mut text = String::new();
    for row in rows {
        text.push_str(&row.pat_line().map_err(|error| error.to_string())?);
        text.push('\n');
    }
    text.push_str("---\n");
    let arch = arch.parse()?;
    PatternDb::parse(arch, text.as_bytes()).map(Some).map_err(|error| format!("{arch} rows: {error}"))
}

/// One file the bundle changes: its path relative to the repository and its bytes before and after.
pub struct Change {
    pub path: String,
    pub before: Vec<u8>,
    pub after: Vec<u8>,
}

/// The regenerated bundled assets and source: every file that differs, and the bundled databases before and after,
/// to measure.
pub struct Regenerated {
    pub changes: Vec<Change>,
    pub before: Bundled,
    pub after: Bundled,
    /// The architectures whose database changed.
    pub changed: std::collections::BTreeSet<String>,
    /// Whether the call graph changed (every architecture can then be named differently).
    pub call_graph_changed: bool,
}

/// The repository's bundled call graph, as `data/callgraph.json.gz` holds it now (`None` without one, or when it
/// holds no sequence).
fn repository_call_graph(repo: &Path) -> Result<Option<CallGraph>, String> {
    let path = repo.join(DATA).join(CALL_GRAPH_FILE);
    if !path.is_file() {
        return Ok(None);
    }
    let graph = CallGraph::from_gzip(&read_bytes(&path)?).map_err(|error| format!("{}: {error}", path.display()))?;
    Ok((graph.callers() > 0).then_some(graph))
}

/// Each training library function's call sequence on `engine`'s corpus (callee names from the truth, `None` for a
/// callee that is no library or runtime function), as the bundled call graph ships it.
pub fn training_call_graph(engine: &Engine) -> Result<CallGraph, String> {
    let mut graph = CallGraph::new(engine.corpus.identity(), &engine.corpus.license());
    let train = engine.corpus.indices(Split::Train);
    engine.load_all(&train).map_err(|error| error.to_string())?;
    for index in train {
        let loaded = engine.get(index).map_err(|error| error.to_string())?;
        let arch = loaded.binary.arch.to_string();
        for (caller, targets) in &loaded.calls {
            let Some(truth) = loaded.truth.get(caller) else { continue };
            let callees = targets.iter().map(|target| loaded.truth.get(target).map(|truth| truth.name.clone()));
            graph.insert(&arch, &truth.name, callees.collect(), None);
        }
    }
    Ok(graph.without_builds())
}

fn read_bytes(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))
}

/// Regenerates the bundled assets of `repo` for the source `after`, given that they now hold `before`'s rows: an
/// asset whose PAT namespace is not exactly `before`'s rows is refused (someone else's patterns would be lost).
pub fn regenerate(repo: &Path, before: &BundledSource, after: &BundledSource) -> Result<Regenerated, String> {
    let mut changes = Vec::new();
    let (mut databases_before, mut databases) = (Vec::new(), Vec::new());
    let mut changed = std::collections::BTreeSet::new();
    for arch in ARCHES {
        let gz_path = repo.join(DATA).join(format!("corpus-{arch}.json.gz"));
        let index_path = repo.join(DATA).join(format!("corpus-{arch}.index.json"));
        if !gz_path.is_file() {
            continue;
        }
        let gz = read_bytes(&gz_path)?;
        let index = String::from_utf8(read_bytes(&index_path)?).map_err(|error| error.to_string())?;
        let mut metadata = BundledMetadata::parse(&index).map_err(|error| format!("{arch} index: {error}"))?;
        let mut database = metadata.load(&gz).map_err(|error| format!("{arch} asset: {error}"))?;
        databases_before.push(database.clone());
        let expected = patterns(arch, &before.rows(arch))?;
        let current = database.patterns().map(|patterns| patterns.records().to_vec());
        if current != expected.as_ref().map(|patterns| patterns.records().to_vec()) {
            return Err(format!(
                "{arch}: the bundled asset's PAT namespace is not exactly the rows {SOURCE} lists; refusing to \
                 regenerate it"
            ));
        }
        let hashes_before = before.hashes(arch)?;
        let hashes_after = after.hashes(arch)?;
        let rows = after.rows(arch);
        let wanted = patterns(arch, &rows)?;
        let same_patterns = wanted.as_ref().map(PatternDb::records) == expected.as_ref().map(PatternDb::records);
        if same_patterns && hashes_before == hashes_after {
            databases.push(database);
            continue;
        }
        if !same_patterns {
            database.set_patterns(wanted).map_err(|error| format!("{arch}: {error}"))?;
        }
        if hashes_before != hashes_after {
            database.remove_hash_rows(&hashes_before).map_err(|error| {
                format!("{arch}: {error}: the bundled asset's hash rows are not the ones {SOURCE} lists; refusing to regenerate it")
            })?;
            database.insert_hash_rows(&hashes_after).map_err(|error| format!("{arch}: {error}"))?;
        }
        changed.insert(arch.to_owned());
        let new_gz = database.to_gzip().map_err(|error| format!("{arch}: {error}"))?;
        let digest = {
            use sha2::Digest;
            rampage_arch::hex::bytes(&sha2::Sha256::digest(&new_gz))
        };
        metadata.gzip_sha256 = digest;
        metadata.compressed_bytes = new_gz.len();
        metadata.json_bytes = database.to_json().len();
        metadata.signatures = database.len();
        metadata.callee_keys = database.callee_keys();
        set_flywheel_profiles(&mut metadata, after, arch, rows.len(), &hashes_after);
        let new_index = format!("{}\n", serde_json::to_string_pretty(&metadata).map_err(|error| error.to_string())?);
        let reloaded = BundledMetadata::parse(&new_index)
            .and_then(|metadata| metadata.load(&new_gz))
            .map_err(|error| format!("{arch}: the regenerated asset does not load: {error}"))?;
        databases.push(reloaded);
        changes.push(Change { path: format!("{DATA}/corpus-{arch}.json.gz"), before: gz, after: new_gz });
        changes.push(Change {
            path: format!("{DATA}/corpus-{arch}.index.json"),
            before: index.into_bytes(),
            after: new_index.into_bytes(),
        });
    }
    let source_before = before.text()?;
    let source_after = after.text()?;
    if source_before != source_after {
        let on_disk = read_bytes(&repo.join(SOURCE))?;
        changes.push(Change { path: SOURCE.to_owned(), before: on_disk, after: source_after.into_bytes() });
    }
    let call_graph = repository_call_graph(repo)?;
    Ok(Regenerated {
        changes,
        before: Bundled { databases: databases_before, call_graph: call_graph.clone() },
        after: Bundled { databases, call_graph },
        changed,
        call_graph_changed: false,
    })
}

/// The bundled indexes of `repo` with their flywheel provenance profiles as `source` gives them, rows unchanged:
/// each index whose text changes, as a [`Change`].
pub fn refreshed_indexes(repo: &Path, source: &BundledSource) -> Result<Vec<Change>, String> {
    let mut changes = Vec::new();
    for arch in ARCHES {
        let index_path = repo.join(DATA).join(format!("corpus-{arch}.index.json"));
        if !index_path.is_file() {
            continue;
        }
        let index = String::from_utf8(read_bytes(&index_path)?).map_err(|error| error.to_string())?;
        let mut metadata = BundledMetadata::parse(&index).map_err(|error| format!("{arch} index: {error}"))?;
        set_flywheel_profiles(&mut metadata, source, arch, source.rows(arch).len(), &source.hashes(arch)?);
        let new_index = format!("{}\n", serde_json::to_string_pretty(&metadata).map_err(|error| error.to_string())?);
        if new_index != index {
            changes.push(Change {
                path: format!("{DATA}/corpus-{arch}.index.json"),
                before: index.into_bytes(),
                after: new_index.into_bytes(),
            });
        }
    }
    Ok(changes)
}

/// Sets the flywheel provenance profiles of `metadata`, the index of `arch`, for `source`'s entries: one for its
/// `rows` PAT rows and one for its hash rows `hashes`, each only when there are any. A profile that stays keeps its
/// place.
fn set_flywheel_profiles(
    metadata: &mut BundledMetadata,
    source: &BundledSource,
    arch: &str,
    rows: usize,
    hashes: &HashRows,
) {
    let pat_profile = (rows > 0).then(|| {
        let entries: Vec<&BundledEntry> =
            source.entries.iter().filter(|entry| entry.rows.iter().any(|row| row.arch == arch)).collect();
        let ids: Vec<&str> = entries.iter().map(|entry| entry.id.as_str()).collect();
        let corpora: std::collections::BTreeSet<&str> =
            entries.iter().map(|entry| entry.corpus_version.as_str()).collect();
        BundledProfile {
            id: format!("{FLYWHEEL_PROFILE_PREFIX}{FAMILY}-{arch}"),
            library: format!("flywheel {FAMILY} promotions"),
            version: format!("{rows} rows from {} entries", ids.len()),
            target: format!("{arch}-linux-musl"),
            compiler: "zig cc, Homebrew clang and Alpine gcc (flywheel corpus builds)".to_owned(),
            optimization: "O0, O2, Os and the distribution's".to_owned(),
            license: source.license(),
            source: format!("rampage flywheel promotions; provenance in {SOURCE}"),
            source_recipe: format!(
                "entries {}; corpora {}; gated held out against the bundled baseline by rampage-eval bundle",
                ids.join(", "),
                corpora.into_iter().collect::<Vec<_>>().join(", ")
            ),
            archive_sha256: None,
            archive_identity_unavailable: Some(
                "signature rows gated on a flywheel corpus, not a build of one source archive".to_owned(),
            ),
        }
    });
    put_profile(&mut metadata.profiles, &format!("{FLYWHEEL_PROFILE_PREFIX}{FAMILY}-{arch}"), pat_profile);
    let hash_profile = (!hashes.is_empty()).then(|| hash_profile(source, arch, hashes));
    put_profile(&mut metadata.profiles, &hash_profile_id(arch), hash_profile);
}

/// Puts `profile` in place of the profile `id` of `profiles` (at the end when there is none), or removes that one.
fn put_profile(profiles: &mut Vec<BundledProfile>, id: &str, profile: Option<BundledProfile>) {
    match (profiles.iter().position(|existing| existing.id == id), profile) {
        (Some(at), Some(profile)) => profiles[at] = profile,
        (None, Some(profile)) => profiles.push(profile),
        (_, None) => profiles.retain(|existing| existing.id != id),
    }
}

/// The bundled index profile of the hashed rows `rows` of `arch` that `source`'s hashed-arm entries hold.
fn hash_profile(source: &BundledSource, arch: &str, rows: &HashRows) -> BundledProfile {
    let entries: Vec<&BundledEntry> = source.entries.iter().filter(|entry| entry.hashes.contains_key(arch)).collect();
    let join = |field: &dyn Fn(&HashProfile) -> &str| {
        let values: std::collections::BTreeSet<&str> =
            entries.iter().filter_map(|entry| entry.hash_profile.as_ref()).map(field).collect();
        if values.is_empty() { "unrecorded".to_owned() } else { values.into_iter().collect::<Vec<_>>().join("; ") }
    };
    let ids: Vec<&str> = entries.iter().map(|entry| entry.id.as_str()).collect();
    let corpora: std::collections::BTreeSet<&str> = entries.iter().map(|entry| entry.corpus_version.as_str()).collect();
    BundledProfile {
        id: hash_profile_id(arch),
        library: join(&|profile| profile.library.as_str()),
        version: format!(
            "{} hash answers, {} callee-key answers and {} withheld hashes from entries {}",
            rows.entries.len(),
            rows.calls.len(),
            rows.ambiguous.len() + rows.ambiguous_calls.len(),
            ids.join(", ")
        ),
        target: format!("{arch}-{}", join(&|profile| profile.target.as_str())),
        compiler: join(&|profile| profile.compiler.as_str()),
        optimization: join(&|profile| profile.optimization.as_str()),
        license: source.hash_license(),
        source: format!(
            "SHA-256 hashes of masked function bodies and function names only, no code; provenance in {SOURCE}"
        ),
        source_recipe: format!(
            "entries {}; corpora {}; gated held out against the bundled baseline by rampage-eval bundle",
            ids.join(", "),
            corpora.into_iter().collect::<Vec<_>>().join(", ")
        ),
        archive_sha256: None,
        archive_identity_unavailable: Some(
            "hashed rows gated on a flywheel corpus, not a build of one source archive".to_owned(),
        ),
    }
}

/// Reads the bundled source.
pub fn load_source(repo: &Path) -> Result<BundledSource, String> {
    let path = repo.join(SOURCE);
    let text = std::fs::read_to_string(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    let source: BundledSource = serde_json::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))?;
    if source.schema_version != 1 || source.family != FAMILY {
        return Err(format!("{}: schema 1 of family {FAMILY} expected", path.display()));
    }
    Ok(source)
}

/// The source with the selected entries of the promoted pack in `pack` added.
pub fn merged(source: &BundledSource, pack: &Path, ids: &[String]) -> Result<(BundledSource, Vec<String>), String> {
    let manifest = rampage_api::packs::Packs::check(pack);
    if let Some(error) = &manifest.error {
        return Err(format!("{}: {error}", pack.display()));
    }
    let license = manifest.manifest.as_ref().map(|manifest| manifest.license.clone());
    let name = manifest.manifest.map(|manifest| format!("{} {}", manifest.name, manifest.version)).unwrap_or_default();
    let entries_path = pack.join(rampage_api::flywheel::ENTRIES_FILE);
    let text =
        std::fs::read_to_string(&entries_path).map_err(|error| format!("{}: {error}", entries_path.display()))?;
    let set: PromotedSet =
        serde_json::from_str(&text).map_err(|error| format!("{}: {error}", entries_path.display()))?;
    if set.family != FAMILY {
        return Err(format!("{}: family {} (bundle takes {FAMILY})", entries_path.display(), set.family));
    }
    for id in ids {
        if !set.entries.iter().any(|entry| &entry.revert_id == id) {
            let known: Vec<&str> = set.entries.iter().map(|entry| entry.revert_id.as_str()).collect();
            return Err(format!("{id} is not an entry of {} (it has {})", pack.display(), known.join(", ")));
        }
    }
    let mut out = source.clone();
    let mut added = Vec::new();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
    for entry in &set.entries {
        if !ids.is_empty() && !ids.contains(&entry.revert_id) {
            continue;
        }
        if !(entry.fast.passed && entry.heldout.passed) {
            return Err(format!("{} has no passing gate result; it cannot be bundled", entry.revert_id));
        }
        if let Some(existing) = out.entries.iter().find(|bundled| bundled.id == entry.revert_id) {
            if existing.candidate_hash != entry.candidate_hash {
                return Err(format!("{} is bundled already with other rows", entry.revert_id));
            }
            continue;
        }
        out.entries.push(BundledEntry {
            id: entry.revert_id.clone(),
            family: entry.family.clone(),
            candidate_hash: entry.candidate_hash.clone(),
            source_pack: name.clone(),
            corpus_version: entry.corpus_version.clone(),
            promoted_baseline: entry.baseline.clone(),
            proposer_run: entry.proposer_run.clone(),
            promoted_unix_ms: entry.promoted_unix_ms,
            promoted_heldout_delta: entry.heldout_deltas.get("all").cloned(),
            bundled_heldout_delta: None,
            bundled_unix_ms: now,
            license: license.clone(),
            rows: entry.rows.clone(),
            hashes: BTreeMap::new(),
            hash_profile: None,
            replaced: None,
            accepted_loss: None,
        });
        added.push(entry.revert_id.clone());
    }
    Ok((out, added))
}

/// The arm rows a bundle keeps: only those of `libraries` (when given), then without the rows named in `exclude`.
/// Every library must have rows and every excluded name must name a kept row, so a typo cannot pass silently.
/// Returns the rows and how many the exclusion removed.
pub fn select_arm_rows(rows: Vec<Row>, exclude: &[String], libraries: &[String]) -> Result<(Vec<Row>, usize), String> {
    let mut rows = rows;
    if !libraries.is_empty() {
        if let Some(missing) =
            libraries.iter().find(|library| !rows.iter().any(|row| row.library.as_deref() == Some(library.as_str())))
        {
            return Err(format!("--arm-library {missing}: the arm has no row for that library"));
        }
        rows.retain(|row| row.library.as_ref().is_some_and(|library| libraries.contains(library)));
    }
    if let Some(missing) = exclude.iter().find(|name| !rows.iter().any(|row| &row.name == *name)) {
        return Err(format!("--arm-exclude {missing}: the selected arm rows have none with that name"));
    }
    let before = rows.len();
    rows.retain(|row| !exclude.contains(&row.name));
    let excluded = before - rows.len();
    Ok((rows, excluded))
}

/// The source with the deterministic arm for `engine`'s corpus added as one entry, `arm-<rows hash>`. It replaces
/// an earlier arm entry, so one arm is bundled at a time.
pub fn with_arm(
    source: &BundledSource,
    engine: &Engine,
    gate: &GateConfig,
    exclude: &[String],
    libraries: &[String],
) -> Result<(BundledSource, String), String> {
    let mut arm = rampage_api::flywheel::arm(engine, gate.min_pattern_bytes).map_err(|error| error.to_string())?;
    let excluded;
    (arm.rows, excluded) = select_arm_rows(std::mem::take(&mut arm.rows), exclude, libraries)?;
    if !libraries.is_empty() {
        let covered: Vec<&str> = source
            .entries
            .iter()
            .filter(|entry| entry.id.starts_with("arm-"))
            .filter(|entry| entry.rows.iter().any(|row| row.library.as_ref().is_some_and(|l| libraries.contains(l))))
            .map(|entry| entry.id.as_str())
            .collect();
        if !covered.is_empty() {
            return Err(format!("bundled arm entries {} already hold rows for these libraries", covered.join(", ")));
        }
    }
    if !exclude.is_empty() {
        eprintln!("bundle: left out {excluded} arm rows named {}", exclude.join(", "));
    }
    let hash = rampage_api::flywheel::rows_hash(&arm.rows);
    let id = format!("arm-{}", &hash[..12]);
    if source.entries.iter().any(|entry| entry.id == id) {
        return Err(format!("{id} is bundled already; nothing to do"));
    }
    let mut out = source.clone();
    for replaced in out.entries.iter().filter(|entry| libraries.is_empty() && entry.id.starts_with("arm-")) {
        eprintln!("bundle: {id} replaces the bundled arm {}", replaced.id);
    }
    // An arm for some libraries sits beside the bundled arm; a whole arm replaces it.
    if libraries.is_empty() {
        out.entries.retain(|entry| !entry.id.starts_with("arm-"));
    }
    let classes: Vec<&str> = arm.wildcards.iter().map(|class| class.name()).collect();
    out.entries.push(BundledEntry {
        id: id.clone(),
        family: FAMILY.to_owned(),
        candidate_hash: hash,
        source_pack: {
            let mut text = format!("flywheel deterministic arm (wildcards: {}", classes.join(", "));
            if !libraries.is_empty() {
                text.push_str(&format!("; libraries: {}", libraries.join(", ")));
            }
            if !exclude.is_empty() {
                text.push_str(&format!("; rows left out: {}", exclude.join(", ")));
            }
            text.push(')');
            text
        },
        corpus_version: arm.corpus_version.clone(),
        promoted_baseline: Some("bundled".to_owned()),
        proposer_run: None,
        promoted_unix_ms: arm.generated_unix_ms,
        promoted_heldout_delta: None,
        bundled_heldout_delta: None,
        bundled_unix_ms: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64),
        license: Some(engine.corpus.license_of((!libraries.is_empty()).then_some(libraries))),
        rows: arm.rows,
        hashes: BTreeMap::new(),
        hash_profile: None,
        replaced: None,
        accepted_loss: None,
    });
    Ok((out, id))
}

/// The bundled databases of `repo` without `source`'s hash rows: what a new hashed arm's rows must not collide with.
fn base_databases(
    repo: &Path,
    source: &BundledSource,
) -> Result<BTreeMap<String, rampage_signatures::SignatureDb>, String> {
    let mut out = BTreeMap::new();
    for arch in ARCHES {
        let gz_path = repo.join(DATA).join(format!("corpus-{arch}.json.gz"));
        if !gz_path.is_file() {
            continue;
        }
        let index = String::from_utf8(read_bytes(&repo.join(DATA).join(format!("corpus-{arch}.index.json")))?)
            .map_err(|error| error.to_string())?;
        let metadata = BundledMetadata::parse(&index).map_err(|error| format!("{arch} index: {error}"))?;
        let mut database = metadata.load(&read_bytes(&gz_path)?).map_err(|error| format!("{arch} asset: {error}"))?;
        database.remove_hash_rows(&source.hashes(arch)?).map_err(|error| format!("{arch}: {error}"))?;
        out.insert(arch.to_owned(), database);
    }
    Ok(out)
}

/// The source with `entry`, a hashed-arm entry, in place of any earlier one, its rows cut to the keys the bundled
/// databases (without the earlier hashed arm) do not hold, so adding them changes no answer those give.
pub fn with_hash_entry(source: &BundledSource, repo: &Path, mut entry: BundledEntry) -> Result<BundledSource, String> {
    let mut out = source.clone();
    for replaced in out.entries.iter().filter(|existing| existing.id.starts_with(HASH_ARM_PREFIX)) {
        eprintln!("bundle: the hashed arm replaces the bundled one, {}", replaced.id);
    }
    out.entries.retain(|existing| !existing.id.starts_with(HASH_ARM_PREFIX));
    let base = base_databases(repo, source)?;
    let mut kept = BTreeMap::new();
    for (arch, rows) in &entry.hashes {
        let Some(database) = base.get(arch) else {
            eprintln!("bundle: no bundled database for {arch}; its {} hash rows are left out", rows.len());
            continue;
        };
        let absent = database.absent_hash_rows(rows);
        eprintln!(
            "bundle: {arch}: {} of {} hash rows are keys the bundled database already holds, left out",
            rows.len() - absent.len(),
            rows.len()
        );
        if !absent.is_empty() {
            kept.insert(arch.clone(), absent);
        }
    }
    entry.hashes = kept;
    let text = serde_json::to_string(&entry.hashes).map_err(|error| error.to_string())?;
    let digest = {
        use sha2::Digest;
        rampage_arch::hex::bytes(&sha2::Sha256::digest(text.as_bytes()))
    };
    entry.id = format!("{HASH_ARM_PREFIX}{}", &digest[..12]);
    entry.candidate_hash = digest;
    if source.entries.iter().any(|existing| existing.id == entry.id) {
        return Err(format!("{} is bundled already; nothing to do", entry.id));
    }
    out.entries.push(entry);
    Ok(out)
}

/// The hashed arm of `engine`'s corpus as `options` say, as a bundled entry (its rows not yet cut to the bundled
/// databases: [`with_hash_entry`] does that), with the arm's statistics.
pub fn hash_arm_entry(engine: &Engine, options: &HashArmOptions) -> Result<(BundledEntry, Value), String> {
    let arm = generate_hash_arm(engine, options).map_err(|error| error.to_string())?;
    let manifest = &engine.corpus.manifest;
    let targets: Vec<String> = manifest
        .libraries
        .iter()
        .filter(|library| library.get("role").and_then(Value::as_str).is_none_or(|role| role == "target"))
        .map(|library| {
            let name = library.get("name").and_then(Value::as_str).unwrap_or("?");
            let versions: Vec<&str> = library
                .get("versions")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter(|version| version.get("split").and_then(Value::as_str) == Some("train"))
                .filter_map(|version| version.get("version").and_then(Value::as_str))
                .collect();
            format!("{name} {}", versions.join(", "))
        })
        .collect();
    let pe = manifest.binaries.iter().any(|binary| binary.twin_pdb.is_some());
    let set = |field: &dyn Fn(&rampage_api::flywheel::CorpusBinary) -> &str| {
        let values: std::collections::BTreeSet<&str> = manifest.binaries.iter().map(field).collect();
        values.into_iter().collect::<Vec<_>>().join(", ")
    };
    let toolchains = manifest
        .toolchains
        .as_object()
        .into_iter()
        .flatten()
        .map(|(tool, version)| format!("{tool}: {}", version.as_str().unwrap_or("?")));
    let profile = HashProfile {
        library: format!("{} (training versions; from the corpus {})", targets.join("; "), engine.corpus.version()),
        target: (if pe { "pc-windows-msvc" } else { "linux" }).to_owned(),
        compiler: toolchains.collect::<Vec<_>>().join("; "),
        optimization: set(&|binary| binary.opt.as_str()),
    };
    let entry = BundledEntry {
        id: String::new(),
        family: FAMILY.to_owned(),
        candidate_hash: String::new(),
        source_pack: match options.names {
            HashNames::All => format!("flywheel hashed arm (source: {})", options.source.name()),
            HashNames::External => {
                format!("flywheel hashed arm (source: {}, external names only)", options.source.name())
            }
        },
        corpus_version: arm.corpus_version.clone(),
        promoted_baseline: Some("bundled".to_owned()),
        proposer_run: None,
        promoted_unix_ms: now_ms(),
        promoted_heldout_delta: None,
        bundled_heldout_delta: None,
        bundled_unix_ms: now_ms(),
        license: Some(engine.corpus.license()),
        rows: Vec::new(),
        hashes: arm.rows,
        hash_profile: Some(profile),
        replaced: None,
        accepted_loss: None,
    };
    Ok((entry, json!(arm.stats)))
}

/// Checks that a new hashed arm names the bundled one it replaces: replacing is explicit, so the change is gated
/// against the bundle that still holds the old rows (and a loss is seen as one).
fn check_replacement(source: &BundledSource, replace: Option<&str>) -> Result<(), String> {
    let bundled: Vec<&str> = source
        .entries
        .iter()
        .filter(|existing| existing.id.starts_with(HASH_ARM_PREFIX))
        .map(|existing| existing.id.as_str())
        .collect();
    match (replace, bundled.as_slice()) {
        (None, []) => Ok(()),
        (None, ids) => Err(format!("a hashed arm is bundled ({}); name it with --replace", ids.join(", "))),
        (Some(id), ids) if !ids.contains(&id) => Err(format!("--replace {id}: no bundled hashed arm has that id")),
        (Some(_), _) => Ok(()),
    }
}

/// Passes the failed loss rules of `checks` ([`LOSS_RULES`]) with `reason` in their detail, and returns them; a
/// failed false-positive rule stays failed.
fn accept_losses(checks: &mut [GateCheck], reason: &str) -> Vec<String> {
    let mut accepted = Vec::new();
    for check in checks.iter_mut().filter(|check| !check.passed && LOSS_RULES.contains(&check.rule.as_str())) {
        check.passed = true;
        check.detail = format!("{} (loss accepted: {reason})", check.detail);
        accepted.push(check.rule.clone());
    }
    accepted
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

/// The gate rerun: every split with the regenerated bundled databases against the repository's current ones (both
/// standing in for the compiled-in databases, so no rebuild is needed in between).
fn evaluate(
    engine: &Engine,
    regenerated: &Regenerated,
    splits: &[Split],
) -> Result<BTreeMap<Split, SplitEvaluation>, String> {
    let mut evaluations = BTreeMap::new();
    for &split in splits {
        let indices = engine.corpus.indices(split);
        let before = engine.propose_in(&indices, &[], Some(&regenerated.before)).map_err(|error| error.to_string())?;
        // Only binaries of an architecture whose database changed can be named differently.
        let changed: Vec<usize> = indices
            .iter()
            .copied()
            .filter(|&index| regenerated.call_graph_changed || regenerated.changed.contains(&engine.binary(index).arch))
            .collect();
        let mut after = before.clone();
        let renamed = engine.propose_in(&changed, &[], Some(&regenerated.after)).map_err(|error| error.to_string())?;
        after.names.extend(renamed.names);
        evaluations.insert(split, compare(engine, split, &before, &after).map_err(|error| error.to_string())?);
    }
    Ok(evaluations)
}

fn delta_json(evaluation: &SplitEvaluation, slice: &str) -> Value {
    json!(evaluation.deltas().remove(slice))
}

pub fn run(args: BundleArgs) -> Result<ExitCode, String> {
    let started = Instant::now();
    let repo = args.repository_root.clone().unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."));
    let repo = std::fs::canonicalize(&repo).map_err(|error| format!("{}: {error}", repo.display()))?;
    if args.refresh_index {
        let changes = refreshed_indexes(&repo, &load_source(&repo)?)?;
        for change in &changes {
            let path = repo.join(&change.path);
            std::fs::write(&path, &change.after).map_err(|error| format!("{}: {error}", path.display()))?;
            eprintln!("bundle: refreshed {}", change.path);
        }
        if changes.is_empty() {
            eprintln!("bundle: every bundled index's flywheel profiles are current");
        }
        return Ok(ExitCode::SUCCESS);
    }
    let corpus = args.corpus.as_ref().ok_or("--corpus is required")?;
    let corpus = Corpus::open(corpus).map_err(|error| error.to_string())?;
    let paths = match &args.flywheel_dir {
        Some(directory) => Paths::new(directory.clone()),
        None => Paths::for_corpus(&corpus.root).ok_or_else(|| {
            format!("{} is not inside a corpus/ directory; pass --flywheel-dir", corpus.root.display())
        })?,
    };
    let engine = Engine::new(corpus, paths.clone(), args.workers);
    let gate = match &args.gate {
        Some(path) => GateConfig::from_toml(&super::read(path)?).map_err(|error| error.to_string())?,
        None => GateConfig::default(),
    };
    let require_novel = args.require_novel_gain.or(gate.require_novel_gain).unwrap_or(false);

    if args.final_reason.as_deref().is_some_and(|reason| reason.trim().is_empty()) {
        return Err("--final-reason needs a reason".to_owned());
    }
    if args.accept_loss.as_deref().is_some_and(|reason| reason.trim().is_empty()) {
        return Err("--accept-loss needs a reason".to_owned());
    }
    let before = load_source(&repo)?;
    let mut hash_stats = None;
    let mut hash_entry = None;
    let (mut after, action, ids) = match (&args.from, &args.remove) {
        (None, None) if args.hash_arm || args.hashes_from.is_some() => {
            let entry = match &args.hashes_from {
                Some(path) => serde_json::from_str::<BundledEntry>(&super::read(path)?)
                    .map_err(|error| format!("{}: {error}", path.display()))?,
                None => {
                    // The bundled databases' PAT rows: a hashed key for a body one of them names would hide it.
                    let patterns = base_databases(&repo, &before)?
                        .into_iter()
                        .filter_map(|(arch, database)| database.patterns().cloned().map(|patterns| (arch, patterns)))
                        .collect();
                    let options = HashArmOptions {
                        source: args.hash_source.unwrap_or_else(|| ArmSource::default_for(&engine.corpus)),
                        names: args.hash_names,
                        patterns,
                        provenance: args.hash_provenance.clone(),
                    };
                    let (entry, stats) = hash_arm_entry(&engine, &options)?;
                    eprintln!("bundle: hashed arm: {}", serde_json::to_string(&stats).unwrap_or_default());
                    hash_stats = Some(stats);
                    entry
                }
            };
            if entry.hashes.is_empty() || !entry.rows.is_empty() {
                return Err("a hashed-arm entry holds hash rows and no pattern rows".to_owned());
            }
            hash_entry = Some(entry.clone());
            check_replacement(&before, args.replace.as_deref())?;
            let mut entry = entry;
            entry.replaced = args.replace.clone();
            let after = with_hash_entry(&before, &repo, entry)?;
            let id = after.entries.last().map(|entry| entry.id.clone()).unwrap_or_default();
            (after, "add", vec![id])
        }
        (None, None) if args.replace.is_some() => {
            return Err("--replace goes with --hash-arm or --hashes-from".to_owned());
        }
        (None, None) if args.arm => {
            let (after, id) = with_arm(&before, &engine, &gate, &args.arm_exclude, &args.arm_library)?;
            (after, "add", vec![id])
        }
        (None, None) if args.call_graph => (before.clone(), "add", Vec::new()),
        (Some(pack), None) => {
            let (after, added) = merged(&before, pack, &args.entries)?;
            if added.is_empty() {
                return Err("every selected entry is bundled already; nothing to do".to_owned());
            }
            (after, "add", added)
        }
        (None, Some(id)) => {
            let mut after = before.clone();
            let position = after
                .entries
                .iter()
                .position(|entry| &entry.id == id)
                .ok_or_else(|| format!("no bundled entry has provenance id {id}"))?;
            after.entries.remove(position);
            (after, "remove", vec![id.clone()])
        }
        _ => {
            return Err(
                "give --from <pack>, --arm, --hash-arm, --hashes-from, --call-graph or --remove <id>".to_owned()
            );
        }
    };
    let mut ids = ids;

    // Measure first with the regenerated databases; the source records the result only once it passes.
    let mut regenerated = regenerate(&repo, &before, &after)?;
    if args.call_graph {
        let graph = training_call_graph(&engine)?;
        let bytes = graph.to_gzip();
        let path = format!("{DATA}/{CALL_GRAPH_FILE}");
        // No asset yet: the first call graph.
        let current = std::fs::read(repo.join(&path)).unwrap_or_default();
        if bytes == current {
            return Err("the bundled call graph is this corpus's already; nothing to do".to_owned());
        }
        let digest = {
            use sha2::Digest;
            rampage_arch::hex::bytes(&sha2::Sha256::digest(&bytes))
        };
        eprintln!("bundle: call graph of {} callers from corpus {}", graph.callers(), engine.corpus.version());
        ids.push(format!("callgraph-{}", &digest[..12]));
        regenerated.changes.push(Change { path, before: current, after: bytes });
        regenerated.after.call_graph = Some(graph);
        regenerated.call_graph_changed = true;
    }
    let files: Vec<String> = regenerated.changes.iter().map(|change| change.path.clone()).collect();
    // The patch is `git diff` of these files: an uncommitted edit already in one would end up in it.
    let status = Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["status", "--porcelain", "--"])
        .args(&files)
        .output()
        .map_err(|error| format!("git status: {error}"))?;
    if !status.status.success() || !status.stdout.is_empty() {
        return Err(format!(
            "{} has uncommitted changes in the files a bundle rewrites; commit or restore them first:\n{}",
            repo.display(),
            String::from_utf8_lossy(&status.stdout)
        ));
    }
    let evaluations = evaluate(&engine, &regenerated, &[Split::Fast, Split::Train, Split::Negative, Split::Heldout])?;
    let fast = gate.fast(&evaluations[&Split::Fast], &evaluations[&Split::Train], &evaluations[&Split::Negative]);
    let heldout_eval = &evaluations[&Split::Heldout];
    let mut accepted = Vec::new();
    let (verdict, checks): (bool, Vec<Value>) = if action == "add" {
        let heldout = gate.heldout(heldout_eval, require_novel);
        let mut checks: Vec<GateCheck> = fast.checks.iter().chain(&heldout.checks).cloned().collect();
        if let Some(reason) = &args.accept_loss {
            accepted = accept_losses(&mut checks, reason);
        }
        let passed = checks.iter().all(|check| check.passed);
        (passed, checks.iter().map(|check| json!(check)).collect())
    } else {
        // A removal takes rows out: it may lose names, but must not add a false one anywhere.
        let rise = |evaluation: &SplitEvaluation| {
            let (before, after) = evaluation.overall();
            after.fp() as i64 - before.fp() as i64
        };
        let checks: Vec<(String, i64)> = [Split::Train, Split::Negative, Split::Heldout]
            .iter()
            .map(|split| (format!("{}_fp_increase", split.name()), rise(&evaluations[split])))
            .collect();
        let passed = checks.iter().all(|(_, rise)| *rise <= 0);
        (passed, checks.iter().map(|(rule, rise)| json!({"rule": rule, "passed": *rise <= 0, "detail": format!("false positives {rise:+}")})).collect())
    };
    if !verdict {
        // Operator diagnostics (bundle is never served to a proposer): the slices that lose F1, and on training the
        // cases a change broke.
        for split in [Split::Train, Split::Heldout] {
            let evaluation = &evaluations[&split];
            for (slice, change) in evaluation.f1_changes() {
                if change + 1e-12 < -gate.max_slice_f1_drop {
                    let (before, after) = evaluation.slice(slice);
                    eprintln!(
                        "bundle: {} slice {slice} loses {:.6} F1 (TP {} -> {}, FP {} -> {})",
                        split.name(),
                        -change,
                        before.tp(),
                        after.tp(),
                        before.fp(),
                        after.fp()
                    );
                }
            }
        }
        for case in evaluations[&Split::Train].cases.iter().filter(|case| case.effect == "broken").take(40) {
            eprintln!(
                "bundle: train broken {} {}: {:?} -> {:?} (truth {:?})",
                case.binary, case.address, case.before, case.after, case.truth
            );
        }
    }
    // The final read, when asked for: after the gate, so it can never inform the verdict.
    // Only a passing change is read: a failed attempt must not spend (and gradually fit) the final split.
    let final_eval = match &args.final_reason {
        Some(_) if !verdict => {
            eprintln!("bundle: the gate failed, so the final split was not read");
            None
        }
        Some(reason) => {
            let reason = format!("{reason} [bundle {action} {}]", ids.join(", "));
            let read = super::flywheel_run::record_final_read(&engine, &reason, &[])?;
            eprintln!("bundle: final read #{read} recorded");
            Some(evaluate(&engine, &regenerated, &[Split::Final])?.remove(&Split::Final).ok_or("final split missing")?)
        }
        None => None,
    };
    let heldout_all = heldout_eval.deltas().remove("all");
    for entry in &mut after.entries {
        if ids.contains(&entry.id) {
            entry.bundled_heldout_delta = heldout_all.clone();
            if let Some(reason) = &args.accept_loss
                && !accepted.is_empty()
            {
                entry.accepted_loss = Some(AcceptedLoss {
                    reason: reason.clone(),
                    rules: accepted.clone(),
                    heldout_delta: heldout_all.clone(),
                });
            }
        }
    }
    if args.accept_loss.is_some() && accepted.is_empty() {
        eprintln!("bundle: --accept-loss given, but no loss rule failed; nothing recorded");
    }
    // The source now records the bundle's delta; the assets are unchanged by it.
    if let Some(change) = regenerated.changes.iter_mut().find(|change| change.path == SOURCE) {
        change.after = after.text()?.into_bytes();
    }

    let label = args.label.clone().unwrap_or_else(|| {
        format!(
            "bundle-{}",
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
        )
    });
    let out_dir = paths.root().join("bundle").join(&label);
    std::fs::create_dir_all(&out_dir).map_err(|error| format!("{}: {error}", out_dir.display()))?;
    if let Some(entry) = &hash_entry {
        // The uncut entry, to gate the same rows on another corpus (`--hashes-from`).
        let text = serde_json::to_string_pretty(entry).map_err(|error| error.to_string())?;
        std::fs::write(out_dir.join("hash-entry.json"), format!("{text}\n")).map_err(|error| error.to_string())?;
    }
    if verdict {
        // Any failure between the first write and the patch restores every file.
        let written = (|| -> Result<Vec<u8>, String> {
            for change in &regenerated.changes {
                let path = repo.join(&change.path);
                std::fs::write(&path, &change.after).map_err(|error| format!("{}: {error}", path.display()))?;
            }
            let output = Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(["diff", "--binary", "--"])
                .args(&files)
                .output()
                .map_err(|error| format!("git diff: {error}"))?;
            if !output.status.success() {
                return Err(format!("git diff failed: {}", String::from_utf8_lossy(&output.stderr)));
            }
            std::fs::write(out_dir.join("change.patch"), &output.stdout).map_err(|error| error.to_string())?;
            Ok(output.stdout)
        })();
        if args.patch_only || written.is_err() {
            restore(&repo, &regenerated.changes)?;
        }
        written?;
    }
    let summary = json!({
        "schema_version": 1,
        "action": action,
        "entries": ids,
        "replaced": args.replace,
        "accepted_loss": if accepted.is_empty() { None } else { Some(json!({"reason": args.accept_loss, "rules": accepted})) },
        "passed": verdict,
        "checks": checks,
        "require_novel_gain": require_novel,
        "corpus_version": engine.corpus.version(),
        "repository": repo,
        "source": SOURCE,
        "files": regenerated.changes.iter().map(|change| json!({"path": change.path, "bytes_before": change.before.len(), "bytes_after": change.after.len()})).collect::<Vec<_>>(),
        "rows": after.entries.iter().map(|entry| entry.rows.len()).sum::<usize>(),
        "deltas": {
            "train": delta_json(&evaluations[&Split::Train], "all"),
            "negative": delta_json(&evaluations[&Split::Negative], "all"),
            "heldout": delta_json(heldout_eval, "all"),
            "heldout_novel": delta_json(heldout_eval, NOVEL_SLICE),
            "final": final_eval.as_ref().map(|evaluation| delta_json(evaluation, "all")),
            "final_novel": final_eval.as_ref().map(|evaluation| delta_json(evaluation, NOVEL_SLICE)),
        },
        "hash_arm": hash_stats,
        "slices": {
            "train": slice_metrics(&evaluations[&Split::Train]),
            "negative": slice_metrics(&evaluations[&Split::Negative]),
            "heldout": slice_metrics(heldout_eval),
            "final": final_eval.as_ref().map(slice_metrics),
        },
        "applied_to_working_tree": verdict && !args.patch_only,
        "patch": if verdict { Some(out_dir.join("change.patch")) } else { None },
        "elapsed_ms": started.elapsed().as_millis() as u64,
    });
    let markdown = summary_markdown(&summary, &after, &ids);
    std::fs::write(
        out_dir.join("summary.json"),
        format!("{}\n", serde_json::to_string_pretty(&summary).map_err(|error| error.to_string())?),
    )
    .map_err(|error| error.to_string())?;
    std::fs::write(out_dir.join("summary.md"), &markdown).map_err(|error| error.to_string())?;
    println!("{markdown}");
    eprintln!("summary: {}", out_dir.join("summary.md").display());
    Ok(if verdict { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

/// Per reported slice (overall, architecture, origin, program group, novelty), the metrics before and after: the
/// operator's view of a bundle (never served to a proposer).
fn slice_metrics(evaluation: &SplitEvaluation) -> Value {
    let before = evaluation.reference_metrics();
    let reported = |slice: &str| {
        slice == "all"
            || ["arch:", "origin:", "program_group:", "novelty:", "compiler:"]
                .iter()
                .any(|kind| slice.starts_with(kind))
    };
    let slices: serde_json::Map<String, Value> = evaluation
        .metrics()
        .into_iter()
        .filter(|(slice, _)| reported(slice))
        .map(|(slice, after)| {
            let value = json!({"before": before.get(&slice), "after": after});
            (slice, value)
        })
        .collect();
    Value::Object(slices)
}

fn restore(repo: &Path, changes: &[Change]) -> Result<(), String> {
    for change in changes {
        let path = repo.join(&change.path);
        std::fs::write(&path, &change.before).map_err(|error| format!("{}: {error}", path.display()))?;
    }
    Ok(())
}

fn summary_markdown(summary: &Value, after: &BundledSource, ids: &[String]) -> String {
    let mut text = format!(
        "# Flywheel bundle: {} {}\n\nGate against the bundled baseline on corpus `{}`: **{}**.\n\n",
        summary["action"].as_str().unwrap_or("?"),
        ids.join(", "),
        summary["corpus_version"].as_str().unwrap_or("?"),
        if summary["passed"] == true { "passed" } else { "failed; nothing was changed" }
    );
    if let Some(replaced) = summary["replaced"].as_str() {
        text.push_str(&format!("Replaces `{replaced}` in the same change; the gate's baseline still holds it.\n\n"));
    }
    for check in summary["checks"].as_array().into_iter().flatten() {
        text.push_str(&format!(
            "- {} {}: {}\n",
            if check["passed"] == true { "ok" } else { "FAILED" },
            check["rule"].as_str().unwrap_or("?"),
            check["detail"].as_str().unwrap_or("")
        ));
    }
    text.push_str("\n| Split | dTP | dFP | dFN | dF1 |\n|---|---:|---:|---:|---:|\n");
    for (label, key) in [
        ("train", "train"),
        ("negative", "negative"),
        ("held out", "heldout"),
        ("held out, novel bodies", "heldout_novel"),
        ("final (claim read, not gated)", "final"),
        ("final, novel bodies", "final_novel"),
    ] {
        let delta = &summary["deltas"][key];
        if delta.is_null() {
            continue;
        }
        text.push_str(&format!(
            "| {label} | {:+} | {:+} | {:+} | {:+.6} |\n",
            delta["tp"].as_i64().unwrap_or(0),
            delta["fp"].as_i64().unwrap_or(0),
            delta["fn"].as_i64().unwrap_or(0),
            delta["f1"].as_f64().unwrap_or(0.0)
        ));
    }
    for (label, key) in [("held out", "heldout"), ("negative", "negative"), ("final (claim read)", "final")] {
        let Some(slices) = summary["slices"][key].as_object() else { continue };
        text.push_str(&format!(
            "\nAfter, {label}:\n\n| Slice | TP | FP | FN | Precision | Recall |\n|---|---:|---:|---:|---:|---:|\n"
        ));
        for (slice, metrics) in slices {
            let after = &metrics["after"];
            text.push_str(&format!(
                "| {slice} | {} | {} | {} | {:.4} | {:.4} |\n",
                after["tp"],
                after["fp"],
                after["fn"],
                after["precision"].as_f64().unwrap_or(0.0),
                after["recall"].as_f64().unwrap_or(0.0)
            ));
        }
    }
    text.push_str(&format!("\nBundled entries after this change ({} rows):\n", summary["rows"]));
    for entry in &after.entries {
        text.push_str(&format!(
            "- `{}` ({} rows, {} hash keys, {}, corpus {}, promoted against {}): remove with `rampage-eval bundle --remove {}`\n",
            entry.id,
            entry.rows.len(),
            entry.hashes.values().map(HashRows::len).sum::<usize>(),
            entry.source_pack,
            entry.corpus_version,
            entry.promoted_baseline.as_deref().unwrap_or("bundled"),
            entry.id
        ));
    }
    text.push_str("\nFiles:\n");
    for file in summary["files"].as_array().into_iter().flatten() {
        text.push_str(&format!("- `{}`\n", file["path"].as_str().unwrap_or("?")));
    }
    match summary["patch"].as_str() {
        Some(patch) if summary["applied_to_working_tree"] == true => text.push_str(&format!(
            "\nThe change is in the working tree, commit-ready (nothing was committed); the same change is in `{patch}`.\n"
        )),
        Some(patch) => text.push_str(&format!(
            "\nThe change is in `{patch}` (`git apply --binary` it); the working tree was restored.\n"
        )),
        None => {}
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use rampage_api::flywheel::{GateResult, PromotedEntry, sha256_file};

    fn workspace() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    /// The repository's bundled indexes carry the flywheel profiles its source gives (`bundle --refresh-index`
    /// rewrites them): each profile lists only the entries and corpora of its own architecture and kind.
    #[test]
    fn the_bundled_indexes_carry_the_profiles_the_source_gives() {
        let repo = workspace();
        let source = load_source(&repo).unwrap();
        let stale: Vec<String> =
            refreshed_indexes(&repo, &source).unwrap().into_iter().map(|change| change.path).collect();
        assert!(stale.is_empty(), "run `rampage-eval bundle --refresh-index`: {stale:?}");
        let index = std::fs::read_to_string(repo.join(DATA).join("corpus-x86_64.index.json")).unwrap();
        let metadata = BundledMetadata::parse(&index).unwrap();
        for profile in metadata.profiles.iter().filter(|profile| profile.id.starts_with(FLYWHEEL_PROFILE_PREFIX)) {
            let kind: Vec<&BundledEntry> = source
                .entries
                .iter()
                .filter(|entry| {
                    if profile.id.contains("-hashes-") {
                        entry.hashes.contains_key("x86_64")
                    } else {
                        entry.rows.iter().any(|row| row.arch == "x86_64")
                    }
                })
                .collect();
            for entry in &source.entries {
                let listed = profile.source_recipe.contains(&entry.corpus_version);
                let own = kind.iter().any(|kept| kept.corpus_version == entry.corpus_version);
                assert_eq!(listed, own, "{}: corpus {}", profile.id, entry.corpus_version);
            }
        }
    }

    #[test]
    fn arm_rows_are_selected_by_library_then_name_and_typos_are_refused() {
        let row = |name: &str, library: &str| Row {
            arch: "x86_64".to_owned(),
            name: name.to_owned(),
            library: Some(library.to_owned()),
            pattern: "554889e5".to_owned(),
            length: None,
            source: None,
        };
        let rows =
            vec![row("a", "zstd"), row("shared", "zstd"), row("shared", "lz4"), row("b", "lua"), row("c", "lz4")];
        let names = |rows: &[Row]| {
            rows.iter().map(|row| format!("{}:{}", row.library.as_deref().unwrap(), row.name)).collect::<Vec<_>>()
        };

        let (kept, excluded) = select_arm_rows(rows.clone(), &[], &[]).unwrap();
        assert_eq!((kept.len(), excluded), (5, 0));
        // The library filter first: excluding "shared" then removes only zstd's row, not lz4's.
        let (kept, excluded) =
            select_arm_rows(rows.clone(), &["shared".to_owned()], &["zstd".to_owned(), "lua".to_owned()]).unwrap();
        assert_eq!(names(&kept), ["zstd:a", "lua:b"]);
        assert_eq!(excluded, 1);
        // A name only another library has, or a library with no rows, is a typo.
        assert!(select_arm_rows(rows.clone(), &["c".to_owned()], &["zstd".to_owned()]).is_err());
        assert!(select_arm_rows(rows.clone(), &[], &["zstd".to_owned(), "lau".to_owned()]).is_err());
        assert!(select_arm_rows(rows, &["missing".to_owned()], &[]).is_err());
    }

    /// A scratch repository holding copies of the bundled assets and the bundled source, committed to git so
    /// `bundle` can write its patch.
    fn scratch_repo(root: &Path) -> PathBuf {
        let repo = root.join("repo");
        std::fs::create_dir_all(repo.join(DATA).join("flywheel")).unwrap();
        for arch in ARCHES {
            for suffix in ["json.gz", "index.json"] {
                let name = format!("corpus-{arch}.{suffix}");
                std::fs::copy(workspace().join(DATA).join(&name), repo.join(DATA).join(&name)).unwrap();
            }
        }
        std::fs::copy(workspace().join(SOURCE), repo.join(SOURCE)).unwrap();
        git(&repo, &["init", "-q"]);
        commit(&repo, "assets");
        repo
    }

    fn git(repo: &Path, args: &[&str]) {
        let status = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(["-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false"])
            .args(args)
            .output()
            .unwrap();
        assert!(status.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&status.stderr));
    }

    fn commit(repo: &Path, message: &str) {
        git(repo, &["add", "."]);
        git(repo, &["commit", "-q", "-m", message]);
    }

    fn passed(stage: &str) -> GateResult {
        GateResult {
            stage: stage.to_owned(),
            passed: true,
            checks: vec![GateCheck { rule: "heldout_f1_gain".to_owned(), passed: true, detail: String::new() }],
            failing_slices: vec![],
        }
    }

    fn entry(id: &str, rows: Vec<Row>) -> PromotedEntry {
        PromotedEntry {
            revert_id: id.to_owned(),
            family: FAMILY.to_owned(),
            candidate_id: format!("c-{id}"),
            candidate_hash: rampage_api::flywheel::rows_hash(&rows),
            driving_cases: rows.iter().filter_map(|row| row.source.clone()).collect(),
            rows,
            corpus_version: "synthetic-1".to_owned(),
            split: "heldout".to_owned(),
            baseline_hash: "b".to_owned(),
            build_id: "test".to_owned(),
            gate: GateConfig::default(),
            fast: passed("fast"),
            heldout: passed("heldout"),
            heldout_reference: BTreeMap::new(),
            heldout_candidate: BTreeMap::new(),
            heldout_deltas: BTreeMap::new(),
            proposer_run: Some("scripted/round-1".to_owned()),
            promoted_unix_ms: 1,
            baseline: Some("arm:0123456789ab".to_owned()),
            require_novel_gain: Some(true),
        }
    }

    /// The synthetic version-split corpus of tests/fixtures/flywheel in `root/corpus/synthetic-1`.
    fn synthetic_corpus(root: &Path) -> PathBuf {
        let fixtures = workspace().join("tests/fixtures/flywheel");
        let corpus = root.join("corpus").join("synthetic-1");
        std::fs::create_dir_all(&corpus).unwrap();
        for entry in std::fs::read_dir(&fixtures).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|extension| extension == "elf" || extension == "o") {
                std::fs::copy(&path, corpus.join(path.file_name().unwrap())).unwrap();
            }
        }
        let digest = |file: &str| sha256_file(&corpus.join(file)).unwrap();
        let mut binaries = Vec::new();
        for (version, split) in [("1", "train"), ("2", "heldout")] {
            for program in ["a", "b"] {
                let id = format!("v{version}-{program}");
                binaries.push(json!({
                    "id": id, "program": format!("minilib/{program}"), "library": "minilib",
                    "library_version": version, "split": split, "arch": "x86_64", "compiler": "zig", "opt": "O2",
                    "stripped": format!("{id}.elf"), "twin": format!("{id}.twin.elf"),
                    "program_object": format!("prog-{program}.o"), "library_object": format!("minilib-v{version}.o"),
                    "stripped_sha256": digest(&format!("{id}.elf")), "twin_sha256": digest(&format!("{id}.twin.elf")),
                    "program_object_sha256": digest(&format!("prog-{program}.o")),
                    "library_object_sha256": digest(&format!("minilib-v{version}.o")),
                }));
            }
        }
        binaries.push(json!({
            "id": "negative", "program": "owned/negative", "library": "owned", "library_version": "1",
            "split": "negative", "arch": "x86_64", "compiler": "zig", "opt": "O2",
            "stripped": "negative.elf", "twin": "negative.twin.elf", "program_object": "negative.o",
            "stripped_sha256": digest("negative.elf"), "twin_sha256": digest("negative.twin.elf"),
            "program_object_sha256": digest("negative.o"),
        }));
        let manifest = json!({
            "schema_version": 2, "family": "libid", "name": "synthetic", "version": "synthetic-1",
            "libraries": [{"name": "minilib", "license": "Apache-2.0", "role": "target"}],
            "split": {"rule": "version", "fast_programs_per_library": 1, "max_heldout_overlap": 1.0,
                      "refuse_heldout_overlap": 1.0,
                      "refuse_heldout_overlap_reason": "a test corpus"},
            "binaries": binaries,
        });
        std::fs::write(corpus.join("manifest.json"), manifest.to_string()).unwrap();
        corpus
    }

    #[test]
    fn licences_combine_with_and_and_unknown_wins() {
        let entry = |license: Option<&str>| BundledEntry {
            id: "e".to_owned(),
            family: FAMILY.to_owned(),
            candidate_hash: "h".to_owned(),
            source_pack: String::new(),
            corpus_version: String::new(),
            promoted_baseline: None,
            proposer_run: None,
            promoted_unix_ms: 0,
            promoted_heldout_delta: None,
            bundled_heldout_delta: None,
            bundled_unix_ms: 0,
            license: license.map(str::to_owned),
            rows: vec![],
            hashes: BTreeMap::new(),
            hash_profile: None,
            replaced: None,
            accepted_loss: None,
        };
        let source = |licenses: &[Option<&str>]| BundledSource {
            schema_version: 1,
            family: FAMILY.to_owned(),
            entries: licenses.iter().map(|license| entry(*license)).collect(),
        };
        assert_eq!(source(&[]).license(), "NOASSERTION");
        assert_eq!(source(&[Some("Zlib AND MIT"), Some("MIT")]).license(), "MIT AND Zlib");
        assert_eq!(source(&[Some("MIT OR Apache-2.0"), Some("Zlib")]).license(), "(MIT OR Apache-2.0) AND Zlib");
        assert_eq!(source(&[Some("Zlib"), None]).license(), "NOASSERTION");
        assert_eq!(source(&[Some("Zlib"), Some("NOASSERTION")]).license(), "NOASSERTION");
    }

    fn decoded(path: &Path) -> String {
        rampage_signatures::SignatureDb::from_gzip(&std::fs::read(path).unwrap()).unwrap().to_json()
    }

    #[test]
    fn regenerating_adds_rows_as_the_pat_namespace_and_removing_them_restores_the_assets() {
        let root = std::env::temp_dir().join(format!("rampage-bundle-regen-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let repo = scratch_repo(&root);
        // Whatever the repository bundles already; the test adds one entry over it.
        let empty = load_source(&repo).unwrap();
        let row = Row {
            arch: "x86_64".to_owned(),
            name: "flywheel_test_function".to_owned(),
            library: Some("zlib".to_owned()),
            pattern: format!("554889e5{}5dc3", "4801c8".repeat(12)),
            length: None,
            source: None,
        };
        let mut added = empty.clone();
        added.entries.push(BundledEntry {
            id: "rv-test".to_owned(),
            family: FAMILY.to_owned(),
            candidate_hash: "h".to_owned(),
            source_pack: "test 0.1.0".to_owned(),
            corpus_version: "synthetic-1".to_owned(),
            promoted_baseline: None,
            proposer_run: None,
            promoted_unix_ms: 1,
            promoted_heldout_delta: None,
            bundled_heldout_delta: None,
            bundled_unix_ms: 2,
            license: Some("Zlib".to_owned()),
            rows: vec![row],
            hashes: BTreeMap::new(),
            hash_profile: None,
            replaced: None,
            accepted_loss: None,
        });
        let gz = repo.join(DATA).join("corpus-x86_64.json.gz");
        let index = repo.join(DATA).join("corpus-x86_64.index.json");
        let (original_json, original_index) = (decoded(&gz), std::fs::read_to_string(&index).unwrap());
        let original_records =
            rampage_signatures::SignatureDb::from_gzip(&std::fs::read(&gz).unwrap()).unwrap().pat_records();

        let regenerated = regenerate(&repo, &empty, &added).unwrap();
        let paths: Vec<&str> = regenerated.changes.iter().map(|change| change.path.as_str()).collect();
        assert_eq!(paths.len(), 3, "the x86_64 asset, its index and the source: {paths:?}");
        let x86_64 =
            regenerated.after.databases.iter().find(|database| database.arch().to_string() == "x86_64").unwrap();
        assert_eq!(x86_64.pat_records(), original_records + 1);
        for change in &regenerated.changes {
            std::fs::write(repo.join(&change.path), &change.after).unwrap();
        }
        let metadata = BundledMetadata::parse(&std::fs::read_to_string(&index).unwrap()).unwrap();
        let database = metadata.load(&std::fs::read(&gz).unwrap()).unwrap();
        assert_eq!(
            database.pat_records(),
            original_records + 1,
            "the regenerated asset loads as the bundled loader checks it"
        );
        assert!(metadata.profiles.iter().any(|profile| profile.id == "flywheel-libid-x86_64"));
        assert_eq!(load_source(&repo).unwrap(), added);

        // Regenerating again from a source that does not match the asset is refused.
        let error = regenerate(&repo, &empty, &added).err().unwrap();
        assert!(error.contains("not exactly the rows"), "{error}");

        // Removing the entry restores the database and its profiles exactly.
        let removed = regenerate(&repo, &added, &empty).unwrap();
        for change in &removed.changes {
            std::fs::write(repo.join(&change.path), &change.after).unwrap();
        }
        assert_eq!(decoded(&gz), original_json);
        let restored = std::fs::read_to_string(&index).unwrap();
        let original: Value = serde_json::from_str(&original_index).unwrap();
        let after: Value = serde_json::from_str(&restored).unwrap();
        assert_eq!(after["profiles"], original["profiles"]);
        assert_eq!(after["signatures"], original["signatures"]);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A hashed-arm entry is cut to the keys the bundled database lacks, lands in its hash entries with its own
    /// provenance profile, and comes out again exactly; the PAT namespace is untouched.
    #[test]
    fn a_hashed_arm_replaces_only_by_name_and_accepts_only_losses() {
        let mut source = BundledSource { schema_version: 1, family: FAMILY.to_owned(), entries: Vec::new() };
        assert!(check_replacement(&source, None).is_ok());
        assert!(check_replacement(&source, Some("hashes-old")).is_err());
        let mut old = serde_json::from_value::<BundledEntry>(json!({
            "id": "hashes-old", "family": FAMILY, "candidate_hash": "x", "source_pack": "p", "corpus_version": "c",
            "promoted_unix_ms": 0, "bundled_unix_ms": 0, "rows": []
        }))
        .unwrap();
        source.entries.push(old.clone());
        let error = check_replacement(&source, None).unwrap_err();
        assert!(error.contains("--replace") && error.contains("hashes-old"), "{error}");
        assert!(check_replacement(&source, Some("hashes-other")).is_err());
        assert!(check_replacement(&source, Some("hashes-old")).is_ok());
        old.id = "arm-x".to_owned();
        source.entries = vec![old];
        assert!(check_replacement(&source, None).is_ok(), "only hashed arms need naming");

        let check = |rule: &str, passed: bool| GateCheck { rule: rule.to_owned(), passed, detail: "d".to_owned() };
        let mut checks = vec![
            check("train_fp_increase", false),
            check("train_slice_regression", false),
            check("heldout_f1_gain", false),
            check("heldout_fp_increase", true),
        ];
        assert_eq!(accept_losses(&mut checks, "why"), ["train_slice_regression", "heldout_f1_gain"]);
        assert!(!checks[0].passed, "a false-positive rule is never accepted");
        assert!(checks[1].passed && checks[1].detail.contains("loss accepted: why"));
    }

    #[test]
    fn hashed_rows_join_the_hash_entries_only_where_no_key_is_held_and_come_out_again() {
        let root = std::env::temp_dir().join(format!("rampage-bundle-hashes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let repo = scratch_repo(&root);
        let shipped = load_source(&repo).unwrap();
        let gz = repo.join(DATA).join("corpus-x86.json.gz");
        let index = repo.join(DATA).join("corpus-x86.index.json");
        let (original_json, original_index) = (decoded(&gz), std::fs::read_to_string(&index).unwrap());
        let asset = rampage_signatures::SignatureDb::from_gzip(&std::fs::read(&gz).unwrap()).unwrap();
        // A key the shipped database holds of its own, not through a hashed arm already bundled.
        let bundled = shipped.hashes("x86").unwrap();
        let held = asset.hash_rows().entries.into_iter().find(|(key, _)| !bundled.entries.contains_key(key)).unwrap();

        let fresh = format!("{:064x}", 0xabcdef_u64);
        let mut rows = HashRows::default();
        rows.entries.insert(fresh.clone(), "msvc_test_function".to_owned());
        rows.entries.insert(held.0.clone(), "another_name".to_owned());
        rows.ambiguous.insert(format!("{:064x}", 0x1234_u64));
        let entry = BundledEntry {
            id: String::new(),
            family: FAMILY.to_owned(),
            candidate_hash: String::new(),
            source_pack: "flywheel hashed arm (source: archives)".to_owned(),
            corpus_version: "synthetic-1".to_owned(),
            promoted_baseline: Some("bundled".to_owned()),
            proposer_run: None,
            promoted_unix_ms: 1,
            promoted_heldout_delta: None,
            bundled_heldout_delta: None,
            bundled_unix_ms: 2,
            license: Some("LicenseRef-Test".to_owned()),
            rows: Vec::new(),
            hashes: BTreeMap::from([("x86".to_owned(), rows)]),
            replaced: None,
            accepted_loss: None,
            hash_profile: Some(HashProfile {
                library: "test runtime".to_owned(),
                target: "pc-windows-msvc".to_owned(),
                compiler: "clang-cl".to_owned(),
                optimization: "O2".to_owned(),
            }),
        };
        let added = with_hash_entry(&shipped, &repo, entry).unwrap();
        let kept = &added.entries.last().unwrap().hashes["x86"];
        assert!(added.entries.last().unwrap().id.starts_with(HASH_ARM_PREFIX));
        assert_eq!(kept.entries.len(), 1, "the key the shipped database holds is left out");
        assert_eq!(kept.ambiguous.len(), 1);

        let regenerated = regenerate(&repo, &shipped, &added).unwrap();
        assert!(regenerated.changed.contains("x86"));
        for change in &regenerated.changes {
            std::fs::write(repo.join(&change.path), &change.after).unwrap();
        }
        let metadata = BundledMetadata::parse(&std::fs::read_to_string(&index).unwrap()).unwrap();
        let database = metadata.load(&std::fs::read(&gz).unwrap()).unwrap();
        assert_eq!(database.hash_rows().entries.get(&fresh).map(String::as_str), Some("msvc_test_function"));
        assert_eq!(database.hash_rows().entries.get(&held.0), Some(&held.1), "a shipped answer never changes");
        assert_eq!(database.pat_records(), asset.pat_records());
        let profile = metadata.profiles.iter().find(|profile| profile.id == "flywheel-hashes-x86").unwrap();
        assert_eq!(profile.license, "LicenseRef-Test");
        assert!(profile.source.contains("no code"));
        assert_eq!(profile.target, "x86-pc-windows-msvc", "the architecture's own target");

        let removed = regenerate(&repo, &added, &shipped).unwrap();
        for change in &removed.changes {
            std::fs::write(repo.join(&change.path), &change.after).unwrap();
        }
        assert_eq!(decoded(&gz), original_json);
        let after: Value = serde_json::from_str(&std::fs::read_to_string(&index).unwrap()).unwrap();
        let original: Value = serde_json::from_str(&original_index).unwrap();
        assert_eq!(after["profiles"], original["profiles"]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn bundling_a_synthetic_pack_passes_the_gate_and_writes_a_patch_and_removing_it_reverts() {
        let root = std::env::temp_dir().join(format!("rampage-bundle-run-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let repo = scratch_repo(&root);
        let corpus = synthetic_corpus(&root);
        let flywheel = root.clone();

        // The pack: the deterministic arm's rows for minilib, as one promoted entry.
        let engine = Engine::new(Corpus::open(&corpus).unwrap(), Paths::new(flywheel.clone()), 1);
        let arm = rampage_api::flywheel::arm(&engine, 32).unwrap();
        assert!(!arm.rows.is_empty());
        let pack_paths = Paths::new(root.join("packs"));
        let set = PromotedSet {
            schema_version: 1,
            family: FAMILY.to_owned(),
            entries: vec![entry("rv-synthetic", arm.rows.clone())],
        };
        set.save(&pack_paths, "Apache-2.0").unwrap();
        let pack = pack_paths.promoted(FAMILY);

        // Merging refuses unknown entries and skips bundled ones. `empty` is what the repository bundles already.
        let empty = load_source(&repo).unwrap();
        let bundled = empty.entries.len();
        assert!(merged(&empty, &pack, &["rv-nope".to_owned()]).is_err());
        let (once, added) = merged(&empty, &pack, &[]).unwrap();
        assert_eq!(added, ["rv-synthetic"]);
        assert!(merged(&once, &pack, &[]).unwrap().1.is_empty());

        let args = |from: Option<PathBuf>, remove: Option<String>, label: &str, patch_only: bool| BundleArgs {
            from,
            arm: false,
            arm_exclude: vec![],
            arm_library: vec![],
            call_graph: false,
            hash_arm: false,
            hash_source: None,
            hash_names: HashNames::All,
            hash_provenance: None,
            hashes_from: None,
            refresh_index: false,
            entries: vec![],
            remove,
            corpus: Some(corpus.clone()),
            repository_root: Some(repo.clone()),
            flywheel_dir: Some(flywheel.clone()),
            gate: None,
            require_novel_gain: None,
            workers: 1,
            patch_only,
            final_reason: None,
            label: Some(label.to_owned()),
            replace: None,
            accept_loss: None,
        };
        let gz = repo.join(DATA).join("corpus-x86_64.json.gz");
        let original = decoded(&gz);

        // --patch-only: the gate passes, the patch is written and the tree is left as it was.
        assert_eq!(run(args(Some(pack.clone()), None, "patch", true)).unwrap(), ExitCode::SUCCESS);
        let summary: Value =
            serde_json::from_str(&std::fs::read_to_string(flywheel.join("bundle/patch/summary.json")).unwrap())
                .unwrap();
        assert_eq!(summary["passed"], true, "{summary}");
        assert!(summary["deltas"]["heldout"]["tp"].as_i64().unwrap() > 0, "{summary}");
        assert_eq!(summary["deltas"]["heldout"]["fp"], 0);
        assert_eq!(summary["deltas"]["negative"]["fp"].as_i64().unwrap_or(0), 0, "no name on the negatives");
        let patch = std::fs::read_to_string(flywheel.join("bundle/patch/change.patch")).unwrap();
        assert!(patch.contains("GIT binary patch") && patch.contains(SOURCE), "{}", &patch[..patch.len().min(400)]);
        assert_eq!(decoded(&gz), original, "--patch-only restores the working tree");
        assert_eq!(load_source(&repo).unwrap().entries.len(), bundled);

        // The patch applies cleanly to the clean tree.
        let check = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["apply", "--check", "--binary"])
            .arg(flywheel.join("bundle/patch/change.patch"))
            .output()
            .unwrap();
        assert!(check.status.success(), "{}", String::from_utf8_lossy(&check.stderr));

        // Without it, the change stays in the tree, commit-ready, with the gate's delta recorded per entry.
        assert_eq!(run(args(Some(pack.clone()), None, "apply", false)).unwrap(), ExitCode::SUCCESS);
        let source = load_source(&repo).unwrap();
        assert_eq!(source.entries.len(), bundled + 1);
        let synthetic = source.entries.iter().find(|entry| entry.id == "rv-synthetic").unwrap();
        assert!(synthetic.bundled_heldout_delta.as_ref().is_some_and(|delta| delta.tp > 0));
        assert_ne!(decoded(&gz), original);

        // An uncommitted bundle blocks the next one: its patch would carry both.
        let dirty = run(args(None, Some("rv-synthetic".to_owned()), "dirty", false)).unwrap_err();
        assert!(dirty.contains("uncommitted changes"), "{dirty}");
        commit(&repo, "bundle rv-synthetic");

        // --remove takes it out by provenance id and restores the database.
        assert_eq!(run(args(None, Some("rv-synthetic".to_owned()), "remove", false)).unwrap(), ExitCode::SUCCESS);
        assert_eq!(load_source(&repo).unwrap().entries.len(), bundled);
        assert_eq!(decoded(&gz), original);
        assert!(run(args(None, Some("rv-synthetic".to_owned()), "again", false)).is_err(), "nothing left to remove");
        let _ = std::fs::remove_dir_all(&root);
    }
}
