//! The evaluator: truth and baseline analysis per corpus binary, both cached on disk, and identification of each
//! binary's discovered functions under a candidate's layers, re-run only where a layer could change an answer.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use rampage_arch::Arch;
use rampage_loaders::Binary;
use rampage_signatures::{
    MaskContext, SignatureDb, canonical_functions, canonical_name, identify_program_sources, named_functions,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::corpus::{Corpus, CorpusBinary};
use super::{FlywheelError, Paths, hex, write_atomic};
use crate::{Packs, Project};

/// The origin of truth functions no target library object defines: libc and the compiler runtime.
pub const RUNTIME: &str = "runtime";

/// Bumped when the cached truth or baseline format or meaning changes, so old entries are not reused.
const CACHE_FORMAT: &str = "flywheel-cache-v4";
/// Bumped when the meaning of truth read from a PDB changes (names, aliases, origins), so old entries are not reused.
const PDB_TRUTH_FORMAT: &str = "pdb-truth-v3";
/// Largest `library_names` file read.
const MAX_LIBRARY_NAMES_BYTES: u64 = 64 * 1024 * 1024;

/// One truth function: its name in the symbolized twin and where it comes from.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TruthFunction {
    pub name: String,
    /// The library that defines it, or `runtime` (libc, compiler runtime) when the library object does not.
    pub origin: String,
    /// PDB truth only: the address's other public names, in the same spelling. Each is as right as `name`: the
    /// image gives the address every one of them (`write` and `_write`, the UCRT's POSIX alias and its definition).
    /// ELF truth has none, so there an alias of a folded body still counts as wrong.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
}

impl TruthFunction {
    /// Whether `name` names this function: its canonical name or, for PDB truth, another public name of it.
    pub fn is_named(&self, name: &str) -> bool {
        self.name == name || self.aliases.iter().any(|alias| alias == name)
    }
}

/// How one scored address came out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Correct,
    /// A name at a truth function that is not its name: a false positive and a miss at once.
    Wrong,
    /// A truth function without a name.
    Missed,
    /// A name where the truth has no library function (the program's own code, or no function).
    Spurious,
}

/// One corpus binary ready to evaluate.
pub struct Loaded {
    pub binary: Binary,
    pub image: MaskContext,
    pub truth: BTreeMap<u64, TruthFunction>,
    /// Each discovered function with a body: start and exclusive end.
    pub functions: Vec<(u64, u64)>,
    /// The names the bundled databases and call graph alone give: the cached baseline.
    pub baseline: BTreeMap<u64, String>,
    /// Each discovered function's call targets in call-site order, for call-graph propagation.
    pub calls: BTreeMap<u64, Vec<u64>>,
    /// The names the stripped binary already has (loader symbols, exports), which seed propagation as in the product.
    pub existing: BTreeMap<u64, String>,
}

impl Loaded {
    /// The discovered functions' bodies, as identification hashes them.
    pub fn bodies(&self) -> Vec<(u64, &[u8])> {
        self.functions
            .iter()
            .filter_map(|&(start, end)| Some((start, self.binary.read(start, end.checked_sub(start)?)?)))
            .collect()
    }

    pub fn body(&self, start: u64) -> Option<&[u8]> {
        let index = self.functions.binary_search_by_key(&start, |&(start, _)| start).ok()?;
        let (start, end) = self.functions[index];
        self.binary.read(start, end.checked_sub(start)?)
    }

    /// Each scored address's outcome under `names`.
    pub fn outcomes(&self, names: &BTreeMap<u64, String>) -> BTreeMap<u64, Outcome> {
        let mut outcomes = BTreeMap::new();
        for (address, truth) in &self.truth {
            let outcome = match names.get(address) {
                Some(name) if truth.is_named(name) => Outcome::Correct,
                Some(_) => Outcome::Wrong,
                None => Outcome::Missed,
            };
            outcomes.insert(*address, outcome);
        }
        for address in names.keys().filter(|address| !self.truth.contains_key(address)) {
            outcomes.insert(*address, Outcome::Spurious);
        }
        outcomes
    }

    pub fn discovered(&self, address: u64) -> bool {
        self.functions.binary_search_by_key(&address, |&(start, _)| start).is_ok()
    }

    /// The discovered function at `address` as scheme 2 masks it (`..` for position-dependent bytes), `None` when
    /// there is none or it fails the confidence gate: the pattern a row for it starts from.
    pub fn masked(&self, address: u64) -> Option<Vec<Option<u8>>> {
        let body = self.body(address)?;
        rampage_signatures::masked_body_in(&self.binary.target(), &self.image, body, address)
    }
}

/// A layer of signature databases over the bundled ones, as a candidate or the promoted pack contributes it.
pub struct Layer {
    pub name: String,
    pub databases: Vec<SignatureDb>,
    /// When every database is pattern-only, the patterns (architecture, wildcarded bytes): a body none of them
    /// matches cannot get a new name from this layer, so a binary without such a body keeps its baseline answers.
    pub patterns: Option<Vec<(Arch, Vec<Option<u8>>)>>,
}

impl Layer {
    fn could_change(&self, arch: Arch, loaded: &Loaded) -> bool {
        let Some(patterns) = &self.patterns else { return true };
        let relevant: Vec<&Vec<Option<u8>>> =
            patterns.iter().filter(|(pattern_arch, _)| *pattern_arch == arch).map(|(_, bytes)| bytes).collect();
        if relevant.is_empty() {
            return false;
        }
        loaded.bodies().iter().any(|(_, body)| relevant.iter().any(|pattern| pattern_matches(pattern, body)))
    }
}

/// Whether `body` has exactly `pattern`'s length and every fixed byte.
pub fn pattern_matches(pattern: &[Option<u8>], body: &[u8]) -> bool {
    pattern.len() == body.len() && pattern.iter().zip(body).all(|(want, have)| want.is_none_or(|want| want == *have))
}

/// A masked body as a signature sees it: its architecture and canonical pattern (`format_pattern`).
pub type BodyKey = (String, String);

/// Signature databases (one per architecture) and a call graph standing in for the bundled ones: regenerated bundled
/// assets measured before they are compiled in (`rampage-eval bundle`).
#[derive(Debug, Clone)]
pub struct Bundled {
    pub databases: Vec<SignatureDb>,
    pub call_graph: Option<rampage_signatures::CallGraph>,
}

/// The call graph identification propagates with on `binary`, as production chooses it
/// (`rampage_signatures::bundled_call_graph_for`): the embedded firmware graph where the embedded set applies, else
/// the host-library graph, which a `candidate` bundle replaces (as it replaces the corpus, not the embedded layer).
fn identification_call_graph<'a>(
    binary: &rampage_loaders::Binary,
    candidate: Option<&'a Bundled>,
) -> Option<&'a rampage_signatures::CallGraph> {
    match candidate {
        Some(_) if rampage_signatures::bundled_embedded_for(binary).is_some() => {
            rampage_signatures::bundled_embedded_call_graph()
        }
        Some(candidate) => candidate.call_graph.as_ref(),
        None => rampage_signatures::bundled_call_graph_for(binary),
    }
}

/// What identification reads from one binary besides the databases: its image, discovered bodies, call sequences
/// and loader names.
pub(super) struct Parts<'a> {
    pub binary: &'a Binary,
    pub image: &'a MaskContext,
    pub bodies: &'a [(u64, &'a [u8])],
    pub calls: &'a BTreeMap<u64, Vec<u64>>,
    pub existing: &'a BTreeMap<u64, String>,
}

/// The names `layers` over the bundled databases (or `bundled`) give one binary's discovered functions, then the
/// names `graph` propagates, leaving out sequences seen only in the excluded build: production identification, with
/// the call graph chosen by the caller.
pub(super) fn identify_parts(
    parts: &Parts<'_>,
    layers: &[Layer],
    bundled: Option<&Bundled>,
    graph: Option<(&rampage_signatures::CallGraph, Option<&str>)>,
) -> BTreeMap<u64, String> {
    let arch = parts.binary.arch;
    let mut databases: Vec<&SignatureDb> = layers
        .iter()
        .flat_map(|layer| layer.databases.iter().filter(move |database| database.arch() == arch))
        .collect();
    match bundled {
        Some(bundled) => databases.extend(bundled.databases.iter().find(|database| database.arch() == arch)),
        None => databases.extend(rampage_signatures::bundled_ref(arch)),
    }
    // Layered as production identification layers it: the embedded firmware set after the corpus, for
    // firmware-like targets only (a candidate bundle replaces the corpus, not the embedded set).
    databases.extend(rampage_signatures::bundled_embedded_for(parts.binary));
    let names = identify_program_sources(&databases, &parts.binary.target(), parts.image, parts.bodies);
    let mut names: BTreeMap<u64, String> =
        names.into_iter().map(|(address, (_, name))| (address, name.into_owned())).collect();
    // As the product's identification does: the call graph names callees of named functions, never a name the
    // image reaches through a DLL.
    if let Some((graph, exclude)) = graph {
        let refuse = crate::signatures::dynamically_linked_names(&databases, parts.image);
        let added = crate::signatures::call_graph_names_excluding(
            graph,
            &arch.to_string(),
            parts.calls,
            &names,
            parts.existing,
            exclude,
            &refuse,
        );
        for (address, name) in added {
            names.entry(address).or_insert(name);
        }
    }
    names
}

/// The names one evaluation gave each binary.
#[derive(Debug, Clone)]
pub struct Proposals {
    pub names: BTreeMap<usize, BTreeMap<u64, String>>,
    /// Binaries identified again rather than answered from the baseline.
    pub reidentified: usize,
    pub elapsed_ms: u64,
}

/// Loads corpus binaries on demand, caching truth and baseline on disk, and evaluates layers over them.
pub struct Engine {
    pub corpus: Corpus,
    pub paths: Paths,
    workers: usize,
    loaded: Vec<OnceLock<Result<Arc<Loaded>, String>>>,
    /// The training material overlap and novelty compare with ([`Engine::with_coverage`]).
    coverage: super::arm::ArmSource,
    /// The training split's masked library bodies, once computed.
    training: OnceLock<Result<Arc<BTreeSet<BodyKey>>, String>>,
    /// The training archives' relocation-exact bodies, once read (only when `coverage` includes archives).
    archive_cover: OnceLock<Result<Arc<ArchiveCover>, String>>,
    /// Per held-out binary: each target-library truth function and whether its body is novel.
    novelty: Vec<OnceLock<Arc<BTreeMap<u64, bool>>>>,
    /// The build whose cached discovery (function extents, call sequences, loader names) is used in place of this
    /// build's: a source-change gate identifies with the candidate's matcher on the base build's discovery.
    discovery_key: Option<String>,
    /// Where that discovery is cached, when not in this engine's own cache directory (read only).
    discovery_dir: Option<PathBuf>,
}

/// Counters of one engine's cache use, for timing reports.
#[derive(Debug, Default, Clone, Serialize)]
pub struct LoadReport {
    pub binaries: usize,
    pub truth_cached: usize,
    pub baseline_cached: usize,
    pub analysed: usize,
    pub elapsed_ms: u64,
}

impl Engine {
    pub fn new(corpus: Corpus, paths: Paths, workers: usize) -> Engine {
        let loaded = corpus.manifest.binaries.iter().map(|_| OnceLock::new()).collect();
        let novelty = corpus.manifest.binaries.iter().map(|_| OnceLock::new()).collect();
        let coverage = super::arm::ArmSource::default_for(&corpus);
        Engine {
            corpus,
            paths,
            workers: workers.max(1),
            loaded,
            coverage,
            training: OnceLock::new(),
            archive_cover: OnceLock::new(),
            novelty,
            discovery_key: None,
            discovery_dir: None,
        }
    }

    /// Compares held-out bodies with `source`'s training material for overlap and novelty: the training binaries'
    /// masked bodies, the training archives' relocation-exact bodies, or both (by default the arm's default source,
    /// [`super::arm::ArmSource::default_for`]). Set it to the arm's source before anything is scored.
    pub fn with_coverage(mut self, source: super::arm::ArmSource) -> Engine {
        self.coverage = source;
        self
    }

    /// The training material overlap and novelty compare with.
    pub fn coverage(&self) -> super::arm::ArmSource {
        self.coverage
    }

    /// Uses the discovery another build cached (its [`super::build_id`]) instead of analysing with this one; a binary
    /// that build has not analysed is then an error, never analysed again.
    pub fn with_discovery_key(mut self, key: &str) -> Engine {
        self.discovery_key = Some(key.to_owned());
        self
    }

    /// Reads the discovery from the cache directory `dir` (another engine's [`Paths::cache`]) instead of this
    /// engine's own; truth is still cached in this engine's directory.
    pub fn with_discovery_dir(mut self, dir: PathBuf) -> Engine {
        self.discovery_dir = Some(dir);
        self
    }

    /// The build whose cached discovery this engine reads: [`Engine::with_discovery_key`]'s, else this build's.
    pub fn discovery_key(&self) -> &str {
        self.discovery_key.as_deref().unwrap_or_else(|| super::build_id())
    }

    pub fn workers(&self) -> usize {
        self.workers
    }

    pub fn binary(&self, index: usize) -> &CorpusBinary {
        &self.corpus.manifest.binaries[index]
    }

    /// The loaded binary at `index`.
    pub fn get(&self, index: usize) -> Result<Arc<Loaded>, FlywheelError> {
        self.loaded[index]
            .get_or_init(|| self.load(index).map(Arc::new).map_err(|error| error.to_string()))
            .clone()
            .map_err(FlywheelError::Corpus)
    }

    /// Loads every binary of `indices` with the configured workers, reporting what came from the caches.
    pub fn load_all(&self, indices: &[usize]) -> Result<LoadReport, FlywheelError> {
        let started = Instant::now();
        let pending: Vec<usize> = indices.iter().copied().filter(|&index| self.loaded[index].get().is_none()).collect();
        let before = self.cache_counts(&pending);
        self.parallel(&pending, |index| self.get(index).map(|_| ()))?;
        let after = self.cache_counts(&pending);
        Ok(LoadReport {
            binaries: pending.len(),
            truth_cached: before.0,
            baseline_cached: before.1,
            analysed: after.1.saturating_sub(before.1),
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    fn cache_counts(&self, indices: &[usize]) -> (usize, usize) {
        let truth = indices.iter().filter(|&&index| self.truth_path(index).is_file()).count();
        let baseline =
            indices.iter().filter(|&&index| self.baseline_path(index).is_ok_and(|path| path.is_file())).count();
        (truth, baseline)
    }

    /// Runs `work` over `indices` with at most the configured number of threads, stopping at the first error.
    pub fn parallel<T: Send>(
        &self,
        indices: &[usize],
        work: impl Fn(usize) -> Result<T, FlywheelError> + Sync,
    ) -> Result<Vec<T>, FlywheelError> {
        let next = std::sync::atomic::AtomicUsize::new(0);
        let results: Vec<std::sync::Mutex<Option<Result<T, FlywheelError>>>> =
            indices.iter().map(|_| std::sync::Mutex::new(None)).collect();
        std::thread::scope(|scope| {
            for _ in 0..self.workers.min(indices.len().max(1)) {
                scope.spawn(|| {
                    loop {
                        let position = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(&index) = indices.get(position) else { break };
                        let result = work(index);
                        let failed = result.is_err();
                        *results[position].lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(result);
                        if failed {
                            next.store(indices.len(), std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                });
            }
        });
        let mut out = Vec::with_capacity(indices.len());
        for slot in results {
            match slot.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner) {
                Some(Ok(value)) => out.push(value),
                Some(Err(error)) => return Err(error),
                None => {}
            }
        }
        if out.len() != indices.len() {
            return Err(FlywheelError::Corpus("an evaluation worker stopped early".to_owned()));
        }
        Ok(out)
    }

    /// Identifies every binary of `indices` under `layers` over the bundled databases. A binary none of the layers
    /// could change keeps its cached baseline answers without being identified again.
    pub fn propose(&self, indices: &[usize], layers: &[Layer]) -> Result<Proposals, FlywheelError> {
        self.propose_in(indices, layers, None)
    }

    /// [`Engine::propose`] with `bundled` standing in for the bundled databases: then every binary is identified
    /// again, since the cached baseline is the compiled-in databases' answer.
    pub fn propose_in(
        &self,
        indices: &[usize],
        layers: &[Layer],
        bundled: Option<&Bundled>,
    ) -> Result<Proposals, FlywheelError> {
        let started = Instant::now();
        let results = self.parallel(indices, |index| {
            let loaded = self.get(index)?;
            let arch = loaded.binary.arch;
            if bundled.is_none() && !layers.iter().any(|layer| layer.could_change(arch, &loaded)) {
                return Ok((index, loaded.baseline.clone(), false));
            }
            Ok((index, self.identify(&loaded, layers, bundled), true))
        })?;
        let reidentified = results.iter().filter(|(_, _, again)| *again).count();
        Ok(Proposals {
            names: results.into_iter().map(|(index, names, _)| (index, names)).collect(),
            reidentified,
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    /// The names `layers` over the bundled databases (or `bundled`) give one binary's discovered functions.
    fn identify(&self, loaded: &Loaded, layers: &[Layer], bundled: Option<&Bundled>) -> BTreeMap<u64, String> {
        let graph = identification_call_graph(&loaded.binary, bundled).map(|graph| (graph, None));
        identify_parts(
            &Parts {
                binary: &loaded.binary,
                image: &loaded.image,
                bodies: &loaded.bodies(),
                calls: &loaded.calls,
                existing: &loaded.existing,
            },
            layers,
            bundled,
            graph,
        )
    }

    /// The names under `layers`, where `layers` are the layers `before` was proposed under plus the rows of
    /// `delta`: a binary none of `delta`'s patterns can match keeps its answers from `before`, since every body's
    /// match is then the same. Exact, and much cheaper than [`Engine::propose`] when the reference layers are large
    /// (the deterministic arm) and the candidate is a few rows.
    pub fn propose_delta(
        &self,
        indices: &[usize],
        layers: &[Layer],
        before: &Proposals,
        delta: &Layer,
    ) -> Result<Proposals, FlywheelError> {
        let started = Instant::now();
        let results = self.parallel(indices, |index| {
            let loaded = self.get(index)?;
            if let Some(names) = before.names.get(&index)
                && !delta.could_change(loaded.binary.arch, &loaded)
            {
                return Ok((index, names.clone(), false));
            }
            Ok((index, self.identify(&loaded, layers, None), true))
        })?;
        let reidentified = results.iter().filter(|(_, _, again)| *again).count();
        Ok(Proposals {
            names: results.into_iter().map(|(index, names, _)| (index, names)).collect(),
            reidentified,
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    fn load(&self, index: usize) -> Result<Loaded, FlywheelError> {
        let entry = self.binary(index);
        let stripped_path = self.corpus.path(&entry.stripped);
        let binary = Binary::open(&stripped_path).map_err(|error| FlywheelError::io_text(&stripped_path, error))?;
        if binary.arch.to_string() != entry.arch {
            return Err(FlywheelError::Corpus(format!(
                "{}: the binary is {}, the manifest says {}",
                entry.id, binary.arch, entry.arch
            )));
        }
        let truth = self.truth(index, &binary)?;
        let (functions, baseline, calls, existing) = self.baseline(index)?;
        let image = MaskContext::from_binary(&binary);
        Ok(Loaded { binary, image, truth, functions, baseline, calls, existing })
    }

    fn truth_path(&self, index: usize) -> PathBuf {
        let entry = self.binary(index);
        let mut hasher = Sha256::new();
        for part in [
            CACHE_FORMAT,
            &entry.stripped_sha256,
            &entry.twin_sha256,
            entry.program_object_sha256.as_deref().unwrap_or(""),
            entry.library_object_sha256.as_deref().unwrap_or(""),
            &entry.library,
            &entry.program_names.join("\n"),
        ] {
            hasher.update(part.as_bytes());
            hasher.update([0]);
        }
        // Only PE twins have these: ELF truth keeps the cache key it had before they existed.
        for part in [&entry.twin_pdb_sha256, &entry.library_names_sha256].into_iter().flatten() {
            hasher.update(PDB_TRUTH_FORMAT.as_bytes());
            hasher.update(part.as_bytes());
            hasher.update([0]);
        }
        self.paths.cache().join("truth").join(format!("{}.json", hex(&hasher.finalize())))
    }

    /// The binary's library functions from its symbolized twin, cached by the hashes of the files it comes from.
    fn truth(&self, index: usize, stripped: &Binary) -> Result<BTreeMap<u64, TruthFunction>, FlywheelError> {
        let path = self.truth_path(index);
        if let Ok(text) = std::fs::read_to_string(&path)
            && let Ok(cached) = serde_json::from_str::<CachedTruth>(&text)
        {
            return Ok(cached.functions.into_iter().map(|function| (function.address, function.truth)).collect());
        }
        let entry = self.binary(index);
        let truth = derive_truth(&self.corpus, entry, stripped)?;
        let cached = CachedTruth {
            binary: entry.id.clone(),
            functions: truth
                .iter()
                .map(|(&address, truth)| CachedTruthFunction { address, truth: truth.clone() })
                .collect(),
        };
        write_atomic(&path, serde_json::to_string(&cached).map_err(FlywheelError::json)?.as_bytes())?;
        Ok(truth)
    }

    fn baseline_path(&self, index: usize) -> Result<PathBuf, FlywheelError> {
        let entry = self.binary(index);
        let arch: Arch = entry.arch.parse().map_err(FlywheelError::Corpus)?;
        let mut hasher = Sha256::new();
        for part in [CACHE_FORMAT, &entry.stripped_sha256, &bundled_hash(arch), self.discovery_key()] {
            hasher.update(part.as_bytes());
            hasher.update([0]);
        }
        let cache = self.discovery_dir.clone().unwrap_or_else(|| self.paths.cache());
        Ok(cache.join("baseline").join(format!("{}.json", hex(&hasher.finalize()))))
    }

    /// Discovery and bundled-only identification of the stripped binary, through the same project analysis and
    /// identification the API serves, cached by (binary hash, bundled database hash, rampage build id).
    pub(super) fn baseline(&self, index: usize) -> Result<Baseline, FlywheelError> {
        let path = self.baseline_path(index)?;
        if let Ok(text) = std::fs::read_to_string(&path)
            && let Ok(cached) = serde_json::from_str::<CachedBaseline>(&text)
        {
            return Ok((
                cached.functions,
                cached.names.into_iter().collect(),
                cached.calls.into_iter().collect(),
                cached.existing.into_iter().collect(),
            ));
        }
        let entry = self.binary(index);
        if let Some(key) = &self.discovery_key {
            return Err(FlywheelError::Corpus(format!(
                "{}: no discovery cached by build {key} at {}",
                entry.id,
                path.display()
            )));
        }
        let stripped_path = self.corpus.path(&entry.stripped);
        let started = Instant::now();
        let binary = Binary::open(&stripped_path).map_err(|error| FlywheelError::io_text(&stripped_path, error))?;
        let project = Project::new(binary);
        // Only the bundled databases: never a pack from the environment.
        project.set_packs(Arc::new(Packs::default()));
        let analysis = project.analysis().map_err(|error| FlywheelError::Corpus(format!("{}: {error}", entry.id)))?;
        let mut functions: Vec<(u64, u64)> = analysis
            .program
            .functions
            .iter()
            .filter(|function| function.body(&project.binary).is_some())
            .map(|function| (function.address, function.end()))
            .collect();
        functions.sort_unstable();
        functions.dedup_by_key(|(start, _)| *start);
        let calls = crate::signatures::call_sequences(&project.binary, &analysis.program);
        let existing = project.existing_names(&analysis.program);
        let application = project
            .identify_functions(None, true, false)
            .map_err(|error| FlywheelError::Corpus(format!("{}: {error}", entry.id)))?;
        let names: BTreeMap<u64, String> =
            application.matches.into_iter().map(|matched| (matched.address, matched.name)).collect();
        let cached = CachedBaseline {
            binary: entry.id.clone(),
            analysis_ms: started.elapsed().as_millis() as u64,
            functions: functions.clone(),
            names: names.iter().map(|(&address, name)| (address, name.clone())).collect(),
            calls: calls.iter().map(|(&address, targets)| (address, targets.clone())).collect(),
            existing: existing.iter().map(|(&address, name)| (address, name.clone())).collect(),
        };
        write_atomic(&path, serde_json::to_string(&cached).map_err(FlywheelError::json)?.as_bytes())?;
        Ok((functions, names, calls, existing))
    }
}

/// Discovered extents, the bundled-only names, the call sequences and the existing names of one binary.
pub(super) type Baseline = (Vec<(u64, u64)>, BTreeMap<u64, String>, BTreeMap<u64, Vec<u64>>, BTreeMap<u64, String>);

#[derive(Serialize, Deserialize)]
struct CachedTruth {
    binary: String,
    functions: Vec<CachedTruthFunction>,
}

#[derive(Serialize, Deserialize)]
struct CachedTruthFunction {
    address: u64,
    #[serde(flatten)]
    truth: TruthFunction,
}

#[derive(Serialize, Deserialize)]
struct CachedBaseline {
    binary: String,
    analysis_ms: u64,
    functions: Vec<(u64, u64)>,
    names: Vec<(u64, String)>,
    calls: Vec<(u64, Vec<u64>)>,
    existing: Vec<(u64, String)>,
}

/// The SHA-256 of the bundled signature asset for `arch` (empty when none ships) and of the bundled call graph,
/// part of the baseline key.
pub fn bundled_hash(arch: Arch) -> String {
    let database = match SignatureDb::bundled_metadata(arch) {
        Ok(Some(metadata)) => metadata.gzip_sha256.clone(),
        Ok(None) => "none".to_owned(),
        Err(_) => "invalid".to_owned(),
    };
    format!("{database}+{}", hex(&Sha256::digest(rampage_signatures::callgraph::BUNDLED_BYTES)))
}

/// Every function of the symbolized twin except the program's own, each tagged with the library that defines
/// it and named as [`canonical_name`] spells it: the existing strip-and-compare truth (`rampage-eval truth --library <twin> --program <object>`), after
/// checking that every truth function's bytes are identical in the stripped binary.
fn derive_truth(
    corpus: &Corpus,
    entry: &CorpusBinary,
    stripped: &Binary,
) -> Result<BTreeMap<u64, TruthFunction>, FlywheelError> {
    let open = |relative: &str| -> Result<Binary, FlywheelError> {
        let path = corpus.path(relative);
        Binary::open(&path).map_err(|error| FlywheelError::io_text(&path, error))
    };
    let twin = open(&entry.twin)?;
    if let Some(pdb) = &entry.twin_pdb {
        return derive_pdb_truth(corpus, entry, stripped, &twin, pdb);
    }
    for symbol in named_functions(&twin) {
        let ours = twin.read(symbol.address, symbol.size);
        if ours.is_none() || ours != stripped.read(symbol.address, symbol.size) {
            return Err(FlywheelError::Corpus(format!(
                "{}: the stripped binary is not a twin: {} at {:#x} differs",
                entry.id, symbol.name, symbol.address
            )));
        }
    }
    let names =
        |binary: &Binary| -> BTreeSet<String> { named_functions(binary).map(|symbol| symbol.name.clone()).collect() };
    let mut program: BTreeSet<String> = entry.program_names.iter().cloned().collect();
    if let Some(object) = &entry.program_object {
        program.extend(names(&open(object)?));
    }
    let library = match &entry.library_object {
        Some(object) => Some(names(&open(object)?)),
        None => None,
    };
    let mut aliases: BTreeMap<u64, Vec<&str>> = BTreeMap::new();
    for symbol in named_functions(&twin) {
        aliases.entry(symbol.address).or_default().push(symbol.name.as_str());
    }
    let mut truth = BTreeMap::new();
    for (address, symbol) in canonical_functions(&twin) {
        let aliases = aliases.get(&address).map(Vec::as_slice).unwrap_or_default();
        // Any alias of a program function marks the address as program code.
        if aliases.iter().any(|alias| program.contains(*alias)) {
            continue;
        }
        let origin = match &library {
            Some(library) if aliases.iter().any(|alias| library.contains(*alias)) => entry.library.clone(),
            _ => RUNTIME.to_owned(),
        };
        // Spelled as identification reports names: without Zig's build-local declaration counters.
        let name = canonical_name(&symbol.name).into_owned();
        truth.insert(address, TruthFunction { name, origin, aliases: Vec::new() });
    }
    Ok(truth)
}

/// The truth of a PE twin from its PDB (GUID and age checked against the twin), the PE counterpart of
/// [`derive_truth`]'s symbol-table truth (docs/flywheel.md, "Windows corpus"):
///
/// - Every address a procedure or function public names is a function; identical-code folding leaves several
///   names at one address, all aliases of one function.
/// - Names compare in one spelling, [`pdb_aliases`]: public (linkage) names with 32-bit x86's C decoration removed
///   (`_strlen`, `_f@4` and `@f@8` read as `strlen` and `f`), decorated C++ names (`?...`) as they are, and procedure
///   names as the compiler wrote them. Program and library names are read in the same spelling.
/// - The canonical name is one of the address's public names in that spelling (a procedure name only when no public
///   names it), the one [`rampage_signatures::alias_rank`] prefers, as for ELF aliases.
/// - The origin of an address is the first `library_names` origin whose archives one of its procedures was linked
///   from, else the first that defines one of its names, else `runtime`.
/// - An address any of whose names, or whose procedure's module, the program's object defines is the program's own
///   and not scored, unless a library defines it too: an inline header function both the program's object and a
///   runtime archive hold (the linker kept one copy), or a program function identical-code folding merged with a
///   library one. Then it is `runtime` (scored, not gated) under its library-side public names, so a library name
///   found there is no false positive.
fn derive_pdb_truth(
    corpus: &Corpus,
    entry: &CorpusBinary,
    stripped: &Binary,
    twin: &Binary,
    pdb: &str,
) -> Result<BTreeMap<u64, TruthFunction>, FlywheelError> {
    let pdb_path = corpus.path(pdb);
    let (records, _) = rampage_loaders::pdb::matched_function_records(twin, &pdb_path)
        .map_err(|error| FlywheelError::io_text(&pdb_path, error))?;
    let x86 = twin.arch == Arch::X86;
    let spell = |name: &str| rampage_loaders::pdb::undecorated_linkage_name(name, x86).to_owned();
    let mut program: BTreeSet<String> = entry.program_names.iter().map(|name| spell(name)).collect();
    let mut program_module = None;
    if let Some(object) = &entry.program_object {
        let path = corpus.path(object);
        let binary = Binary::open(&path).map_err(|error| FlywheelError::io_text(&path, error))?;
        program.extend(named_functions(&binary).map(|symbol| spell(&symbol.name)));
        program_module = Path::new(object).file_name().map(|name| name.to_string_lossy().into_owned());
    }
    let libraries = match &entry.library_names {
        Some(file) => read_library_names(&corpus.path(file), &spell)?,
        None => Vec::new(),
    };
    let mut truth = BTreeMap::new();
    for record in &records {
        let size = record.size.unwrap_or(1);
        let ours = twin.read(record.address, size);
        if ours.is_none() || ours != stripped.read(record.address, size) {
            return Err(FlywheelError::Corpus(format!(
                "{}: the stripped binary is not a twin: the function at {:#x} differs",
                entry.id, record.address
            )));
        }
        let program = ProgramNames { names: &program, module: program_module.as_deref() };
        if let Some(function) = pdb_truth_function(record, &program, &libraries, x86) {
            truth.insert(record.address, function);
        }
    }
    Ok(truth)
}

/// What the program's object defines: its function names, in truth's spelling, and its file name.
struct ProgramNames<'a> {
    names: &'a BTreeSet<String>,
    module: Option<&'a str>,
}

/// The truth of one PDB function (see [`derive_pdb_truth`]), or `None` for the program's own code.
fn pdb_truth_function(
    record: &rampage_loaders::pdb::PdbFunctionRecord,
    program: &ProgramNames<'_>,
    libraries: &[LibraryNames],
    x86: bool,
) -> Option<TruthFunction> {
    let record_names = pdb_aliases(record, x86);
    // By the archive a procedure's module was linked from first, which also places a function only a procedure
    // record names (a static C++ function, whose archive symbol is decorated); by name when no procedure says.
    let archives: BTreeSet<&str> = record.objects.iter().filter_map(|object| file_name(object)).collect();
    let library = libraries
        .iter()
        .find(|library| library.archives.iter().any(|archive| archives.contains(archive.as_str())))
        .or_else(|| libraries.iter().find(|library| record_names.iter().any(|name| library.names.contains(name))));
    let module_is_program =
        program.module.is_some_and(|program| record.modules.iter().any(|module| file_name(module) == Some(program)));
    let (named, origin) = if module_is_program || record_names.iter().any(|name| program.names.contains(name)) {
        // The program's own code, unless a library defines it too: its library-side names are right there.
        let library_side = library.and_then(|_| library_side(record, program.names, libraries, x86))?;
        (library_side, RUNTIME.to_owned())
    } else {
        let origin = library.map_or_else(|| RUNTIME.to_owned(), |library| library.origin.clone());
        (record.clone(), origin)
    };
    pdb_record_truth(&named, origin, x86)
}

/// One PDB function as truth under `origin`, in truth's spelling (see [`derive_pdb_truth`]): its canonical name, of
/// its public names (procedure names when it has none) the one [`rampage_signatures::alias_rank`] prefers, and its
/// other public names as aliases. `None` for a record without a name.
pub fn pdb_record_truth(
    record: &rampage_loaders::pdb::PdbFunctionRecord,
    origin: String,
    x86: bool,
) -> Option<TruthFunction> {
    let name = canonical_name(&pdb_canonical_name(record, x86)?).into_owned();
    let aliases: BTreeSet<String> = record
        .publics
        .iter()
        .map(|public| rampage_loaders::pdb::undecorated_linkage_name(public, x86))
        .map(|public| canonical_name(&public.split_whitespace().collect::<Vec<_>>().join("_")).into_owned())
        .filter(|public| *public != name)
        .collect();
    Some(TruthFunction { name, origin, aliases: aliases.into_iter().collect() })
}

/// `record` with only its library-side public names: those a library defines (an inline function the program's
/// object holds too) and those the program does not. `None` without one: a procedure name alone cannot say which
/// side a function is from, since a C++ procedure name is in no object's symbol table.
fn library_side(
    record: &rampage_loaders::pdb::PdbFunctionRecord,
    program: &BTreeSet<String>,
    libraries: &[LibraryNames],
    x86: bool,
) -> Option<rampage_loaders::pdb::PdbFunctionRecord> {
    let mut rest = record.clone();
    rest.procedures.clear();
    rest.publics.retain(|name| {
        let name = rampage_loaders::pdb::undecorated_linkage_name(name, x86);
        !program.contains(name) || libraries.iter().any(|library| library.names.contains(name))
    });
    (!rest.publics.is_empty()).then_some(rest)
}

/// Every name of one PDB function in the spelling truth compares in: procedure names as they are, public names
/// without x86 C decoration.
fn pdb_aliases(record: &rampage_loaders::pdb::PdbFunctionRecord, x86: bool) -> BTreeSet<String> {
    let publics =
        record.publics.iter().map(|name| rampage_loaders::pdb::undecorated_linkage_name(name, x86).to_owned());
    record.procedures.iter().cloned().chain(publics).collect()
}

/// The canonical name of one PDB function: of its public names (procedure names when it has none), in truth's
/// spelling, the one [`rampage_signatures::alias_rank`] prefers, each run of whitespace written `_`.
fn pdb_canonical_name(record: &rampage_loaders::pdb::PdbFunctionRecord, x86: bool) -> Option<String> {
    let names: Vec<&str> = if record.publics.is_empty() {
        record.procedures.iter().map(String::as_str).collect()
    } else {
        record.publics.iter().map(|name| rampage_loaders::pdb::undecorated_linkage_name(name, x86)).collect()
    };
    let name = names.into_iter().min_by_key(|name| rampage_signatures::alias_rank(name))?;
    // Procedure names may hold spaces (`` `anonymous namespace'::f ``, `operator new`), which no row name may.
    Some(name.split_whitespace().collect::<Vec<_>>().join("_"))
}

/// The last component of a path written with either separator, as PDB module and object names are.
fn file_name(path: &str) -> Option<&str> {
    path.rsplit(['/', '\\']).next().filter(|name| !name.is_empty())
}

/// One origin of a `library_names` file: the functions it defines and the archives (file names) they come from.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LibraryNames {
    origin: String,
    names: BTreeSet<String>,
    #[serde(default)]
    archives: Vec<String>,
}

/// A `library_names` file: each origin with the names it defines (spelled by `spell`), in the file's order.
fn read_library_names(path: &Path, spell: &dyn Fn(&str) -> String) -> Result<Vec<LibraryNames>, FlywheelError> {
    let text = super::read_bounded(path, MAX_LIBRARY_NAMES_BYTES)?;
    let entries: Vec<LibraryNames> =
        serde_json::from_str(&text).map_err(|error| FlywheelError::Corpus(format!("{}: {error}", path.display())))?;
    Ok(entries
        .into_iter()
        .map(|entry| LibraryNames { names: entry.names.iter().map(|name| spell(name)).collect(), ..entry })
        .collect())
}

/// Per-slice true/false positives and negatives.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    pub correct: u64,
    pub wrong: u64,
    pub missed: u64,
    pub spurious: u64,
}

impl Counts {
    pub fn add(&mut self, outcome: Outcome) {
        match outcome {
            Outcome::Correct => self.correct += 1,
            Outcome::Wrong => self.wrong += 1,
            Outcome::Missed => self.missed += 1,
            Outcome::Spurious => self.spurious += 1,
        }
    }

    pub fn tp(&self) -> u64 {
        self.correct
    }

    /// Wrong and spurious names.
    pub fn fp(&self) -> u64 {
        self.wrong + self.spurious
    }

    /// Missed truth functions and those named wrongly.
    pub fn fn_(&self) -> u64 {
        self.missed + self.wrong
    }

    pub fn precision(&self) -> f64 {
        ratio(self.tp(), self.tp() + self.fp())
    }

    pub fn recall(&self) -> f64 {
        ratio(self.tp(), self.tp() + self.fn_())
    }

    pub fn f1(&self) -> f64 {
        ratio(2 * self.tp(), 2 * self.tp() + self.fp() + self.fn_())
    }
}

fn ratio(numerator: u64, denominator: u64) -> f64 {
    if denominator == 0 { 0.0 } else { numerator as f64 / denominator as f64 }
}

/// One slice's metrics as reported.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SliceMetrics {
    pub tp: u64,
    pub fp: u64,
    #[serde(rename = "fn")]
    pub fn_: u64,
    pub precision: f64,
    pub recall: f64,
    pub f1: f64,
    pub counts: Counts,
}

impl From<Counts> for SliceMetrics {
    fn from(counts: Counts) -> SliceMetrics {
        SliceMetrics {
            tp: counts.tp(),
            fp: counts.fp(),
            fn_: counts.fn_(),
            precision: round(counts.precision()),
            recall: round(counts.recall()),
            f1: round(counts.f1()),
            counts,
        }
    }
}

/// Six decimals: enough to see one function in a million, and stable in JSON.
pub fn round(value: f64) -> f64 {
    (value * 1e6).round() / 1e6
}

/// Each slice's counts over a set of binaries.
///
/// The gated slices (`all`, `arch:`, `compiler:`, `opt:`, `program_library:`, `cell:`) score the target
/// libraries' own functions: runtime functions (libc, compiler runtime) are the same build in every program and
/// would reward recognising it again. A wrong name on a runtime function still counts there as a false positive,
/// and so does every name where the truth has no function. `origin:<library>`, `origin:runtime` and `origin:none`
/// (names where the truth has no function) report every outcome by where the function comes from; they are
/// never gated.
///
/// On the held-out split, `novelty:novel` and `novelty:recognised` score the target libraries' functions by
/// whether training holds their masked body ([`Engine::novelty`]); they are gated like the dimension slices.
pub fn slice_counts(
    engine: &Engine,
    outcomes: &BTreeMap<usize, BTreeMap<u64, Outcome>>,
) -> Result<BTreeMap<String, Counts>, FlywheelError> {
    let mut slices: BTreeMap<String, Counts> = BTreeMap::new();
    for (&index, outcomes) in outcomes {
        let keys = engine.binary(index).slices();
        let loaded = engine.get(index).ok();
        let novelty = engine.novelty(index)?;
        for (address, outcome) in outcomes {
            let origin = loaded.as_ref().and_then(|loaded| loaded.truth.get(address)).map(|truth| truth.origin.clone());
            let origin_key = format!("origin:{}", origin.as_deref().unwrap_or("none"));
            slices.entry(origin_key).or_default().add(*outcome);
            if let Some(&novel) = novelty.get(address) {
                let slice = if novel { super::evaluation::NOVEL_SLICE } else { super::evaluation::RECOGNISED_SLICE };
                slices.entry(slice.to_owned()).or_default().add(*outcome);
            }
            let gated = match origin.as_deref() {
                Some(RUNTIME) if *outcome == Outcome::Wrong => Some(Outcome::Spurious),
                Some(RUNTIME) => None,
                _ => Some(*outcome),
            };
            if let Some(gated) = gated {
                for key in &keys {
                    slices.entry(key.clone()).or_default().add(gated);
                }
            }
        }
    }
    Ok(slices)
}

/// Whether a slice is gated: the `origin:` slices only report.
pub fn gated_slice(slice: &str) -> bool {
    !slice.starts_with("origin:")
}

/// How many held-out library bodies (masked, as a signature would see them) also occur in training.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Overlap {
    /// Held-out functions of the target libraries whose bodies pass the confidence gate.
    pub heldout_bodies: usize,
    /// Of those, the ones whose masked body some training library function also has.
    pub in_training: usize,
    pub fraction: f64,
    /// The corpus's `split.max_heldout_overlap`: above it, servers warn.
    pub limit: f64,
    /// The corpus's `split.refuse_heldout_overlap`: above it, servers refuse the corpus.
    pub refused_above: f64,
    /// What "in training" compares with: the training binaries, the training archives or both.
    #[serde(default)]
    pub coverage: super::arm::ArmSource,
}

impl Overlap {
    /// The loud warning a share above the limit deserves, if it is above.
    pub fn warning(&self) -> Option<String> {
        (self.fraction > self.limit).then(|| {
            format!(
                "WARNING: {} of {} held-out library bodies ({:.1}%) also occur in training (limit {:.0}%): most \
                 held-out gains can only be recognition of code unchanged between versions, not generalisation",
                self.in_training,
                self.heldout_bodies,
                self.fraction * 100.0,
                self.limit * 100.0
            )
        })
    }
}

impl Engine {
    /// Each target-library truth function of the binary at `index` with a body passing the confidence gate, keyed
    /// by (architecture, masked body).
    fn library_keys(&self, index: usize) -> Result<Vec<(u64, BodyKey)>, FlywheelError> {
        let loaded = self.get(index)?;
        let target = loaded.binary.target();
        let mut keys = Vec::new();
        for (address, truth) in &loaded.truth {
            if truth.origin == RUNTIME {
                continue;
            }
            let Some(body) = loaded.body(*address) else { continue };
            if let Some(masked) = rampage_signatures::masked_body_in(&target, &loaded.image, body, *address) {
                keys.push((*address, (self.binary(index).arch.clone(), super::candidate::format_pattern(&masked))));
            }
        }
        Ok(keys)
    }

    /// Whether the training material of [`Engine::coverage`] holds the held-out body at `address` of the binary at
    /// `index`: its masked body `key` is a training binary's, or a training archive's relocation-exact body matches
    /// its bytes.
    fn covered(&self, index: usize, address: u64, key: Option<&BodyKey>) -> Result<bool, FlywheelError> {
        if self.coverage != super::arm::ArmSource::Archives
            && let Some(key) = key
            && self.training_bodies()?.contains(key)
        {
            return Ok(true);
        }
        if self.coverage == super::arm::ArmSource::Binaries {
            return Ok(false);
        }
        let loaded = self.get(index)?;
        let Some(body) = loaded.body(address) else { return Ok(false) };
        Ok(self.archive_cover()?.holds(&self.binary(index).arch, body))
    }

    /// The training archives' bodies, read once.
    fn archive_cover(&self) -> Result<Arc<ArchiveCover>, FlywheelError> {
        self.archive_cover
            .get_or_init(|| {
                let mut cover = ArchiveCover::default();
                for (archive, bodies) in super::arm::archive_bodies(self).map_err(|error| error.to_string())? {
                    for body in bodies {
                        cover.insert(&archive.arch, body.pattern);
                    }
                }
                Ok(Arc::new(cover))
            })
            .clone()
            .map_err(FlywheelError::Corpus)
    }

    /// The held-out split's library bodies that training already holds: a high share means the split measures
    /// recognition of the same code, not generalisation.
    pub fn heldout_overlap(&self) -> Result<Overlap, FlywheelError> {
        let indices = self.corpus.indices(super::corpus::Split::Heldout);
        let lists = self.parallel(&indices, |index| {
            let keys = self.library_keys(index)?;
            let mut covered = 0;
            for (address, key) in &keys {
                covered += usize::from(self.covered(index, *address, Some(key))?);
            }
            Ok((keys.len(), covered))
        })?;
        let heldout_bodies: usize = lists.iter().map(|(bodies, _)| bodies).sum();
        let in_training: usize = lists.iter().map(|(_, covered)| covered).sum();
        Ok(Overlap {
            heldout_bodies,
            in_training,
            fraction: if heldout_bodies == 0 { 0.0 } else { in_training as f64 / heldout_bodies as f64 },
            limit: self.corpus.manifest.split.max_heldout_overlap,
            refused_above: self.corpus.manifest.split.refuse_heldout_overlap,
            coverage: self.coverage,
        })
    }

    /// The training split's masked library bodies, by architecture and pattern, computed once.
    pub fn training_bodies(&self) -> Result<Arc<BTreeSet<BodyKey>>, FlywheelError> {
        self.training
            .get_or_init(|| {
                let indices = self.corpus.indices(super::corpus::Split::Train);
                let lists =
                    self.parallel(&indices, |index| self.library_keys(index)).map_err(|error| error.to_string())?;
                Ok(Arc::new(lists.into_iter().flatten().map(|(_, key)| key).collect()))
            })
            .clone()
            .map_err(FlywheelError::Corpus)
    }

    /// Each target-library truth function of the held-out or final binary at `index` and whether it is novel: its
    /// masked body is not one training holds (a body failing the confidence gate is novel too, since no training
    /// body can equal it). Empty for a binary outside those splits. For scoring only: it reads held-out truth.
    pub fn novelty(&self, index: usize) -> Result<Arc<BTreeMap<u64, bool>>, FlywheelError> {
        if let Some(novelty) = self.novelty[index].get() {
            return Ok(Arc::clone(novelty));
        }
        let mut novelty = BTreeMap::new();
        if matches!(self.binary(index).split, super::corpus::Role::Heldout | super::corpus::Role::Final) {
            let loaded = self.get(index)?;
            for (address, truth) in &loaded.truth {
                if truth.origin != RUNTIME {
                    novelty.insert(*address, true);
                }
            }
            for (address, key) in self.library_keys(index)? {
                novelty.insert(address, !self.covered(index, address, Some(&key))?);
            }
        }
        Ok(Arc::clone(self.novelty[index].get_or_init(|| Arc::new(novelty))))
    }

    /// The held-out library functions `layers` newly name correctly (against the bundled baseline), split into
    /// those whose masked body training also holds (recognition of unchanged code) and the novel ones
    /// (generalisation). For the operator's reports only: it reads held-out truth.
    pub fn heldout_gains(&self, layers: &[Layer]) -> Result<Gains, FlywheelError> {
        let indices = self.corpus.indices(super::corpus::Split::Heldout);
        let proposals = self.propose(&indices, layers)?;
        let mut gains = Gains::default();
        for &index in &indices {
            let loaded = self.get(index)?;
            let target = loaded.binary.target();
            for (address, name) in &proposals.names[&index] {
                let Some(truth) = loaded.truth.get(address) else { continue };
                if truth.origin == RUNTIME || !truth.is_named(name) || loaded.baseline.get(address) == Some(name) {
                    continue;
                }
                let seen = loaded
                    .body(*address)
                    .and_then(|body| rampage_signatures::masked_body_in(&target, &loaded.image, body, *address));
                let key =
                    seen.map(|masked| (self.binary(index).arch.clone(), super::candidate::format_pattern(&masked)));
                // A body failing the confidence gate is novel, as in [`Engine::novelty`].
                if key.is_some() && self.covered(index, *address, key.as_ref())? {
                    gains.seen_in_training += 1;
                } else {
                    gains.novel += 1;
                    gains.novel_names.insert(name.clone());
                }
            }
        }
        Ok(gains)
    }
}

/// The training archives' relocation-exact bodies by (architecture, length), each distinct pattern once.
#[derive(Debug, Default)]
struct ArchiveCover {
    patterns: BTreeMap<(String, usize), BTreeSet<Vec<Option<u8>>>>,
}

impl ArchiveCover {
    fn insert(&mut self, arch: &str, pattern: Vec<Option<u8>>) {
        self.patterns.entry((arch.to_owned(), pattern.len())).or_default().insert(pattern);
    }

    /// Whether an archive body of `arch` matches `body` byte for byte outside its relocations.
    fn holds(&self, arch: &str, body: &[u8]) -> bool {
        self.patterns
            .get(&(arch.to_owned(), body.len()))
            .is_some_and(|patterns| patterns.iter().any(|pattern| pattern_matches(pattern, body)))
    }
}

/// Held-out gains split by whether training already held the body.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Gains {
    pub seen_in_training: usize,
    pub novel: usize,
    pub novel_names: BTreeSet<String>,
}

/// How far a byte pattern made from training could reach the novel held-out functions: an operator's ceiling,
/// read from held-out truth, never shown to a proposer.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NovelReach {
    /// Novel held-out target-library functions (bodies training does not hold, or failing the confidence gate).
    pub novel: usize,
    /// Of those, with a masked body (passing the confidence gate).
    pub maskable: usize,
    /// With a training body of the same name and architecture at all.
    pub same_name: usize,
    /// With one of exactly the same length: the only ones a PAT row, which binds the module length, can reach.
    pub same_length: usize,
    /// Of those, the best-merging training body leaves a row the schema accepts (fixed bytes in at least half the
    /// positions, at least six): an oracle that knew which bytes change could name them.
    pub mergeable: usize,
    /// For the same-length ones: how many byte positions differ from the closest training body, in buckets.
    pub differing_bytes: BTreeMap<String, usize>,
    /// The operand classes the widened counts below wildcard.
    pub wildcards: Vec<rampage_signatures::OperandClass>,
    /// Of the same-length ones, those a training body's widened pattern (its masked body with the operand bytes of
    /// `wildcards` wildcarded, the arm's widened row) matches: the reach of operand wildcarding before collisions.
    pub widened_matches: usize,
}

impl Engine {
    /// [`NovelReach`] over the held-out split, with widened patterns wildcarding `wildcards`.
    pub fn novel_reach(&self, wildcards: &[rampage_signatures::OperandClass]) -> Result<NovelReach, FlywheelError> {
        let wildcards = super::arm::wildcard_set(wildcards);
        // Each training body by (architecture, name): its masked and widened patterns.
        type Bodies = Vec<(Vec<Option<u8>>, Vec<Option<u8>>)>;
        let mut training: BTreeMap<(String, String), Bodies> = BTreeMap::new();
        for index in self.corpus.indices(super::corpus::Split::Train) {
            let loaded = self.get(index)?;
            let target = loaded.binary.target();
            for (address, truth) in &loaded.truth {
                if truth.origin == RUNTIME {
                    continue;
                }
                if let Some(masked) = loaded.masked(*address) {
                    let classes = loaded
                        .body(*address)
                        .and_then(|body| rampage_signatures::operand_classes(&target, &loaded.image, body, *address));
                    let widened = super::arm::widen(&masked, classes.as_deref(), &wildcards);
                    let bodies = training.entry((self.binary(index).arch.clone(), truth.name.clone())).or_default();
                    if !bodies.iter().any(|(known, _)| *known == masked) {
                        bodies.push((masked, widened));
                    }
                }
            }
        }
        let mut reach = NovelReach { wildcards: wildcards.clone(), ..NovelReach::default() };
        for index in self.corpus.indices(super::corpus::Split::Heldout) {
            let loaded = self.get(index)?;
            let arch = &self.binary(index).arch;
            for (address, novel) in self.novelty(index)?.iter() {
                if !novel {
                    continue;
                }
                reach.novel += 1;
                let Some(masked) = loaded.masked(*address) else { continue };
                reach.maskable += 1;
                let name = &loaded.truth[address].name;
                let Some(bodies) = training.get(&(arch.clone(), name.clone())) else { continue };
                reach.same_name += 1;
                // The closest same-length training body: fewest differing positions, and the fixed bytes a row
                // merging the two would keep.
                let closest = bodies
                    .iter()
                    .map(|(body, _)| body)
                    .filter(|body| body.len() == masked.len())
                    .map(|body| {
                        let differing = body.iter().zip(&masked).filter(|(a, b)| a != b).count();
                        let fixed = body.iter().zip(&masked).filter(|(a, b)| a == b && a.is_some()).count();
                        (differing, std::cmp::Reverse(fixed))
                    })
                    .min();
                let Some((differing, std::cmp::Reverse(fixed))) = closest else { continue };
                reach.same_length += 1;
                if let Some(raw) = loaded.body(*address)
                    && bodies.iter().any(|(_, widened)| pattern_matches(widened, raw))
                {
                    reach.widened_matches += 1;
                }
                if fixed >= 6 && fixed * 2 >= masked.len() {
                    reach.mergeable += 1;
                }
                let bucket = match differing {
                    0 => "0",
                    1..=2 => "1-2",
                    3..=8 => "3-8",
                    9..=32 => "9-32",
                    _ => "33+",
                };
                *reach.differing_bytes.entry(bucket.to_owned()).or_default() += 1;
            }
        }
        Ok(reach)
    }
}

#[cfg(test)]
mod call_graph_selection_tests {
    use super::*;

    fn fixture(path: &str) -> rampage_loaders::Binary {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");
        rampage_loaders::Binary::open(root.join(path)).unwrap()
    }

    /// A candidate bundle's call graph replaces the host graph only: firmware keeps the embedded graph, with or
    /// without a candidate, as production identification does.
    #[test]
    fn a_candidate_call_graph_replaces_the_host_graph_not_the_embedded_one() {
        let address = |graph: Option<&rampage_signatures::CallGraph>| graph.map(std::ptr::from_ref);
        let graph = rampage_signatures::CallGraph::new("test", "MIT");
        let candidate = Bundled { databases: Vec::new(), call_graph: Some(graph) };
        let embedded = address(rampage_signatures::bundled_embedded_call_graph());
        assert!(embedded.is_some());
        let firmware = fixture("firmware/embedded-libs-m0.elf");
        assert_eq!(address(identification_call_graph(&firmware, None)), embedded);
        assert_eq!(address(identification_call_graph(&firmware, Some(&candidate))), embedded);
        let host = fixture("bin/musl-static-x86_64.elf");
        let bundled = address(rampage_signatures::bundled_call_graph());
        assert_eq!(address(identification_call_graph(&host, None)), bundled);
        assert_eq!(address(identification_call_graph(&host, Some(&candidate))), address(candidate.call_graph.as_ref()));
    }
}

#[cfg(test)]
mod pdb_truth_tests {
    use super::*;
    use crate::flywheel::{CorpusManifest, Role, SplitConfig};
    use rampage_loaders::pdb::PdbFunctionRecord;

    fn root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/flywheel/pe").canonicalize().unwrap()
    }

    /// The owned PE+PDB fixture (tests/fixtures/flywheel/pe/build.sh) as a one-binary corpus whose twin's PDB is
    /// `pdb`.
    fn corpus(arch: &str, pdb: &str) -> Corpus {
        let binary = CorpusBinary {
            id: format!("pe-{arch}"),
            program: "pelib/peprog".to_owned(),
            library: "pelib".to_owned(),
            library_version: "1".to_owned(),
            split: Role::Train,
            arch: if arch == "x64" { "x86_64" } else { "x86" }.to_owned(),
            compiler: "clang-cl".to_owned(),
            opt: "O2".to_owned(),
            stripped: format!("pe-{arch}.exe"),
            twin: format!("pe-{arch}.exe"),
            program_object: Some(format!("peprog-{arch}.obj")),
            library_object: None,
            program_names: Vec::new(),
            stripped_sha256: String::new(),
            twin_sha256: String::new(),
            program_object_sha256: None,
            library_object_sha256: None,
            twin_pdb: Some(pdb.to_owned()),
            twin_pdb_sha256: Some(crate::flywheel::sha256_file(&root().join(pdb)).unwrap()),
            library_names: Some(format!("pelib-{arch}.names.json")),
            library_names_sha256: Some(
                crate::flywheel::sha256_file(&root().join(format!("pelib-{arch}.names.json"))).unwrap(),
            ),
            program_group: None,
            runtime_versions: Default::default(),
        };
        let manifest = CorpusManifest {
            schema_version: super::super::corpus::SCHEMA_VERSION,
            family: "libid".to_owned(),
            name: "pe".to_owned(),
            version: "pe-1".to_owned(),
            toolchains: serde_json::Value::Null,
            libraries: Vec::new(),
            split: SplitConfig {
                rule: "version".to_owned(),
                unit: String::new(),
                fast_programs_per_library: 1,
                max_heldout_overlap: 0.5,
                refuse_heldout_overlap: 0.95,
                refuse_heldout_overlap_reason: String::new(),
                final_split: String::new(),
            },
            binaries: vec![binary],
            arm_archives: Vec::new(),
        };
        Corpus::from_manifest(root(), manifest).unwrap()
    }

    fn truth(arch: &str, pdb: &str) -> Result<BTreeMap<u64, TruthFunction>, FlywheelError> {
        let corpus = corpus(arch, pdb);
        let entry = &corpus.manifest.binaries[0];
        let stripped = Binary::open(corpus.path(&entry.stripped)).unwrap();
        derive_truth(&corpus, entry, &stripped)
    }

    /// Truth from a PE twin's PDB: every library function by the name a row spells it with (x86 C decoration
    /// removed, C++ names decorated), the identical-code-folded pair as one function under the alias `alias_rank`
    /// prefers, the program's own functions (public and static) left out, and every origin the library's.
    #[test]
    fn a_pe_twin_has_its_pdb_truth_in_one_spelling_on_both_architectures() {
        let expected = [
            "?scale@pe@@YAHH@Z",
            "?scale@pe@@YAHHH@Z",
            // Static C++: only a procedure record names it, its origin from the archive its module came from.
            "`anonymous_namespace'::hidden_scale",
            "lib_fast",
            "lib_hidden",
            "lib_mix",
            "lib_std",
            "lib_twice",
            "pe_scale_one",
            "pe_scale_two",
        ];
        for arch in ["x64", "x86"] {
            let truth = truth(arch, &format!("pe-{arch}.pdb")).unwrap();
            let names: Vec<&str> =
                truth.values().map(|function| function.name.as_str()).collect::<BTreeSet<_>>().into_iter().collect();
            assert_eq!(names, expected, "{arch}");
            // lib_double folded into lib_twice: one address, so one function.
            assert_eq!(truth.len(), expected.len(), "{arch}");
            assert!(truth.values().all(|function| function.origin == "pelib"), "{arch}: {truth:?}");
        }
    }

    /// Bodies read from the library's archive (the arm's archive source) are named as the PDB truth names the
    /// linked functions, static C++ included (`` `anonymous_namespace'::hidden_scale ``, not its decorated symbol),
    /// and each matches the linked function's bytes wherever relocations do not reach.
    #[test]
    fn archive_bodies_are_named_and_found_as_the_pdb_truth() {
        for arch in ["x64", "x86"] {
            let truth = truth(arch, &format!("pe-{arch}.pdb")).unwrap();
            let (_, bodies, _) =
                crate::signatures::library_bodies(&root().join(format!("pelib-{arch}.lib")), None, &|| false).unwrap();
            let names: BTreeSet<&str> = bodies.iter().map(|body| body.name.as_str()).collect();
            assert!(names.contains("`anonymous_namespace'::hidden_scale"), "{arch}: {names:?}");
            assert!(!names.iter().any(|name| name.starts_with("?hidden_scale")), "{arch}: {names:?}");
            let image = Binary::open(root().join(format!("pe-{arch}.exe"))).unwrap();
            for (address, function) in &truth {
                // lib_double is folded into lib_twice; its archive body is lib_double's own.
                let named: Vec<_> = bodies.iter().filter(|body| body.name == function.name).collect();
                assert!(!named.is_empty(), "{arch}: no archive body is named {}", function.name);
                let found = named.iter().any(|body| {
                    image
                        .read(*address, body.pattern.len() as u64)
                        .is_some_and(|bytes| pattern_matches(&body.pattern, bytes))
                });
                assert!(found, "{arch}: no body named {} matches the linked function at {address:#x}", function.name);
            }
        }
    }

    /// A PDB another link wrote (its GUID and age differ) is refused, never read as truth.
    #[test]
    fn a_pdb_that_does_not_match_the_twin_is_refused() {
        let error = truth("x64", "pe-x86.pdb").unwrap_err();
        assert!(error.to_string().contains("GUID/age does not match"), "{error}");
    }

    /// The records keep every alias of a folded body, its procedure size, and each procedure's module.
    #[test]
    fn records_keep_every_alias_and_the_procedure_size() {
        let binary = Binary::open(root().join("pe-x64.exe")).unwrap();
        let (records, _) = rampage_loaders::pdb::matched_function_records(&binary, &root().join("pe-x64.pdb")).unwrap();
        let folded = records.iter().find(|record| record.publics.contains("lib_twice")).unwrap();
        assert_eq!(folded.publics.iter().map(String::as_str).collect::<Vec<_>>(), ["lib_double", "lib_twice"]);
        assert_eq!(folded.procedures.len(), 2, "{folded:?}");
        assert!(folded.size.is_some_and(|size| size > 0));
        let hidden = records.iter().find(|record| record.procedures.contains("lib_hidden")).unwrap();
        assert!(hidden.publics.is_empty(), "a static function has no public record");
        assert!(hidden.modules.iter().any(|module| module.ends_with("pelib-x64.obj")), "{:?}", hidden.modules);
    }

    /// Placement (read only on request) puts every function in a section contribution, a procedure in the module its
    /// record names, and leaves the records exactly as the plain read gives them.
    #[test]
    fn placement_puts_each_function_in_its_module() {
        let binary = Binary::open(root().join("pe-x64.exe")).unwrap();
        let pdb = root().join("pe-x64.pdb");
        let (plain, _) = rampage_loaders::pdb::matched_function_records(&binary, &pdb).unwrap();
        let (records, placement, _) =
            rampage_loaders::pdb::matched_function_records_and_placement(&binary, &pdb).unwrap();
        assert_eq!(records, plain);
        assert!(!placement.contributions.is_empty());
        assert!(placement.contributions.is_sorted_by_key(|contribution| contribution.address));
        for record in &records {
            let (module, _) = placement.module_at(record.address).unwrap_or_else(|| panic!("{record:?}"));
            assert!(record.modules.is_empty() || record.modules.contains(module), "{module} for {record:?}");
        }
        assert_eq!(placement.module_at(0), None);
    }

    fn record(procedures: &[&str], publics: &[&str], modules: &[&str], objects: &[&str]) -> PdbFunctionRecord {
        let set = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
        PdbFunctionRecord {
            address: 0x1000,
            size: Some(16),
            procedures: set(procedures),
            publics: set(publics),
            modules: set(modules),
            objects: set(objects),
        }
    }

    fn libraries() -> Vec<LibraryNames> {
        let names = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
        vec![
            LibraryNames {
                origin: "msvc-crt".to_owned(),
                names: names(&["memcpy", "strlen"]),
                archives: vec!["libcmt.lib".to_owned()],
            },
            LibraryNames {
                origin: "ucrt".to_owned(),
                names: names(&["strlen", "wcslen"]),
                archives: vec!["libucrt.lib".to_owned()],
            },
        ]
    }

    fn classify(record: &PdbFunctionRecord, program: &[&str]) -> Option<TruthFunction> {
        let names: BTreeSet<String> = program.iter().map(|name| (*name).to_owned()).collect();
        let program = ProgramNames { names: &names, module: Some("w1.obj") };
        pdb_truth_function(record, &program, &libraries(), true)
    }

    fn function(name: &str, origin: &str) -> Option<TruthFunction> {
        Some(TruthFunction { name: name.to_owned(), origin: origin.to_owned(), aliases: Vec::new() })
    }

    /// The archive a procedure's module came from decides the origin before any name does; names decide only
    /// without a procedure, and a function neither places is `runtime`.
    #[test]
    fn origins_come_from_the_archive_then_the_name_then_runtime() {
        let in_ucrt = record(&["strlen"], &["_strlen"], &["strlen.obj"], &["d:\\os\\libucrt.lib"]);
        assert_eq!(classify(&in_ucrt, &[]), function("strlen", "ucrt"), "msvc-crt also names strlen");
        assert_eq!(classify(&record(&[], &["_wcslen"], &[], &[]), &[]), function("wcslen", "ucrt"));
        assert_eq!(classify(&record(&[], &["_strlen"], &[], &[]), &[]), function("strlen", "msvc-crt"));
        let unknown = record(&["thunk"], &["_thunk"], &["Import:KERNEL32.dll"], &["kernel32.lib"]);
        assert_eq!(classify(&unknown, &[]), function("thunk", RUNTIME));
    }

    /// A procedure whose module is the driver's object is the program's, even when no program name says so.
    #[test]
    fn the_driver_module_alone_marks_program_code() {
        let generated = record(&["driver_local"], &[], &["/flywheel/obj/w1.obj"], &["/flywheel/obj/w1.obj"]);
        assert_eq!(classify(&generated, &[]), None);
        assert_eq!(classify(&record(&[], &["_pe_entry"], &[], &[]), &["pe_entry"]), None);
    }

    /// A driver function identical-code folding merged with a CRT function, or an inline function both define, is
    /// scored as `runtime` under the CRT's public names, so finding the CRT name there is no false positive.
    #[test]
    fn a_driver_function_folded_with_a_library_one_is_runtime_under_the_library_name() {
        let folded = record(
            &["copy_bytes", "memcpy"],
            &["_copy_bytes", "_memcpy"],
            &["/flywheel/obj/w1.obj", "memcpy.obj"],
            &["/flywheel/obj/w1.obj", "libcmt.lib"],
        );
        assert_eq!(classify(&folded, &["copy_bytes"]), function("memcpy", RUNTIME));
        // An inline function both the driver and the runtime define: the public names it, not the procedure.
        let inline = record(
            &["std::exception::what"],
            &["?what@exception@std@@UBEPBDXZ"],
            &["/flywheel/obj/w1.obj", "locale0.obj"],
            &["/flywheel/obj/w1.obj", "libcmt.lib"],
        );
        let mut both = libraries();
        both[0].names.insert("?what@exception@std@@UBEPBDXZ".to_owned());
        let names = BTreeSet::from(["?what@exception@std@@UBEPBDXZ".to_owned()]);
        let program = ProgramNames { names: &names, module: Some("w1.obj") };
        assert_eq!(
            pdb_truth_function(&inline, &program, &both, true),
            function("?what@exception@std@@UBEPBDXZ", RUNTIME)
        );
        assert_eq!(classify(&inline, &["?what@exception@std@@UBEPBDXZ"]), None, "no library defines it");
        let alone = record(&["copy_bytes"], &["_copy_bytes"], &["/flywheel/obj/w1.obj"], &["/flywheel/obj/w1.obj"]);
        assert_eq!(classify(&alone, &["copy_bytes"]), None);
    }

    #[test]
    fn library_names_files_that_do_not_parse_are_errors() {
        struct Scratch(PathBuf);
        impl Scratch {
            fn path(&self) -> &Path {
                &self.0
            }
        }
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let directory = Scratch(std::env::temp_dir().join(format!("rampage-library-names-{}", std::process::id())));
        std::fs::create_dir_all(directory.path()).unwrap();
        let spell = |name: &str| name.to_owned();
        for (text, expected) in [
            ("not json", "expected"),
            (r#"[{"origin": "msvc-crt"}]"#, "missing field `names`"),
            (r#"[{"origin": "x", "names": [], "extra": 1}]"#, "unknown field `extra`"),
        ] {
            let path = directory.path().join("names.json");
            std::fs::write(&path, text).unwrap();
            let error = read_library_names(&path, &spell).err().unwrap();
            assert!(error.to_string().contains(expected), "{text}: {error}");
        }
        assert!(read_library_names(&directory.path().join("absent.json"), &spell).is_err());
        let path = directory.path().join("x86.json");
        std::fs::write(&path, r#"[{"origin": "msvc-crt", "names": ["_strlen", "?f@@YAXXZ"]}]"#).unwrap();
        let x86 = |name: &str| rampage_loaders::pdb::undecorated_linkage_name(name, true).to_owned();
        let read = read_library_names(&path, &x86).unwrap();
        assert_eq!(read[0].names.iter().map(String::as_str).collect::<Vec<_>>(), ["?f@@YAXXZ", "strlen"]);
        assert!(read[0].archives.is_empty());
    }
}
