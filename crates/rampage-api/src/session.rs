use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rampage_analysis::capture_identity::capture_identity;
use rampage_arch::Arch;
use rampage_loaders::{Binary, Format, ImageAt};
use sha2::{Digest, Sha256};

use crate::annotations::Annotations;
use crate::{ApiError, Packs, Project};

/// A Raw project's place in the session: canonical path and raw interpretation SHA-256.
type RawKey = (PathBuf, String);
type SourceAdmission<'a> = &'a mut dyn FnMut(&[u8]) -> Result<(), ApiError>;

/// Loaded binaries, with snapshots revalidated on each open to notice changed mappings or capture metadata, and
/// ordinary binaries reloaded when their file's length, modification time or inode changes.
///
/// Binaries are memory-mapped, so replace one by writing the new file elsewhere and renaming it over the old: a
/// rewrite in place that truncates the file can crash (SIGBUS) a call still reading the old mapping. Annotations
/// made on the old binary stay in its log and apply to the new one by address, with a warning when the image differs
/// (see [`Annotations::warnings`]).
#[derive(Default)]
pub struct Session {
    state: Mutex<State>,
    capture_annotations: Option<PathBuf>,
    packs: Arc<Packs>,
    /// The worker every project must decompile in, chosen with [`Session::requiring_decompiler_worker`].
    required_worker: Option<PathBuf>,
    /// The persistent analysis store chosen with [`Session::with_analysis_store`]; `None` keeps each project's
    /// [`crate::AnalysisStore::from_env`] default.
    analysis_store: Option<Option<Arc<crate::AnalysisStore>>>,
}

#[derive(Default)]
struct State {
    /// Projects by canonical path, embedded image location and the architecture of the slice loaded.
    projects: HashMap<(PathBuf, Option<ImageAt>, Arch), Arc<Project>>,
    /// The slice each path and image location opens when no architecture is asked for.
    defaults: HashMap<(PathBuf, Option<ImageAt>), Arch>,
    /// Paths once used for captures remain revalidated even after an ordinary binary replaces them.
    capture_paths: HashSet<PathBuf>,
    /// Freeze hashes for ordinary replacements; their memory maps may reflect later in-place file writes.
    ordinary_sources: HashMap<(PathBuf, Option<ImageAt>, Arch), [u8; 32]>,
    /// The file each ordinary project was loaded from, to notice it being rewritten or replaced while cached.
    stamps: HashMap<(PathBuf, Option<ImageAt>, Arch), FileStamp>,
    /// Raw projects by canonical path and raw interpretation SHA-256, least recently used first.
    raw: Vec<(RawKey, Arc<Project>)>,
    /// Raw images opened only to read bytes ([`Session::open_raw_image`]), without the discovery an automatic
    /// request's project runs when opened; least recently used first.
    raw_images: Vec<(RawKey, Arc<Project>)>,
    /// What each Raw selector opened, so that a file that has not changed is neither read nor decoded again to find
    /// its project. Oldest first.
    raw_selectors: Vec<(RawSelector, FileStamp, RawKey)>,
    /// Raw projects being built for their first open, so concurrent opens of one key build it once.
    raw_opening: HashMap<RawKey, Arc<std::sync::OnceLock<Arc<Project>>>>,
}

/// A path as given and the SHA-256 of the request read with it.
type RawSelector = (PathBuf, [u8; 32]);

fn raw_selector(path: &Path, request: &crate::RawProjectRequest) -> RawSelector {
    (path.to_owned(), Sha256::digest(format!("{request:?}")).into())
}

/// The project cached for `key` in `raw`, marked most recently used.
fn cached_raw(raw: &mut Vec<(RawKey, Arc<Project>)>, key: &RawKey) -> Option<Arc<Project>> {
    let index = raw.iter().position(|(cached, _)| cached == key)?;
    let entry = raw.remove(index);
    let project = Arc::clone(&entry.1);
    raw.push(entry);
    Some(project)
}

/// Drops the least recently used of `raw` beyond `count` entries or [`MAX_RAW_PROJECT_BYTES`], keeping the newest.
fn evict_raw(raw: &mut Vec<(RawKey, Arc<Project>)>, count: usize) {
    // A project cached under two keys (an automatic request and its interpretation) counts once.
    let bytes = |raw: &[(_, Arc<Project>)]| -> usize {
        raw.iter()
            .enumerate()
            .filter(|(index, (_, project))| !raw[..*index].iter().any(|(_, earlier)| Arc::ptr_eq(earlier, project)))
            .map(|(_, (_, project))| project.binary.image_bytes().len())
            .sum()
    };
    while raw.len() > count || (raw.len() > 1 && bytes(raw) > MAX_RAW_PROJECT_BYTES) {
        raw.remove(0);
    }
}

impl State {
    /// The key `selector` last opened, if the file still has the stamp it had then.
    fn selected_raw(&self, selector: &RawSelector, stamp: Option<FileStamp>) -> Option<RawKey> {
        let stamp = stamp?;
        let (.., key) = self.raw_selectors.iter().find(|(known, then, _)| known == selector && *then == stamp)?;
        Some(key.clone())
    }

    /// Remembers that `selector` opens `key` while the file keeps `stamp`, and forgets the selectors whose project
    /// is gone.
    fn select_raw(&mut self, selector: RawSelector, stamp: Option<FileStamp>, key: &RawKey) {
        let State { raw, raw_images, raw_selectors, .. } = self;
        raw_selectors.retain(|(known, _, key)| {
            *known != selector && raw.iter().chain(raw_images.iter()).any(|(cached, _)| cached == key)
        });
        if let Some(stamp) = stamp {
            raw_selectors.push((selector, stamp, key.clone()));
        }
        if raw_selectors.len() > MAX_RAW_SELECTORS {
            raw_selectors.remove(0);
        }
    }
}

/// Raw interpretations retained per session; the least recently used is evicted beyond this.
pub const MAX_RAW_PROJECTS: usize = 32;
/// The retained Raw projects' input bytes together, so large Cortex-M images cannot pin gigabytes at once; the least
/// recently used are evicted first, and the newest project is always kept.
pub const MAX_RAW_PROJECT_BYTES: usize = 64 * 1024 * 1024;

/// Images kept for [`Session::open_raw_image`], within [`MAX_RAW_PROJECT_BYTES`] of their own.
const MAX_RAW_IMAGES: usize = 4;
/// Selectors remembered; several spellings can open one project.
const MAX_RAW_SELECTORS: usize = 4 * MAX_RAW_PROJECTS;
/// How long a file must have been left alone before its stamp stands for its bytes: longer than the timestamp
/// granularity of the file systems in use, so a rewrite after the stamp was taken changes it.
const SETTLED: std::time::Duration = std::time::Duration::from_secs(2);

/// A cheap stand-in for a file's contents: its length, modification time and, on Unix, device and inode. A rewrite
/// that keeps all of them (same length, within the file system's timestamp granularity) goes unnoticed.
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    length: u64,
    modified: Option<std::time::SystemTime>,
    inode: Option<(u64, u64)>,
    /// Set by [`raw_stamp`] only: when anything about the file last changed, which no program can set back.
    changed: Option<std::time::SystemTime>,
}

fn file_stamp(path: &Path) -> Option<FileStamp> {
    Some(stamp_of(&std::fs::metadata(path).ok()?))
}

/// The stamp of the regular file at `path` when it has [`SETTLED`]; `None` for one changed just now, for a symlink
/// (whose own stamp says nothing of its target) and for anything else, whose bytes are then read on every open.
fn raw_stamp(path: &Path) -> Option<FileStamp> {
    let metadata = std::fs::symlink_metadata(path).ok().filter(std::fs::Metadata::is_file)?;
    let mut stamp = stamp_of(&metadata);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let since_epoch = std::time::Duration::new(metadata.ctime().try_into().ok()?, metadata.ctime_nsec() as u32);
        stamp.changed = Some(std::time::UNIX_EPOCH + since_epoch);
    }
    let last = stamp.changed.max(stamp.modified)?;
    last.elapsed().is_ok_and(|elapsed| elapsed >= SETTLED).then_some(stamp)
}

fn stamp_of(metadata: &std::fs::Metadata) -> FileStamp {
    #[cfg(unix)]
    let inode = {
        use std::os::unix::fs::MetadataExt;
        Some((metadata.dev(), metadata.ino()))
    };
    #[cfg(not(unix))]
    let inode = None;
    FileStamp { length: metadata.len(), modified: metadata.modified().ok(), inode, changed: None }
}

impl Session {
    /// Shares identity-scoped snapshot annotation logs in an explicitly selected, existing directory.
    /// Without this option, snapshots share logs only with captures in the same canonical directory.
    /// Ordinary binaries still use their existing per-path, per-slice sidecars.
    pub fn with_capture_annotations(directory: PathBuf) -> Self {
        Self { capture_annotations: Some(directory), ..Self::default() }
    }

    /// Layers `packs` over the bundled heuristic databases of every project this session opens.
    pub fn with_packs(self, packs: Arc<Packs>) -> Self {
        Self { packs, ..self }
    }

    /// Decompiles every project of this session in the supervised worker at `executable`, never in-process. A
    /// worker that later goes missing or fails makes decompilation fail; nothing falls back to in-process.
    pub fn requiring_decompiler_worker(self, executable: PathBuf) -> Self {
        Self { required_worker: Some(executable), ..self }
    }

    /// Analyses every project this session opens through `store` (`None` disables the persistent store),
    /// instead of the [`crate::AnalysisStore::from_env`] default.
    pub fn with_analysis_store(self, store: Option<Arc<crate::AnalysisStore>>) -> Self {
        Self { analysis_store: Some(store), ..self }
    }

    fn configure(&self, project: &Project) {
        if let Some(store) = &self.analysis_store {
            project.set_analysis_store(store.clone());
        }
    }

    /// The worker chosen with [`Session::requiring_decompiler_worker`], if any.
    pub fn required_decompiler_worker(&self) -> Option<&Path> {
        self.required_worker.as_deref()
    }

    /// The worker a project opened now decompiles in: the required one, else [`find_decompiler_worker`]'s. `None`
    /// means native decompilation runs in-process.
    fn decompiler_worker(&self) -> Option<PathBuf> {
        self.required_worker.clone().or_else(find_decompiler_worker)
    }

    /// The data packs every project of this session uses.
    pub fn packs(&self) -> Arc<Packs> {
        Arc::clone(&self.packs)
    }

    /// The directory chosen with [`Session::with_capture_annotations`], if any.
    pub fn capture_annotations(&self) -> Option<&Path> {
        self.capture_annotations.as_deref()
    }

    /// A session with this one's settings (snapshot annotation directory, packs, required worker) and none of its
    /// projects, for changing a setting of a session that is shared and so cannot be taken apart.
    pub fn unloaded_copy(&self) -> Self {
        Self {
            capture_annotations: self.capture_annotations.clone(),
            packs: self.packs(),
            required_worker: self.required_worker.clone(),
            analysis_store: self.analysis_store.clone(),
            ..Self::default()
        }
    }

    pub fn open(&self, path: &Path, arch: Option<Arch>) -> Result<Arc<Project>, ApiError> {
        self.open_at(path, arch, None)
    }

    /// Opens the binary at `path`, or with an `image` location, the executable embedded there (see
    /// [`Binary::open_at`]). An embedded image is a project of its own, with its own annotation sidecar; a location
    /// that [is the whole file](ImageAt::is_whole_file) is the project [`Session::open`] gives.
    pub fn open_at(&self, path: &Path, arch: Option<Arch>, image: Option<ImageAt>) -> Result<Arc<Project>, ApiError> {
        self.open_at_policy(path, arch, image, false, None)
    }

    /// Workspace restores never reuse ordinary cached projects or resolve a directory as a container.
    pub(crate) fn open_workspace_at(
        &self,
        path: &Path,
        arch: Option<Arch>,
        image: Option<ImageAt>,
    ) -> Result<Arc<Project>, ApiError> {
        self.open_at_policy(path, arch, image, true, None)
    }

    /// Fresh checked annotations plus admission on the actual original mapping before native parsing.
    /// Keeping this separate leaves the existing workspace loader's 128 MiB policy unchanged.
    pub(crate) fn open_plugin_triage_at(
        &self,
        path: &Path,
        arch: Option<Arch>,
        image: Option<ImageAt>,
        admit: &mut dyn FnMut(&[u8]) -> Result<(), ApiError>,
    ) -> Result<Arc<Project>, ApiError> {
        self.unloaded_copy().open_at_policy(path, arch, image, true, Some(admit))
    }

    /// Opens the Raw interpretation `request` asserts over a range of the regular file at `path`. Projects are
    /// cached by canonical path and the raw interpretation identity (bytes, profile, mapping, entry and seeds), so
    /// changed bytes or seeds give a fresh project while the same interpretation keeps its memory-only annotations.
    /// No sidecar or annotation log is read or written. A request opened before is found by its selector and the
    /// file's length, times and inode, without reading or decoding the file again.
    ///
    /// A Cortex-M request that leaves `pointer_tables` unset runs discovery when the project is first opened, and
    /// when it finds fewer than one function per 16 KiB of code or bodies covering under a quarter of it, opens the
    /// same image with the pointer-table scan instead and records why ([`Project::pointer_tables_note`]). Such a request is cached under its own key and
    /// under the identity of the project it produced, so a later explicit `pointer_tables` request with that
    /// interpretation (`true` when the scan was applied, `false` otherwise) shares its project and annotations.
    /// Concurrent first opens of one request build it once.
    pub fn open_raw(&self, path: &Path, request: &crate::RawProjectRequest) -> Result<Arc<Project>, ApiError> {
        let selector = raw_selector(path, request);
        // Taken before reading, so a write racing the read leaves a stamp the next open finds stale.
        let stamp = raw_stamp(path);
        let selected = {
            let mut state = self.state.lock().expect("session lock");
            state.selected_raw(&selector, stamp).and_then(|key| cached_raw(&mut state.raw, &key))
        };
        if let Some(project) = selected {
            return project.effective_snapshot();
        }
        let (binary, key, automatic) = read_raw(path, request)?;
        let cell = {
            let mut state = self.state.lock().expect("session lock");
            if let Some(project) = cached_raw(&mut state.raw, &key) {
                state.select_raw(selector, stamp, &key);
                drop(state);
                return project.effective_snapshot();
            }
            Arc::clone(state.raw_opening.entry(key.clone()).or_default())
        };
        // Discovery runs outside the session lock; concurrent first opens of this key wait on one build.
        let project = Arc::clone(cell.get_or_init(|| {
            let project = self.new_raw_project(binary, &key.0);
            Arc::new(if automatic { self.with_automatic_reopen(project, path, request, &key.0) } else { project })
        }));
        let project = {
            let mut state = self.state.lock().expect("session lock");
            state.raw_opening.remove(&key);
            let project = match cached_raw(&mut state.raw, &key) {
                Some(project) => project,
                None => {
                    state.raw.push((key.clone(), Arc::clone(&project)));
                    // The interpretation an automatic or seeded request produced answers explicit requests for it
                    // too.
                    if let Ok(Some(own)) = project.binary.raw_interpretation_identity()
                        && own.sha256 != key.1
                        && cached_raw(&mut state.raw, &(key.0.clone(), own.sha256.clone())).is_none()
                    {
                        state.raw.push(((key.0.clone(), own.sha256), Arc::clone(&project)));
                    }
                    evict_raw(&mut state.raw, MAX_RAW_PROJECTS);
                    // The project answers for the image from here on.
                    state.raw_images.retain(|(cached, _)| *cached != key);
                    project
                }
            };
            state.select_raw(selector, stamp, &key);
            project
        };
        project.effective_snapshot()
    }

    /// The project [`Session::open_raw`] gives for `request`, for reading bytes and names only: when it is not open
    /// yet and opening it would run discovery, the image without discovery, which has no analyst names to find. The
    /// last few such images are kept.
    pub fn open_raw_image(&self, path: &Path, request: &crate::RawProjectRequest) -> Result<Arc<Project>, ApiError> {
        // Only an automatic request runs discovery on opening.
        if request.pointer_tables.is_some() {
            return self.open_raw(path, request);
        }
        let find = |state: &mut State, key: &RawKey| {
            cached_raw(&mut state.raw, key).or_else(|| cached_raw(&mut state.raw_images, key))
        };
        let selector = raw_selector(path, request);
        let stamp = raw_stamp(path);
        let selected = {
            let mut state = self.state.lock().expect("session lock");
            state.selected_raw(&selector, stamp).and_then(|key| find(&mut state, &key))
        };
        if let Some(project) = selected {
            return project.effective_snapshot();
        }
        let (binary, key, _) = read_raw(path, request)?;
        let image = Arc::new(self.new_raw_project(binary, &key.0));
        let project = {
            let mut state = self.state.lock().expect("session lock");
            let project = find(&mut state, &key).unwrap_or_else(|| {
                state.raw_images.push((key.clone(), Arc::clone(&image)));
                evict_raw(&mut state.raw_images, MAX_RAW_IMAGES);
                image
            });
            state.select_raw(selector, stamp, &key);
            project
        };
        project.effective_snapshot()
    }

    fn new_raw_project(&self, binary: Binary, source: &Path) -> Project {
        let project = Project::new(binary);
        let _ = project.raw_source.set(source.to_owned());
        project.set_packs(Arc::clone(&self.packs));
        self.configure(&project);
        if let Some(executable) = self.decompiler_worker() {
            project.set_decompiler_worker(Some(crate::DecompilerWorkerConfig {
                executable: Some(executable),
                ..Default::default()
            }));
        }
        project
    }

    /// For a Cortex-M request that left `pointer_tables` unset: `project` after discovery, or the same image read
    /// once more when that discovery calls for it, recording why. A sparse discovery (fewer than one function per
    /// 16 KiB of code, or bodies covering under a quarter of it) asks for the pointer-table scan; CRC routines that
    /// `integrity_checks` infers outside every discovered function (see
    /// [`crate::integrity::inferred_crc_starts`]) are added as seeds. Both go into one reopen, which also carries
    /// the record pass's seeds so it does not find them again round by round. A scan that accepts no table keeps
    /// the interpretation of `false`; a reopen that cannot be admitted keeps `project` and records the refusal
    /// (`raw.pointer_tables.automatic.refused`, or `raw.inferred_seeds_refused` when only CRC seeds were added).
    fn with_automatic_reopen(
        &self,
        project: Project,
        path: &Path,
        request: &crate::RawProjectRequest,
        source: &Path,
    ) -> Project {
        let Ok(analysis) = project.analysis() else { return project };
        let carried = analysis.program.record_seeds.seeds.clone();
        let sparse = project.raw_discovery_sparse();
        let starts = crate::integrity::inferred_crc_starts(&project);
        if sparse.is_none() && starts.is_empty() {
            return project;
        }
        let build = |pointer_tables: bool| {
            let mut reopened = request.clone();
            reopened.pointer_tables = Some(pointer_tables);
            reopened.seeds.extend(starts.iter().map(|seed| crate::FileOffset(seed.address)));
            crate::raw_project::raw_image(path, &reopened).and_then(|image| {
                Binary::from_raw_image(image).map_err(|source| ApiError::Load { path: path.into(), source })
            })
        };
        let refusal = |error: ApiError| match error {
            ApiError::Load { source, .. } => source.to_string(),
            error => error.to_string(),
        };
        let mut binary = None;
        let mut automatic = None;
        if let Some(crate::rows::RawCoverage { functions: functions_before, code_bytes, covered_bytes }) = sparse {
            let reason = format!(
                "pointer_tables was unset and discovery found {functions_before} function{} covering {} of {} KiB \
                 of code, fewer than one per 16 KiB or under a quarter of the code",
                if functions_before == 1 { "" } else { "s" },
                covered_bytes.div_ceil(1024),
                code_bytes.div_ceil(1024)
            );
            let (outcome, refused) = match build(true) {
                Ok(scanned)
                    if scanned
                        .raw_code_image()
                        .and_then(|raw| raw.pointer_tables())
                        .is_some_and(|tables| tables.accepted_tables > 0) =>
                {
                    binary = Some(scanned);
                    ("applied", None)
                }
                Ok(_) => ("found_none", None),
                Err(error) => ("refused", Some(refusal(error))),
            };
            automatic = Some(crate::rows::PointerTablesAuto {
                functions_before,
                code_bytes,
                covered_bytes,
                applied: outcome == "applied",
                outcome,
                refused,
                reason,
            });
        }
        let mut crc_refused = None;
        if binary.is_none() && !starts.is_empty() {
            match build(false) {
                Ok(seeded) => binary = Some(seeded),
                Err(error) => crc_refused = Some(refusal(error)),
            }
        }
        let project = match binary {
            Some(binary) => {
                let reopened = self.new_raw_project(binary, source);
                let _ = reopened.carried_record_seeds.set(carried);
                if !starts.is_empty() {
                    let _ = reopened.inferred_seeds.set(starts);
                }
                reopened
            }
            None => {
                if let Some(refused) = crc_refused {
                    let _ = project.inferred_seeds_refused.set(refused);
                }
                project
            }
        };
        if let Some(automatic) = automatic {
            let _ = project.pointer_tables_auto.set(automatic);
        }
        // Discovery runs at open for an automatic request, so binary_info can name the starting points.
        let _ = project.analysis();
        project
    }

    fn open_at_policy(
        &self,
        path: &Path,
        arch: Option<Arch>,
        image: Option<ImageAt>,
        checked: bool,
        admission: Option<SourceAdmission<'_>>,
    ) -> Result<Arc<Project>, ApiError> {
        // A static archive's member (`libfoo.a(member.o)`) is the image at the member's location in the archive, so
        // it is cached, identified and annotated as that embedded image.
        let load = |source| ApiError::Load { path: path.to_owned(), source };
        let (archive, image, member) = rampage_loaders::ar::member_image(path, image, arch).map_err(load)?;
        let path = archive.as_path();
        let image = image.filter(|image| !image.is_whole_file());
        let held_source = checked.then(|| crate::project_workspace::open_source(path)).transpose()?;
        let executable = if checked {
            path.to_owned()
        } else {
            rampage_loaders::container::resolve_executable(path)
                .map_err(|source| ApiError::Load { path: path.to_owned(), source })?
        };
        let path = executable.as_path();
        let canonical = path.canonicalize().unwrap_or_else(|_| path.to_owned());
        // Taken before loading, so a write racing the load leaves a stamp the next open finds stale.
        let stamp = file_stamp(path);
        let cached = {
            let state = self.state.lock().expect("session lock");
            let loaded = arch.or_else(|| state.defaults.get(&(canonical.clone(), image)).copied());
            let key = loaded.map(|arch| (canonical.clone(), image, arch));
            if !checked
                && let Some(key) = key
                && let Some(project) = state.projects.get(&key)
                && project.binary.format != Format::Snapshot
                && !state.capture_paths.contains(&canonical)
                && stamp.is_some()
                && state.stamps.get(&key) == stamp.as_ref()
            {
                Some(Arc::clone(project))
            } else {
                None
            }
        };
        if let Some(project) = cached
            && can_reuse_ordinary_input(path)?
        {
            return project.effective_snapshot();
        }
        let mut binary = match admission {
            Some(admit) => {
                let mut rejected = None;
                let binary = Binary::open_image_checked_admitted(
                    path,
                    image,
                    arch,
                    crate::plugin_triage::MAX_PLUGIN_TRIAGE_SOURCE_BYTES,
                    |bytes| {
                        admit(bytes).map_err(|error| {
                            rejected = Some(error);
                            rampage_loaders::LoadError::Unsupported("source profile admission rejected".into())
                        })
                    },
                );
                if let Some(error) = rejected {
                    return Err(error);
                }
                binary
            }
            None if checked => Binary::open_image_checked(path, image, arch),
            // The member is already resolved, so the archive is not read again.
            None => match member {
                Some(member) => Binary::open_member(path, member, arch),
                None => Binary::open_image(path, image, arch),
            },
        }
        .map_err(|source| ApiError::Load { path: path.to_owned(), source })?;
        let legacy = annotation_path(path, image, &binary);
        let log = if binary.format == Format::Snapshot {
            self.state.lock().expect("session lock").capture_paths.insert(canonical.clone());
            let identity = capture_identity(&binary)
                .ok_or_else(|| ApiError::Invalid("cannot derive validated snapshot capture identity".to_owned()))?;
            if let Some(directory) = &self.capture_annotations {
                let metadata = std::fs::metadata(directory).map_err(|error| {
                    ApiError::Invalid(format!("snapshot annotation directory {}: {error}", directory.display()))
                })?;
                if !metadata.is_dir() {
                    return Err(ApiError::Invalid(format!(
                        "snapshot annotation directory {} is not a directory",
                        directory.display()
                    )));
                }
            }
            let directory = self
                .capture_annotations
                .as_deref()
                .unwrap_or_else(|| canonical.parent().unwrap_or_else(|| Path::new(".")));
            // A distinct suffix keeps capture logs outside the namespace of ordinary binary sidecars.
            let log = directory.join(format!(".{}-{}.jsonl", identity.schema, identity.sha256));
            if std::fs::symlink_metadata(&legacy).is_ok() {
                binary.warnings.push(format!(
                    "legacy snapshot annotations at {} were not loaded: no capture identity; \
                     identity-scoped annotations use {}",
                    legacy.display(),
                    log.display()
                ));
            }
            log
        } else {
            if let Some(image) = image.filter(|image| image.length().is_none()) {
                warn_of_unsuffixed_image_sidecar(path, image, &mut binary, &legacy);
            }
            legacy
        };
        // Snapshots share identity-scoped logs across captures whose bytes differ, so only ordinary images are named.
        let digest = (binary.format != Format::Snapshot).then(|| Sha256::digest(binary.image_bytes()).into());
        let annotations = if checked {
            Annotations::open_for_image_checked(log, digest)
        } else {
            Annotations::open_for_image(log, digest)
        }
        .map_err(ApiError::Invalid)?;
        binary.warnings.extend(annotations.warnings());
        if let Some(source) = &held_source {
            crate::project_workspace::validate_source_file(path, source)?;
            binary.validate_available_backing_source().map_err(|error| ApiError::Invalid(error.to_string()))?;
        }

        let mut state = self.state.lock().expect("session lock");
        if arch.is_none() {
            state.defaults.insert((canonical.clone(), image), binary.arch);
        }
        let revalidate = state.capture_paths.contains(&canonical);
        let key = (canonical, image, binary.arch);
        // A project this open replaces hands its undo history on: same log, same edits to undo.
        let previous = state.projects.get(&key).cloned();
        let ordinary_source: Option<[u8; 32]> =
            (revalidate && binary.format != Format::Snapshot).then(|| Sha256::digest(binary.file_bytes()).into());
        if !checked
            && let Some(project) = state.projects.get(&key)
            && project.binary.format == binary.format
            && project.binary.warnings == binary.warnings
            && (binary.format == Format::Snapshot && project.binary.file_bytes() == binary.file_bytes()
                || ordinary_source.is_some_and(|source| state.ordinary_sources.get(&key) == Some(&source)))
        {
            return project.effective_snapshot();
        }
        // Identity excludes provenance and registers, so projects stay path-specific and compare the full source.
        if revalidate {
            state.projects.remove(&key);
            state.ordinary_sources.remove(&key);
        }
        if let Some(source) = ordinary_source {
            state.ordinary_sources.insert(key.clone(), source);
        }
        if !revalidate && binary.format != Format::Snapshot {
            if stamp.is_none() || state.stamps.get(&key) != stamp.as_ref() {
                state.projects.remove(&key);
            }
            match stamp {
                Some(stamp) => state.stamps.insert(key.clone(), stamp),
                None => state.stamps.remove(&key),
            };
        }
        let worker = self.decompiler_worker();
        if checked {
            state.projects.remove(&key);
        }
        let project = state.projects.entry(key).or_insert_with(|| {
            let mut annotations = annotations;
            if let Some(previous) = previous {
                annotations.inherit_history(&previous.annotations.read().expect("annotations lock"));
            }
            let project = Project::with_annotations(binary, annotations);
            project.set_packs(Arc::clone(&self.packs));
            self.configure(&project);
            if let Some(executable) = worker {
                project.set_decompiler_worker(Some(crate::DecompilerWorkerConfig {
                    executable: Some(executable),
                    ..Default::default()
                }));
            }
            Arc::new(project)
        });
        project.effective_snapshot()
    }
}

/// The Raw binary `request` maps from `path`, its key in the session, and whether opening it as a project runs
/// discovery to decide on the pointer-table scan.
fn read_raw(path: &Path, request: &crate::RawProjectRequest) -> Result<(Binary, RawKey, bool), ApiError> {
    let image = crate::raw_project::raw_image(path, request)?;
    let automatic = request.pointer_tables.is_none()
        && matches!(
            image.options.profile,
            rampage_loaders::RawProfile::CortexM
                | rampage_loaders::RawProfile::ArmA32
                | rampage_loaders::RawProfile::ArmT32
        );
    let load = |source| ApiError::Load { path: path.to_owned(), source };
    let binary = Binary::from_raw_image(image).map_err(load)?;
    let identity = binary
        .raw_interpretation_identity()
        .map_err(load)?
        .ok_or_else(|| ApiError::Invalid("Raw admission produced no interpretation identity".to_owned()))?;
    let canonical = path.canonicalize().map_err(|source| ApiError::Load {
        path: path.to_owned(),
        source: rampage_loaders::LoadError::Io { path: path.to_owned(), source },
    })?;
    let sha256 = if automatic { format!("{}+pointer_tables:auto", identity.sha256) } else { identity.sha256 };
    Ok((binary, (canonical, sha256), automatic))
}

/// The supervised decompiler worker: `RAMPAGE_WORKER` when set, else a `rampage-worker` file beside the running
/// executable. `None` means decompilation runs in-process, in the same process as the parsing of the binary.
pub fn find_decompiler_worker() -> Option<PathBuf> {
    std::env::var_os("RAMPAGE_WORKER").map(PathBuf::from).or_else(|| {
        let sibling = std::env::current_exe().ok()?.with_file_name("rampage-worker");
        sibling.is_file().then_some(sibling)
    })
}

fn can_reuse_ordinary_input(path: &Path) -> Result<bool, ApiError> {
    let error = |source| ApiError::Load {
        path: path.to_owned(),
        source: rampage_loaders::LoadError::Io { path: path.to_owned(), source },
    };
    let mut reader = BufReader::new(File::open(path).map_err(error)?);
    loop {
        let bytes = reader.fill_buf().map_err(error)?;
        if let Some(byte) = bytes.iter().find(|byte| !byte.is_ascii_whitespace()) {
            // Match the loader's snapshot recognition before reusing an ordinary binary at this path.
            return Ok(*byte != b'{');
        }
        let length = bytes.len();
        if length == 0 {
            return Ok(false);
        }
        reader.consume(length);
    }
}

/// `<file>.rampage`, with `.<arch>` for one slice of a universal binary. An embedded image's sidecar is
/// `<file>@0x<offset>[+0x<length>][.<arch>].rampage-image`: no plain file's sidecar ends that way, and neither the
/// location nor the architecture can contain the `@` that separates them from the file name.
pub(crate) fn annotation_path(path: &Path, image: Option<ImageAt>, binary: &Binary) -> PathBuf {
    let mut log = path.as_os_str().to_owned();
    if let Some(image) = image {
        log.push(format!("@{:#x}", image.offset()));
        if let Some(length) = image.length() {
            log.push(format!("+{length:#x}"));
        }
    }
    if binary.slices.len() > 1 {
        log.push(format!(".{}", binary.arch));
    }
    log.push(if image.is_some() { ".rampage-image" } else { ".rampage" });
    PathBuf::from(log)
}

/// Embedded images once used `<file>@0x<offset>[.<arch>].rampage`, which is also the sidecar of a file named
/// `<file>@0x<offset>`. Such a log is left alone; when no file of that name exists, it likely holds this image's
/// annotations, so say where they now go.
fn warn_of_unsuffixed_image_sidecar(path: &Path, image: ImageAt, binary: &mut Binary, log: &Path) {
    let mut owner = path.as_os_str().to_owned();
    owner.push(format!("@{:#x}", image.offset()));
    let owner = PathBuf::from(owner);
    let old = annotation_path(&owner, None, binary);
    if std::fs::symlink_metadata(&old).is_ok() && std::fs::symlink_metadata(&owner).is_err() {
        binary.warnings.push(format!(
            "annotations at {} were not loaded: embedded images now keep theirs in {}; move that log there if it \
             belongs to this image",
            old.display(),
            log.display()
        ));
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
