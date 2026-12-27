//! Several functions decompiled in one worker process. Most of what a worker does for one function is reading the
//! image, the specifications and the program's symbols, the same for each: a batch does it once. What a batch leaves
//! out (a function past its time, one that ended the worker, one whose types depend on its own context) is decompiled
//! alone, so every result is the one [`Project::decompile`] gives.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use rampage_decompiler::worker::BATCH_FULL;

use super::{Decompilation, default_options, isolated, validate_cached_layout_source};
use crate::{ApiError, Project, decompile_cache};

/// How long one function of a batch may take where someone waits for the others in it. One that needs longer is
/// decompiled again alone, with the worker's own time limit.
const FUNCTION_TIME: Duration = Duration::from_secs(5);
/// The same, and the functions one worker process decompiles, for a whole program.
const PROGRAM_FUNCTION_TIME: Duration = Duration::from_secs(20);
const PROGRAM_BATCH: usize = 64;

/// Decompilations made ahead, by function.
pub(crate) struct Ready<'a> {
    project: &'a Project,
    function_time: Duration,
    done: Mutex<HashMap<u64, Arc<Decompilation>>>,
}

impl<'a> Ready<'a> {
    pub(crate) fn new(project: &'a Project) -> Self {
        Self { project, function_time: FUNCTION_TIME, done: Mutex::default() }
    }

    pub(crate) fn project(&self) -> &'a Project {
        self.project
    }

    fn done(&self) -> std::sync::MutexGuard<'_, HashMap<u64, Arc<Decompilation>>> {
        self.done.lock().unwrap_or_else(|poison| poison.into_inner())
    }

    fn start(&self, address: u64) -> Result<u64, ApiError> {
        Ok(self.project.function_containing(address)?.unwrap_or(address))
    }

    /// Decompiles the functions at `addresses` not decompiled yet, as many as one worker can for all.
    pub(crate) fn prepare(&self, addresses: impl IntoIterator<Item = u64>) {
        let mut wanted: Vec<u64> = addresses.into_iter().filter_map(|address| self.start(address).ok()).collect();
        wanted.sort_unstable();
        wanted.dedup();
        {
            let done = self.done();
            wanted.retain(|start| !done.contains_key(start));
        }
        // One that fails here fails again when it is asked for, and says why.
        let made = self.project.decompile_ahead(&wanted, self.function_time).unwrap_or_default();
        self.done().extend(made.into_iter().map(|result| (result.address, Arc::new(result))));
    }

    /// The decompilation of the function at `address` if it is made already.
    pub(crate) fn made(&self, address: u64) -> Option<Arc<Decompilation>> {
        let start = self.start(address).ok()?;
        self.done().get(&start).cloned()
    }

    /// The decompilation of the function at `address`: one made ahead, or made now.
    pub(crate) fn decompile(&self, address: u64) -> Result<Arc<Decompilation>, ApiError> {
        let start = self.start(address)?;
        if let Some(known) = self.made(start) {
            return Ok(known);
        }
        let made = Arc::new(self.project.decompile(address)?);
        self.done().insert(start, made.clone());
        Ok(made)
    }
}

impl Project {
    /// The decompilations of those of `starts`, entries of functions, that one worker process can make together. None
    /// without a worker, for fewer than two functions, or where the program has types of the user's, which reach each
    /// function through a context of its own.
    fn decompile_ahead(&self, starts: &[u64], function_time: Duration) -> Result<Vec<Decompilation>, ApiError> {
        let (options, config) = {
            let slot = self.decompiler.lock().unwrap_or_else(|poison| poison.into_inner());
            validate_cached_layout_source(self, &slot)?;
            let Some(config) = slot.worker.clone() else { return Ok(Vec::new()) };
            (slot.options.clone().unwrap_or_else(|| default_options(&self.binary)), config)
        };
        let annotations = {
            let current = self.annotations();
            crate::debug_layout_import::validate_replay_source(self, &current)?;
            current.snapshot()
        };
        if starts.len() < 2 || crate::propagation::types_propagate(&annotations) {
            return Ok(Vec::new());
        }
        crate::debug_type_import::validate_replay_source(self, &annotations)?;
        crate::debug_type_import::validate_options(&annotations, &options)?;
        let mut made = Vec::new();
        let mut wanted = Vec::new();
        let mut stores = HashMap::new();
        for &start in starts {
            if self.encrypted_region_at(start).is_some() || self.binary.code_from(start).is_none() {
                continue;
            }
            let stored = decompile_cache::Entry::new(self, Some(&config), &options, &annotations, start);
            if let Some(hit) = stored.as_ref().and_then(decompile_cache::Entry::load) {
                made.push(hit);
                continue;
            }
            wanted.push((start, self.function_name_in(&annotations, start)));
            stores.extend(stored.map(|stored| (start, stored)));
        }
        let function_time = function_time.min(config.timeout);
        // Those left: one function can end the worker for all, and most are in the half without it.
        let mut pending = vec![wanted];
        while let Some(functions) = pending.pop() {
            if functions.len() < 2 {
                continue;
            }
            let batch =
                isolated::decompile_batch(self, &annotations, &options, &config, &functions, function_time, true);
            let (results, language) = match batch {
                Ok(batch) => batch,
                // Each is decompiled alone, and gives its own error.
                Err(error) if isolated::worker_refused(&error) => break,
                Err(_) => {
                    let mut first = functions;
                    let second = first.split_off(first.len() / 2);
                    pending.extend([second, first]);
                    continue;
                }
            };
            let names: HashMap<u64, String> = functions.into_iter().collect();
            let mut left = Vec::new();
            for result in results {
                let Some(name) = names.get(&result.address) else { continue };
                if result.error.as_deref() == Some(BATCH_FULL) {
                    left.push((result.address, name.clone()));
                    continue;
                }
                let Some(result) = isolated::finish_batched(result, name, &language) else { continue };
                if let Some(stored) = stores.get(&result.address) {
                    stored.store(&result);
                }
                made.push(result);
            }
            // The first of a batch is never left out, so this ends.
            pending.push(left);
        }
        for result in &mut made {
            self.annotate_objc_sends(result);
            self.annotate_register_fields(result);
        }
        Ok(made)
    }

    /// The entry of every discovered function, in order.
    pub fn function_addresses(&self) -> Result<Vec<u64>, ApiError> {
        Ok(self.analysis()?.program.functions.iter().map(|function| function.address).collect())
    }

    /// Decompiles the functions at `addresses`, `jobs` worker processes at a time, and hands what `render` makes of
    /// each result, on the thread that has it, to `done` in the order given, until that returns false. Without a
    /// worker they are decompiled in this process, one by one.
    pub fn decompile_each<T: Send>(
        &self,
        addresses: &[u64],
        jobs: usize,
        render: impl Fn(u64, Result<&Decompilation, ApiError>) -> T + Sync,
        mut done: impl FnMut(T) -> bool,
    ) {
        if !self.decompiles_in_worker() {
            for &address in addresses {
                let made = match self.decompile(address) {
                    Ok(result) => render(address, Ok(&result)),
                    Err(error) => render(address, Err(error)),
                };
                if !done(made) {
                    return;
                }
            }
            return;
        }
        let batches: Vec<&[u64]> = addresses.chunks(PROGRAM_BATCH).collect();
        let (next, stopped) = (AtomicUsize::new(0), AtomicBool::new(false));
        std::thread::scope(|scope| {
            let (sender, receiver) = mpsc::channel();
            for _ in 0..jobs.clamp(1, batches.len().max(1)) {
                let sender = sender.clone();
                let (batches, next, stopped, render) = (&batches, &next, &stopped, &render);
                scope.spawn(move || {
                    while !stopped.load(Ordering::Relaxed) {
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        let Some(batch) = batches.get(index) else { break };
                        let ready = Ready { function_time: PROGRAM_FUNCTION_TIME, ..Ready::new(self) };
                        ready.prepare(batch.iter().copied());
                        let one = |&address: &u64| match ready.decompile(address) {
                            Ok(result) => render(address, Ok(&result)),
                            Err(error) => render(address, Err(error)),
                        };
                        if sender.send((index, batch.iter().map(one).collect::<Vec<T>>())).is_err() {
                            break;
                        }
                    }
                });
            }
            drop(sender);
            let mut waiting = HashMap::new();
            let mut due = 0;
            for (index, results) in receiver {
                waiting.insert(index, results);
                while let Some(results) = waiting.remove(&due) {
                    due += 1;
                    if !results.into_iter().all(&mut done) {
                        stopped.store(true, Ordering::Relaxed);
                        return;
                    }
                }
            }
        });
    }
}
