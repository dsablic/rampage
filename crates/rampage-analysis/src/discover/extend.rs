//! Adding function starts to a finished discovery without discovering everything again.
//!
//! A later pass (32-bit ARM constructors found in undiscovered gaps) seeds a few starts after discovery has run. A
//! function's exploration reads the rest of the program only through the set of known starts it stops at, the
//! branch targets that join its runs, the code modes, the callees known never to return, and (for its switch
//! tables and field bases) the branches that enter its blocks from outside. New starts in undiscovered code change
//! none of these for a function unless they, or the code explored from them, land in or next to its blocks. So
//! only the new starts are explored, against the finished discovery's functions held fixed ("frozen"); a frozen
//! function the new explorations touch is explored again, as are those that reach a function newly inferred never
//! to return. Anything this cannot settle the way a full discovery would (code modes that disagree, a mode
//! assignment that cycles, a function inferred never to return whose paths changed) gives up, and the caller
//! discovers everything again.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use rampage_arch::Disassembler;

use super::{
    Assumed, Discovery, Exits, Explored, Program, ReturnFacts, Round, assemble, explore_batch, field_flow, in_ranges,
    joined_switches, mode_conflicting_starts, never_returning, settle_starts, table_ranges,
};
use crate::memory::Memory;

/// Every block of a finished discovery, by start, for finding the functions whose blocks an address range touches.
struct BlockIndex {
    /// (start, end, owner), sorted.
    blocks: Vec<(u64, u64, u64)>,
    /// The largest block end among `blocks[..=i]`, so a backward scan stops once no earlier block can reach.
    reach: Vec<u64>,
}

impl BlockIndex {
    fn new(results: &BTreeMap<u64, Explored>) -> Self {
        let mut blocks: Vec<(u64, u64, u64)> = results
            .values()
            .flat_map(|result| {
                result.function.blocks.iter().map(|block| (block.start, block.end, result.function.address))
            })
            .collect();
        blocks.sort_unstable();
        let mut reach = Vec::with_capacity(blocks.len());
        let mut furthest = 0;
        for &(_, end, _) in &blocks {
            furthest = furthest.max(end);
            reach.push(furthest);
        }
        BlockIndex { blocks, reach }
    }

    /// Calls `found` with the owner of every block overlapping `low..high`.
    fn overlapping(&self, low: u64, high: u64, mut found: impl FnMut(u64)) {
        let mut index = self.blocks.partition_point(|&(start, ..)| start < high);
        while index > 0 && self.reach[index - 1] > low {
            index -= 1;
            let (_, end, owner) = self.blocks[index];
            if end > low {
                found(owner);
            }
        }
    }
}

/// A finished discovery's functions, held fixed while new starts are explored.
pub(super) struct Frozen<'a> {
    round: &'a Round,
    index: BlockIndex,
}

impl<'a> Frozen<'a> {
    fn new(round: &'a Round) -> Self {
        Frozen { round, index: BlockIndex::new(&round.results) }
    }

    /// The finished discovery's function starts.
    pub(super) fn known(&self) -> &BTreeSet<u64> {
        &self.round.known
    }

    /// The finished phase 1's undecodable starts, which phase 1 knows as starts until it settles.
    pub(super) fn empty(&self) -> &BTreeSet<u64> {
        &self.round.empty
    }

    /// The frozen functions, not among `results`, whose explorations the new work may change: those with a block
    /// holding (or ending right before) a start in `known` they did not know, a block holding a branch target of
    /// `results` other than their own entry, or a block overlapping one of `results`. Each would stop at the start,
    /// start a block or reset decoder state at the target, or see paths enter it from outside.
    pub(super) fn touched(&self, known: &BTreeSet<u64>, results: &BTreeMap<u64, Explored>) -> BTreeSet<u64> {
        let mut touched = BTreeSet::new();
        let new = known.iter().filter(|start| !self.round.known.contains(start) && !self.round.empty.contains(start));
        for &start in new {
            self.index.overlapping(start.saturating_sub(1), start.saturating_add(1), |owner| {
                touched.insert(owner);
            });
        }
        for result in results.values() {
            let own = result.function.address;
            for &target in &result.branch_targets {
                self.index.overlapping(target, target.saturating_add(1), |owner| {
                    if owner != target {
                        touched.insert(owner);
                    }
                });
            }
            for block in &result.function.blocks {
                self.index.overlapping(block.start, block.end, |owner| {
                    if owner != own {
                        touched.insert(owner);
                    }
                });
            }
        }
        touched.retain(|owner| !results.contains_key(owner));
        touched
    }
}

/// [`super::try_discover_with_noreturn`] from the seeds `base` was discovered from plus `seeds`, found by exploring
/// only what `seeds` change; `facts` must be the ones `base` was discovered with, plus any seed modes for `seeds`.
/// `None` when the result could differ from discovering everything again, which the caller should then do.
pub fn try_extend<M, F, E>(
    memory: &M,
    new_decoder: F,
    base: &Discovery,
    seeds: &[u64],
    facts: &ReturnFacts,
) -> Result<Option<Program>, E>
where
    M: Memory,
    F: Fn() -> Result<Box<dyn Disassembler>, E> + Sync,
    E: Send,
{
    let frozen = Frozen::new(&base.round);
    let new: BTreeSet<u64> =
        seeds.iter().copied().filter(|&seed| memory.is_executable(seed) && !base.round.known.contains(&seed)).collect();
    let seed_modes: BTreeMap<u64, bool> =
        facts.seed_modes.iter().filter(|(at, _)| new.contains(at)).map(|(&at, &mode)| (at, mode)).collect();
    let mut noreturn = base.noreturn.clone();
    loop {
        // A frozen function that reaches a callee inferred in an earlier extension round would stop there now, and
        // the starts, modes and branch targets its dropped code gave the finished discovery would go with it.
        let extra: BTreeSet<u64> = noreturn.difference(&base.noreturn).copied().collect();
        if !extra.is_empty() && base.round.results.values().any(|result| result.reaches(&extra)) {
            return Ok(None);
        }
        let Some((round, settled)) =
            extend_round(memory, &new_decoder, base, &frozen, &new, &noreturn, &facts.returns, &seed_modes)?
        else {
            return Ok(None);
        };
        if settled != noreturn {
            noreturn = settled;
            continue;
        }
        let explored: BTreeSet<u64> = round.results.keys().copied().collect();
        // Every function by start: an explored one's new exploration, otherwise the finished one's.
        let mut results: BTreeMap<u64, Cow<Explored>> =
            round.results.into_iter().map(|(start, result)| (start, Cow::Owned(result))).collect();
        for (&start, result) in &base.round.results {
            results.entry(start).or_insert(Cow::Borrowed(result));
        }
        let code_modes = round.code_modes.into_iter().collect();
        let mut program = assemble(results.into_values(), code_modes);
        program.inferred_noreturn = noreturn.difference(&facts.noreturn).copied().collect();
        program.noreturn = noreturn.into_iter().collect();
        let mut found: Vec<_> = base
            .flow_fields
            .iter()
            .filter(|(start, _)| !explored.contains(start))
            .flat_map(|(_, fields)| fields.iter().cloned())
            .collect();
        let fresh = field_flow::function_refs(memory, &new_decoder, &program, Some(&explored))?;
        found.extend(fresh.into_iter().flat_map(|(_, fields)| fields));
        field_flow::apply(&mut program, found);
        return Ok(Some(program));
    }
}

/// One discovery round over `starts` and what they reach, with `base`'s functions frozen except those the new
/// explorations touch. Returns the explored functions with the round's combined sets, and the callees known never to
/// return once inference over every function settles; `None` where the result could differ from a full round.
#[allow(clippy::too_many_arguments)]
fn extend_round<M, F, E>(
    memory: &M,
    new_decoder: &F,
    base: &Discovery,
    frozen: &Frozen,
    starts: &BTreeSet<u64>,
    noreturn: &BTreeSet<u64>,
    returns: &BTreeSet<u64>,
    seed_modes: &BTreeMap<u64, bool>,
) -> Result<Option<(Round, BTreeSet<u64>)>, E>
where
    M: Memory,
    F: Fn() -> Result<Box<dyn Disassembler>, E> + Sync,
    E: Send,
{
    let finished = &base.round;
    // Phase 1, as in a full round: settle the starts, then the modes their explorations name, until both hold. A
    // mode the new code names for an address the finished discovery gives the other mode would change it.
    let mut overlay = seed_modes.clone();
    let mut seen = BTreeSet::new();
    seen.insert(overlay.clone());
    let (mut known, settled, mut tails) = loop {
        // Phase 1 decodes with the modes the finished phase 1 settled on, not the instruction modes phase 2 added.
        let mut map = finished.hint_modes.clone();
        map.extend(&overlay);
        let modes = Arc::new(map);
        let (known, results, tails) = settle_starts(memory, starts, Some(frozen), |starts, known| {
            explore_batch(memory, new_decoder, starts, known, None, &modes, noreturn, &Assumed::new())
        })?;
        let mut merged = BTreeMap::new();
        let hints = results.values().flat_map(|result| &result.mode_hints);
        let pointer_hints = results.values().flat_map(|result| &result.pointer_mode_hints);
        for &(_, at, thumb) in hints.chain(pointer_hints) {
            merged.entry(at).or_insert(thumb);
        }
        for (&at, &thumb) in seed_modes {
            merged.entry(at).or_insert(thumb);
        }
        let contradicts =
            |modes: &BTreeMap<u64, bool>, at: &u64, thumb: &bool| modes.get(at).is_some_and(|mode| mode != thumb);
        if merged.iter().any(|(at, thumb)| {
            contradicts(&finished.hint_modes, at, thumb) || contradicts(&finished.code_modes, at, thumb)
        }) {
            return Ok(None);
        }
        if merged == overlay {
            break (known, results, tails);
        }
        if !seen.insert(merged.clone()) {
            return Ok(None);
        }
        overlay = merged;
    };
    let empty: BTreeSet<u64> = settled
        .values()
        .filter(|result| result.function.blocks.is_empty())
        .map(|result| result.function.address)
        .collect();
    let mut undecodable = finished.undecodable.clone();
    undecodable.extend(&empty);
    known.retain(|start| !undecodable.contains(start));
    let mut branch_targets = finished.branch_targets.clone();
    branch_targets.extend(settled.values().flat_map(|result| result.branch_targets.iter().copied()));
    branch_targets.sort_unstable();
    branch_targets.dedup();
    let mut active: BTreeSet<u64> = settled.keys().copied().filter(|start| !empty.contains(start)).collect();
    drop(settled);

    // Phase 2 over the active functions, as in a full round; a frozen function the new blocks touch joins them.
    // A full round starts phase 2 from phase 1's modes and lets each instruction's decoded mode override them, so the
    // new hints fill only addresses no frozen instruction holds.
    let mut code_modes = finished.code_modes.clone();
    for (&at, &thumb) in &overlay {
        code_modes.entry(at).or_insert(thumb);
    }
    tails.extend(&finished.tails);
    let base_assumed = |functions: &BTreeSet<u64>| -> Assumed {
        finished
            .assumed
            .iter()
            .filter(|((function, _), _)| functions.contains(function))
            .map(|(&key, &table)| (key, table))
            .collect()
    };
    let mut assumed = base_assumed(&active);
    let mut rejected = BTreeSet::new();
    let mut false_starts = BTreeSet::new();
    let seeds: BTreeSet<u64> = finished.seeds.iter().chain(starts).copied().collect();
    let (mut results, modes) = loop {
        let starts: Vec<u64> = active.iter().copied().collect();
        let mut results = BTreeMap::new();
        let mut added = BTreeSet::new();
        let mut targets = branch_targets.clone();
        let mut jump_owners = HashMap::new();
        let modes = Arc::new(code_modes.clone());
        let mut pointer_hints = Vec::new();
        for result in
            explore_batch(memory, new_decoder, &starts, &known, Some(&branch_targets), &modes, noreturn, &assumed)?
        {
            if result.function.blocks.is_empty() {
                undecodable.insert(result.function.address);
                continue;
            }
            for target in &result.jump_targets {
                if let Some(owner) = jump_owners.insert(*target, result.function.address)
                    && owner != result.function.address
                    && !known.contains(target)
                    && !undecodable.contains(target)
                {
                    added.insert(*target);
                    tails.insert(*target);
                }
            }
            code_modes.extend(result.instruction_modes.iter().copied());
            for &(_, at, thumb) in &result.mode_hints {
                code_modes.entry(at).or_insert(thumb);
            }
            pointer_hints.extend(result.pointer_mode_hints.iter().copied());
            added.extend(
                result
                    .new_seeds
                    .iter()
                    .copied()
                    .filter(|&at| !known.contains(&at) && !undecodable.contains(&at) && memory.is_executable(at)),
            );
            targets.extend_from_slice(&result.branch_targets);
            results.insert(result.function.address, result);
        }
        for (_, at, thumb) in pointer_hints {
            code_modes.entry(at).or_insert(thumb);
        }
        targets.sort_unstable();
        targets.dedup();
        let explored = known.len();
        let mut proven = joined_switches::resolve(memory, new_decoder, &results, &assumed, &code_modes)?;
        rejected.extend(assumed.iter().filter(|&(jump, table)| proven.get(jump) != Some(table)).map(|(&jump, _)| jump));
        proven.retain(|jump, _| !rejected.contains(jump));
        // As in a full round: starts inside a switch table, and odd literals inside an instruction of the other mode
        // (which frozen functions' instructions and pointers name too), are data.
        let tables = table_ranges(results.values(), &rejected);
        let frozen_results = finished.results.iter().filter(|(start, _)| !results.contains_key(start));
        let everything = results.values().chain(frozen_results.map(|(_, result)| result));
        false_starts.extend(mode_conflicting_starts(everything, &seeds));
        for start in &false_starts {
            code_modes.remove(start);
        }
        let data = |start: &u64| in_ranges(&tables, *start) || false_starts.contains(start);
        known.retain(|start| !undecodable.contains(start) && !data(start));
        active.retain(|start| !undecodable.contains(start) && !data(start));
        added.retain(|start| !data(start));
        let mut next_known = known.clone();
        next_known.extend(&added);
        let touched: BTreeSet<u64> =
            frozen.touched(&next_known, &results).into_iter().filter(|start| !active.contains(start)).collect();
        if added.is_empty()
            && targets == branch_targets
            && known.len() == explored
            && proven == assumed
            && touched.is_empty()
        {
            break (results, modes);
        }
        assumed = proven;
        assumed.extend(base_assumed(&touched).into_iter().filter(|(jump, _)| !rejected.contains(jump)));
        known = next_known;
        active.extend(added);
        active.extend(touched);
        branch_targets = targets;
    };

    // Inference over every function, frozen ones included; one that reaches a newly inferred callee is explored
    // again, as a full round would.
    let mut all_assumed: Assumed = finished
        .assumed
        .iter()
        .filter(|((function, _), _)| !results.contains_key(function))
        .map(|(&k, &t)| (k, t))
        .collect();
    all_assumed.extend(assumed.iter().map(|(&key, &table)| (key, table)));
    let mut noreturn = noreturn.clone();
    let exits_of = |results: &BTreeMap<u64, Explored>| -> BTreeMap<u64, Exits> {
        let frozen = finished.results.iter().filter(|(start, _)| !results.contains_key(start));
        frozen.chain(results).map(|(&start, result)| (start, result.exits.clone())).collect()
    };
    loop {
        let exits = exits_of(&results);
        let exits_ref: BTreeMap<u64, &Exits> = exits.iter().map(|(&start, exits)| (start, exits)).collect();
        let newly: BTreeSet<u64> =
            never_returning(&exits_ref, &noreturn, returns).difference(&noreturn).copied().collect();
        if newly.is_empty() {
            break;
        }
        noreturn.extend(&newly);
        // A frozen function cut short by a newly inferred callee would take its dropped code's starts, modes and
        // branch targets out of the finished discovery's sets, which this does not track.
        let mut frozen_affected = finished.results.iter().filter(|(start, _)| !results.contains_key(start));
        if frozen_affected.any(|(_, result)| result.reaches(&newly)) {
            return Ok(None);
        }
        let affected: Vec<u64> =
            results.iter().filter(|(_, result)| result.reaches(&newly)).map(|(&start, _)| start).collect();
        let explored = explore_batch(
            memory,
            new_decoder,
            &affected,
            &known,
            Some(&branch_targets),
            &modes,
            &noreturn,
            &all_assumed,
        )?;
        for result in explored {
            results.insert(result.function.address, result);
        }
    }

    // A function the finished discovery inferred never to return, explored again with different paths, may no
    // longer be inferred, and what was inferred from it with it.
    let changed = results.iter().any(|(start, result)| {
        base.inferred.contains(start) && finished.results.get(start).is_some_and(|old| old.exits != result.exits)
    });
    if changed || drops_a_tail(finished, &results, starts) {
        return Ok(None);
    }

    let hint_modes = finished.hint_modes.iter().chain(&overlay).map(|(&at, &thumb)| (at, thumb)).collect();
    let empty = finished.empty.iter().chain(&empty).copied().collect();
    let round = Round {
        results,
        known,
        undecodable,
        branch_targets,
        code_modes,
        hint_modes,
        assumed: all_assumed,
        tails,
        empty,
        seeds,
    };
    Ok(Some((round, noreturn)))
}

/// Whether a shared tail of the finished discovery that a function explored again in `results` no longer jumps to
/// is left with fewer than two jumpers and no new start naming it: a full round would drop it as stale.
fn drops_a_tail(finished: &Round, results: &BTreeMap<u64, Explored>, starts: &BTreeSet<u64>) -> bool {
    let lost: BTreeSet<u64> = results
        .iter()
        .filter_map(|(start, result)| finished.results.get(start).map(|old| (old, result)))
        .flat_map(|(old, result)| old.jumps.iter().filter(|target| !result.jumps.contains(target)))
        .filter(|target| finished.tails.contains(target) && !starts.contains(target))
        .copied()
        .collect();
    lost.into_iter().any(|tail| {
        let frozen =
            finished.results.iter().filter(|(start, _)| !results.contains_key(start)).map(|(_, result)| result);
        let jumpers = frozen
            .chain(results.values())
            .filter(|result| result.function.address != tail && result.jumps.contains(&tail));
        jumpers.take(2).count() < 2
    })
}
