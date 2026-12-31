//! Switch jump tables whose index bound, index copy or table base is set up in an earlier block, and calls and jumps
//! through a register that every path to them has loaded with the same function.
//!
//! The decoder proves a switch's facts along one straight-line run and forgets them where a branch joins it. Once a
//! function's blocks are known, this carries the decoder's register facts across its control-flow graph instead
//! ([`super::register_flow`]): only facts established inside the function on every path to the jump survive. A
//! bound holds only on the successor edge that proved it: the fall-through of `ja` / AArch64 `b.hi`, or the taken
//! edge of AArch64 `b.ls`.
//!
//! A table resolved this way adds case edges, which may join the paths it was proven on, so discovery explores the
//! function again assuming it and keeps it only if the facts still prove the same table over the larger graph
//! (see [`resolve`]). Like the straight-line rule, this trusts that no unresolved indirect jump lands on those
//! paths, and that calls keep the registers every calling convention preserves.
//!
//! A table of offsets whose index nothing bounds ([`JumpTable::open_ended`]) is resolved here too: where it ends shows
//! only in what the rest of the program refers to ([`cut`]).

use std::collections::{BTreeMap, BTreeSet};

use rampage_arch::{Disassembler, Flow, JumpTable};
use rayon::prelude::*;

use super::register_flow::{Joins, walk};
use super::{DiscoveredFunction, Explored, XrefKind, labels_of, switch_entry, switch_targets};
use crate::memory::Memory;

/// Where an indirect jump or call leads, as proven across joins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Proven {
    Table(JumpTable),
    /// The one address its register holds.
    Target(u64),
}

impl Proven {
    pub(super) fn table(self) -> Option<JumpTable> {
        match self {
            Proven::Table(table) => Some(table),
            Proven::Target(_) => None,
        }
    }

    pub(super) fn target(self) -> Option<u64> {
        match self {
            Proven::Target(target) => Some(target),
            Proven::Table(_) => None,
        }
    }
}

/// What is proven across joins, by function entry and the jump's or call's address.
pub(super) type Assumed = BTreeMap<(u64, u64), Proven>;

/// What the calls of a function were proven to reach, and all that this was proven from: the same again proves the same.
/// Only for functions without a jump to resolve, whose tables take the rest of the program into account.
#[derive(Default)]
pub(super) struct Memo(BTreeMap<u64, (Grounds, Vec<(u64, Proven)>)>);

#[derive(PartialEq, Eq)]
struct Grounds {
    function: DiscoveredFunction,
    calls: BTreeSet<u64>,
    modes: Vec<(u64, bool)>,
    joins: (Vec<u64>, Vec<u64>),
}

/// For each function in `results`, where the indirect jumps and calls it left unresolved lead, and those
/// it resolved by assuming `assumed`, that its register facts prove on every path through its current blocks.
/// `modes` are the instruction-set modes discovery learned (MIPS16e beside MIPS32).
pub(super) fn resolve<M, F, E>(
    memory: &M,
    new_decoder: &F,
    results: &BTreeMap<u64, Explored>,
    assumed: &Assumed,
    modes: &BTreeMap<u64, bool>,
    memo: &mut Memo,
) -> Result<Assumed, E>
where
    M: Memory,
    F: Fn() -> Result<Box<dyn Disassembler>, E> + Sync,
    E: Send,
{
    let calls = new_decoder()?.calls_through_registers();
    let mut pending: Vec<(&Explored, Vec<u64>)> = results
        .values()
        .filter_map(|result| {
            let start = result.function.address;
            let assumed_here = assumed.range((start, 0)..=(start, u64::MAX)).map(|(&(_, jump), _)| jump);
            let unresolved_calls = result.unresolved_calls.iter().filter(|_| calls);
            let unresolved = result.unresolved_jumps.iter().chain(unresolved_calls).copied();
            let jumps: Vec<u64> = unresolved.chain(assumed_here).collect();
            (!jumps.is_empty()).then_some((result, jumps))
        })
        .collect();
    if pending.is_empty() {
        return Ok(Assumed::new());
    }
    let Some(facts) = new_decoder()?.facts() else { return Ok(Assumed::new()) };
    if facts.bounds_every_table() {
        // No table of these architectures is open-ended, so without joins the straight-line run has said it all: an
        // import's stub, a thunk.
        pending.retain(|(result, _)| result.function.blocks.len() > 1);
        if pending.is_empty() {
            return Ok(Assumed::new());
        }
    }
    let modes = std::sync::Arc::new(modes.clone());
    let joins = Joins::new(
        results.values().map(|result| &result.function),
        results.values().flat_map(|result| &result.xrefs),
        results.values().flat_map(|result| &result.noreturn_calls),
    );
    let references = std::sync::OnceLock::new();
    let next_reference = |at: u64| {
        let references: &Vec<u64> = references.get_or_init(|| {
            let xrefs = results.values().flat_map(|result| &result.xrefs);
            let mut data: Vec<u64> = xrefs.filter(|xref| xref.kind == XrefKind::Data).map(|xref| xref.to).collect();
            // Not in parallel: a thread that waits for a part may take on a function that waits for this list.
            data.sort_unstable();
            data
        });
        references.get(references.partition_point(|&reference| reference < at)).copied()
    };
    let mut proven = Assumed::new();
    let mut grounds = BTreeMap::new();
    pending.retain(|(result, jumps)| {
        let start = result.function.address;
        let tables = assumed.range((start, 0)..=(start, u64::MAX)).any(|(_, proven)| proven.table().is_some());
        if !result.unresolved_jumps.is_empty() || tables {
            return true;
        }
        let new = Grounds {
            function: result.function.clone(),
            calls: jumps.iter().copied().collect(),
            modes: result.instruction_modes.clone(),
            joins: joins.of(&result.function),
        };
        if let Some((_, targets)) = memo.0.get(&start).filter(|(old, _)| *old == new) {
            proven.extend(targets.iter().map(|&(at, target)| ((start, at), target)));
            return false;
        }
        grounds.insert(start, new);
        true
    });
    let found: Result<Vec<(u64, Vec<_>)>, E> = pending
        .par_iter()
        .map_init(
            || None::<Box<dyn Disassembler>>,
            |cached, (result, jumps)| {
                let mut decoder = match cached.take() {
                    Some(decoder) => decoder,
                    None => new_decoder()?,
                };
                decoder.set_shared_code_modes(&modes);
                let next_function = |at: u64| results.range(at..).next().map(|(&start, _)| start);
                let nearby = Nearby { function: &next_function, reference: &next_reference };
                let found = function_tables(memory, decoder.as_mut(), result, jumps, &joins, nearby);
                *cached = Some(decoder);
                Ok((result.function.address, found))
            },
        )
        .collect();
    for (start, found) in found? {
        proven.extend(found.iter().map(|&(at, leads)| ((start, at), leads)));
        let only_targets = found.iter().all(|(_, leads)| leads.target().is_some());
        if let Some(grounds) = grounds.remove(&start).filter(|_| only_targets) {
            memo.0.insert(start, (grounds, found));
        }
    }
    Ok(proven)
}

/// What the program has at or after an address.
struct Nearby<'a> {
    /// The first known function's start.
    function: &'a dyn Fn(u64) -> Option<u64>,
    /// The first address an instruction refers to as data.
    reference: &'a dyn Fn(u64) -> Option<u64>,
}

/// The most bytes of a function to decode for the end of its tables.
const MAX_SWEEP: u64 = 1 << 20;

/// The part of `table`, offsets whose index nothing bounds, that belongs to the function at `start`. Another table
/// often follows, and its offsets lead somewhere as well, so this one ends with its section, or before the first entry
/// that something refers to or that does not select an instruction of the function. The function is decoded from its
/// start to the next one's for that: a case that no known path reaches yet may hold the reference to the next table.
/// Values the source rules out lead to a block without code, often at the function's very end.
fn cut(
    memory: &impl Memory,
    decoder: &mut dyn Disassembler,
    start: u64,
    table: JumpTable,
    nearby: &Nearby,
) -> Option<JumpTable> {
    let end = start.checked_add(1).and_then(nearby.function).unwrap_or(u64::MAX).min(start.saturating_add(MAX_SWEEP));
    let limits = [table.table.checked_add(1).and_then(nearby.reference), memory.section_end(table.table)];
    let mut limit = limits.into_iter().flatten().min().unwrap_or(u64::MAX);
    let mut instructions = BTreeSet::new();
    let mut at = start;
    decoder.reset();
    while at < end {
        let Some(bytes) = memory.code_from(at) else { break };
        let insn = decoder.decode(bytes, at);
        if insn.flow == Flow::Invalid || insn.len == 0 {
            at += 1;
            continue;
        }
        instructions.insert(at);
        if let Some(reference) = insn.data_ref.filter(|&reference| reference > table.table) {
            limit = limit.min(reference);
        }
        at = at.saturating_add(u64::from(insn.len));
    }
    let belongs = |&index: &u64| {
        table.slot(index).is_some_and(|slot| slot.saturating_add(table.entry_size.into()) <= limit)
            && switch_entry(memory, &table, index)
                .is_some_and(|(target, _)| instructions.contains(&target) || target == end)
    };
    let entries = (0..table.entries).take_while(belongs).count() as u64;
    (entries > 1).then_some(JumpTable { entries, ..table })
}

/// Where those of `jumps` in `result`'s function lead that facts carried across its blocks prove it of.
fn function_tables(
    memory: &impl Memory,
    decoder: &mut dyn Disassembler,
    result: &Explored,
    jumps: &[u64],
    joins: &Joins,
    nearby: Nearby,
) -> Vec<(u64, Proven)> {
    let function = &result.function;
    let wanted: BTreeSet<u64> = jumps.iter().copied().collect();
    let mut tables = BTreeMap::new();
    let mut targets = BTreeMap::new();
    let settled = walk(memory, decoder, function, joins, |index, _, insn, decoder| {
        if !wanted.contains(&insn.address) {
            return;
        }
        targets.insert(
            insn.address,
            match insn.flow {
                Flow::Call(target) | Flow::Jump(target) if !insn.conditional => Some(target),
                _ => None,
            },
        );
        // A jump's delay slots (MIPS) end the block after it.
        let slots = u64::from(decoder.instruction_delay_slots().unwrap_or(decoder.delay_slots()));
        let ends_block = insn.address + u64::from(insn.len) * (1 + slots) >= function.blocks[index].end;
        // A dispatch under a condition ends its block only once it has cases.
        let dispatches = ends_block && insn.flow == Flow::IndirectJump || decoder.conditional_dispatch();
        if dispatches {
            tables.insert(insn.address, decoder.jump_table());
        }
    });
    if !settled {
        return Vec::new();
    }
    let targets = targets.into_iter().filter_map(|(at, target)| Some((at, Proven::Target(target?))));
    let tables = tables.into_iter().filter_map(|(jump, table)| {
        let mut table = table?;
        if table.open_ended && table.base.is_some() {
            table = cut(memory, decoder, function.address, table, &nearby)?;
        }
        let own = result.instruction_modes.iter().find(|&&(at, _)| at == jump).map(|&(_, mode)| mode);
        let (table, _) = switch_targets(memory, decoder, &table, own, |targets| {
            labels_of(function.address, targets, nearby.function)
        })?;
        Some((jump, Proven::Table(table)))
    });
    targets.chain(tables).collect()
}
