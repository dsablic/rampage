//! Recursive-descent function discovery.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use joined_switches::{Assumed, Proven};
use rampage_arch::{BaseAccess, DecodeGate, Disassembler, Flow, JumpTable, MAX_JUMP_TABLE_ENTRIES};
use rampage_loaders::Binary;
use rayon::prelude::*;
use serde::Serialize;

use crate::memory::Memory;

mod exits;
mod extend;
mod field_flow;
mod joined_switches;
mod register_flow;

use exits::{Exits, never_returning};
pub use extend::try_extend;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Block {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub start: u64,
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub end: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiscoveredFunction {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    pub blocks: Vec<Block>,
    pub instruction_count: usize,
    /// Register-indirect jumps resolved through bounded switch tables, sorted by jump address.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub switches: Vec<Switch>,
    /// Where a `__builtin_setjmp` resumes, sorted by [`Resume::save`].
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub resumes: Vec<Resume>,
}

/// Code a function enters a second time through a `__builtin_longjmp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Resume {
    /// The instruction that puts the stack pointer aside, or the branch it is in the delay slot of.
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub save: u64,
    /// The first call or branch from `save` on: what is stored before it holds at `to` too.
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub site: u64,
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub to: u64,
}

/// A register-indirect jump whose successors are the cases of a bounded switch table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Switch {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub jump: u64,
    /// Sorted and distinct. A case may be another function's entry.
    #[serde(serialize_with = "rampage_arch::hex::addresses")]
    pub cases: Vec<u64>,
    /// The target of each table entry in table order: entry `i` is selected by switch index `i`.
    #[serde(serialize_with = "rampage_arch::hex::addresses")]
    pub table: Vec<u64>,
    /// The comparison that bounds the index; out-of-range indices follow its other edge instead of the table.
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub guard: u64,
    /// The table as the recogniser resolved it: where it is, its entry size and count, and how entries encode
    /// targets. Its `guard` is [`Switch::guard`].
    #[serde(skip)]
    pub layout: JumpTable,
}

impl Switch {
    /// The bytes the table occupies: data, never code or a function start. Empty for a table of branches.
    pub fn table_bytes(&self) -> std::ops::Range<u64> {
        table_range(&self.layout)
    }
}

/// The bytes `table`'s entries occupy.
fn table_range(table: &JumpTable) -> std::ops::Range<u64> {
    let length = table.entries.saturating_mul(u64::from(table.entry_size));
    table.table..table.table.saturating_add(length)
}

impl DiscoveredFunction {
    /// The case targets of the switch that the register-indirect jump at `jump` was resolved to, if it was.
    pub fn switch_cases(&self, jump: u64) -> Option<&[u64]> {
        let index = self.switches.binary_search_by_key(&jump, |switch| switch.jump).ok()?;
        Some(&self.switches[index].cases)
    }

    pub fn contains(&self, address: u64) -> bool {
        self.blocks.iter().any(|block| (block.start..block.end).contains(&address))
    }

    /// Exclusive end of the body extent: the largest block end, or the start when there are no blocks. The extent
    /// `address..end()` also spans any gaps between blocks.
    pub fn end(&self) -> u64 {
        self.blocks.iter().map(|block| block.end).max().unwrap_or(self.address)
    }

    /// The image bytes of the body extent `address..end()`, or `None` when it is empty or not fully mapped.
    pub fn body<'a>(&self, binary: &'a Binary) -> Option<&'a [u8]> {
        let length = self.end().checked_sub(self.address).filter(|&length| length > 0)?;
        binary.read(self.address, length)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum XrefKind {
    Call,
    Jump,
    Data,
}

impl XrefKind {
    pub fn as_str(self) -> &'static str {
        match self {
            XrefKind::Call => "call",
            XrefKind::Jump => "jump",
            XrefKind::Data => "data",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Xref {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub to: u64,
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub from: u64,
    pub kind: XrefKind,
}

/// A load or store whose address is a base register's known value plus an immediate offset: how code reaches a
/// field of a structure at a fixed address (`ldr r1, =0x20001234` then `ldrb r0, [r1, #11]`). Each has a data
/// [`Xref`] from `from` to `to`; this is its evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct FieldRef {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub to: u64,
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub from: u64,
    /// The instruction that put the base in the register: a literal-pool load, MOVT, `adr`, a completed address
    /// pair or a GOT load.
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub base_site: u64,
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub base: u64,
    pub write: bool,
    /// Bytes accessed.
    pub width: u8,
}

impl FieldRef {
    /// How far past the base the access is; negative below it. When both addresses are 32-bit the distance is
    /// taken in 32 bits, as a 32-bit target computes it, so an offset that wraps reads small, not as 4 GiB.
    pub fn offset(&self) -> i64 {
        if self.to <= u64::from(u32::MAX) && self.base <= u64::from(u32::MAX) {
            i64::from((self.to as u32).wrapping_sub(self.base as u32) as i32)
        } else {
            self.to.wrapping_sub(self.base) as i64
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct Program {
    /// Sorted by address.
    pub functions: Vec<DiscoveredFunction>,
    /// Sorted by target, then source.
    pub xrefs: Vec<Xref>,
    /// Evidence for the data xrefs made through a base register plus an offset, sorted by target, then source.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub field_refs: Vec<FieldRef>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub code_modes: Vec<(u64, bool)>,
    #[serde(skip)]
    pub resolved_flows: Vec<ResolvedFlow>,
    /// Valid instructions with unresolved exits, sorted by owning function and instruction address.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub decode_gates: Vec<InstructionGate>,
    /// Functions, import stubs and import slots known by name or inferred never to return, sorted.
    #[serde(skip_serializing_if = "Vec::is_empty", serialize_with = "rampage_arch::hex::addresses")]
    pub noreturn: Vec<u64>,
    /// The [`Program::noreturn`] functions that discovery inferred, rather than knew by name, sorted.
    #[serde(skip_serializing_if = "Vec::is_empty", serialize_with = "rampage_arch::hex::addresses")]
    pub inferred_noreturn: Vec<u64>,
    /// Calls to a [`Program::noreturn`] callee, sorted: each ends its block with no fall-through.
    #[serde(skip_serializing_if = "Vec::is_empty", serialize_with = "rampage_arch::hex::addresses")]
    pub noreturn_calls: Vec<u64>,
    /// Raw Cortex-M: the starts the record pass seeded from code pointers in data records, and its work.
    #[serde(skip_serializing_if = "RecordSeeds::is_empty")]
    pub record_seeds: RecordSeeds,
    /// 32-bit ARM: more literal-pool words held vtable addresses than the constructor search judges, so some
    /// constructors in undiscovered code may be missing.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub vtable_writer_pools_truncated: bool,
}

/// What the Raw Cortex-M record pass seeded and how much work it did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RecordSeeds {
    /// Starts seeded from records (or carried from an earlier interpretation), sorted.
    #[serde(serialize_with = "rampage_arch::hex::addresses")]
    pub seeds: Vec<u64>,
    /// Rounds that added seeds.
    pub rounds: u8,
    /// Record words read and instructions decoded, all rounds together.
    pub work: u64,
    /// The work budget or a round's seed cap ran out, so some records were not judged.
    pub truncated: bool,
}

impl RecordSeeds {
    pub fn is_empty(&self) -> bool {
        self.seeds.is_empty() && self.work == 0 && !self.truncated
    }
}

/// Why a call is taken never to return.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum NoreturnEvidence {
    /// The callee's name is on the list of functions documented never to return.
    Listed,
    /// Discovery inferred it: no path through the callee returns, and one ends in a noreturn call or a trap.
    Inferred,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedFlow {
    pub function: u64,
    pub address: u64,
    pub flow: Flow,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InstructionGate {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub function: u64,
    pub gate: DecodeGate,
    pub len: u8,
    pub text: String,
}

impl Program {
    pub fn decode_gate_at(&self, function: u64, address: u64) -> Option<&InstructionGate> {
        let key = (function, address);
        let index = self.decode_gates.binary_search_by_key(&key, |gate| (gate.function, gate.gate.address)).ok()?;
        Some(&self.decode_gates[index])
    }

    pub fn function_at(&self, address: u64) -> Option<&DiscoveredFunction> {
        let index = self.functions.binary_search_by_key(&address, |function| function.address).ok()?;
        Some(&self.functions[index])
    }

    /// Whether the call at `address` never returns, so nothing falls through after it.
    pub fn is_noreturn_call(&self, address: u64) -> bool {
        self.noreturn_calls.binary_search(&address).is_ok()
    }

    /// Why the call at `address`, which may reach `callees` (its target, or the import slot it goes through), never
    /// returns; `None` when it may.
    pub fn noreturn_evidence(&self, address: u64, callees: &[u64]) -> Option<NoreturnEvidence> {
        if !self.is_noreturn_call(address) {
            return None;
        }
        let listed = callees.iter().any(|callee| {
            self.noreturn.binary_search(callee).is_ok() && self.inferred_noreturn.binary_search(callee).is_err()
        });
        Some(if listed { NoreturnEvidence::Listed } else { NoreturnEvidence::Inferred })
    }

    /// The base-plus-offset evidence for the data reference from `from` to `to`, if it was made so.
    pub fn field_ref(&self, from: u64, to: u64) -> Option<&FieldRef> {
        let index = self.field_refs.binary_search_by_key(&(to, from), |field| (field.to, field.from)).ok()?;
        Some(&self.field_refs[index])
    }

    /// The references to `first..=last`, by target, then source.
    pub fn xrefs_within(&self, first: u64, last: u64) -> &[Xref] {
        let start = self.xrefs.partition_point(|xref| xref.to < first);
        let end = self.xrefs.partition_point(|xref| xref.to <= last);
        &self.xrefs[start..end.max(start)]
    }

    pub fn xrefs_to(&self, address: u64) -> &[Xref] {
        let start = self.xrefs.partition_point(|xref| xref.to < address);
        let end = self.xrefs.partition_point(|xref| xref.to <= address);
        &self.xrefs[start..end]
    }
}

/// Discovers functions reachable from `seeds` in two phases.
///
/// Phase 1 finds the complete set of function starts: rounds explore newly found functions in parallel and add
/// their call targets and code pointers, then any unconditional jump target reached from two or more functions (a
/// shared tail, which would otherwise be copied into every caller), counted once every exploration stops at every
/// known start (see [`settle_starts`]). Phase 2 then builds every function's blocks against that final set, so
/// whether a jump is a tail call does not depend on the round its target was found in.
/// Merges are ordered by address, so the result does not depend on thread count or scheduling.
///
/// No callee is known not to return beyond what discovery infers; see [`discover_with_noreturn`].
pub fn discover<M, F>(memory: &M, new_decoder: F, seeds: &[u64]) -> Program
where
    M: Memory,
    F: Fn() -> Box<dyn Disassembler> + Sync,
{
    discover_with_noreturn(memory, new_decoder, seeds, &ReturnFacts::default())
}

/// What is known, before discovery, about whether callees return.
#[derive(Debug, Clone, Default)]
pub struct ReturnFacts {
    /// Functions, import stubs and import slots that never return.
    pub noreturn: BTreeSet<u64>,
    /// Functions never inferred noreturn: they resume their caller through a saved context, not a return, or are
    /// stubs of imports not known to end the program.
    pub returns: BTreeSet<u64>,
    /// The instruction set seeds are decoded in where the seed's source states it (`true` for Thumb):
    /// an ARM vtable slot's Thumb bit, in a library whose loader knows no Thumb ranges. A branch into the seed
    /// overrides it.
    pub seed_modes: BTreeMap<u64, bool>,
}

/// [`discover`], where a call to an address in `facts.noreturn` (a function, or the import slot an indirect call
/// goes through) ends its block with no fall-through. A function is inferred not to return when no path through it
/// returns and at least one ends in a noreturn call, a trap or an endless loop around a system call; a tail call counts as
/// none of them until the callee is
/// inferred, so functions that only tail-call each other are inferred together (see [`exits::never_returning`],
/// which also explains why tail-call cycles with no such evidence, infinite loops, are not). Anything unknown on a
/// path (an unresolved indirect jump, undecodable bytes, a tail call to a function that may return) counts as
/// returning, and nothing in `facts.returns` is inferred.
///
/// Each discovery infers to a fixpoint by re-exploring only the functions that reach a newly inferred one. Ending
/// those calls can drop code, and so function starts and branch targets, that the discovery was built on; it is
/// repeated with everything inferred until it infers nothing more, which the growing noreturn set guarantees.
pub fn discover_with_noreturn<M, F>(memory: &M, new_decoder: F, seeds: &[u64], facts: &ReturnFacts) -> Program
where
    M: Memory,
    F: Fn() -> Box<dyn Disassembler> + Sync,
{
    let result = try_discover_with_noreturn(memory, || Ok::<_, std::convert::Infallible>(new_decoder()), seeds, facts);
    match result {
        Ok(program) => program,
        Err(never) => match never {},
    }
}

pub fn try_discover<M, F, E>(memory: &M, new_decoder: F, seeds: &[u64]) -> Result<Program, E>
where
    M: Memory,
    F: Fn() -> Result<Box<dyn Disassembler>, E> + Sync,
    E: Send,
{
    try_discover_with_noreturn(memory, new_decoder, seeds, &ReturnFacts::default())
}

pub fn try_discover_with_noreturn<M, F, E>(
    memory: &M,
    new_decoder: F,
    seeds: &[u64],
    facts: &ReturnFacts,
) -> Result<Program, E>
where
    M: Memory,
    F: Fn() -> Result<Box<dyn Disassembler>, E> + Sync,
    E: Send,
{
    Ok(discover_settled(memory, &new_decoder, seeds, facts, false)?.0)
}

/// [`try_discover_with_noreturn`], also keeping what [`try_extend`] needs to add starts to the result later without
/// discovering everything again.
pub fn try_discover_extensible<M, F, E>(
    memory: &M,
    new_decoder: F,
    seeds: &[u64],
    facts: &ReturnFacts,
) -> Result<(Program, Discovery), E>
where
    M: Memory,
    F: Fn() -> Result<Box<dyn Disassembler>, E> + Sync,
    E: Send,
{
    let (program, discovery) = discover_settled(memory, &new_decoder, seeds, facts, true)?;
    Ok((program, discovery.expect("kept when asked")))
}

/// Discovery to the noreturn fixpoint: rounds with every function inferred so far known not to return, until a round
/// infers nothing new. With `keep`, also the state of the last round, for [`try_extend`].
fn discover_settled<M, F, E>(
    memory: &M,
    new_decoder: &F,
    seeds: &[u64],
    facts: &ReturnFacts,
    keep: bool,
) -> Result<(Program, Option<Discovery>), E>
where
    M: Memory,
    F: Fn() -> Result<Box<dyn Disassembler>, E> + Sync,
    E: Send,
{
    drop(new_decoder()?);
    let mut noreturn = facts.noreturn.clone();
    loop {
        let (round, inferred) =
            discover_round(memory, new_decoder, seeds, &noreturn, &facts.returns, &facts.seed_modes)?;
        if !inferred.is_subset(&noreturn) {
            noreturn.extend(inferred);
            continue;
        }
        let code_modes = round.code_modes.iter().map(|(&at, &thumb)| (at, thumb)).collect();
        let inferred: BTreeSet<u64> = noreturn.difference(&facts.noreturn).copied().collect();
        let (mut program, round) = if keep {
            (assemble(round.results.values().map(Cow::Borrowed), code_modes), Some(round))
        } else {
            (assemble(round.results.into_values().map(Cow::Owned), code_modes), None)
        };
        program.inferred_noreturn = inferred.iter().copied().collect();
        program.noreturn = noreturn.iter().copied().collect();
        let found = field_flow::function_refs(memory, new_decoder, &program, None)?;
        field_flow::apply(&mut program, found.iter().flat_map(|(_, fields)| fields.iter().cloned()).collect());
        let discovery =
            round.map(|round| Discovery { round, noreturn, inferred, flow_fields: found.into_iter().collect() });
        return Ok((program, discovery));
    }
}

/// A finished discovery's state: every function's latest exploration, with the sets and maps its explorations
/// read, so [`try_extend`] can explore only what new starts change.
pub struct Discovery {
    round: Round,
    /// Every callee known or inferred never to return.
    noreturn: BTreeSet<u64>,
    /// Those of `noreturn` discovery inferred.
    inferred: BTreeSet<u64>,
    /// Field references found by carrying register values across each function's blocks, by function.
    flow_fields: BTreeMap<u64, Vec<FieldRef>>,
}

/// What one discovery round settled on.
struct Round {
    /// The latest exploration of each function, by start.
    results: BTreeMap<u64, Explored>,
    /// Every function start, the explored ones and those only reached.
    known: BTreeSet<u64>,
    /// Starts whose first instruction does not decode.
    undecodable: BTreeSet<u64>,
    /// Every branch target, sorted and distinct.
    branch_targets: Vec<u64>,
    /// The instruction-set mode of each address that has one.
    code_modes: BTreeMap<u64, bool>,
    /// The modes phase 1 settled on, which every phase 1 exploration decoded with: those branches, code pointers
    /// and seeds name, without the modes of the instructions phase 2 decoded.
    hint_modes: BTreeMap<u64, bool>,
    /// Jump targets promoted to functions because two functions jump to them (shared tails).
    tails: BTreeSet<u64>,
    /// Shared tails phase 2 dropped and promoted again, which stay whatever jumps to them.
    kept: BTreeSet<u64>,
    /// Phase 1's starts whose first instruction does not decode: known starts until phase 1 settles.
    empty: BTreeSet<u64>,
    /// Switch tables proven across joins, by function and jump.
    assumed: Assumed,
    /// The seeds discovery started from, which are function starts whatever points into them.
    seeds: BTreeSet<u64>,
}

/// The program `results` describe, with their merged references.
/// The program of explorations in start order: owned ones are moved in, borrowed ones (kept for [`try_extend`])
/// give copies of only what a program holds.
fn assemble<'a>(results: impl IntoIterator<Item = Cow<'a, Explored>>, code_modes: Vec<(u64, bool)>) -> Program {
    let mut functions = Vec::new();
    let (mut xrefs, mut resolved_flows, mut noreturn_calls) = (Vec::new(), Vec::new(), Vec::new());
    let (mut decode_gates, mut field_refs) = (Vec::new(), Vec::new());
    for result in results {
        match result {
            Cow::Owned(result) => {
                decode_gates.extend(result.decode_gates);
                xrefs.extend(result.xrefs);
                field_refs.extend(result.field_refs);
                resolved_flows.extend(result.resolved_flows);
                noreturn_calls.extend(result.noreturn_calls);
                functions.push(result.function);
            }
            Cow::Borrowed(result) => {
                decode_gates.extend(result.decode_gates.iter().cloned());
                xrefs.extend(result.xrefs.iter().cloned());
                field_refs.extend(result.field_refs.iter().cloned());
                resolved_flows.extend(result.resolved_flows.iter().cloned());
                noreturn_calls.extend(result.noreturn_calls.iter().cloned());
                functions.push(result.function.clone());
            }
        }
    }
    xrefs.sort_unstable();
    xrefs.dedup();
    // Code shared by two functions is decoded in each; its accesses are the same.
    field_refs.sort_unstable();
    field_refs.dedup_by_key(|field| (field.to, field.from));
    resolved_flows.sort_by_key(|flow| (flow.function, flow.address));
    noreturn_calls.sort_unstable();
    noreturn_calls.dedup();
    decode_gates.sort_by_key(|gate| (gate.function, gate.gate.address));
    decode_gates.dedup_by_key(|gate| (gate.function, gate.gate.address));
    Program {
        functions,
        xrefs,
        field_refs,
        code_modes,
        resolved_flows,
        noreturn_calls,
        decode_gates,
        ..Program::default()
    }
}

/// One discovery with the callees in `noreturn` known not to return. Returns it with `noreturn` and every function
/// inferred from it; when nothing new is inferred the discovery is exact for `noreturn`.
fn discover_round<M, F, E>(
    memory: &M,
    new_decoder: &F,
    seeds: &[u64],
    noreturn: &BTreeSet<u64>,
    returns: &BTreeSet<u64>,
    seed_modes: &BTreeMap<u64, bool>,
) -> Result<(Round, BTreeSet<u64>), E>
where
    M: Memory,
    F: Fn() -> Result<Box<dyn Disassembler>, E> + Sync,
    E: Send,
{
    let explore_with = |starts: &[u64],
                        known: &BTreeSet<u64>,
                        branch_targets: Option<&[u64]>,
                        modes: &[(u64, bool)],
                        noreturn: &BTreeSet<u64>,
                        assumed: &Assumed|
     -> Result<Vec<Explored>, E> {
        // One map for the round, shared by every start's decoder: rebuilding it per start cost a large ARM
        // program most of its discovery time.
        let modes: std::sync::Arc<BTreeMap<u64, bool>> = std::sync::Arc::new(modes.iter().copied().collect());
        explore_batch(memory, new_decoder, starts, known, branch_targets, &modes, noreturn, assumed)
    };
    let explore_all =
        |starts: &[u64],
         known: &BTreeSet<u64>,
         branch_targets: Option<&[u64]>,
         modes: &[(u64, bool)],
         assumed: &Assumed| { explore_with(starts, known, branch_targets, modes, noreturn, assumed) };

    let initial_seeds: BTreeSet<u64> = seeds.iter().copied().filter(|&seed| memory.is_executable(seed)).collect();
    let seed_modes: BTreeMap<u64, bool> =
        seed_modes.iter().filter(|(at, _)| initial_seeds.contains(at)).map(|(&at, &mode)| (at, mode)).collect();
    let mut code_modes = seed_modes.clone();
    let mut seen_modes = BTreeSet::new();
    let mut first = true;
    let mut ambiguous_modes = BTreeSet::new();
    // Modes only every other round names, because naming one changes what is explored: kept once found.
    let mut kept_modes: BTreeMap<u64, bool> = BTreeMap::new();
    let mut previous_contributions = Vec::new();
    let mut previous_instruction_modes = BTreeMap::new();
    let mut previous_instruction_owners = BTreeMap::new();
    seen_modes.insert(code_modes.iter().map(|(&at, &thumb)| (at, thumb)).collect::<Vec<_>>());
    // Starts whose first instruction does not decode are not functions, in either phase.
    let (mut known, mut branch_targets, mut undecodable, mut tails, empty) = loop {
        // One map for every batch of the settle: the modes hold still until it returns. Only the first settle learns
        // as it goes, so that a callee decodes in the mode its caller names; otherwise each level of calls would
        // take a settle of its own, and what the wrong mode decodes to names modes too.
        let mut modes = std::sync::Arc::new(code_modes.clone());
        let mut learned = false;
        let (mut known, results, tails) = settle_starts(memory, &initial_seeds, None, |starts, known| {
            let found = explore_batch(memory, new_decoder, starts, known, None, &modes, noreturn, &Assumed::new())?;
            if first {
                let hints = found.iter().flat_map(|result| &result.mode_hints);
                let hints = hints.chain(found.iter().flat_map(|result| &result.pointer_mode_hints));
                let new: Vec<(u64, bool)> =
                    hints.filter(|(_, at, _)| !modes.contains_key(at)).map(|&(_, at, thumb)| (at, thumb)).collect();
                if !new.is_empty() {
                    learned = true;
                    let modes = std::sync::Arc::make_mut(&mut modes);
                    for (at, thumb) in new {
                        modes.entry(at).or_insert(thumb);
                    }
                }
            }
            Ok(found)
        })?;
        first = false;
        let mut empty = BTreeSet::new();
        let mut branch_targets = Vec::new();
        let mut contributions = Vec::new();
        let mut instruction_modes = BTreeMap::new();
        let mut instruction_owners = BTreeMap::new();
        let mut pointer_contributions = Vec::new();
        for result in results.into_values() {
            contributions.extend(result.mode_hints);
            pointer_contributions.extend(result.pointer_mode_hints);
            instruction_owners.extend(result.instruction_modes.iter().map(|&(at, _)| (at, result.function.address)));
            instruction_modes.extend(result.instruction_modes);
            branch_targets.extend_from_slice(&result.branch_targets);
            if result.function.blocks.is_empty() {
                empty.insert(result.function.address);
            }
        }
        // A code pointer's mode yields to a branch's: a call or jump into code is the stronger evidence.
        contributions.extend(pointer_contributions);
        let mut merged = BTreeMap::new();
        for &(source, at, thumb) in &contributions {
            if !ambiguous_modes.contains(&source) {
                merged.entry(at).or_insert(thumb);
            }
        }
        for (&at, &thumb) in seed_modes.iter().chain(&kept_modes) {
            merged.entry(at).or_insert(thumb);
        }
        if merged == code_modes && !learned {
            known.retain(|start| !empty.contains(start));
            break (known, branch_targets, empty.clone(), tails, empty);
        }
        let state: Vec<_> = merged.iter().map(|(&at, &thumb)| (at, thumb)).collect();
        if !seen_modes.insert(state) {
            let blamed = ambiguous_modes.len();
            let changing: BTreeMap<u64, (Option<bool>, Option<bool>)> = merged
                .keys()
                .chain(code_modes.keys())
                .map(|&at| (at, (merged.get(&at).copied(), code_modes.get(&at).copied())))
                .filter(|(_, (now, before))| now != before)
                .collect();
            for &(source, target, _) in contributions.iter().chain(&previous_contributions) {
                if !changing.contains_key(&target) {
                    continue;
                }
                let changed = match (instruction_modes.get(&source), previous_instruction_modes.get(&source)) {
                    (Some(current), Some(previous)) => current != previous,
                    (Some(_), None) | (None, Some(_)) => {
                        let owner = |at| instruction_owners.get(at).or_else(|| previous_instruction_owners.get(at));
                        owner(&source).is_some() && owner(&source) == owner(&target)
                    }
                    _ => false,
                };
                if changed {
                    ambiguous_modes.insert(source);
                }
            }
            // No instruction's own mode explains the cycle: settle each address it changes, so that it ends.
            if ambiguous_modes.len() == blamed {
                for (&at, modes) in &changing {
                    if let (Some(mode), None) | (None, Some(mode)) = modes {
                        kept_modes.insert(at, *mode);
                    }
                }
                let flips = |at: &u64| matches!(changing.get(at), Some((Some(_), Some(_))));
                let sources = contributions.iter().chain(&previous_contributions);
                ambiguous_modes.extend(sources.filter(|(_, at, _)| flips(at)).map(|&(source, ..)| source));
            }
            merged.clear();
            for &(source, at, thumb) in &contributions {
                if !ambiguous_modes.contains(&source) {
                    merged.entry(at).or_insert(thumb);
                }
            }
            for (&at, &thumb) in seed_modes.iter().chain(&kept_modes) {
                merged.entry(at).or_insert(thumb);
            }
            seen_modes.clear();
            seen_modes.insert(merged.iter().map(|(&at, &thumb)| (at, thumb)).collect());
        }
        previous_contributions = contributions;
        previous_instruction_modes = instruction_modes;
        previous_instruction_owners = instruction_owners;
        code_modes = merged;
    };

    let hint_modes = code_modes.clone();
    // Phase 1 saw every branch; a fall-through that is also a branch target joins paths and starts afresh.
    branch_targets.sort_unstable();
    branch_targets.dedup();
    // Switch tables proven across joins are assumed in the next exploration and kept only while that exploration
    // still proves them; one that is not is never assumed again, so this settles.
    let mut assumed = Assumed::new();
    let mut rejected = BTreeSet::new();
    let mut memo = joined_switches::Memo::default();
    let mut false_starts = BTreeSet::new();
    let mut dropped: BTreeSet<u64> = BTreeSet::new();
    let mut kept: BTreeSet<u64> = BTreeSet::new();
    let (mut results, modes) = loop {
        let starts: Vec<u64> = known.iter().copied().collect();
        let mut results = BTreeMap::new();
        let mut added = BTreeSet::new();
        let mut targets = branch_targets.clone();
        let modes: Vec<_> = code_modes.iter().map(|(&at, &thumb)| (at, thumb)).collect();
        let mut pointer_hints = Vec::new();
        for result in explore_all(&starts, &known, Some(&branch_targets), &modes, &assumed)? {
            if result.function.blocks.is_empty() {
                undecodable.insert(result.function.address);
                continue;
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
        let shared = shared_tails(results.values(), &known, &undecodable);
        added.extend(&shared);
        tails.extend(&shared);
        targets.sort_unstable();
        targets.dedup();
        let explored = known.len();
        let mut proven = joined_switches::resolve(memory, new_decoder, &results, &assumed, &code_modes, &mut memo)?;
        // Code found since may refer to what follows a table with no bound of its own, which then ends there.
        let shorter = |proven: &Proven, assumed: &Proven| match (proven, assumed) {
            (Proven::Table(proven), Proven::Table(table)) => {
                table.open_ended && *proven == JumpTable { entries: proven.entries.min(table.entries), ..*table }
            }
            _ => false,
        };
        let holds = |jump, table| proven.get(jump).is_some_and(|proven| shorter(proven, table) || proven == table);
        rejected.extend(assumed.iter().filter(|&(jump, table)| !holds(jump, table)).map(|(&jump, _)| jump));
        proven.retain(|jump, _| !rejected.contains(jump));
        // A start inside a table a switch reads (an earlier phase took an address there for a code pointer) is data;
        // a table assumed and then rejected is not one.
        let tables = table_ranges(results.values(), &rejected);
        // So is a start only an odd literal names inside an instruction decoded in the other mode.
        false_starts.extend(mode_conflicting_starts(results.values(), &initial_seeds));
        for start in &false_starts {
            code_modes.remove(start);
        }
        let data = |start: &u64| in_ranges(&tables, *start) || false_starts.contains(start);
        // As in phase 1: a tail this phase promoted together with the code that jumps to it may be left with one
        // jumper once every function stops at both.
        let judged =
            tails.iter().filter(|tail| known.contains(tail) && !initial_seeds.contains(tail) && !kept.contains(tail));
        let stale = stale_tails(&tail_jumpers(judged, results.values()));
        known.retain(|start| !undecodable.contains(start) && !data(start) && !stale.contains(start));
        added.retain(|start| !data(start));
        // One dropped before that two functions share without it stays this time, so this settles.
        kept.extend(added.intersection(&dropped));
        tails.retain(|tail| !stale.contains(tail));
        dropped.extend(stale);
        if added.is_empty() && targets == branch_targets && known.len() == explored && proven == assumed {
            break (results, modes);
        }
        assumed = proven;
        known.extend(added);
        branch_targets = targets;
    };

    // Infer to a fixpoint over this set of functions: a newly inferred function changes only the functions that
    // call it, jump to it, point at it or run into it.
    let mut noreturn = noreturn.clone();
    loop {
        let exits = results.iter().map(|(&address, result)| (address, &result.exits)).collect();
        let newly: BTreeSet<u64> = never_returning(&exits, &noreturn, returns).difference(&noreturn).copied().collect();
        if newly.is_empty() {
            break;
        }
        noreturn.extend(&newly);
        let affected: Vec<u64> =
            results.values().filter(|result| result.reaches(&newly)).map(|result| result.function.address).collect();
        for result in explore_with(&affected, &known, Some(&branch_targets), &modes, &noreturn, &assumed)? {
            results.insert(result.function.address, result);
        }
    }

    // The phase 2 loop leaves `branch_targets` sorted and distinct.
    let seeds = initial_seeds;
    let round = Round {
        results,
        known,
        undecodable,
        branch_targets,
        code_modes,
        hint_modes,
        assumed,
        tails,
        kept,
        empty,
        seeds,
    };
    Ok((round, noreturn))
}

/// Explores each of `starts` in parallel, every decoder sharing one `modes` map.
#[allow(clippy::too_many_arguments)]
fn explore_batch<M, F, E>(
    memory: &M,
    new_decoder: &F,
    starts: &[u64],
    known: &BTreeSet<u64>,
    branch_targets: Option<&[u64]>,
    modes: &std::sync::Arc<BTreeMap<u64, bool>>,
    noreturn: &BTreeSet<u64>,
    assumed: &Assumed,
) -> Result<Vec<Explored>, E>
where
    M: Memory,
    F: Fn() -> Result<Box<dyn Disassembler>, E> + Sync,
    E: Send,
{
    starts
        .par_iter()
        .map_init(
            || None::<Box<dyn Disassembler>>,
            |cached, &start| {
                let mut decoder = match cached.take() {
                    Some(decoder) => decoder,
                    None => new_decoder()?,
                };
                decoder.set_shared_code_modes(modes);
                let result = explore(memory, decoder.as_mut(), known, branch_targets, noreturn, assumed, start);
                *cached = Some(decoder);
                Ok(result)
            },
        )
        .collect()
}

/// The addresses two functions among `results` jump to that are no starts yet. Only a jump in one function's code alone
/// counts: two that run through a function nobody has called yet, each by its own tail call, both hold every jump
/// inside it, and code shared through conditional branches stays in each function with what it jumps to.
fn shared_tails<'a>(
    results: impl Iterator<Item = &'a Explored>,
    known: &BTreeSet<u64>,
    undecodable: &BTreeSet<u64>,
) -> BTreeSet<u64> {
    // The function a jump is in, or none when there are several.
    let mut owners: HashMap<(u64, u64), Option<u64>> = HashMap::new();
    for result in results {
        let owner = result.function.address;
        for &jump in &result.jump_targets {
            owners.entry(jump).and_modify(|owner| *owner = None).or_insert(Some(owner));
        }
    }
    let mut first = HashMap::new();
    let mut shared = BTreeSet::new();
    for ((_, target), owner) in owners {
        let Some(owner) = owner else { continue };
        if *first.entry(target).or_insert(owner) != owner && !known.contains(&target) && !undecodable.contains(&target)
        {
            shared.insert(target);
        }
    }
    shared
}

/// The functions among `results` that jump to each of `targets`, except the targets one of them names as a start by
/// other means (a call or a code pointer).
fn tail_jumpers<'a>(
    targets: impl Iterator<Item = &'a u64>,
    results: impl Iterator<Item = &'a Explored>,
) -> BTreeMap<u64, BTreeSet<u64>> {
    let mut jumpers: BTreeMap<u64, BTreeSet<u64>> = targets.map(|&target| (target, BTreeSet::new())).collect();
    for result in results {
        for target in &result.new_seeds {
            jumpers.remove(target);
        }
        for target in &result.jumps {
            if let Some(from) = jumpers.get_mut(target) {
                from.insert(result.function.address);
            }
        }
    }
    jumpers
}

/// The shared tails that are none any more, of which `jumpers` gives the functions that still jump to each: fewer than
/// two. One that another such tail jumps to waits, since the code of a dropped tail goes back to every function that
/// reaches it, which may then share this one; of tails that only jump to each other, the first goes.
fn stale_tails(jumpers: &BTreeMap<u64, BTreeSet<u64>>) -> BTreeSet<u64> {
    let lone = |tail: &u64| jumpers.get(tail).is_some_and(|from| from.len() < 2);
    let stale: BTreeSet<u64> = jumpers.keys().copied().filter(lone).collect();
    let settled: BTreeSet<u64> = stale
        .iter()
        .copied()
        .filter(|tail| !jumpers[tail].iter().any(|from| from != tail && stale.contains(from)))
        .collect();
    if settled.is_empty() { stale.into_iter().take(1).collect() } else { settled }
}

/// Phase 1's known starts, the latest exploration of each, and the shared tails among them.
type Settled = (BTreeSet<u64>, BTreeMap<u64, Explored>, BTreeSet<u64>);

/// Phase 1's function starts from `seeds`, with the latest exploration of each: the closure under calls and code
/// pointers, plus every unconditional jump target reached from two or more functions (a shared tail), also returned
/// on its own.
///
/// Without symbols, a function is often first reached by a caller's tail call, and the caller explores its body as
/// its own until a direct call proves the start. Every exploration that ran through a start found after it is
/// redone before jumps are counted, so a join inside that body is not mistaken for a tail shared by the callee
/// and its tail callers. A shared tail promoted in the same batch as the function around it (two functions
/// tail-call one that jumps to its own join) is dropped for good once the re-explored functions no longer both
/// jump to it, unless something calls or points at it.
///
/// With `frozen`, a finished discovery's functions are known from the start and only `seeds` are explored, plus each
/// frozen function the new explorations touch (see [`extend::Frozen::touched`]), which is explored again.
fn settle_starts<E>(
    memory: &impl Memory,
    seeds: &BTreeSet<u64>,
    frozen: Option<&extend::Frozen>,
    mut explore: impl FnMut(&[u64], &BTreeSet<u64>) -> Result<Vec<Explored>, E>,
) -> Result<Settled, E> {
    let mut known = seeds.clone();
    if let Some(frozen) = frozen {
        known.extend(frozen.known());
        known.extend(frozen.empty());
    }
    let mut results: BTreeMap<u64, Explored> = BTreeMap::new();
    let mut tails = BTreeSet::new();
    let mut dropped = BTreeSet::new();
    // Starts that became known since explorations were last checked for running through one.
    let mut fresh: BTreeSet<u64> = BTreeSet::new();
    let mut pending = seeds.clone();
    loop {
        while !pending.is_empty() {
            let starts: Vec<u64> = std::mem::take(&mut pending).into_iter().collect();
            for result in explore(&starts, &known)? {
                results.insert(result.function.address, result);
            }
            for start in &starts {
                for &target in results.get(start).map_or(&[][..], |result| &result.new_seeds) {
                    if !known.contains(&target) && memory.is_executable(target) {
                        pending.insert(target);
                    }
                }
            }
            known.extend(&pending);
            fresh.extend(&pending);
        }
        let runs_through = |(&start, result): (&u64, &Explored)| {
            let blocks = &result.function.blocks;
            blocks.iter().any(|block| fresh.range(block.start..block.end).any(|&other| other != start)).then_some(start)
        };
        pending = results.iter().filter_map(runs_through).collect();
        if let Some(frozen) = frozen {
            pending.extend(frozen.touched(&known, &results));
        }
        fresh.clear();
        if !pending.is_empty() {
            continue;
        }

        // Jumps are counted only from explorations that stop at every known start.
        let mut jumpers: HashMap<u64, (u64, bool)> = HashMap::new();
        for (&start, result) in &results {
            for &target in &result.jumps {
                let (first, shared) = jumpers.entry(target).or_insert((start, false));
                *shared |= *first != start;
            }
        }
        let shared = |target: &u64| jumpers.get(target).is_some_and(|&(_, shared)| shared);
        let anchored: BTreeSet<u64> =
            results.values().flat_map(|result| result.new_seeds.iter().copied()).chain(seeds.iter().copied()).collect();
        let stale: BTreeSet<u64> =
            tails.iter().copied().filter(|tail| !shared(tail) && !anchored.contains(tail)).collect();
        let mut promoted: Vec<u64> = jumpers
            .iter()
            .filter(|&(target, &(_, shared))| shared && !known.contains(target) && !dropped.contains(target))
            .map(|(&target, _)| target)
            .collect();
        promoted.sort_unstable();
        if stale.is_empty() && promoted.is_empty() {
            return Ok((known, results, tails));
        }
        for tail in &stale {
            known.remove(tail);
            tails.remove(tail);
            results.remove(tail);
        }
        pending.extend(results.iter().filter(|(_, result)| result.reaches(&stale)).map(|(&start, _)| start));
        dropped.extend(stale);
        known.extend(&promoted);
        tails.extend(&promoted);
        fresh.extend(&promoted);
        pending.extend(promoted);
    }
}

#[derive(Clone)]
struct Explored {
    decode_gates: Vec<InstructionGate>,
    resolved_flows: Vec<ResolvedFlow>,
    mode_hints: Vec<(u64, u64, bool)>,
    /// Modes code pointers name (`ldr r0, =func`), weaker than `mode_hints` from branches: applied after them.
    pointer_mode_hints: Vec<(u64, u64, bool)>,
    instruction_modes: Vec<(u64, bool)>,
    function: DiscoveredFunction,
    xrefs: Vec<Xref>,
    field_refs: Vec<FieldRef>,
    new_seeds: Vec<u64>,
    /// Unconditional jumps, each with its target, to code outside this function's known starts; one reached from two
    /// functions is a shared tail and becomes a function of its own. Code shared through conditional branches
    /// stays in each function that reaches it (as IDA's function chunks do): promoting it cascades, splitting the
    /// owner's own blocks into fragments.
    jump_targets: Vec<(u64, u64)>,
    /// Targets of every unconditional jump, other functions' starts included.
    jumps: Vec<u64>,
    /// Targets of every branch taken while exploring.
    branch_targets: Vec<u64>,
    /// Calls that end their block because the callee never returns.
    noreturn_calls: Vec<u64>,
    /// How its paths leave it.
    exits: Exits,
    /// Register-indirect jumps left without successors, and dispatches under a condition left without cases.
    unresolved_jumps: Vec<u64>,
    /// Calls through a register whose value the straight-line run does not know, if the function is more than one run.
    unresolved_calls: Vec<u64>,
    /// The jump tables its switches dispatch through: data, never function starts.
    switch_tables: Vec<SwitchTable>,
}

/// The bytes of a jump table a switch dispatches through, and the jump that reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SwitchTable {
    jump: u64,
    bytes: std::ops::Range<u64>,
    /// Resolved only by assuming a table proven across joins, which a later round may reject.
    assumed: bool,
}

/// The table ranges of `results`' switches, less those resolved by assuming a table of `rejected` (by function and
/// jump), sorted by start.
fn table_ranges<'a>(
    results: impl IntoIterator<Item = &'a Explored>,
    rejected: &BTreeSet<(u64, u64)>,
) -> Vec<std::ops::Range<u64>> {
    let mut ranges: Vec<std::ops::Range<u64>> = results
        .into_iter()
        .flat_map(|result| {
            let start = result.function.address;
            result
                .switch_tables
                .iter()
                .filter(move |table| !(table.assumed && rejected.contains(&(start, table.jump))))
                .map(|table| table.bytes.clone())
        })
        .collect();
    ranges.sort_unstable_by_key(|range| (range.start, range.end));
    merge_ranges(ranges)
}

/// Sorted `ranges` with overlapping ones merged (two switches may read one table), so each address lies in at most
/// one.
fn merge_ranges(ranges: Vec<std::ops::Range<u64>>) -> Vec<std::ops::Range<u64>> {
    let mut merged: Vec<std::ops::Range<u64>> = Vec::with_capacity(ranges.len());
    for range in ranges {
        match merged.last_mut() {
            Some(last) if range.start <= last.end => last.end = last.end.max(range.end),
            _ => merged.push(range),
        }
    }
    merged
}

/// The sorted, disjoint ranges of `tables`.
fn table_ranges_of(tables: &[SwitchTable]) -> Vec<std::ops::Range<u64>> {
    let mut ranges: Vec<std::ops::Range<u64>> = tables.iter().map(|table| table.bytes.clone()).collect();
    ranges.sort_unstable_by_key(|range| (range.start, range.end));
    merge_ranges(ranges)
}

/// Whether `address` lies in one of `ranges`, which are sorted and disjoint.
fn in_ranges(ranges: &[std::ops::Range<u64>], address: u64) -> bool {
    let below = ranges.partition_point(|range| range.start <= address);
    below > 0 && ranges[below - 1].contains(&address)
}

/// Starts that only an odd code pointer (Thumb, MIPS16e) names, halfway into a 4-byte instruction an explored
/// function decoded in the other mode (A32, MIPS32): a constant such as `0x3fff` loaded from a literal pool, not a
/// pointer. A start a direct call reaches (`blx`), or one of `seeds`, stays.
fn mode_conflicting_starts<'a>(
    results: impl Iterator<Item = &'a Explored> + Clone,
    seeds: &BTreeSet<u64>,
) -> BTreeSet<u64> {
    let mut candidates: BTreeSet<u64> = results
        .clone()
        .flat_map(|result| &result.pointer_mode_hints)
        .filter(|&&(_, at, mode)| mode && at % 4 == 2 && !seeds.contains(&at))
        .map(|&(_, at, _)| at)
        .collect();
    if candidates.is_empty() {
        return candidates;
    }
    for result in results.clone() {
        for xref in &result.xrefs {
            if xref.kind == XrefKind::Call {
                candidates.remove(&xref.to);
            }
        }
    }
    let mut conflicting = BTreeSet::new();
    for result in results {
        for &(at, mode) in &result.instruction_modes {
            if !mode && candidates.contains(&at.wrapping_add(2)) {
                conflicting.insert(at.wrapping_add(2));
            }
        }
    }
    conflicting
}

/// Explores the function at `start`. `all_branch_targets`, when given, lists every branch target in the program:
/// a conditional branch's fall-through keeps the decoder state (AArch64 ADRP pages) of the path into it unless a
/// branch also lands there. A register-indirect jump the run does not resolve dispatches through the table
/// `assumed` gives it, if any.
fn explore(
    memory: &impl Memory,
    decoder: &mut dyn Disassembler,
    known: &BTreeSet<u64>,
    all_branch_targets: Option<&[u64]>,
    noreturn: &BTreeSet<u64>,
    assumed: &Assumed,
    start: u64,
) -> Explored {
    decoder.begin_function(start);
    let is_other_function = |address: u64| address != start && known.contains(&address);
    let mut exits = Exits::default();
    let mut noreturn_calls = Vec::new();
    // A conditional call may be skipped, so only an unconditional one ends its block.
    let never_returns = |insn: &rampage_arch::Insn, resolved: Option<Flow>| match insn.flow {
        _ if insn.conditional => false,
        Flow::Call(target) => noreturn.contains(&target),
        Flow::IndirectCall | Flow::IndirectJump => {
            let resolved = resolved.and_then(|flow| match flow {
                Flow::Call(target) | Flow::Jump(target) => Some(target),
                _ => None,
            });
            insn.data_ref.into_iter().chain(resolved).any(|target| noreturn.contains(&target))
        }
        _ => false,
    };
    let lowest_immediate = memory.lowest_immediate_address();
    let delay_slots = decoder.delay_slots();
    // Data references and code pointers an instruction contributes. Memory it loads or stores is data, even in a
    // literal pool inside code; an address it forms, or a constant it moves or loads, may point at code.
    let record_refs = |insn: &rampage_arch::Insn, xrefs: &mut Vec<Xref>, refs: &mut CodeRefs| {
        let immediate = insn.immediate.filter(|&value| lowest_immediate.is_some_and(|lowest| value >= lowest));
        let accessed = insn.data_ref.filter(|_| insn.accesses);
        for target in insn.data_ref.into_iter().chain(immediate).filter(|&target| memory.is_mapped(target)) {
            xrefs.push(Xref { to: target, from: insn.address, kind: XrefKind::Data });
            let code = memory.code_address(target);
            if Some(target) == accessed {
                refs.accessed.push(code);
                continue;
            }
            if !memory.is_executable(code) {
                continue;
            }
            if !memory.may_point_to_code(target) {
                refs.doubtful.push(code);
            } else {
                refs.pointers.push((insn.address, code));
                if let Some(mode) = memory.code_pointer_mode(target) {
                    refs.modes.push((insn.address, code, mode));
                }
            }
        }
    };
    let mut blocks: BTreeMap<u64, u64> = BTreeMap::new();
    let mut instructions: BTreeSet<u64> = BTreeSet::new();
    let mut xrefs = Vec::new();
    let mut field_refs = Vec::new();
    let mut new_seeds = Vec::new();
    let mut code_refs = CodeRefs::default();
    let mut jump_bases = Vec::new();
    let mut jump_targets = Vec::new();
    let mut jumps = Vec::new();
    let mut branch_targets = Vec::new();
    let mut instruction_modes = Vec::new();
    let mut mode_hints = Vec::new();
    let mut resolved_flows = Vec::new();
    let mut switches = Vec::new();
    let mut switch_tables = Vec::new();
    let mut unresolved_jumps = Vec::new();
    let mut unresolved_calls = Vec::new();
    let mut decode_gates = Vec::new();
    // Words the function's own instructions load (literal-pool entries among them), as they are decoded.
    let mut loaded: BTreeSet<u64> = BTreeSet::new();
    let mut worklist = vec![start];
    // The addresses the function resumes at.
    let mut resumes: BTreeSet<u64> = BTreeSet::new();
    // The instructions that put the stack pointer aside.
    let mut stack_saves: Vec<u64> = Vec::new();
    // The ends of blocks that are not run past.
    let mut path_ends: BTreeSet<u64> = BTreeSet::new();
    // A conditional branch's fall-through is explored next; it keeps the decoder state only when no branch joins
    // it there.
    let mut fall_through = None;
    let carries_state =
        |address: u64| all_branch_targets.is_some_and(|targets| targets.binary_search(&address).is_err());
    let joins_run = |address: u64| all_branch_targets.is_some_and(|targets| targets.binary_search(&address).is_ok());

    loop {
        let block_start = match fall_through.take() {
            Some(next) => {
                if !carries_state(next) {
                    decoder.reset();
                }
                next
            }
            None => {
                if worklist.is_empty() && !stack_saves.is_empty() {
                    let formed: Vec<u64> = code_refs
                        .pointers
                        .iter()
                        .map(|&(_, code)| code)
                        .chain(code_refs.doubtful.iter().copied())
                        .collect();
                    for from in formed {
                        let settled = is_other_function(from)
                            || instructions.contains(&from)
                            || code_refs.accessed.contains(&from)
                            || resumes.contains(&from);
                        if !settled
                            && runs_back(memory, decoder, from, start, &instructions, is_other_function, never_returns)
                        {
                            resumes.insert(from);
                            branch_targets.push(from);
                            worklist.push(from);
                        }
                    }
                }
                let Some(next) = worklist.pop() else { break };
                decoder.reset();
                next
            }
        };
        if blocks.contains_key(&block_start) {
            continue;
        }
        if instructions.contains(&block_start) {
            split_block(&mut blocks, block_start);
            continue;
        }
        let mut address = block_start;
        let mut runs_on = false;
        // The call decoded last, while it is the instruction before this one: where it returns to, and its callee.
        let mut called: Option<(u64, Option<u64>)> = None;
        loop {
            if is_other_function(address) || address != block_start && instructions.contains(&address) {
                if is_other_function(address) {
                    exits.leave_to(address, noreturn);
                    // No compiler lets a call come back into another function: evidence of a callee that never returns.
                    exits.pool_callees.extend(returned_to(called, address));
                }
                if let Some(thumb) = decoder.code_mode_at(address) {
                    mode_hints.push((block_start, address, thumb));
                }
                split_block(&mut blocks, address);
                runs_on = true;
                break;
            }
            let Some(bytes) = memory.code_from(address) else {
                // Nor one where the code ends.
                match returned_to(called, address) {
                    Some(callee) => drop(exits.pool_callees.insert(callee)),
                    None => exits.returns = true,
                }
                break;
            };
            // Facts proven earlier in the run (a switch's table base, an index's zeroed upper half) do not hold on
            // a path that branches in here.
            if address != block_start && joins_run(address) {
                decoder.join();
            }
            let mut insn = decoder.decode_with_memory(bytes, address, &|at, size| memory.read_pointer(at, size));
            if !insn.conditional && matches!(insn.flow, Flow::IndirectCall | Flow::IndirectJump) {
                match assumed.get(&(start, address)).and_then(|proven| proven.target()) {
                    Some(target) if insn.flow == Flow::IndirectCall => insn.flow = Flow::Call(target),
                    Some(target) => insn.flow = Flow::Jump(target),
                    None if insn.flow == Flow::IndirectCall => unresolved_calls.push(address),
                    None => {}
                }
            }
            // Zeros up to the start of another function, or to code this one branches to, are padding where they make
            // no instruction of their own, and the call before them does not come back: evidence of a callee that
            // never returns, as a literal pool there is.
            if let Some((_, callee)) = called.take().filter(|&(returns_to, _)| returns_to == address) {
                let zeros = bytes.iter().take(usize::from(insn.len)).take_while(|&&byte| byte == 0).count() as u64;
                // Empty without a zero, and for an instruction a decoder refuses, which has no length.
                let end = address.saturating_add(u64::from(insn.len).min(zeros + 1));
                let inside = address.saturating_add(1).min(end)..end;
                if known.range(inside.clone()).any(|&other| other != start)
                    || instructions.range(inside.clone()).next().is_some()
                    || worklist.iter().any(|target| inside.contains(target))
                {
                    exits.pool_callees.extend(callee);
                    break;
                }
            }
            let gate = decoder.decode_gate();
            if let Some(gate) = gate {
                instructions.insert(address);
                exits.returns = true;
                let text = decoder.format(bytes, address);
                decode_gates.push(InstructionGate { function: start, gate, len: insn.len, text });
                if let Some(next) = address.checked_add(u64::from(insn.len)) {
                    address = next;
                }
                break;
            }
            let base_access = decoder.base_access();
            let resolved = decoder.resolved_flow();
            if let Some(flow) = resolved {
                resolved_flows.push(ResolvedFlow { function: start, address, flow });
            }
            jump_bases.extend(decoder.indirect_jump_base());
            let (offset_site, loaded_base) = (decoder.offset_site(), decoder.loaded_base());
            let jump_table = decoder.jump_table();
            let conditional_dispatch = decoder.conditional_dispatch();
            if saves_stack(decoder, bytes, &insn) {
                stack_saves.push(address);
            }
            let own_mode = decoder.instruction_mode();
            if let Some(helper) = decoder.switch_helper() {
                xrefs.push(Xref { to: helper, from: address, kind: XrefKind::Call });
                new_seeds.push(helper);
            }
            mode_hints.extend(decoder.code_modes().into_iter().map(|(at, thumb)| (address, at, thumb)));
            if insn.flow == Flow::Invalid {
                exits.returns = true;
                break;
            }
            instructions.insert(address);
            if let Some(thumb) = decoder.instruction_mode() {
                instruction_modes.push((address, thumb));
            }
            if insn.accesses {
                loaded.extend(insn.data_ref);
            }
            let Some(mut next) = address.checked_add(u64::from(insn.len)) else {
                exits.returns = true;
                break;
            };
            // MIPS and SPARC execute the instruction after a branch before the branch takes effect: it belongs to
            // the branch's block, and execution falls through past it. MIPS16e branches and compact jumps have none.
            let slots = decoder.instruction_delay_slots().unwrap_or(delay_slots);
            if slots > 0 && !matches!(insn.flow, Flow::Next | Flow::Invalid | Flow::Halt) {
                let mut gated_slot = false;
                for _ in 0..slots {
                    let Some(bytes) = memory.code_from(next) else { break };
                    let slot = decoder.decode_with_memory(bytes, next, &|at, size| memory.read_pointer(at, size));
                    let gate = decoder.decode_gate();
                    if let Some(gate) = gate {
                        instructions.insert(next);
                        exits.returns = true;
                        let text = decoder.format(bytes, next);
                        decode_gates.push(InstructionGate { function: start, gate, len: slot.len, text });
                        next = next.saturating_add(u64::from(slot.len));
                        gated_slot = true;
                        break;
                    }
                    if slot.flow == Flow::Invalid {
                        break;
                    }
                    instructions.insert(next);
                    if saves_stack(decoder, bytes, &slot) {
                        stack_saves.push(address);
                    }
                    // The delay slot runs in the branch's mode; record it, as a mode boundary may follow the branch.
                    if let Some(mode) = decoder.instruction_mode() {
                        instruction_modes.push((next, mode));
                    }
                    if let Some(field) = field_ref(memory, &slot, decoder.base_access()) {
                        if !memory.is_mapped(field.to) {
                            xrefs.push(Xref { to: field.to, from: field.from, kind: XrefKind::Data });
                        }
                        field_refs.push(field);
                    }
                    record_refs(&slot, &mut xrefs, &mut code_refs);
                    code_refs.offsets.extend(decoder.offset_site());
                    next = next.saturating_add(u64::from(slot.len));
                }
                if gated_slot {
                    address = next;
                    break;
                }
            }
            if let Some(field) = field_ref(memory, &insn, base_access) {
                if !memory.is_mapped(field.to) {
                    xrefs.push(Xref { to: field.to, from: field.from, kind: XrefKind::Data });
                }
                field_refs.push(field);
            }
            record_refs(&insn, &mut xrefs, &mut code_refs);
            code_refs.offsets.extend(offset_site);
            code_refs.accessed.extend(loaded_base.map(|table| memory.code_address(table)));
            let stops = never_returns(&insn, resolved);
            // A switch dispatch: an indirect jump, or a conditional one that falls through to the default (A32
            // `ldrls pc, [pc, rN, lsl #2]`), whose table the decoder read.
            let dispatches = insn.flow == Flow::IndirectJump || (insn.flow == Flow::Next && insn.conditional);
            let switch = if dispatches {
                // Where a table of offsets with no bound ends takes the references of the whole program
                // (`joined_switches`).
                let straight = jump_table
                    .filter(|table| !(table.open_ended && table.base.is_some()))
                    .filter(|table| all_branch_targets.is_some_and(|joins| !joins_after_guard(table, address, joins)));
                let by_assumption = straight.is_none();
                straight.or_else(|| assumed.get(&(start, address)).and_then(|proven| proven.table())).and_then(
                    |table| {
                        let labels =
                            |targets: &BTreeSet<u64>| labels_of(start, targets, |at| known.range(at..).next().copied());
                        let (table, entries) = switch_targets(memory, decoder, &table, own_mode, labels)?;
                        Some((table, entries, by_assumption))
                    },
                )
            } else {
                None
            };
            let switched = switch.is_some();
            if let Some((dispatch, table, by_assumption)) = switch {
                let guard = dispatch.guard;
                // The table is data, not a code address the function forms.
                if !dispatch.is_code() {
                    code_refs.accessed.push(memory.code_address(dispatch.table));
                }
                switch_tables.push(SwitchTable {
                    jump: address,
                    bytes: table_range(&dispatch),
                    assumed: by_assumption,
                });
                mode_hints.extend(switch_modes(memory, &dispatch, own_mode).map(|(at, mode)| (address, at, mode)));
                let mut cases = table.clone();
                cases.sort_unstable();
                cases.dedup();
                for &target in &cases {
                    xrefs.push(Xref { to: target, from: address, kind: XrefKind::Jump });
                    branch_targets.push(target);
                    if is_other_function(target) {
                        exits.leave_to(target, noreturn);
                    } else {
                        worklist.push(target);
                    }
                }
                switches.push(Switch { jump: address, cases, table, guard, layout: dispatch });
            }
            match insn.flow {
                Flow::Next if switched => {
                    // The dispatch ends its block; the default follows it.
                    if is_other_function(next) {
                        exits.leave_to(next, noreturn);
                    } else {
                        fall_through = Some(next);
                    }
                    address = next;
                    break;
                }
                Flow::Next => {
                    // A conditional return or indirect jump may leave the function here.
                    exits.returns |= insn.conditional;
                    if conditional_dispatch {
                        unresolved_jumps.push(address);
                    }
                    address = next;
                }
                // A `bl` into the function's own code is a branch, not a call: Thumb-1 has no long unconditional
                // branch, so GCC reaches far labels of the same function with `bl` (the link register unused).
                // Own code: an instruction already decoded or a branch target here, or, when a literal pool
                // follows the `bl`, an address between the start and it. MIPS code only calls with `jal`.
                Flow::Call(target)
                    if !insn.conditional
                        && delay_slots == 0
                        && target != start
                        && !is_other_function(target)
                        && (instructions.contains(&target)
                            || branch_targets.contains(&target)
                            || (start < target && target < address && loaded.contains(&next))) =>
                {
                    xrefs.push(Xref { to: target, from: address, kind: XrefKind::Jump });
                    branch_targets.push(target);
                    jumps.push(target);
                    worklist.push(target);
                    jump_targets.push((address, target));
                    address = next;
                    break;
                }
                Flow::Call(_) | Flow::IndirectCall => {
                    if let Flow::Call(target) = insn.flow {
                        xrefs.push(Xref { to: target, from: address, kind: XrefKind::Call });
                        new_seeds.push(target);
                    }
                    let call = address;
                    address = next;
                    if stops {
                        exits.stops = true;
                        noreturn_calls.push(call);
                        break;
                    }
                    // A call followed by a literal-pool word the function loads does not come back: what follows
                    // is data. The path ends here, and the callee is evidence of a function that never returns;
                    // once it is inferred so, the call ends its block as a noreturn call above. Until then the
                    // path neither returns nor stops, so the pool alone never makes the caller noreturn.
                    if !insn.conditional && loaded.contains(&next) {
                        if let Flow::Call(target) = insn.flow {
                            exits.pool_callees.insert(target);
                        }
                        break;
                    }
                    if !insn.conditional {
                        called = Some((next, if let Flow::Call(target) = insn.flow { Some(target) } else { None }));
                    }
                }
                Flow::ConditionalJump(target) => {
                    xrefs.push(Xref { to: target, from: address, kind: XrefKind::Jump });
                    branch_targets.push(target);
                    if is_other_function(target) {
                        exits.leave_to(target, noreturn);
                    } else {
                        worklist.push(target);
                    }
                    if is_other_function(next) {
                        exits.leave_to(next, noreturn);
                    } else {
                        fall_through = Some(next);
                    }
                    address = next;
                    break;
                }
                Flow::Jump(target) => {
                    xrefs.push(Xref { to: target, from: address, kind: XrefKind::Jump });
                    branch_targets.push(target);
                    jumps.push(target);
                    // A jump into another region (a veneer into copied code) is a tail call to a function there.
                    let crosses = !is_other_function(target) && memory.crosses_regions(address, target);
                    if crosses {
                        new_seeds.push(target);
                    }
                    if is_other_function(target) || crosses {
                        exits.leave_to(target, noreturn);
                    } else {
                        worklist.push(target);
                        jump_targets.push((address, target));
                    }
                    address = next;
                    break;
                }
                Flow::IndirectJump => {
                    if !switched && stops {
                        exits.stops = true;
                    } else if !switched {
                        unresolved_jumps.push(address);
                        exits.returns = true;
                    }
                    address = next;
                    break;
                }
                Flow::Return | Flow::Invalid => {
                    exits.returns = true;
                    address = next;
                    break;
                }
                Flow::Halt => {
                    exits.stops = true;
                    address = next;
                    break;
                }
            }
        }
        if address > block_start {
            blocks.insert(block_start, address);
            if !runs_on && fall_through.is_none() {
                path_ends.insert(address);
            }
        }
    }

    if !exits.returns && !exits.stops {
        let mode =
            |address: u64| instruction_modes.iter().find(|&&(at, _)| at == address).is_some_and(|&(_, thumb)| thumb);
        exits.stops =
            jump_targets.iter().any(|&(from, to)| loops_on_system_call(memory, decoder, &instructions, mode, from, to));
    }
    jump_targets.retain(|&(_, target)| target != start);
    jump_targets.sort_unstable();
    jump_targets.dedup();
    jumps.retain(|target| *target != start);
    jumps.sort_unstable();
    jumps.dedup();
    let blocks: Vec<Block> = blocks.into_iter().map(|(start, end)| Block { start, end }).collect();
    let body = Body { start, blocks: &blocks, xrefs: &xrefs, path_ends: &path_ends };
    let resumes_from = resume_sites(memory, decoder, &resumes, &stack_saves, &body);
    switches.sort_unstable_by_key(|switch: &Switch| switch.jump);
    let function = DiscoveredFunction {
        address: start,
        blocks,
        instruction_count: instructions.len(),
        switches,
        resumes: resumes_from,
    };
    // A switch's relative target base may be its first undecoded case, immediately after the current extent.
    // Other code addresses formed inside the extent may be function entries after a noreturn call.
    // An address the function also loads from is data, such as a literal pool `adr` points at.
    let end = function.end();
    let is_local_jump_base = |target: u64| start < target && target <= end && jump_bases.contains(&target);
    let CodeRefs { pointers, accessed, offsets, mut modes, .. } = code_refs;
    modes.retain(|(from, ..)| !offsets.contains(from));
    // The load of an offset refers to the word it loads only.
    xrefs.retain(|xref| {
        xref.kind != XrefKind::Data || !offsets.contains(&xref.from) || accessed.contains(&memory.code_address(xref.to))
    });
    // A pointer into one of its own switch tables (the table's address, or an entry's) is data.
    let tables = table_ranges_of(&switch_tables);
    let pointers = pointers.into_iter().filter(|(from, _)| !offsets.contains(from)).map(|(_, target)| target);
    new_seeds.extend(pointers.filter(|&target| {
        !is_local_jump_base(target)
            && !accessed.contains(&target)
            && !in_ranges(&tables, target)
            && !resumes.contains(&target)
    }));
    Explored {
        decode_gates,
        function,
        xrefs,
        field_refs,
        new_seeds,
        jump_targets,
        jumps,
        branch_targets,
        mode_hints,
        pointer_mode_hints: modes,
        instruction_modes,
        resolved_flows,
        noreturn_calls,
        exits,
        unresolved_jumps,
        unresolved_calls,
        switch_tables,
    }
}

/// The callee of the call decoded last (where that returns to, and its callee), if it returns to `address`.
fn returned_to(called: Option<(u64, Option<u64>)>, address: u64) -> Option<u64> {
    called.filter(|&(returns_to, _)| returns_to == address).and_then(|(_, callee)| callee)
}

/// Bytes of the endless loop around the system call that ends a program or a thread.
const MAX_EXIT_LOOP: u64 = 128;

/// Whether the jump at `from` closes an endless loop to `to` that calls the kernel and no function: the C library's
/// `_exit` calls it again should it ever return. Nothing else than such a call leaves the loop, so its function never
/// returns.
fn loops_on_system_call(
    memory: &impl Memory,
    decoder: &mut dyn Disassembler,
    instructions: &BTreeSet<u64>,
    mode: impl Fn(u64) -> bool,
    from: u64,
    to: u64,
) -> bool {
    if to > from || from - to > MAX_EXIT_LOOP {
        return false;
    }
    let mut calls = false;
    for &at in instructions.range(to..=from) {
        let thumb = mode(at);
        if memory.calls_system(at, thumb) {
            calls = true;
            continue;
        }
        let Some(bytes) = memory.code_from(at) else { return false };
        match decoder.decode_with_mode(bytes, at, thumb).flow {
            Flow::Next => {}
            Flow::Jump(target) | Flow::ConditionalJump(target) if (to..=from).contains(&target) => {}
            _ => return false,
        }
    }
    calls
}

/// Whether `insn`, at the start of `bytes`, puts the stack pointer aside.
fn saves_stack(decoder: &dyn Disassembler, bytes: &[u8], insn: &rampage_arch::Insn) -> bool {
    bytes.get(..usize::from(insn.len)).is_some_and(|bytes| decoder.saves_stack_pointer(bytes, insn.address))
}

/// The explored body of a function, to follow its paths.
struct Body<'a> {
    start: u64,
    blocks: &'a [Block],
    xrefs: &'a [Xref],
    /// The block ends that are not run past.
    path_ends: &'a BTreeSet<u64>,
}

impl Body<'_> {
    fn block_of(&self, address: u64) -> Option<Block> {
        let index = self.blocks.partition_point(|block| block.start <= address).checked_sub(1)?;
        Some(self.blocks[index]).filter(|block| address < block.end)
    }

    /// The blocks that paths from the function's start or from `entries` reach without entering `avoided`.
    fn reached_without(&self, avoided: Block, entries: impl Iterator<Item = u64>) -> BTreeSet<u64> {
        let mut reached = BTreeSet::new();
        let mut worklist: Vec<u64> = entries.chain([self.start]).collect();
        while let Some(block) = worklist.pop().and_then(|address| self.block_of(address)) {
            if block == avoided || !reached.insert(block.start) {
                continue;
            }
            let jumps = self.xrefs.iter().filter(|xref| xref.kind == XrefKind::Jump);
            worklist.extend(jumps.filter(|jump| (block.start..block.end).contains(&jump.from)).map(|jump| jump.to));
            worklist.extend(Some(block.end).filter(|end| !self.path_ends.contains(end)));
        }
        reached
    }
}

/// Each of `resumes` with the call or branch behind the one of `stack_saves` nearest to where the function forms its
/// address: a `__builtin_setjmp` stores both together.
fn resume_sites(
    memory: &impl Memory,
    decoder: &mut dyn Disassembler,
    resumes: &BTreeSet<u64>,
    stack_saves: &[u64],
    body: &Body,
) -> Vec<Resume> {
    let mut sites = BTreeMap::new();
    for &to in resumes {
        let formed = body.xrefs.iter().filter(|xref| xref.to == to && xref.kind == XrefKind::Data);
        let nearest =
            formed.flat_map(|xref| stack_saves.iter().map(move |&site| (site.abs_diff(xref.from), site))).min();
        if let Some((_, save)) = nearest {
            let others = resumes.iter().copied().filter(|&other| other != to);
            sites.entry(save).or_insert_with(|| (transfer_after(memory, decoder, save, others, body), to));
        }
    }
    sites.into_iter().map(|(save, (site, to))| Resume { save, site, to }).collect()
}

/// The first instruction from `save` on that calls, branches or moves the stack pointer, or the last before one that a
/// path without `save` reaches too, from the function's start or from `others`.
fn transfer_after(
    memory: &impl Memory,
    decoder: &mut dyn Disassembler,
    save: u64,
    others: impl Iterator<Item = u64>,
    body: &Body,
) -> u64 {
    let Some(mut block) = body.block_of(save) else { return save };
    let elsewhere = body.reached_without(block, others);
    let mut address = save;
    decoder.reset();
    for _ in 0..MAX_RESUME_INSTRUCTIONS {
        let Some(bytes) = memory.code_from(address) else { break };
        let insn = decoder.decode_with_memory(bytes, address, &|at, size| memory.read_pointer(at, size));
        let next = address.saturating_add(u64::from(insn.len));
        if insn.flow != Flow::Next || decoder.moves_stack_pointer(bytes, address) {
            break;
        }
        if next >= block.end {
            let behind = body.block_of(next).filter(|_| !body.path_ends.contains(&next));
            match behind.filter(|behind| !elsewhere.contains(&behind.start)) {
                Some(behind) => block = behind,
                None => break,
            }
        }
        address = next;
    }
    address
}

/// Most instructions decoded to see whether an address a function forms is its own code, or where a setjmp's call is.
const MAX_RESUME_INSTRUCTIONS: usize = 512;

/// Whether the code at `from`, whose address the function at `start` forms, runs into the middle of that function, one
/// of whose `instructions` it reaches. Where the function also puts its stack pointer aside, that is where a
/// `__builtin_setjmp` resumes: its own code, reached through the address alone. A callback may do so too, by a tail
/// call of a function this one also ends in.
fn runs_back(
    memory: &impl Memory,
    decoder: &mut dyn Disassembler,
    from: u64,
    start: u64,
    instructions: &BTreeSet<u64>,
    is_other_function: impl Fn(u64) -> bool,
    never_returns: impl Fn(&rampage_arch::Insn, Option<Flow>) -> bool,
) -> bool {
    let inside = |address: u64| address != start && instructions.contains(&address);
    let mut seen = BTreeSet::new();
    let mut worklist = vec![from];
    while let Some(mut address) = worklist.pop() {
        decoder.reset();
        loop {
            if inside(address) {
                return true;
            }
            if address == start || is_other_function(address) || !seen.insert(address) {
                break;
            }
            let Some(bytes) = memory.code_from(address).filter(|_| seen.len() <= MAX_RESUME_INSTRUCTIONS) else {
                return false;
            };
            let insn = decoder.decode_with_memory(bytes, address, &|at, size| memory.read_pointer(at, size));
            if decoder.decode_gate().is_some() || insn.flow == Flow::Invalid {
                return false;
            }
            let ends = match insn.flow {
                // Before what follows, which may be past a call not known never to return.
                Flow::Jump(target) | Flow::ConditionalJump(target) if inside(target) => return true,
                Flow::Jump(target) | Flow::ConditionalJump(target) => {
                    worklist.push(target);
                    matches!(insn.flow, Flow::Jump(_))
                }
                Flow::Next => false,
                Flow::Call(_) | Flow::IndirectCall => never_returns(&insn, decoder.resolved_flow()),
                Flow::IndirectJump | Flow::Return | Flow::Invalid | Flow::Halt => true,
            };
            if ends {
                break;
            }
            address = address.saturating_add(u64::from(insn.len));
        }
    }
    false
}

/// The field reference a load or store makes through a base register, when its target is mapped, or lies where a
/// Raw firmware image keeps RAM and peripherals and so does its base.
fn field_ref(memory: &impl Memory, insn: &rampage_arch::Insn, access: Option<BaseAccess>) -> Option<FieldRef> {
    let access = access?;
    let to = insn.data_ref.filter(|_| insn.accesses)?;
    let mapped = memory.is_mapped(to);
    let in_data = |address| memory.holds_unmapped_data(address);
    if !mapped && !(in_data(to) && (in_data(access.base) || memory.is_mapped(access.base))) {
        return None;
    }
    Some(FieldRef {
        to,
        from: insn.address,
        base_site: access.site,
        base: access.base,
        write: access.write,
        width: access.width,
    })
}

impl Explored {
    /// Whether a call, jump, code pointer, resolved indirect transfer or fall-through of this function reaches one
    /// of `functions`.
    fn reaches(&self, functions: &BTreeSet<u64>) -> bool {
        self.xrefs.iter().any(|xref| functions.contains(&xref.to))
            || self.resolved_flows.iter().any(|flow| match flow.flow {
                Flow::Call(target) | Flow::Jump(target) => functions.contains(&target),
                _ => false,
            })
            || self.function.blocks.iter().any(|block| functions.contains(&block.end))
    }
}

/// The code pointers a function's instructions form or load, and the addresses they load from or store to.
#[derive(Default)]
struct CodeRefs {
    /// Each with the instruction it came from.
    pointers: Vec<(u64, u64)>,
    /// The instructions that loaded a constant another adds to its own address.
    offsets: BTreeSet<u64>,
    /// Addresses of executable memory that are no pointer to a function ([`Memory::may_point_to_code`]).
    doubtful: Vec<u64>,
    accessed: Vec<u64>,
    /// The instruction-set mode a code pointer names, with the instruction it came from: (from, code, mode).
    modes: Vec<(u64, u64, bool)>,
}

/// Whether a branch joins the straight-line run from `table`'s comparison to the jump at `jump`, along which the
/// decoder proved the index bound.
fn joins_after_guard(table: &JumpTable, jump: u64, joins: &[u64]) -> bool {
    let after_guard = joins.partition_point(|&target| target <= table.guard);
    joins.get(after_guard).is_some_and(|&target| target <= jump)
}

/// An entry of `table`: its target and the mode it says the target runs in. A table of addresses in
/// position-independent code is written by the loader ([`Memory::read_sealed_pointer`]).
pub(crate) fn switch_entry(memory: &impl Memory, table: &JumpTable, index: u64) -> Option<(u64, Option<bool>)> {
    table.entry(index, |slot, size| {
        let sealed = || memory.read_sealed_pointer(slot, size).filter(|_| table.base.is_none());
        memory.read_constant(slot, size).or_else(sealed)
    })
}

/// The table a switch dispatches through and its entries' targets, in table order, or `None` to leave its jump
/// unresolved. Every entry must be read from read-only image data and select an instruction in code. The modes the
/// entries' ISA bits select are learned only once every entry is valid, so a rejected table teaches none. An entry
/// without one (a Thumb `tbb` table's) stays in `own`, the jump's mode.
///
/// An open-ended table of addresses ends before the first word that is no such entry. It, and one the loader writes,
/// may also be a table of functions that the jump calls (`return handlers[type](message)`): `are_labels` tells from the
/// distinct targets.
fn switch_targets(
    memory: &impl Memory,
    decoder: &mut dyn Disassembler,
    table: &JumpTable,
    own: Option<bool>,
    are_labels: impl FnOnce(&BTreeSet<u64>) -> bool,
) -> Option<(JumpTable, Vec<u64>)> {
    if table.entries > MAX_JUMP_TABLE_ENTRIES {
        return None;
    }
    let mut selects = |index: u64| {
        let (target, mode) = switch_entry(memory, table, index)?;
        let mode = mode.or(own);
        let bytes = memory.code_from(target)?;
        // An entry's ISA bit says how its target decodes (MIPS16e beside MIPS32).
        let instruction = match mode {
            Some(mode) => decoder.decode_with_mode(bytes, target, mode),
            None => decoder.decode(bytes, target),
        };
        if decoder.decode_gate().is_none() && instruction.flow == Flow::Invalid {
            return None;
        }
        // Every entry of a table of code is a branch to its case.
        (!table.is_code() || matches!(instruction.flow, Flow::Jump(_))).then_some((target, mode))
    };
    let addresses = table.base.is_none() && !table.is_code();
    let mut entries = Vec::new();
    for index in 0..table.entries {
        match selects(index) {
            Some(entry) => entries.push(entry),
            None if table.open_ended && addresses && index >= MIN_OPEN_TABLE => break,
            None => return None,
        }
    }
    let written = addresses && memory.read_constant(table.table, table.entry_size).is_none();
    let shortened = (entries.len() as u64) < table.entries;
    if (written || shortened) && !are_labels(&entries.iter().map(|&(target, _)| target).collect()) {
        return None;
    }
    for &(target, mode) in &entries {
        if let Some(mode) = mode {
            decoder.learn_code_mode(target, mode);
        }
    }
    let resolved = JumpTable { entries: entries.len() as u64, ..*table };
    Some((resolved, entries.into_iter().map(|(target, _)| target).collect()))
}

/// Fewest entries of an open-ended table that ends before its bound.
const MIN_OPEN_TABLE: u64 = 4;

/// Whether `targets` can be labels of the function at `start` rather than functions of their own: nearly all lie behind
/// `start`, are no known function's start and have few known functions between them. A compiler puts an unlikely case
/// elsewhere, where it can pass for a function, and a number (0x110000, the end of Unicode) can be taken for a code
/// address, which makes a false function amid the cases. `next_function` gives the first known function at or after
/// an address.
fn labels_of(start: u64, targets: &BTreeSet<u64>, next_function: impl Fn(u64) -> Option<u64>) -> bool {
    let is_label = |&target: &u64| target >= start && next_function(target) != Some(target);
    let labels: Vec<u64> = targets.iter().copied().filter(is_label).collect();
    let Some(&last) = labels.last() else { return false };
    let following = |at: u64| at.checked_add(1).and_then(&next_function).filter(|&next| next < last);
    let functions = std::iter::successors(following(start), |&at| following(at)).take(labels.len()).count();
    functions * 8 <= labels.len() && (targets.len() - labels.len()) * 8 <= targets.len()
}

/// The instruction-set modes a table's targets run in, by target: the one an entry's ISA bit selects, else the
/// jump's `own`.
fn switch_modes<'a>(
    memory: &'a impl Memory,
    table: &'a JumpTable,
    own: Option<bool>,
) -> impl Iterator<Item = (u64, bool)> + 'a {
    (0..table.entries).filter_map(move |index| {
        let (target, mode) = switch_entry(memory, table, index)?;
        Some((target, mode.or(own)?))
    })
}

/// Splits the block containing `address` so that a new block starts there. Misaligned decoding can leave smaller
/// overlapping blocks just before `address`, so this looks back for the block that actually spans it.
fn split_block(blocks: &mut BTreeMap<u64, u64>, address: u64) {
    let Some((&start, &end)) = blocks.range(..address).rev().find(|&(_, &end)| address < end) else { return };
    blocks.insert(start, address);
    blocks.insert(address, end);
}

#[cfg(test)]
mod tests {
    mod a64_switch;
    mod factory_gate;
    mod field_flow;
    mod joined_switch;
    mod literal_pools;
    mod x86_switch;

    use rampage_arch::{Arch, decoder_for};

    use super::*;
    use crate::memory::FlatMemory;

    fn run(bytes: &[u8], seeds: &[u64]) -> Program {
        let memory = FlatMemory { base: 0, bytes: bytes.to_vec() };
        discover(&memory, || decoder_for(Arch::X86_64).unwrap(), seeds)
    }

    #[test]
    fn labels_lie_behind_the_start_with_few_functions_among_them() {
        let known = |functions: Vec<u64>| {
            let functions = BTreeSet::from_iter(functions);
            move |at: u64| functions.range(at..).next().copied()
        };
        let labels = BTreeSet::from_iter((1..=16).map(|index| 0x1000 + index * 0x10));
        assert!(labels_of(0x1000, &labels, known(vec![0x1000, 0x1200])));
        // A false function amid them, and a label where another starts.
        assert!(labels_of(0x1000, &labels, known(vec![0x1000, 0x1048])));
        assert!(labels_of(0x1000, &labels, known(vec![0x1000, 0x1050])));
        assert!(!labels_of(0x1000, &labels, known(vec![0x1000, 0x1048, 0x1068, 0x1078])));
        assert!(!labels_of(0x1000, &labels, known((0..=16).map(|index| 0x1000 + index * 0x10).collect())));
        assert!(!labels_of(0x1200, &labels, known(vec![0x1200])));
        // An unlikely case elsewhere is one of many.
        let mut cold = labels.clone();
        cold.insert(0x800);
        assert!(labels_of(0x1000, &cold, known(vec![0x1000])));
        let few = BTreeSet::from([0x800, 0x1010, 0x1020, 0x1030]);
        assert!(!labels_of(0x1000, &few, known(vec![0x1000])));
    }

    fn blocks(program: &Program, address: u64) -> Vec<(u64, u64)> {
        program.function_at(address).unwrap().blocks.iter().map(|block| (block.start, block.end)).collect()
    }

    #[test]
    fn adrp_pages_reach_a_conditional_branchs_fall_through() {
        // 0: adrp x8, 0; 4: cbz w0, 0x10; 8: ldr x1, [x8, #0x18]; c: ret; 10: ret
        let words: [u32; 5] = [0x9000_0008, 0x3400_0060, 0xf940_0d01, 0xd65f_03c0, 0xd65f_03c0];
        let mut bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        bytes.resize(0x20, 0);
        let memory = FlatMemory { base: 0, bytes };
        let program = discover(&memory, || decoder_for(Arch::Aarch64).unwrap(), &[0]);
        assert!(program.xrefs.contains(&Xref { to: 0x18, from: 8, kind: XrefKind::Data }), "{:?}", program.xrefs);
    }

    #[test]
    fn a_fall_through_that_is_also_a_branch_target_starts_afresh() {
        // 0: adrp x8, 0x1000; 4: cbz w0, 0x10; 8: adrp x8, 0; c: cbz w1, 0x18; 10: ldr x1, [x8, #0x18]; 14: ret
        let words: [u32; 7] =
            [0xb000_0008, 0x3400_0060, 0x9000_0008, 0x3400_0061, 0xf940_0d01, 0xd65f_03c0, 0xd65f_03c0];
        let mut bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        bytes.resize(0x2000, 0);
        let memory = FlatMemory { base: 0, bytes };
        let program = discover(&memory, || decoder_for(Arch::Aarch64).unwrap(), &[0]);
        let from_load: Vec<_> = program.xrefs.iter().filter(|xref| xref.from == 0x10).collect();
        assert!(from_load.is_empty(), "{from_load:?}");
    }

    #[test]
    fn a_code_pointer_to_undecodable_bytes_is_not_a_function() {
        // 0: lea rax, [rip + 1] (0x8); 7: ret; 8: an opcode invalid in 64-bit mode (hello-arm.elf's literal 0x2036c)
        let program = run(&[0x48, 0x8d, 0x05, 0x01, 0, 0, 0, 0xc3, 0x06], &[0]);
        let starts: Vec<_> = program.functions.iter().map(|function| function.address).collect();
        assert_eq!(starts, [0]);
    }

    #[test]
    fn a_jump_table_base_inside_the_function_is_not_a_function() {
        // 0: cbz w0, 0x10; 4: adr x9, 0xc; 8: br x9; c: ret (a case reached only through x9); 10: ret
        let words: [u32; 5] = [0x3400_0080, 0x1000_0049, 0xd61f_0120, 0xd65f_03c0, 0xd65f_03c0];
        let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let memory = FlatMemory { base: 0, bytes };
        let program = discover(&memory, || decoder_for(Arch::Aarch64).unwrap(), &[0]);
        let addresses: Vec<_> = program.functions.iter().map(|function| function.address).collect();
        assert_eq!(addresses, [0]);
        assert!(program.xrefs.contains(&Xref { to: 0xc, from: 4, kind: XrefKind::Data }), "{:?}", program.xrefs);
    }

    #[test]
    fn a_table_the_code_loads_from_is_not_a_function() {
        // 0: add r1, pc, #8 (0x10); vld1.64 {d16, d17}, [r1:128]; vst1.64 {d16, d17}, [r0]; bx lr
        let vector = [0xe28f_1008, 0xf461_0aef, 0xf440_0acf, 0xe12f_ff1e];
        // 0: add r2, pc, #8 (0x10); ldr r0, [r2, r0, lsl #2]; str r0, [r1]; bx lr
        let indexed = [0xe28f_2008, 0xe792_0100, 0xe581_0000, 0xe12f_ff1e];
        // 0: add r2, pc, #8 (0x10); str r2, [r1]; nop; bx lr: a callback.
        let stored = [0xe28f_2008, 0xe581_2000, 0xe320_f000, 0xe12f_ff1e];
        for (code, expected) in [(vector, vec![0]), (indexed, vec![0]), (stored, vec![0, 0x10])] {
            // 10: mov r0, #1; bx lr
            let words = code.into_iter().chain([0xe3a0_0001u32, 0xe12f_ff1e]);
            let memory = FlatMemory { base: 0, bytes: words.flat_map(u32::to_le_bytes).collect() };
            let program = discover(&memory, || decoder_for(Arch::Arm).unwrap(), &[0]);
            let starts: Vec<_> = program.functions.iter().map(|function| function.address).collect();
            assert_eq!(starts, expected, "{code:x?}");
        }
    }

    #[test]
    fn code_addresses_formed_inside_the_extent_still_seed_functions() {
        // 0: lea rdi, [0xc]; 7: call 0x20; c: xor eax, eax; f: ret; 20: ret. The call may not return, so the
        // extent runs on into the function at 0xc.
        let mut bytes = vec![0x48, 0x8d, 0x3d, 0x05, 0, 0, 0, 0xe8, 0x14, 0, 0, 0, 0x31, 0xc0, 0xc3];
        bytes.resize(0x21, 0xcc);
        bytes[0x20] = 0xc3;
        let program = run(&bytes, &[0]);
        assert_eq!(blocks(&program, 0), [(0, 0xc)]);
        assert_eq!(blocks(&program, 0xc), [(0xc, 0xf)]);
        assert_eq!(blocks(&program, 0x20), [(0x20, 0x21)]);

        // 0: lea rdi, [0x20]; 7: jmp 0x40; 20: ret; 40: ret. The jump target is folded into the function at 0,
        // whose extent then spans the callback at 0x20.
        let mut bytes = vec![0x48, 0x8d, 0x3d, 0x19, 0, 0, 0, 0xe9, 0x34, 0, 0, 0];
        bytes.resize(0x41, 0xcc);
        bytes[0x20] = 0xc3;
        bytes[0x40] = 0xc3;
        let program = run(&bytes, &[0]);
        let addresses: Vec<_> = program.functions.iter().map(|function| function.address).collect();
        assert_eq!(addresses, [0, 0x20]);
    }

    #[test]
    fn a_switch_base_offset_by_a_table_entry_is_not_a_function() {
        // 0: cbz w0, 0x14; 4: adr x9, 0x10; 8: add x9, x9, x0, lsl #2; c: br x9; 10: ret (case 0); 14: ret
        let words: [u32; 6] = [0x3400_00a0, 0x1000_0069, 0x8b00_0929, 0xd61f_0120, 0xd65f_03c0, 0xd65f_03c0];
        let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let memory = FlatMemory { base: 0, bytes };
        let program = discover(&memory, || decoder_for(Arch::Aarch64).unwrap(), &[0]);
        let addresses: Vec<_> = program.functions.iter().map(|function| function.address).collect();
        assert_eq!(addresses, [0]);
    }

    #[test]
    fn an_ordinary_code_pointer_at_the_decode_frontier_still_seeds_a_function() {
        // adr x0, 0x8; ret; ret. The adjacent pointer is not an indirect-jump base.
        let words: [u32; 3] = [0x1000_0040, 0xd65f_03c0, 0xd65f_03c0];
        let memory = FlatMemory { base: 0, bytes: words.iter().flat_map(|word| word.to_le_bytes()).collect() };
        let program = discover(&memory, || decoder_for(Arch::Aarch64).unwrap(), &[0]);
        let addresses: Vec<_> = program.functions.iter().map(|function| function.address).collect();
        assert_eq!(addresses, [0, 8]);
    }

    /// AArch64 code at 0, read-only data at `RODATA` and writable data at `DATA`.
    struct Image {
        code: Vec<u8>,
        rodata: Vec<u8>,
        data: Vec<u8>,
    }

    const RODATA: u64 = 0x10000;
    const DATA: u64 = 0x20000;

    impl Image {
        fn region(&self, address: u64) -> Option<(&[u8], usize)> {
            [(0, &self.code), (RODATA, &self.rodata), (DATA, &self.data)].into_iter().find_map(|(base, bytes)| {
                let offset = usize::try_from(address.checked_sub(base)?).ok()?;
                (offset < bytes.len()).then_some((bytes.as_slice(), offset))
            })
        }
    }

    impl Memory for Image {
        fn code_from(&self, address: u64) -> Option<&[u8]> {
            self.code.get(usize::try_from(address).ok()?..).filter(|rest| !rest.is_empty())
        }
        fn is_mapped(&self, address: u64) -> bool {
            self.region(address).is_some()
        }
        fn is_executable(&self, address: u64) -> bool {
            self.code_from(address).is_some()
        }
        fn immediates_may_be_addresses(&self) -> bool {
            false
        }
        fn read_pointer(&self, address: u64, size: u8) -> Option<u64> {
            let (bytes, offset) = self.region(address).filter(|_| address < DATA)?;
            rampage_arch::bytes::read_uint(bytes, offset, usize::from(size), false)
        }
        fn read_constant(&self, address: u64, size: u8) -> Option<u64> {
            let (bytes, offset) = self.region(address).filter(|_| (RODATA..DATA).contains(&address))?;
            rampage_arch::bytes::read_uint(bytes, offset, usize::from(size), false)
        }
    }

    const NOP: u32 = 0xd503_201f;
    const RET: u32 = 0xd65f_03c0;
    /// cmp w0, #3; b.hi 0x38 (the default case, from 0xc)
    const BOUND: [u32; 2] = [0x7100_0c1f, 0x5400_0168];
    const CASES: [u64; 4] = [0x28, 0x2c, 0x30, 0x34];
    const DEFAULT: u64 = 0x38;

    fn adr(rd: u32, from: u64, to: u64) -> u32 {
        let offset = to.wrapping_sub(from) as u32;
        0x1000_0000 | (offset & 3) << 29 | (offset >> 2 & 0x7_ffff) << 5 | rd
    }

    /// A switch on w0: `0: prefix; 8: bound; 10: gap; 14: adr x9, table; 18: adr x10, anchor; 1c: load; 20: add;
    /// 24: br; 28..38: four cases; 38: default`. Every case and the default is a `ret`.
    struct Switch {
        prefix: [u32; 2],
        bound: [u32; 2],
        gap: u32,
        table: u64,
        anchor: u64,
        load: u32,
        add: u32,
        jump: u32,
    }

    impl Switch {
        fn new(load: u32, add: u32, anchor: u64) -> Switch {
            Switch { prefix: [NOP, NOP], bound: BOUND, gap: NOP, table: RODATA, anchor, load, add, jump: 0xd61f_0140 }
        }

        fn discover(&self, rodata: Vec<u8>, data: Vec<u8>) -> Program {
            let mut words = vec![self.prefix[0], self.prefix[1], self.bound[0], self.bound[1], self.gap];
            words.extend([adr(9, 0x14, self.table), adr(10, 0x18, self.anchor), self.load, self.add, self.jump]);
            words.extend([RET; 5]);
            let code = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            let image = Image { code, rodata, data };
            discover(&image, || decoder_for(Arch::Aarch64).unwrap(), &[0])
        }
    }

    /// Whether the switch has its cases by a comparison: without one, where the table ends is another matter.
    fn resolved(program: &Program) -> bool {
        let function = program.function_at(0).unwrap();
        if function.switches.iter().any(|switch| switch.layout.open_ended) {
            return false;
        }
        let reached = CASES.iter().filter(|&&case| function.contains(case)).count();
        assert!(reached == 0 || reached == CASES.len(), "{function:?}");
        reached == CASES.len()
    }

    /// Entries for `CASES` relative to `anchor`, scaled down by `shift`, as `size`-byte little-endian values.
    fn relative_entries(anchor: u64, shift: u32, size: usize) -> Vec<u8> {
        let entry = |case: u64| (case.wrapping_sub(anchor) as i64 >> shift).to_le_bytes();
        CASES.iter().flat_map(|&case| entry(case)[..size].to_vec()).collect()
    }

    #[test]
    fn bounded_switch_tables_of_every_entry_form_reach_their_cases() {
        const ADD_LSL2: u32 = 0x8b0b_094a;
        const ADD: u32 = 0x8b0b_014a;
        // (load, add, anchor, entry shift, entry size): unsigned forms use the first case as the anchor, signed
        // forms the default after the cases, so their entries are negative.
        let forms = [
            (0x3860_492b, ADD_LSL2, CASES[0], 2, 1),   // ldrb w11, [x9, w0, uxtw]
            (0x38a0_492b, ADD_LSL2, DEFAULT, 2, 1),    // ldrsb x11, [x9, w0, uxtw]
            (0x3860_492b, 0x8b2b_894a, DEFAULT, 2, 1), // ldrb w11, ...; add x10, x10, w11, sxtb #2
            (0x7860_592b, ADD_LSL2, CASES[0], 2, 2),   // ldrh w11, [x9, w0, uxtw #1]
            (0x78a0_592b, ADD_LSL2, DEFAULT, 2, 2),    // ldrsh x11, [x9, w0, uxtw #1]
            (0x7860_592b, 0x8b2b_a94a, DEFAULT, 2, 2), // ldrh w11, ...; add x10, x10, w11, sxth #2
            (0xb860_592b, ADD, CASES[0], 0, 4),        // ldr w11, [x9, w0, uxtw #2]
            (0xb8a0_592b, ADD, DEFAULT, 0, 4),         // ldrsw x11, [x9, w0, uxtw #2]
            (0xb8a0_592b, 0x8b2b_c14a, DEFAULT, 0, 4), // ldrsw x11, ...; add x10, x10, w11, sxtw
        ];
        for (load, add, anchor, shift, size) in forms {
            let program = Switch::new(load, add, anchor).discover(relative_entries(anchor, shift, size), vec![]);
            assert!(resolved(&program), "{load:#x} {add:#x}");
            let addresses: Vec<_> = program.functions.iter().map(|function| function.address).collect();
            assert_eq!(addresses, [0]);
            for case in CASES {
                assert!(program.xrefs.contains(&Xref { to: case, from: 0x24, kind: XrefKind::Jump }));
            }
            let function = program.function_at(0).unwrap();
            assert_eq!(function.switch_cases(0x24), Some(&CASES[..]));
            assert_eq!(function.switch_cases(0x20), None);
        }
        // ldr x11, [x9, w0, uxtw #3]; br x11: absolute entries.
        let absolute = Switch { add: NOP, jump: 0xd61f_0160, ..Switch::new(0xf860_592b, NOP, 0) };
        assert!(resolved(&absolute.discover(relative_entries(0, 0, 8), vec![])));
        // ldrsb x11; add x10, x10, w11, uxtb #2 zero-extends the entries again, selecting addresses past the code.
        let mismatched = Switch::new(0x38a0_492b, 0x8b2b_094a, DEFAULT);
        assert!(!resolved(&mismatched.discover(relative_entries(DEFAULT, 2, 1), vec![])));
    }

    #[test]
    fn a_switch_keeps_its_entries_in_table_order_and_its_guard() {
        // ldrb entries selecting 0x30, 0x28, 0x30, 0x34 for indices 0..4.
        let rodata = [0x30u64, 0x28, 0x30, 0x34].map(|case| ((case - CASES[0]) >> 2) as u8).to_vec();
        let program = Switch::new(0x3860_492b, 0x8b0b_094a, CASES[0]).discover(rodata, vec![]);
        let switch = &program.function_at(0).unwrap().switches[0];
        assert_eq!(switch.table, [0x30, 0x28, 0x30, 0x34]);
        assert_eq!(switch.cases, [0x28, 0x30, 0x34]);
        assert_eq!(switch.guard, 8);
    }

    #[test]
    fn a_switch_needs_a_bound_proven_on_every_path_to_its_jump() {
        let ldrb = 0x3860_492b;
        let entries = relative_entries(CASES[0], 2, 1);
        let switch = || Switch::new(ldrb, 0x8b0b_094a, CASES[0]);
        assert!(resolved(&switch().discover(entries.clone(), vec![])));
        // No comparison.
        let unbounded = Switch { bound: [NOP, NOP], ..switch() };
        assert!(!resolved(&unbounded.discover(entries.clone(), vec![])));
        // cmp w1, #3 bounds another register.
        let other = Switch { bound: [0x7100_0c3f, BOUND[1]], ..switch() };
        assert!(!resolved(&other.discover(entries.clone(), vec![])));
        // b.ne proves no upper bound.
        let inequality = Switch { bound: [BOUND[0], 0x5400_0161], ..switch() };
        assert!(!resolved(&inequality.discover(entries.clone(), vec![])));
        // cbz w1, 0x14 joins the run after the comparison, on a path where w0 is unbounded.
        let joined = Switch { prefix: [0x3400_00a1, NOP], ..switch() };
        assert!(!resolved(&joined.discover(entries.clone(), vec![])));
        // add x0, x0, #1 redefines the index after the comparison.
        let redefined = Switch { gap: 0x9100_0400, ..switch() };
        assert!(!resolved(&redefined.discover(entries.clone(), vec![])));
        // b.hs bounds the index below its limit: cmp w0, #4; b.hs 0x38.
        let below = Switch { bound: [0x7100_101f, 0x5400_0162], ..switch() };
        assert!(resolved(&below.discover(entries.clone(), vec![])));
    }

    #[test]
    fn a_32_bit_bound_covers_an_x_index_only_when_its_upper_half_is_zero() {
        // ldrb w11, [x9, x0]: the comparison bounds w0, but x0's upper half is whatever it held on entry.
        let switch = Switch::new(0x3860_692b, 0x8b0b_094a, CASES[0]);
        let entries = relative_entries(CASES[0], 2, 1);
        assert!(!resolved(&switch.discover(entries.clone(), vec![])));
        // mov w0, w0 zeroes it.
        let zeroed = Switch { prefix: [0x2a00_03e0, NOP], ..switch };
        assert!(resolved(&zeroed.discover(entries, vec![])));
    }

    #[test]
    fn addresses_formed_before_a_join_ahead_of_the_comparison_do_not_reach_the_jump() {
        // 0: cbz w1, JOIN; 4: adr x9, table; 8: adr x10, 0x28; c: nop; 10: cmp w0, #3; 14: b.hi 0x38;
        // 18: ldrb w11, [x9, w0, uxtw]; 1c: add x10, x10, w11, lsl #2; 20: br x10; 24: nop. Through a join at c,
        // neither x9 nor x10 holds the address formed on the fall-through path.
        let switch = |join: u32| {
            let mut words = vec![0x3400_0001 | (join / 4) << 5, adr(9, 4, RODATA), adr(10, 8, CASES[0]), NOP];
            words.extend([BOUND[0], 0x5400_0128, 0x3860_492b, 0x8b0b_094a, 0xd61f_0140, NOP]);
            words.extend([RET; 5]);
            let code = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            let image = Image { code, rodata: relative_entries(CASES[0], 2, 1), data: vec![] };
            discover(&image, || decoder_for(Arch::Aarch64).unwrap(), &[0])
        };
        let cases = |join: u32| switch(join).function_at(0).unwrap().switch_cases(0x20).map(<[u64]>::to_vec);
        assert_eq!(cases(0xc), None);
        assert_eq!(cases(4), Some(CASES.to_vec()));
    }

    #[test]
    fn switch_tables_must_be_read_only_data_selecting_code() {
        let switch = || Switch::new(0x3860_492b, 0x8b0b_094a, CASES[0]);
        let entries = relative_entries(CASES[0], 2, 1);
        // The same table in writable data.
        let writable = Switch { table: DATA, ..switch() };
        assert!(!resolved(&writable.discover(vec![], entries.clone())));
        // A table one entry short of the bound.
        assert!(!resolved(&switch().discover(entries[..3].to_vec(), vec![])));
        // An entry pointing past the end of the code.
        let mut outside = entries.clone();
        outside[3] = 0x40;
        assert!(!resolved(&switch().discover(outside, vec![])));
        // An absolute entry selecting the word at 4, which does not decode (0: b 0x8).
        let absolute = Switch { add: NOP, jump: 0xd61f_0160, ..Switch::new(0xf860_592b, NOP, 0) };
        assert!(resolved(&absolute.discover(relative_entries(0, 0, 8), vec![])));
        let undecodable = Switch { prefix: [0x1400_0002, 0xffff_ffff], ..absolute };
        let mut entries = relative_entries(0, 0, 8);
        entries[24] = 4;
        assert!(!resolved(&undecodable.discover(entries, vec![])));
    }

    #[test]
    fn a_hostile_switch_bound_is_capped() {
        // ldrb with a byte table of 4097 entries, all selecting the first case.
        let switch =
            |bound: u32| Switch { bound: [bound, BOUND[1]], ..Switch::new(0x3860_492b, 0x8b0b_094a, CASES[0]) };
        let entries = vec![0; MAX_JUMP_TABLE_ENTRIES as usize + 1];
        // cmp w0, #0xfff: exactly the most entries read.
        let largest = switch(0x713f_fc1f).discover(entries.clone(), vec![]);
        assert!(largest.function_at(0).unwrap().contains(CASES[0]));
        // cmp w0, #1, lsl #12: one more is left unresolved.
        let hostile = switch(0x7140_041f).discover(entries, vec![]);
        assert!(!hostile.function_at(0).unwrap().contains(CASES[0]));
    }

    fn run_noreturn(arch: Arch, bytes: Vec<u8>, seeds: &[u64], noreturn: &[u64]) -> Program {
        let memory = FlatMemory { base: 0, bytes };
        let facts = ReturnFacts { noreturn: noreturn.iter().copied().collect(), ..Default::default() };
        discover_with_noreturn(&memory, || decoder_for(arch).unwrap(), seeds, &facts)
    }

    /// `call target` at `at` in x86-64 code.
    fn put_call(bytes: &mut [u8], at: usize, target: usize) {
        bytes[at] = 0xe8;
        bytes[at + 1..at + 5].copy_from_slice(&((target as i32) - (at as i32 + 5)).to_le_bytes());
    }

    #[test]
    fn a_call_to_a_noreturn_callee_has_no_fall_through() {
        // 0: call 0x40 (exit); 5: xor eax, eax; 7: ret (code nothing else reaches); 40: ret
        let mut bytes = vec![0xcc; 0x41];
        put_call(&mut bytes, 0, 0x40);
        bytes[5..8].copy_from_slice(&[0x31, 0xc0, 0xc3]);
        bytes[0x40] = 0xc3;
        let program = run_noreturn(Arch::X86_64, bytes.clone(), &[0], &[0x40]);
        assert_eq!(blocks(&program, 0), [(0, 5)]);
        assert_eq!(program.noreturn_calls, [0]);
        assert!(program.is_noreturn_call(0));
        assert!(program.noreturn.contains(&0x40));
        assert!(program.xrefs.contains(&Xref { to: 0x40, from: 0, kind: XrefKind::Call }));
        // Without the knowledge, the caller runs on into the following code.
        let program = run_noreturn(Arch::X86_64, bytes, &[0], &[]);
        assert_eq!(blocks(&program, 0), [(0, 8)]);
        assert!(program.noreturn_calls.is_empty());
    }

    #[test]
    fn a_call_through_a_noreturn_import_slot_has_no_fall_through() {
        // 0: call [rip+0x3a] (slot 0x40); 6: ret
        let mut bytes = vec![0xff, 0x15, 0x3a, 0, 0, 0, 0xc3];
        bytes.resize(0x48, 0);
        let program = run_noreturn(Arch::X86_64, bytes, &[0], &[0x40]);
        assert_eq!(blocks(&program, 0), [(0, 6)]);
        assert_eq!(program.noreturn_calls, [0]);
    }

    #[test]
    fn a_wrapper_whose_every_path_calls_a_noreturn_callee_is_inferred_noreturn() {
        // 0: call 0x10; 5: xor eax, eax; 7: ret. 10: test edi, edi; 12: je 0x19; 14: call 0x40 (abort);
        // 19: call 0x40 (abort). 40: ret
        let mut bytes = vec![0xcc; 0x41];
        put_call(&mut bytes, 0, 0x10);
        bytes[5..8].copy_from_slice(&[0x31, 0xc0, 0xc3]);
        bytes[0x10..0x14].copy_from_slice(&[0x85, 0xff, 0x74, 0x05]);
        put_call(&mut bytes, 0x14, 0x40);
        put_call(&mut bytes, 0x19, 0x40);
        bytes[0x40] = 0xc3;
        let program = run_noreturn(Arch::X86_64, bytes.clone(), &[0], &[0x40]);
        // The caller's only path calls the wrapper, so it never returns either.
        assert_eq!(program.noreturn, [0, 0x10, 0x40]);
        assert_eq!(blocks(&program, 0), [(0, 5)]);
        assert_eq!(program.noreturn_calls, [0, 0x14, 0x19]);

        // 19: ret instead: one path returns, so neither the wrapper nor its caller's call is noreturn.
        bytes[0x19] = 0xc3;
        let program = run_noreturn(Arch::X86_64, bytes, &[0], &[0x40]);
        assert_eq!(program.noreturn, [0x40]);
        assert_eq!(blocks(&program, 0), [(0, 8)]);
        assert_eq!(program.noreturn_calls, [0x14]);
    }

    /// A program whose `syscall` calls a kernel.
    struct Hosted(FlatMemory);

    impl Memory for Hosted {
        fn code_from(&self, address: u64) -> Option<&[u8]> {
            self.0.code_from(address)
        }
        fn is_mapped(&self, address: u64) -> bool {
            self.0.is_mapped(address)
        }
        fn is_executable(&self, address: u64) -> bool {
            self.0.is_executable(address)
        }
        fn immediates_may_be_addresses(&self) -> bool {
            false
        }
        fn calls_system(&self, address: u64, thumb: bool) -> bool {
            let code = self.0.code_from(address);
            code.is_some_and(|code| rampage_arch::system_call::calls_system(Arch::X86_64, code, false, thumb))
        }
    }

    #[test]
    fn a_function_that_loops_on_a_system_call_is_noreturn() {
        let inferred = |body: &[u8]| {
            // 0: call 0x10; 5: xor eax, eax; 7: ret
            let mut bytes = vec![0xcc; 0x40];
            put_call(&mut bytes, 0, 0x10);
            bytes[5..8].copy_from_slice(&[0x31, 0xc0, 0xc3]);
            bytes[0x10..0x10 + body.len()].copy_from_slice(body);
            bytes[0x30] = 0xc3;
            let memory = Hosted(FlatMemory { base: 0, bytes });
            let decoder = || decoder_for(Arch::X86_64).unwrap();
            discover_with_noreturn(&memory, decoder, &[0], &ReturnFacts::default()).noreturn
        };
        // 10: mov edx, edi; 12: mov edi, edx; 14: mov eax, 60; 19: syscall; 1b: jmp 0x12
        let exit = [0x89, 0xfa, 0x89, 0xd7, 0xb8, 0x3c, 0, 0, 0, 0x0f, 0x05, 0xeb, 0xf5];
        assert_eq!(inferred(&exit), [0, 0x10]);
        // The loop is the whole function: jmp 0x10.
        assert_eq!(inferred(&[0xb8, 0x3c, 0, 0, 0, 0x0f, 0x05, 0xeb, 0xf7]), [0, 0x10]);
        // A loop without a system call may be left in ways the code does not show, as may one that calls a function
        // (18: call 0x30).
        assert!(inferred(&[0x89, 0xfa, 0xeb, 0xfc]).is_empty());
        assert!(
            inferred(&[0x89, 0xfa, 0x0f, 0x05, 0x90, 0x90, 0x90, 0x90, 0xe8, 0x13, 0, 0, 0, 0xeb, 0xf1]).is_empty()
        );
        // Nor does one a path returns from: test eax, eax; je 0x18; jmp 0x10; ret.
        assert!(inferred(&[0x0f, 0x05, 0x85, 0xc0, 0x74, 0x02, 0xeb, 0xf8, 0xc3]).is_empty());
    }

    #[test]
    fn unknown_exits_count_as_returning() {
        // 10: test edi, edi; 12: je 0x19; 14: call 0x40 (abort); 19: jmp rax. And then 19: undecodable bytes.
        let mut bytes = vec![0xcc; 0x41];
        put_call(&mut bytes, 0, 0x10);
        bytes[5..8].copy_from_slice(&[0x31, 0xc0, 0xc3]);
        bytes[0x10..0x14].copy_from_slice(&[0x85, 0xff, 0x74, 0x05]);
        put_call(&mut bytes, 0x14, 0x40);
        bytes[0x19..0x1b].copy_from_slice(&[0xff, 0xe0]);
        bytes[0x40] = 0xc3;
        let program = run_noreturn(Arch::X86_64, bytes.clone(), &[0], &[0x40]);
        assert_eq!(program.noreturn, [0x40]);
        bytes[0x19] = 0x06;
        let program = run_noreturn(Arch::X86_64, bytes, &[0], &[0x40]);
        assert_eq!(program.noreturn, [0x40]);
    }

    #[test]
    fn a_function_ending_in_a_trap_is_noreturn_and_tail_calls_carry_it() {
        // 0: call 0x10; 5: ret. 10: jmp 0x20 (a tail call: 0x20 is also called from 0x30). 20: ud2.
        // 30: call 0x20; 35: ret
        let mut bytes = vec![0xcc; 0x36];
        put_call(&mut bytes, 0, 0x10);
        bytes[5] = 0xc3;
        bytes[0x10..0x12].copy_from_slice(&[0xeb, 0x0e]);
        bytes[0x20..0x22].copy_from_slice(&[0x0f, 0x0b]);
        put_call(&mut bytes, 0x30, 0x20);
        bytes[0x35] = 0xc3;
        let program = run_noreturn(Arch::X86_64, bytes, &[0, 0x30], &[]);
        assert_eq!(program.noreturn, [0, 0x10, 0x20, 0x30]);
        assert_eq!(program.noreturn_calls, [0, 0x30]);
        assert_eq!(blocks(&program, 0x30), [(0x30, 0x35)]);
    }

    #[test]
    fn long_wrapper_chains_are_inferred_to_the_end() {
        // f_i at 0x10 * i: call f_(i+1); xor eax, eax; ret, for twelve wrappers; f_12 at 0xc0: ud2. Each wrapper
        // never returns once the one it calls is known not to, however deep the chain.
        let mut bytes = vec![0xcc; 0xc2];
        for i in 0..12 {
            put_call(&mut bytes, 0x10 * i, 0x10 * (i + 1));
            bytes[0x10 * i + 5..0x10 * i + 8].copy_from_slice(&[0x31, 0xc0, 0xc3]);
        }
        bytes[0xc0..0xc2].copy_from_slice(&[0x0f, 0x0b]);
        let program = run_noreturn(Arch::X86_64, bytes, &[0], &[]);
        assert_eq!(program.noreturn, (0..=12).map(|i| 0x10 * i).collect::<Vec<u64>>());
        assert_eq!(program.noreturn_calls, (0..12).map(|i| 0x10 * i).collect::<Vec<u64>>());
        assert_eq!(blocks(&program, 0), [(0, 5)]);
    }

    #[test]
    fn recursion_reaches_a_fixpoint() {
        // f at 0x10: call 0x20 (g); 15: ret. g at 0x20: call 0x10 (f); 25: ud2. g never returns, so neither does
        // f once that is known, and then g's call to f is noreturn too.
        let mut bytes = vec![0xcc; 0x30];
        put_call(&mut bytes, 0x10, 0x20);
        bytes[0x15] = 0xc3;
        put_call(&mut bytes, 0x20, 0x10);
        bytes[0x25..0x27].copy_from_slice(&[0x0f, 0x0b]);
        let program = run_noreturn(Arch::X86_64, bytes.clone(), &[0x10], &[]);
        assert_eq!(program.noreturn, [0x10, 0x20]);
        assert_eq!(blocks(&program, 0x10), [(0x10, 0x15)]);
        assert_eq!(blocks(&program, 0x20), [(0x20, 0x25)]);
        // g resumes its caller through a saved context (like Go's mcall), so nothing is inferred from it.
        let memory = FlatMemory { base: 0, bytes };
        let facts = ReturnFacts { returns: [0x20].into(), ..Default::default() };
        let program = discover_with_noreturn(&memory, || decoder_for(Arch::X86_64).unwrap(), &[0x10], &facts);
        assert!(program.noreturn.is_empty());
        assert_eq!(blocks(&program, 0x10), [(0x10, 0x16)]);

        // f at 0x10: test edi, edi; je 0x19; call 0x10 (itself); 19: ret. A recursive function that returns.
        let mut bytes = vec![0xcc; 0x20];
        bytes[0x10..0x14].copy_from_slice(&[0x85, 0xff, 0x74, 0x05]);
        put_call(&mut bytes, 0x14, 0x10);
        bytes[0x19] = 0xc3;
        let program = run_noreturn(Arch::X86_64, bytes, &[0x10], &[]);
        assert!(program.noreturn.is_empty());
        assert!(program.function_at(0x10).unwrap().contains(0x19));
    }

    /// f at 0: jmp 0x20 (g). g at 0x20: test esi, esi; jne 0 (f); 24: `g_exit`. c at 0x60: call 0 (f); 65: ret.
    /// abort at 0x40.
    fn tail_call_cycle(g_exit: &[u8]) -> Program {
        let mut bytes = vec![0xcc; 0x70];
        bytes[0..2].copy_from_slice(&[0xeb, 0x1e]);
        bytes[0x20..0x24].copy_from_slice(&[0x85, 0xf6, 0x75, 0xdc]);
        bytes[0x24..0x24 + g_exit.len()].copy_from_slice(g_exit);
        put_call(&mut bytes, 0x60, 0);
        bytes[0x65] = 0xc3;
        run_noreturn(Arch::X86_64, bytes, &[0, 0x20, 0x60], &[0x40])
    }

    #[test]
    fn functions_that_only_tail_call_each_other_and_abort_never_return() {
        // g: call 0x40 (abort)
        let program = tail_call_cycle(&[0xe8, 0x17, 0, 0, 0]);
        assert_eq!(program.inferred_noreturn, [0, 0x20, 0x60]);
        assert_eq!(blocks(&program, 0x60), [(0x60, 0x65)]);
        assert!(program.noreturn_calls.contains(&0x60));
    }

    #[test]
    fn a_return_anywhere_in_a_tail_call_cycle_makes_it_return() {
        // g: ret
        let program = tail_call_cycle(&[0xc3]);
        assert!(program.inferred_noreturn.is_empty());
        assert_eq!(blocks(&program, 0x60), [(0x60, 0x66)]);
    }

    fn arm(words: &[(usize, u32)], size: usize) -> Vec<u8> {
        let mut bytes = vec![0; size];
        for &(at, word) in words {
            bytes[at..at + 4].copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn a_conditional_call_to_a_noreturn_callee_falls_through() {
        // 0: cmp r0, #0; 4: blne 0x40 (abort); 8: mov r0, #1; c: bx lr. 40: bx lr
        let words = [(0, 0xe350_0000), (4, 0x1b00_000d), (8, 0xe3a0_0001), (0xc, 0xe12f_ff1e), (0x40, 0xe12f_ff1e)];
        let program = run_noreturn(Arch::Arm, arm(&words, 0x44), &[0], &[0x40]);
        assert_eq!(blocks(&program, 0), [(0, 0x10)]);
        assert!(program.noreturn_calls.is_empty());
        assert_eq!(program.noreturn, [0x40]);
    }

    #[test]
    fn a_conditional_return_is_a_way_out() {
        // f at 0: cmp r0, #0; 4: bxeq lr; 8: bl 0x40 (abort). g at 0x20: bl 0; 24: mov r0, #1; 28: bx lr.
        // 40: bx lr
        let words = [
            (0, 0xe350_0000),
            (4, 0x012f_ff1e),
            (8, 0xeb00_000c),
            (0x20, 0xebff_fff6),
            (0x24, 0xe3a0_0001),
            (0x28, 0xe12f_ff1e),
            (0x40, 0xe12f_ff1e),
        ];
        let program = run_noreturn(Arch::Arm, arm(&words, 0x44), &[0x20], &[0x40]);
        assert_eq!(program.noreturn, [0x40]);
        assert_eq!(program.noreturn_calls, [8]);
        assert_eq!(blocks(&program, 0x20), [(0x20, 0x2c)]);
    }

    #[test]
    fn debugger_and_semihosting_traps_resume() {
        // f at 0: bkpt #0xab; 4: bx lr. g at 0x20: bl 0; 24: mov r0, #1; 28: bx lr
        let words = [(0, 0xe120_0a7b), (4, 0xe12f_ff1e), (0x20, 0xebff_fff6), (0x24, 0xe3a0_0001), (0x28, 0xe12f_ff1e)];
        let program = run_noreturn(Arch::Arm, arm(&words, 0x2c), &[0x20], &[]);
        assert!(program.noreturn.is_empty());
        assert_eq!(blocks(&program, 0), [(0, 8)]);
        assert_eq!(blocks(&program, 0x20), [(0x20, 0x2c)]);
        // 0: hlt #0xf000; 4: ret. 10: brk #0xf000; 14: ret
        let words = [(0, 0xd45e_0000), (4, RET), (0x10, 0xd43e_0000), (0x14, RET)];
        let program = run_noreturn(Arch::Aarch64, arm(&words, 0x18), &[0, 0x10], &[]);
        assert!(program.noreturn.is_empty());
        assert_eq!(blocks(&program, 0x10), [(0x10, 0x18)]);
    }

    #[test]
    fn aarch64_calls_to_noreturn_callees_and_trapping_wrappers_end_their_blocks() {
        let bl = |from: u32, to: u32| 0x9400_0000 | ((to.wrapping_sub(from) / 4) & 0x3ff_ffff);
        // 0: bl 0x40 (exit); 4: ret. 10: bl 0x20; 14: ret. 20: brk #1. 40: ret
        let mut words = [NOP; 0x11];
        words[0] = bl(0, 0x40);
        words[1] = RET;
        words[4] = bl(0x10, 0x20);
        words[5] = RET;
        words[8] = 0xd420_0020;
        words[0x10] = RET;
        let bytes = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let program = run_noreturn(Arch::Aarch64, bytes, &[0, 0x10], &[0x40]);
        assert_eq!(blocks(&program, 0), [(0, 4)]);
        assert_eq!(blocks(&program, 0x10), [(0x10, 0x14)]);
        assert_eq!(program.noreturn, [0, 0x10, 0x20, 0x40]);
        assert_eq!(program.noreturn_calls, [0, 0x10]);
    }

    #[test]
    fn straight_line_function_is_one_block() {
        let program = run(&[0x55, 0x48, 0x89, 0xe5, 0x5d, 0xc3], &[0]);
        assert_eq!(blocks(&program, 0), [(0, 6)]);
        assert_eq!(program.function_at(0).unwrap().instruction_count, 4);
    }

    #[test]
    fn diamond_has_four_blocks() {
        // 0: je 5; 2: nop; 3: jmp 6; 5: nop; 6: ret
        let program = run(&[0x74, 0x03, 0x90, 0xeb, 0x01, 0x90, 0xc3], &[0]);
        assert_eq!(blocks(&program, 0), [(0, 2), (2, 5), (5, 6), (6, 7)]);
    }

    #[test]
    fn backward_jump_splits_loop_header() {
        // 0: xor eax, eax; 2: inc eax; 4: cmp eax, 10; 7: jne 2; 9: ret
        let program = run(&[0x31, 0xc0, 0xff, 0xc0, 0x83, 0xf8, 0x0a, 0x75, 0xf9, 0xc3], &[0]);
        assert_eq!(blocks(&program, 0), [(0, 2), (2, 9), (9, 10)]);
    }

    #[test]
    fn call_target_becomes_a_function() {
        // 0: call 0xa; 5: ret; 6..a: int3 padding; a: ret
        let program = run(&[0xe8, 0x05, 0, 0, 0, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xc3], &[0]);
        let addresses: Vec<_> = program.functions.iter().map(|function| function.address).collect();
        assert_eq!(addresses, [0, 0xa]);
        assert_eq!(program.xrefs_to(0xa), [Xref { to: 0xa, from: 0, kind: XrefKind::Call }]);
    }

    #[test]
    fn jump_to_known_function_is_a_tail_call() {
        let mut bytes = vec![0xeb, 0x0e];
        bytes.resize(0x10, 0xcc);
        bytes.push(0xc3);
        let program = run(&bytes, &[0, 0x10]);
        assert_eq!(blocks(&program, 0), [(0, 2)]);
        assert_eq!(blocks(&program, 0x10), [(0x10, 0x11)]);
        assert_eq!(program.xrefs_to(0x10)[0].kind, XrefKind::Jump);
    }

    /// Flat code split into two regions at 0x10, as a Raw image's code copied elsewhere is.
    struct TwoRegions(FlatMemory);

    impl Memory for TwoRegions {
        fn code_from(&self, address: u64) -> Option<&[u8]> {
            self.0.code_from(address)
        }
        fn is_mapped(&self, address: u64) -> bool {
            self.0.is_mapped(address)
        }
        fn is_executable(&self, address: u64) -> bool {
            self.0.is_executable(address)
        }
        fn immediates_may_be_addresses(&self) -> bool {
            false
        }
        fn crosses_regions(&self, from: u64, to: u64) -> bool {
            (from < 0x10) != (to < 0x10)
        }
    }

    /// A jump into another region (a veneer into copied code) is a tail call: its target is a function of its own,
    /// not a block of the jumping function.
    #[test]
    fn a_jump_into_another_region_is_a_tail_call() {
        // 0: jmp 0x20; 0x20: ret
        let mut bytes = vec![0xe9, 0x1b, 0, 0, 0];
        bytes.resize(0x20, 0xcc);
        bytes.push(0xc3);
        let memory = TwoRegions(FlatMemory { base: 0, bytes });
        let program = discover(&memory, || decoder_for(Arch::X86_64).unwrap(), &[0]);
        assert_eq!(blocks(&program, 0), [(0, 5)]);
        assert_eq!(blocks(&program, 0x20), [(0x20, 0x21)]);
        let flat = run(&memory.0.bytes, &[0]);
        assert!(flat.function_at(0x20).is_none());
    }

    #[test]
    fn invalid_instruction_ends_the_block() {
        let program = run(&[0x90, 0x06, 0xc3], &[0]);
        assert_eq!(blocks(&program, 0), [(0, 1)]);
    }

    #[test]
    fn falling_into_another_function_ends_the_block() {
        let program = run(&[0x90, 0x90, 0xc3], &[0, 2]);
        assert_eq!(blocks(&program, 0), [(0, 2)]);
    }

    #[test]
    fn code_pointer_becomes_a_function_and_data_xref() {
        // 0: lea rax, [rip+3] -> 0xa; 7: ret; 8: int3 x2; a: ret
        let program = run(&[0x48, 0x8d, 0x05, 0x03, 0, 0, 0, 0xc3, 0xcc, 0xcc, 0xc3], &[0]);
        assert!(program.function_at(0xa).is_some());
        assert_eq!(program.xrefs_to(0xa), [Xref { to: 0xa, from: 0, kind: XrefKind::Data }]);
    }

    fn run_at(base: u64, bytes: &[u8], seeds: &[u64]) -> Program {
        let memory = FlatMemory { base, bytes: bytes.to_vec() };
        discover(&memory, || decoder_for(Arch::X86_64).unwrap(), seeds)
    }

    /// 0: mov esi, base+0x1000; 5: ret; then padding and a `ret` at base+0x1000.
    fn moves_code_address(base: u64) -> Vec<u8> {
        let target = u32::try_from(base + 0x1000).unwrap().to_le_bytes();
        let mut bytes = vec![0xbe, target[0], target[1], target[2], target[3], 0xc3];
        bytes.resize(0x1000, 0xcc);
        bytes.push(0xc3);
        bytes
    }

    #[test]
    fn immediate_code_address_is_a_seed_in_an_image_based_high() {
        let base = 0x400000;
        let program = run_at(base, &moves_code_address(base), &[base]);
        assert!(program.function_at(base + 0x1000).is_some());
        assert_eq!(program.xrefs_to(base + 0x1000)[0].kind, XrefKind::Data);
    }

    #[test]
    fn immediates_are_just_numbers_in_an_image_based_at_zero() {
        let program = run_at(0, &moves_code_address(0), &[0]);
        assert!(program.function_at(0x1000).is_none());
        assert!(program.xrefs_to(0x1000).is_empty());
    }

    #[test]
    fn jump_into_an_instruction_inside_an_overlapping_region_still_starts_a_block() {
        // 0: je 10; 2: mov eax, 0xc390 (hides 3: nop, 4: ret); 7: nop; 8: jmp 3; 10: jmp 7
        let program = run(&[0x74, 0x08, 0xb8, 0x90, 0xc3, 0, 0, 0x90, 0xeb, 0xf9, 0xeb, 0xfb], &[0]);
        assert!(blocks(&program, 0).iter().any(|&(start, _)| start == 7), "{:?}", blocks(&program, 0));
    }

    #[test]
    fn conditional_fallthrough_into_another_function_ends_the_function() {
        // 0: jne 0; 2: ret (a separate function)
        let program = run(&[0x75, 0xfe, 0xc3], &[0, 2]);
        assert_eq!(blocks(&program, 0), [(0, 2)]);
    }

    #[test]
    fn tail_call_to_a_function_found_later_is_still_a_tail_call() {
        // A at 0: jmp 0x20. B at 0x10: call 0x20; ret. X at 0x20: ret, found only through B's call.
        let mut bytes = vec![0xcc; 0x21];
        bytes[..2].copy_from_slice(&[0xeb, 0x1e]);
        bytes[0x10] = 0xe8;
        bytes[0x11..0x15].copy_from_slice(&(0x20i32 - 0x15).to_le_bytes());
        bytes[0x15] = 0xc3;
        bytes[0x20] = 0xc3;
        let program = run(&bytes, &[0, 0x10]);
        assert_eq!(blocks(&program, 0), [(0, 2)]);
        assert!(program.function_at(0x20).is_some());
    }

    /// F at 0x30 branches to its join at 0x38: `jz 0x36; nop; nop; jmp 0x38; nop; nop; ret`.
    fn with_join_at_0x38(mut bytes: Vec<u8>) -> Vec<u8> {
        bytes.resize(0x30, 0xcc);
        bytes.extend([0x74, 0x04, 0x90, 0x90, 0xeb, 0x02, 0x90, 0x90, 0xc3]);
        bytes
    }

    #[test]
    fn a_function_tail_called_before_its_call_is_seen_keeps_its_joins() {
        // A at 0: call 0x10; jmp 0x30 (a tail call to F). B at 0x10: call 0x20; ret. C at 0x20: call 0x30; ret.
        // A's exploration runs through F's body three rounds before C's call proves F; its jump to F's join is
        // stale once F is a function, so the join is not a tail F shares with A.
        let mut bytes = vec![0xcc; 0x30];
        bytes[..7].copy_from_slice(&[0xe8, 0x0b, 0, 0, 0, 0xeb, 0x29]);
        bytes[0x10..0x16].copy_from_slice(&[0xe8, 0x0b, 0, 0, 0, 0xc3]);
        bytes[0x20..0x26].copy_from_slice(&[0xe8, 0x0b, 0, 0, 0, 0xc3]);
        let program = run(&with_join_at_0x38(bytes), &[0]);
        let starts: Vec<u64> = program.functions.iter().map(|function| function.address).collect();
        assert_eq!(starts, [0, 0x10, 0x20, 0x30]);
        assert_eq!(blocks(&program, 0), [(0, 7)]);
        assert_eq!(blocks(&program, 0x30), [(0x30, 0x32), (0x32, 0x36), (0x36, 0x38), (0x38, 0x39)]);
    }

    #[test]
    fn a_join_inside_a_shared_tail_is_not_a_tail_of_its_own() {
        // A at 0 and X at 0x10 both jmp 0x30, so F there is a shared tail; each also reached F's join at 0x38
        // through F's body before F was a function.
        let mut bytes = vec![0xcc; 0x30];
        bytes[..2].copy_from_slice(&[0xeb, 0x2e]);
        bytes[0x10..0x12].copy_from_slice(&[0xeb, 0x1e]);
        let program = run(&with_join_at_0x38(bytes), &[0, 0x10]);
        let starts: Vec<u64> = program.functions.iter().map(|function| function.address).collect();
        assert_eq!(starts, [0, 0x10, 0x30]);
        assert_eq!(program.function_at(0x30).unwrap().instruction_count, 7);
    }

    #[test]
    fn body_jumped_to_from_several_functions_becomes_one_function() {
        let callers = 50u64;
        let body = callers * 8;
        let mut bytes = vec![0xcc; body as usize];
        for caller in 0..callers {
            let at = (caller * 8) as usize;
            bytes[at] = 0xe9;
            bytes[at + 1..at + 5].copy_from_slice(&((body as i64 - (at as i64 + 5)) as i32).to_le_bytes());
        }
        bytes.extend(std::iter::repeat_n(0x90, 100));
        bytes.push(0xc3);
        let seeds: Vec<u64> = (0..callers).map(|caller| caller * 8).collect();
        let program = run(&bytes, &seeds);
        assert_eq!(program.function_at(body).unwrap().instruction_count, 101);
        let total: usize = program.functions.iter().map(|function| function.instruction_count).sum();
        assert_eq!(total, 101 + callers as usize);
    }

    #[test]
    fn seed_on_invalid_bytes_is_dropped() {
        let program = run(&[0x06, 0xc3], &[0, 1]);
        assert!(program.function_at(0).is_none());
        assert!(program.function_at(1).is_some());
    }

    #[test]
    fn a_shared_undecodable_jump_target_is_not_reintroduced() {
        let memory = FlatMemory { base: 0, bytes: vec![0xeb, 2, 0xeb, 0, 0x06] };
        let mut expected = None;
        for threads in [1, 4] {
            let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).build().unwrap();
            let decoders = std::sync::atomic::AtomicUsize::new(0);
            let program = pool.install(|| {
                discover(
                    &memory,
                    || {
                        assert!(
                            decoders.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 64,
                            "undecodable shared tail discovery did not converge"
                        );
                        decoder_for(Arch::X86_64).unwrap()
                    },
                    &[0, 2],
                )
            });
            assert_eq!(program.functions.iter().map(|function| function.address).collect::<Vec<_>>(), [0, 2]);
            assert_eq!(blocks(&program, 0), [(0, 2)]);
            assert_eq!(blocks(&program, 2), [(2, 4)]);
            assert_eq!(
                program.xrefs_to(4),
                [Xref { to: 4, from: 0, kind: XrefKind::Jump }, Xref { to: 4, from: 2, kind: XrefKind::Jump }]
            );
            assert!(program.noreturn.is_empty());
            if let Some(expected) = &expected {
                assert_eq!(&program, expected);
            } else {
                expected = Some(program);
            }
        }
    }

    #[test]
    fn running_off_the_end_of_memory_is_not_a_panic() {
        let program = run(&[0x90, 0x90], &[0, 1, 0x1000]);
        assert_eq!(blocks(&program, 0), [(0, 1)]);
        assert!(program.function_at(0x1000).is_none());
    }

    #[test]
    fn arm_interworking_modes_survive_parallel_discovery_rounds() {
        for (thumb_source, call, ret_source, ret_target) in [
            (true, vec![0x00, 0xf0, 0x06, 0xe8], vec![0x70, 0x47], vec![0x1e, 0xff, 0x2f, 0xe1]),
            (false, vec![0x02, 0x00, 0x00, 0xfa], vec![0x1e, 0xff, 0x2f, 0xe1], vec![0x70, 0x47]),
        ] {
            let mut bytes = call;
            bytes.extend(ret_source);
            bytes.resize(16, 0);
            bytes.extend(ret_target);
            let memory = FlatMemory { base: 0x1000, bytes };
            let target = rampage_arch::Target {
                thumb: if thumb_source { std::iter::once(0x1000..0x1020).collect() } else { Default::default() },
                ..rampage_arch::Target::new(Arch::Arm)
            };
            let mut expected = None;
            for threads in [1, 4] {
                for seeds in [&[0x1000][..], &[0x1010, 0x1000][..]] {
                    let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).build().unwrap();
                    let program = pool.install(|| discover(&memory, || rampage_arch::decoder(&target).unwrap(), seeds));
                    assert_eq!(program.function_at(0x1010).unwrap().instruction_count, 1);
                    assert!(program.xrefs.contains(&Xref { to: 0x1010, from: 0x1000, kind: XrefKind::Call }));
                    assert!(program.code_modes.contains(&(0x1010, !thumb_source)));
                    if let Some(expected) = &expected {
                        assert_eq!(&program, expected);
                    } else {
                        expected = Some(program);
                    }
                }
            }
        }
    }

    #[test]
    fn interworking_conditional_fallthrough_discovers_its_calls() {
        let mut bytes = vec![0x02, 0x00, 0x00, 0xfa, 0x1e, 0xff, 0x2f, 0xe1];
        bytes.resize(0x10, 0);
        // Thumb: beq 0x101a; bl 0x1030; bx lr; nop; bx lr
        bytes.extend([0x03, 0xd0, 0x00, 0xf0, 0x0d, 0xf8, 0x70, 0x47, 0x00, 0xbf, 0x70, 0x47]);
        bytes.resize(0x30, 0);
        bytes.extend([0x70, 0x47]);
        let memory = FlatMemory { base: 0x1000, bytes };
        let program = discover(&memory, || decoder_for(Arch::Arm).unwrap(), &[0x1000]);
        assert!(program.function_at(0x1030).is_some());
        assert!(program.code_modes.contains(&(0x1030, true)));
    }

    #[test]
    fn correcting_an_entry_mode_discards_hints_from_its_old_decode() {
        let mut bytes = vec![0x02, 0x00, 0x00, 0xfa, 0x1e, 0xff, 0x2f, 0xe1];
        bytes.resize(0x10, 0);
        bytes.extend([0x00, 0x00, 0x00, 0xea, 0x00, 0x00, 0xff, 0xe7, 0x70, 0x47]);
        let memory = FlatMemory { base: 0x1000, bytes };
        let expected = discover(&memory, || decoder_for(Arch::Arm).unwrap(), &[0x1000]);
        for threads in [1, 4] {
            let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).build().unwrap();
            let program = pool.install(|| discover(&memory, || decoder_for(Arch::Arm).unwrap(), &[0x1000, 0x1010]));
            assert_eq!(program, expected);
        }
    }

    #[test]
    fn correcting_an_entry_mode_discards_functions_from_its_old_decode() {
        let mut bytes = vec![0x02, 0x00, 0x00, 0xfa, 0x1e, 0xff, 0x2f, 0xe1];
        bytes.resize(0x10, 0);
        bytes.extend([0x02, 0x00, 0x00, 0xeb, 0x00, 0x00, 0xff, 0xe7, 0x70, 0x47]);
        bytes.resize(0x20, 0);
        bytes.extend([0x1e, 0xff, 0x2f, 0xe1]);
        let memory = FlatMemory { base: 0x1000, bytes };
        let expected = discover(&memory, || decoder_for(Arch::Arm).unwrap(), &[0x1000]);
        assert!(expected.function_at(0x1020).is_none());
        for threads in [1, 4] {
            let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).build().unwrap();
            let program = pool.install(|| discover(&memory, || decoder_for(Arch::Arm).unwrap(), &[0x1000, 0x1010]));
            assert_eq!(program, expected);
        }
    }

    #[test]
    fn contradictory_interworking_modes_terminate_without_an_unbounded_loop() {
        let memory = FlatMemory { base: 0x1000, bytes: 0xfaff_fffeu32.to_le_bytes().to_vec() };
        let decoders = std::sync::atomic::AtomicUsize::new(0);
        let program = discover(
            &memory,
            || {
                let count = decoders.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                assert!(count < 32, "mode discovery did not converge");
                decoder_for(Arch::Arm).unwrap()
            },
            &[0x1000],
        );
        assert!(program.function_at(0x1000).is_some());
        assert!(program.code_modes.contains(&(0x1000, false)));
    }

    #[test]
    fn a_known_seed_inherits_the_mode_of_its_incoming_straight_line_run() {
        let mut bytes = vec![0x02, 0x00, 0x00, 0xfa, 0x1e, 0xff, 0x2f, 0xe1];
        bytes.resize(0x10, 0);
        bytes.extend([0x00, 0xbf, 0x00, 0xbf, 0x00, 0xbf, 0x70, 0x47]);
        let memory = FlatMemory { base: 0x1000, bytes };
        let program = discover(&memory, || decoder_for(Arch::Arm).unwrap(), &[0x1000, 0x1014]);
        assert_eq!(program.function_at(0x1014).unwrap().instruction_count, 2, "{program:?}");
        assert!(program.code_modes.contains(&(0x1014, true)));
    }

    #[test]
    fn an_oscillating_branch_does_not_suppress_valid_downstream_modes() {
        let mut bytes = vec![
            0xfe, 0xff, 0xff, 0xfa, // blx 0x1000
            0x01, 0x00, 0x00, 0xfa, // blx 0x1010
            0x1e, 0xff, 0x2f, 0xe1,
        ];
        bytes.resize(0x10, 0);
        bytes.extend([0x00, 0xf0, 0x00, 0xe8, 0x1e, 0xff, 0x2f, 0xe1]);
        let memory = FlatMemory { base: 0x1000, bytes };
        let program = discover(&memory, || decoder_for(Arch::Arm).unwrap(), &[0x1000]);
        assert!(program.code_modes.contains(&(0x1010, true)), "{program:?}");
        assert!(program.code_modes.contains(&(0x1014, false)));
        assert!(program.xrefs.contains(&Xref { to: 0x1014, from: 0x1010, kind: XrefKind::Call }));
    }

    #[test]
    fn sequential_sources_of_oscillating_mode_hints_terminate() {
        let memory = FlatMemory {
            base: 0x1000,
            bytes: [0xe1a0_0000u32, 0xfaff_fffdu32].into_iter().flat_map(u32::to_le_bytes).collect(),
        };
        let decoders = std::sync::atomic::AtomicUsize::new(0);
        let program = discover(
            &memory,
            || {
                assert!(decoders.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 32);
                decoder_for(Arch::Arm).unwrap()
            },
            &[0x1000],
        );
        assert_eq!(program.function_at(0x1000).unwrap().instruction_count, 2);
    }

    #[test]
    fn interior_interworking_cycles_terminate() {
        let memory = FlatMemory {
            base: 0x1000,
            bytes: [0xe1a0_0000u32, 0xe1a0_0000, 0xe59f_f000, 0, 0x1005]
                .into_iter()
                .flat_map(u32::to_le_bytes)
                .collect(),
        };
        let decoders = std::sync::atomic::AtomicUsize::new(0);
        let program = discover(
            &memory,
            || {
                assert!(decoders.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 32);
                decoder_for(Arch::Arm).unwrap()
            },
            &[0x1000],
        );
        assert!(program.function_at(0x1000).is_some());
    }

    /// `__builtin_setjmp` stores the address it resumes at, which nothing jumps to, and the stack pointer. The code
    /// there goes back into the function, so it is no function of its own.
    #[test]
    fn the_code_a_builtin_setjmp_resumes_at_is_the_functions_own() {
        // 0: push rbx; 1: lea rax, [0x18]; 8: mov [rsp-0x10], rax; d: mov [rsp-8], rsp; 12: call rdi; 14: pop rbx; ret;
        // 16: ud2; 18: test eax, eax; je 0x12; jmp 0x14
        let mut bytes = vec![0x53, 0x48, 0x8d, 0x05, 0x10, 0, 0, 0, 0x48, 0x89, 0x44, 0x24, 0xf0];
        bytes.extend([0x48, 0x89, 0x64, 0x24, 0xf8, 0xff, 0xd7, 0x5b, 0xc3, 0x0f, 0x0b]);
        bytes.extend([0x85, 0xc0, 0x74, 0xf6, 0xeb, 0xf6]);
        let starts =
            |bytes: &[u8]| -> Vec<u64> { run(bytes, &[0]).functions.iter().map(|function| function.address).collect() };
        assert_eq!(starts(&bytes), [0]);
        assert_eq!(blocks(&run(&bytes, &[0]), 0), [(0, 0x12), (0x12, 0x14), (0x14, 0x16), (0x18, 0x1c), (0x1c, 0x1e)]);
        // The code there may jump to the call again, but all paths to it come by the setjmp.
        assert_eq!(run(&bytes, &[0]).functions[0].resumes, [Resume { save: 0xd, site: 0x12, to: 0x18 }]);
        // With mov [rsp-8], rdi the address may be a callback's.
        bytes[0xf] = 0x7c;
        assert_eq!(starts(&bytes), [0, 0x18]);
    }

    /// The code resumed at sees all that is stored before the call that makes the `longjmp`, but its stack pointer is
    /// the one from before the call's arguments are pushed.
    #[test]
    fn a_setjmp_resumes_from_the_call_behind_it() {
        // 0: lea rax, [0x1b]; 7: mov [rsp-0x10], rax; c: mov [rsp-8], rsp; 11: mov [rsp-0x18], rdi;
        // 16: push rdi or nop; 17: call rsi; 19: pop rdi or nop; 1a: ret; 1b: jmp 0x1a
        let site = |push: u8, pop: u8| {
            let mut bytes = vec![0x48, 0x8d, 0x05, 0x14, 0, 0, 0, 0x48, 0x89, 0x44, 0x24, 0xf0];
            bytes.extend([0x48, 0x89, 0x64, 0x24, 0xf8, 0x48, 0x89, 0x7c, 0x24, 0xe8]);
            bytes.extend([push, 0xff, 0xd6, pop, 0xc3, 0xeb, 0xfd]);
            run(&bytes, &[0]).function_at(0).unwrap().resumes.clone()
        };
        assert_eq!(site(0x90, 0x90), [Resume { save: 0xc, site: 0x17, to: 0x1b }]);
        assert_eq!(site(0x57, 0x5f), [Resume { save: 0xc, site: 0x16, to: 0x1b }]);
    }

    /// Where a path without the setjmp reaches the call too, no `longjmp` from there resumes on that path.
    #[test]
    fn a_setjmp_resumes_before_what_other_paths_reach() {
        // 0: test edi, edi; je 0x15 or 0x17; 4: lea rax, [0x1a]; b: mov [rsp-0x10], rax; 10: mov [rsp-8], rsp;
        // 15: nop; nop; 17: call rsi; 19: ret; 1a: jmp 0x17
        let site = |distance: u8| {
            let mut bytes = vec![0x85, 0xff, 0x74, distance, 0x48, 0x8d, 0x05, 0x0f, 0, 0, 0, 0x48, 0x89, 0x44, 0x24];
            bytes.extend([0xf0, 0x48, 0x89, 0x64, 0x24, 0xf8, 0x90, 0x90, 0xff, 0xd6, 0xc3, 0xeb, 0xfb]);
            run(&bytes, &[0]).function_at(0).unwrap().resumes.clone()
        };
        assert_eq!(site(0x11), [Resume { save: 0x10, site: 0x10, to: 0x1a }]);
        assert_eq!(site(0x13), [Resume { save: 0x10, site: 0x16, to: 0x1a }]);
        // je 0x19: past the call, which only the setjmp and what resumes then reach.
        assert_eq!(site(0x15), [Resume { save: 0x10, site: 0x17, to: 0x1a }]);
    }

    /// The same in Thumb code, where the address is even: no pointer to a function.
    #[test]
    fn a_thumb_function_resumes_at_an_even_address() {
        let image = |saved: u16| {
            // push {r7, lr}; ldr r2, [pc, #20]; add r2, pc; str r2, [r7, #4]; str.w sp, [r7, #8]
            let mut code = vec![0xb580, 0x4a05, 0x447a, 0x607a, 0xf8c7, saved];
            // 100c: blx r3; pop {r7, pc}; udf; 1012: cmp r0, #0; beq 0x100c; b 0x100e; .word 0x1012 - 0x1008
            code.extend([0x4798, 0xbd80, 0xdeff, 0x2800, 0xd0fa, 0xe7fa, 0x000a, 0x0000]);
            let hex: String = code.into_iter().flat_map(u16::to_le_bytes).map(|byte| format!("{byte:02x}")).collect();
            let snapshot = format!(
                r#"{{"format": "rampage-snapshot-v1", "arch": "arm", "big_endian": false,
                    "provenance": "owned synthetic setjmp fixture",
                    "regions": [{{"name": "text", "address": "0x1000", "permissions": "r-x", "bytes": "{hex}"}}]}}"#
            );
            let mut binary = rampage_loaders::Binary::from_snapshot_bytes(snapshot.into_bytes()).unwrap();
            binary.thumb = std::iter::once(0x1000..0x101c).collect();
            discover(&binary, || binary.decoder().unwrap(), &[0x1000])
        };
        let program = image(0xd008);
        assert_eq!(program.functions.len(), 1);
        assert_eq!(blocks(&program, 0x1000).last(), Some(&(0x1016, 0x1018)));
        // str.w r3, [r7, #8]: the address may be of data in the code.
        assert_eq!(blocks(&image(0x3008), 0x1000), [(0x1000, 0x1010)]);
    }

    /// Two functions only a switch leads to each end in a jump to a third. Both run through it before it is known, so
    /// both hold the jumps to its two joins, which jump to each other: these are no shared tails.
    #[test]
    fn joins_of_a_function_two_others_run_through_are_no_shared_tails() {
        #[rustfmt::skip]
        let words = [
            0xe350_0001, 0x908f_f100, // cmp r0, #1; addls pc, pc, r0, lsl #2
            0xea00_0002, 0xea00_0000, 0xea00_0001, // b default; b c0; b c1
            0xeb00_0002, 0xe12f_ff1e, // c0: bl a; default: bx lr
            0xeb00_0001, 0xe12f_ff1e, // c1: bl b; bx lr
            0xea00_0000, 0xeaff_ffff, // a: b x; b: b x
            0xe351_0000, 0x0a00_0000, 0xea00_0000, 0xea00_0002, // x: cmp r1, #0; beq l; b t1; l: b t2
            0xe251_1001, 0x012f_ff1e, 0xeaff_ffff, // t1: subs r1, r1, #1; bxeq lr; b t2
            0xe251_1002, 0x012f_ff1e, 0xeaff_fff9, // t2: subs r1, r1, #2; bxeq lr; b t1
        ];
        let memory = FlatMemory { base: 0x1000, bytes: words.into_iter().flat_map(u32::to_le_bytes).collect() };
        let program = discover(&memory, || decoder_for(Arch::Arm).unwrap(), &[0x1000]);
        let starts: Vec<u64> = program.functions.iter().map(|function| function.address).collect();
        assert_eq!(starts, [0x1000, 0x1024, 0x1028, 0x102c]);
    }

    /// A32 `bl` at the entry, whose low half is Thumb's `bx lr`, calls a function that calls the entry back in Thumb.
    /// So the entry is Thumb only in the rounds that read it as A32, and no instruction's own mode is to blame.
    #[test]
    fn a_mode_only_the_other_mode_names_terminates() {
        let mut bytes = [0xeb00_4770u32, 0xe12f_ff1e].into_iter().flat_map(u32::to_le_bytes).collect::<Vec<u8>>();
        bytes.resize(0x11dc8, 0);
        bytes.extend([0xfaff_b88cu32, 0xe12f_ff1e].into_iter().flat_map(u32::to_le_bytes));
        let memory = FlatMemory { base: 0x1000, bytes };
        let decoders = std::sync::atomic::AtomicUsize::new(0);
        let program = discover(
            &memory,
            || {
                assert!(decoders.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 64);
                decoder_for(Arch::Arm).unwrap()
            },
            &[0x1000],
        );
        assert_eq!(program.function_at(0x1000).unwrap().instruction_count, 1);
    }

    /// Each function of a chain of calls decodes in the mode its caller names the first time it is explored, not a
    /// round later, which would take as many rounds as the chain is long.
    #[test]
    fn a_chain_of_thumb_calls_takes_no_round_for_each_level() {
        const LEVELS: usize = 64;
        // A32 `blx` to the first, then `push {r7, lr}; bl next; pop {r7, pc}` for each and `bx lr`.
        let mut bytes = [0xfaff_ffffu32, 0xe12f_ff1e].into_iter().flat_map(u32::to_le_bytes).collect::<Vec<u8>>();
        for _ in 0..LEVELS {
            bytes.extend([0xb580u16, 0xf000, 0xf801, 0xbd80].into_iter().flat_map(u16::to_le_bytes));
        }
        bytes.extend(0x4770u16.to_le_bytes());
        let memory = FlatMemory { base: 0x1000, bytes };
        let decoders = std::sync::atomic::AtomicUsize::new(0);
        let new_decoder = || {
            decoders.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            decoder_for(Arch::Arm).unwrap()
        };
        let program = discover(&memory, new_decoder, &[0x1000]);
        assert_eq!(program.functions.len(), LEVELS + 2);
        let decoders = decoders.into_inner();
        assert!(decoders < LEVELS * 8, "{decoders} decoders for {LEVELS} levels");
    }
}
