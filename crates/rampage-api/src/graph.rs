//! A function's control-flow graph: its basic blocks and the branches between them.

use std::collections::HashMap;

use rampage_arch::Flow;
use serde::Serialize;

use crate::listing::DisassemblyLine;
use crate::{ApiError, Project};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    /// An unconditional jump, or falling through into a block that a branch also reaches.
    Unconditional,
    /// A conditional branch, taken.
    Taken,
    /// A conditional branch, not taken: the fall-through.
    NotTaken,
    /// A register-indirect jump to one case of a bounded switch table.
    Switch,
}

#[derive(Debug, Clone, Serialize)]
pub struct Edge {
    /// Index of the source block.
    pub from: usize,
    /// Index of the target block.
    pub to: usize,
    pub kind: EdgeKind,
}

#[derive(Debug, Serialize)]
pub struct GraphBlock {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub start: u64,
    pub lines: Vec<DisassemblyLine>,
}

/// A function's basic blocks in address order (the entry is the block at `address`) and its edges.
#[derive(Debug, Serialize)]
pub struct FunctionGraph {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    pub name: String,
    pub blocks: Vec<GraphBlock>,
    pub edges: Vec<Edge>,
}

impl FunctionGraph {
    /// The index of the entry block.
    pub fn entry(&self) -> Option<usize> {
        self.blocks.iter().position(|block| block.start == self.address)
    }
}

impl Project {
    /// The control-flow graph of the function containing `address`.
    pub fn function_graph(&self, address: u64) -> Result<FunctionGraph, ApiError> {
        self.graph_from_listing(self.function_listing(address)?)
    }

    pub(crate) fn function_graph_for_frame(&self, address: u64) -> Result<FunctionGraph, ApiError> {
        self.graph_from_listing(self.function_listing_for_frame(address)?)
    }

    fn graph_from_listing(&self, listing: crate::FunctionListing) -> Result<FunctionGraph, ApiError> {
        let program = &self.analysis()?.program;
        let function = program.function_at(listing.address).expect("listing names a function");
        let ends: HashMap<_, _> = function.blocks.iter().map(|block| (block.start, block.end)).collect();
        let delay_slots = usize::from(self.binary.arch.delay_slots());
        let blocks: Vec<GraphBlock> = listing
            .blocks
            .into_iter()
            .filter_map(|lines| Some(GraphBlock { start: lines.first()?.address, lines }))
            .collect();
        let starts: HashMap<u64, usize> =
            blocks.iter().enumerate().map(|(index, block)| (block.start, index)).collect();
        let index_of = |address: u64| starts.get(&address).copied();
        let mut edges = Vec::new();
        for (from, block) in blocks.iter().enumerate() {
            let Some(last) = block.lines.last() else { continue };
            if last.decode_gate.is_some() {
                continue;
            }
            // With delay slots, the branch sits before its slot at the end of the block, unless the slot is a
            // branch target and so starts a block of its own.
            let branches = |line: &&DisassemblyLine| !matches!(line.flow, Flow::Next | Flow::Invalid);
            let before_slot = block.lines.len().checked_sub(1 + delay_slots).and_then(|index| block.lines.get(index));
            let branch = before_slot.filter(|_| delay_slots > 0).filter(branches).unwrap_or(last);
            let end = ends[&block.start];
            let mut add = |to: Option<usize>, kind| {
                if let Some(to) = to {
                    edges.push(Edge { from, to, kind });
                }
            };
            match branch.flow {
                Flow::Jump(target) => add(index_of(target), EdgeKind::Unconditional),
                Flow::ConditionalJump(target) => {
                    add(index_of(target), EdgeKind::Taken);
                    add(index_of(end), EdgeKind::NotTaken);
                }
                // Cases in other functions are tail calls, not edges.
                Flow::IndirectJump => {
                    for &case in function.switch_cases(branch.address).unwrap_or_default() {
                        add(index_of(case), EdgeKind::Switch);
                    }
                }
                Flow::Return | Flow::Halt | Flow::Invalid => {}
                Flow::Call(_) | Flow::IndirectCall if branch.noreturn.is_some() => {}
                // A block that ends without a branch runs into the next one.
                Flow::Next | Flow::Call(_) | Flow::IndirectCall => add(index_of(end), EdgeKind::Unconditional),
            }
        }
        Ok(FunctionGraph { address: listing.address, name: listing.name, blocks, edges })
    }
}

/// Functions a reach page lists by default; `functions_reached` counts them all.
pub const DEFAULT_REACH_LISTED_FUNCTIONS: usize = 100;
/// The most functions one reach page lists (the result budget may cut it further).
pub const MAX_REACH_LISTED_FUNCTIONS: usize = 1000;
/// Imports a reach view lists; `imports_total` counts them all.
const MAX_REACH_LISTED_IMPORTS: usize = 300;
/// Functions a reach walk visits before it stops.
const MAX_REACH_FUNCTIONS: usize = 50_000;
/// Other vtables holding an `own_class` root that a reach note names.
const MAX_LISTED_OTHER_TABLES: usize = 16;
/// Vtables holding the root that the note on merged classes names.
const MAX_LISTED_ROOT_TABLES: usize = 4;
/// The deepest call path a reach walk follows.
pub const MAX_REACH_DEPTH: u32 = 64;
/// Bytes of a name a reach view lists; longer (C++) names are cut, marked with `...`.
const MAX_REACH_NAME_BYTES: usize = 160;
/// The JSON bytes a reach view fits its lists to, below the tool result limit.
const MAX_REACH_RESULT_BYTES: usize = 56_000;
/// The JSON bytes of import names a reach summary lists; the rest are counted.
const MAX_REACH_SUMMARY_BYTES: usize = 16_000;
/// Instructions a reach summary decodes looking for calls nothing resolved.
const MAX_REACH_SUMMARY_INSTRUCTIONS: usize = 500_000;
/// Functions a reach summary's reason names as examples.
const MAX_REACH_EXAMPLES: usize = 4;

/// Cuts `imports` and `functions` (each nearest first) until their JSON fits `budget` bytes: the deepest
/// functions go first, down to one row, then the deepest imports, so a page always advances. Returns whether the
/// lists still pass the budget (one function row and no imports).
fn fit_reach_lists(imports: &mut Vec<ReachedImport>, functions: &mut Vec<ReachedFunction>, budget: usize) -> bool {
    let size = |imports: &[ReachedImport], functions: &[ReachedFunction]| {
        serde_json::to_string(imports).map_or(usize::MAX, |text| text.len())
            + serde_json::to_string(functions).map_or(usize::MAX, |text| text.len())
    };
    while size(imports, functions) > budget {
        if functions.len() > 1 {
            functions.truncate(functions.len() / 2);
        } else if !imports.is_empty() {
            imports.truncate(imports.len() * 3 / 4);
        } else {
            return true;
        }
    }
    false
}

/// `name` cut to [`MAX_REACH_NAME_BYTES`] on a character boundary.
pub(crate) fn reach_name(mut name: String) -> String {
    if name.len() > MAX_REACH_NAME_BYTES {
        let mut end = MAX_REACH_NAME_BYTES;
        while !name.is_char_boundary(end) {
            end -= 1;
        }
        name.truncate(end);
        name.push_str("...");
    }
    name
}

fn is_zero(count: &usize) -> bool {
    *count == 0
}

/// An import a function reaches: the shortest call path to it, and the function at its end.
#[derive(Debug, Clone, Serialize)]
pub struct ReachedImport {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub library: Option<String>,
    /// The import's stub or slot.
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    /// Calls on the shortest path from the root: 1 for a call the root makes itself.
    pub depth: u32,
    /// The function that calls it on that path.
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub via: u64,
    pub via_name: String,
    /// The name uncut: what tells two imports apart.
    #[serde(skip)]
    full_name: String,
    /// Only read through its slot, never called directly or through the slot: a data import (`stdout`,
    /// `environ`), or a function the code loads into a register (to call there, or to pass its address on).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub read_only: bool,
}

/// What the whole subtree needs from outside: each import's name once, however many functions call it.
#[derive(Debug, Clone, Serialize)]
pub struct ImportSummary {
    /// The walk reached everything the code calls: no limit stopped it, and no call or taken function address it did
    /// not follow was found. Otherwise `incomplete` says what may call further imports.
    pub complete: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub incomplete: Vec<String>,
    pub called: Vec<String>,
    /// Imports only read through their slot: data (`stdout`), or functions loaded to be called or passed on.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub only_read: Vec<String>,
    /// Classes with implementations of their own of a virtual call that were all followed (`virtual: all`): the names
    /// are the union of theirs, more than an object of one class needs. A class that only inherits is not counted.
    /// Absent when no call had several.
    #[serde(skip_serializing_if = "is_zero")]
    pub classes_merged: usize,
    /// Names listed before this page (`limit: 0` with `offset`).
    #[serde(skip_serializing_if = "is_zero")]
    pub offset: usize,
    /// Names after this page.
    #[serde(skip_serializing_if = "is_zero")]
    pub more: usize,
    /// Where they start: the `offset` to pass with `limit: 0`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<usize>,
}

/// `count` of `noun`, with the first few addresses.
fn with_examples(count: usize, noun: &str, examples: impl Iterator<Item = u64>) -> String {
    let named: Vec<String> = examples.take(MAX_REACH_EXAMPLES).map(|address| format!("{address:#x}")).collect();
    let more = if count > named.len() { ", ..." } else { "" };
    format!("{} ({}{more})", crate::peripheral_map::plural(count, noun), named.join(", "))
}

/// Which classes' vtables a reach follows calls through `this`'s vtable in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ReachVirtual {
    /// Every class whose vtable holds the calling method.
    #[default]
    All,
    /// Only the root method's own class: the tables holding it whose classes inherit it from no class that also
    /// holds it, and methods of those tables.
    OwnClass,
    /// Only the vtable whose slot 0 is at this address.
    Vtable(u64),
    /// No calls through the vtable.
    None,
}

/// How a reach walks and pages.
#[derive(Debug, Clone, Copy)]
pub struct ReachOptions {
    /// 1..=[`MAX_REACH_DEPTH`].
    pub max_depth: u32,
    /// Function rows to skip; with `limit` 0, import names of the summary to skip.
    pub offset: usize,
    /// Function rows to list, at most [`MAX_REACH_LISTED_FUNCTIONS`]; 0 leaves the import and function rows out.
    pub limit: usize,
    pub r#virtual: ReachVirtual,
}

impl ReachOptions {
    pub fn depth(max_depth: u32) -> Self {
        Self { max_depth, offset: 0, limit: DEFAULT_REACH_LISTED_FUNCTIONS, r#virtual: ReachVirtual::All }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ReachedFunction {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    pub name: String,
    pub depth: u32,
    /// First reached through a call through `this`'s vtable (one of the slot's targets in the classes whose
    /// vtables hold the calling method).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub r#virtual: bool,
}

/// What a function reaches through direct calls and tail jumps, breadth first: each function once (so cycles end),
/// imports separated from internal functions.
#[derive(Debug, Clone, Serialize)]
pub struct FunctionReach {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    pub name: String,
    pub max_depth: u32,
    /// Internal functions reached, the root left out.
    pub functions_reached: usize,
    pub imports_total: usize,
    /// On the first page: the names of every import the subtree calls, and whether the walk found them all.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub import_summary: Option<ImportSummary>,
    /// Imports by depth, then name.
    pub imports: Vec<ReachedImport>,
    /// Internal functions by depth, direct calls before virtual ones, then address: a page from
    /// `functions_offset`.
    pub functions: Vec<ReachedFunction>,
    #[serde(skip_serializing_if = "is_zero")]
    pub functions_offset: usize,
    /// Where the next page of `functions` starts (pass it as `offset`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub functions_next_offset: Option<usize>,
    /// With a class restriction: the vtables (slot 0) calls through `this`'s vtable resolve in.
    #[serde(serialize_with = "rampage_arch::hex::addresses", skip_serializing_if = "Vec::is_empty")]
    pub virtual_tables: Vec<u64>,
    /// Call targets that start no discovered function and are no import.
    pub unknown_targets: usize,
    /// Calls through `this`'s vtable in methods of known vtables, followed to the slot's targets.
    #[serde(skip_serializing_if = "is_zero")]
    pub virtual_calls: usize,
    /// Functions at `max_depth` whose own calls were not followed.
    pub depth_limited_functions: usize,
    /// Whether the walk stopped early (`depth_limited_functions`, or the visit cap) or a list was cut.
    pub truncated: bool,
    pub notes: Vec<String>,
}

impl Project {
    /// The import a call to `target` reaches: an import slot, an `<import>@plt` stub, or a one-block stub of at
    /// most 16 bytes that references a slot.
    pub(crate) fn reached_import(
        &self,
        analysis: &crate::project::Analysis,
        target: u64,
    ) -> Option<(String, Option<String>)> {
        if let Some(slot) = self.binary.import_slot(target) {
            return Some((slot.name.clone(), slot.library.clone()));
        }
        if let Some(name) = self.symbolic_name_at(target)
            && let Some(import) = name.strip_suffix("@plt")
        {
            return Some((import.to_owned(), None));
        }
        let function = analysis.program.function_at(target)?;
        if function.blocks.len() != 1 || function.blocks[0].end - function.blocks[0].start > 16 {
            return None;
        }
        let block = &function.blocks[0];
        let xrefs = &analysis.program.xrefs;
        let by_source = &analysis.xrefs_by_source;
        let first = by_source.partition_point(|&index| xrefs[index].from < block.start);
        let last = by_source.partition_point(|&index| xrefs[index].from < block.end);
        let slot = by_source[first..last].iter().find_map(|&index| self.binary.import_slot(xrefs[index].to))?;
        Some((slot.name.clone(), slot.library.clone()))
    }

    /// The pure-virtual stubs among the vtable slots: targets named `__cxa_pure_virtual` or `_purecall` (or an
    /// import stub of them), else, when none is named, targets found at different slot indices across tables.
    pub(crate) fn pure_virtual_stubs(
        &self,
        analysis: &crate::project::Analysis,
        index: &crate::virtual_calls::VirtualIndex,
    ) -> std::collections::BTreeSet<u64> {
        let is_pure = |name: &str| {
            let name = name.trim_start_matches('_').trim_end_matches("@plt");
            name == "cxa_pure_virtual" || name == "purecall"
        };
        let named: std::collections::BTreeSet<u64> = index
            .targets()
            .filter(|&target| {
                self.reached_import(analysis, target).is_some_and(|(name, _)| is_pure(&name))
                    || self.symbolic_name_at(target).is_some_and(|name| is_pure(&name))
            })
            .collect();
        if named.is_empty() { index.shared_targets() } else { named }
    }

    /// The functions and imports the function containing `address` reaches through direct calls and tail jumps,
    /// at most `max_depth` calls deep (1..=[`MAX_REACH_DEPTH`]).
    pub fn function_reach(&self, address: u64, max_depth: u32) -> Result<FunctionReach, ApiError> {
        self.function_reach_with(address, ReachOptions::depth(max_depth))
    }

    /// [`Project::function_reach`] with paging of the function rows and a choice of the classes whose vtables
    /// calls through `this`'s vtable resolve in.
    pub fn function_reach_with(&self, address: u64, options: ReachOptions) -> Result<FunctionReach, ApiError> {
        use crate::virtual_calls::VirtualScope;
        use rampage_analysis::discover::XrefKind;
        use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
        let max_depth = options.max_depth;
        if !(1..=MAX_REACH_DEPTH).contains(&max_depth) {
            return Err(ApiError::Invalid(format!("reach_depth must be 1..={MAX_REACH_DEPTH}")));
        }
        let analysis = self.analysis()?;
        let program = &analysis.program;
        let root = analysis
            .function_containing(address)
            .ok_or_else(|| ApiError::Invalid(format!("no discovered function contains {address:#x}")))?;
        let xrefs = &program.xrefs;
        let by_source = &analysis.xrefs_by_source;
        let mut depth_of: HashMap<u64, u32> = HashMap::from([(root, 0)]);
        let mut order: Vec<(u32, u64)> = Vec::new();
        let mut imports: BTreeMap<u64, ReachedImport> = BTreeMap::new();
        let mut unknown: HashSet<u64> = HashSet::new();
        let mut queue = VecDeque::from([root]);
        let (mut depth_limited, mut capped) = (0, false);
        // Decodes the instruction reading an import slot: an indirect call or jump through it is a call.
        let mut decoder = crate::decoder::project_decoder(self).ok();
        if let Some(decoder) = &mut decoder {
            decoder.set_code_modes(&program.code_modes);
        }
        // Calls through `this`'s vtable, in methods whose vtables are known.
        let mut virtual_index = crate::virtual_calls::VirtualIndex::new(&self.binary);
        let scope = match options.r#virtual {
            ReachVirtual::All => VirtualScope::All,
            ReachVirtual::None => VirtualScope::None,
            ReachVirtual::OwnClass => {
                virtual_index.add_named_bases(&self.binary);
                virtual_index.set_pure(self.pure_virtual_stubs(analysis, &virtual_index));
                VirtualScope::Own(virtual_index.own_tables(root))
            }
            ReachVirtual::Vtable(table) => VirtualScope::Tables(std::collections::BTreeSet::from([virtual_index
                .table_at(table)
                .ok_or_else(|| {
                    ApiError::Invalid(format!(
                        "no known vtable has slot 0 at {table:#x}: pass the `vtable` of a class_evidence \
                         rtti_classes row"
                    ))
                })?])),
        };
        // A restriction that cannot apply to the root follows nothing through the vtable: say so.
        let scope_holds_root = match &scope {
            VirtualScope::Tables(tables) | VirtualScope::Own(tables) => {
                virtual_index.holder_tables(root).iter().any(|index| tables.contains(index))
            }
            _ => true,
        };
        let mut fallbacks = 0usize;
        let mut virtual_decoder = crate::decoder::project_decoder(self).ok();
        if let Some(decoder) = &mut virtual_decoder
            && self.binary.has_code_modes()
        {
            decoder.set_code_modes(&program.code_modes);
        }
        let (mut virtual_calls, mut virtual_cut) = (0usize, 0usize);
        let mut virtual_targets: HashSet<u64> = HashSet::new();
        // The calls through a slot that several classes fill differently: the classes a default reach adds together.
        let mut merged_calls: std::collections::BTreeSet<(u64, usize)> = std::collections::BTreeSet::new();
        // Call sites followed through the vtable, and functions whose address the code takes (a callback, a thread
        // entry): the import summary's evidence of what the walk did not follow.
        let mut virtual_sites: HashSet<u64> = HashSet::new();
        let mut taken: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
        // Functions whose address the data the code refers to holds (a callback record, a handler table).
        let mut held: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
        let mut data_read: HashSet<u64> = HashSet::new();
        let mut calls_through = |site: u64| {
            let (Some(decoder), Some(bytes)) = (decoder.as_mut(), self.binary.read_to_segment_end(site)) else {
                return false;
            };
            decoder.begin_run();
            let flow = decoder.decode(&bytes[..bytes.len().min(16)], site).flow;
            matches!(flow, rampage_arch::Flow::IndirectCall | rampage_arch::Flow::IndirectJump)
        };
        while let Some(function) = queue.pop_front() {
            let depth = depth_of[&function];
            let Some(discovered) = program.function_at(function) else { continue };
            // A stub of an import (the root can be one) reads the slot to jump through it.
            let stub = self.reached_import(analysis, function).is_some();
            // Each target once, in reference order, whether any reference to it is a call or jump, and whether
            // only a call through the vtable reaches it.
            let mut targets: Vec<(u64, bool, bool)> = Vec::new();
            let mut seen: HashMap<u64, usize> = HashMap::new();
            for block in &discovered.blocks {
                let first = by_source.partition_point(|&index| xrefs[index].from < block.start);
                for &index in &by_source[first..] {
                    let xref = xrefs[index];
                    if xref.from >= block.end {
                        break;
                    }
                    let slot = self.binary.import_slot(xref.to).is_some();
                    if xref.kind == XrefKind::Data && !slot {
                        let target = self.pointed_function(program, xref.to);
                        // A vtable's methods are reached through objects of its class, not taken by this code.
                        if target.is_none() && data_read.insert(xref.to) {
                            let functions = self.functions_held_at(xref.to)?;
                            if !functions.is_empty() && !virtual_index.names_table(xref.to) {
                                held.extend(functions);
                            }
                        }
                        taken.extend(target);
                    }
                    // A jump to another function's start is a tail call; a read of an import slot is a call
                    // through it.
                    let call = match xref.kind {
                        XrefKind::Call => true,
                        XrefKind::Jump => slot || xref.to != function && program.function_at(xref.to).is_some(),
                        XrefKind::Data => slot,
                    };
                    if call && xref.to != function {
                        let called = xref.kind != XrefKind::Data || stub || calls_through(xref.from);
                        match seen.get(&xref.to) {
                            Some(&at) => targets[at].1 |= called,
                            None => {
                                seen.insert(xref.to, targets.len());
                                targets.push((xref.to, called, false));
                            }
                        }
                    }
                }
            }
            if let Some(decoder) = virtual_decoder.as_mut()
                && virtual_index.admits(function, &scope)
            {
                for call in self.virtual_calls(&virtual_index, function, decoder.as_mut(), &scope)? {
                    virtual_calls += 1;
                    if !call.targets.is_empty() {
                        virtual_sites.insert(call.site);
                    }
                    virtual_cut += call.cut;
                    if scope == VirtualScope::All && call.targets.len() + call.cut > 1 {
                        merged_calls.insert((function, call.slot));
                    }
                    fallbacks += usize::from(call.fell_back);
                    for target in call.targets {
                        if target == function || seen.contains_key(&target) {
                            continue;
                        }
                        seen.insert(target, targets.len());
                        targets.push((target, true, true));
                    }
                }
            }
            if depth == max_depth {
                // Every function nearer the root is read by now: whatever is not recorded lies one call deeper.
                let mut deeper = false;
                for (target, called, _) in targets {
                    match imports.get_mut(&target) {
                        Some(import) => import.read_only &= !called,
                        None => deeper |= !depth_of.contains_key(&target) && !unknown.contains(&target),
                    }
                }
                depth_limited += usize::from(deeper);
                continue;
            }
            for (target, called, through_vtable) in targets {
                if let Some(import) = imports.get_mut(&target) {
                    import.read_only &= !called;
                    continue;
                }
                if let Some((name, library)) = self.reached_import(analysis, target) {
                    imports.insert(
                        target,
                        ReachedImport {
                            name: reach_name(name.clone()),
                            full_name: name,
                            library,
                            address: target,
                            depth: depth + 1,
                            via: function,
                            via_name: reach_name(self.function_name(function)),
                            read_only: !called,
                        },
                    );
                    continue;
                }
                if depth_of.contains_key(&target) {
                    continue;
                }
                if program.function_at(target).is_none() {
                    unknown.insert(target);
                    continue;
                }
                if order.len() >= MAX_REACH_FUNCTIONS {
                    capped = true;
                    continue;
                }
                depth_of.insert(target, depth + 1);
                if through_vtable {
                    virtual_targets.insert(target);
                }
                order.push((depth + 1, target));
                queue.push_back(target);
            }
        }
        let functions_reached = order.len();
        let imports_total = imports.len();
        let rows = options.limit > 0;
        let import_summary = if options.offset == 0 || !rows {
            let outside =
                |target: &u64| !depth_of.contains_key(target) && self.reached_import(analysis, *target).is_none();
            taken.retain(outside);
            held.retain(|target| outside(target) && !taken.contains(target));
            let mut incomplete = Vec::new();
            if depth_limited > 0 {
                incomplete
                    .push(format!("{depth_limited} functions at depth {max_depth} call further: raise reach_depth"));
            }
            if capped {
                incomplete.push(format!("the walk stopped at {MAX_REACH_FUNCTIONS} functions"));
            }
            if virtual_cut > 0 {
                incomplete.push(format!("{virtual_cut} virtual-call targets were not followed"));
            }
            if !unknown.is_empty() {
                let mut targets: Vec<u64> = unknown.iter().copied().collect();
                targets.sort_unstable();
                incomplete
                    .push(with_examples(targets.len(), "call target", targets.into_iter()) + " start no function");
            }
            let functions = std::iter::once(root).chain(order.iter().map(|&(_, address)| address));
            let unresolved = self.unresolved_calls(analysis, functions, &virtual_sites)?;
            if !unresolved.sites.is_empty() {
                incomplete.push(
                    with_examples(unresolved.sites.len(), "indirect call", unresolved.sites.iter().copied())
                        + " not resolved (function pointers, virtual calls)",
                );
            }
            if !unresolved.undecodable.is_empty() {
                incomplete.push(
                    with_examples(
                        unresolved.undecodable.len(),
                        "undecodable instruction",
                        unresolved.undecodable.iter().copied(),
                    ) + ": the code after was not read",
                );
            }
            if !unresolved.gated.is_empty() {
                incomplete.push(
                    with_examples(unresolved.gated.len(), "instruction", unresolved.gated.iter().copied())
                        + " with unknown successors: the code after was not read",
                );
            }
            if unresolved.unread > 0 {
                incomplete.push(format!(
                    "{} not searched for indirect calls",
                    crate::peripheral_map::plural(unresolved.unread, "function")
                ));
            }
            if !taken.is_empty() {
                incomplete.push(
                    with_examples(taken.len(), "function", taken.iter().copied())
                        + " whose address is taken (callbacks, thread entries) not entered",
                );
            }
            if !held.is_empty() {
                incomplete.push(
                    with_examples(held.len(), "function", held.iter().copied())
                        + " whose address stands in data the code refers to (tables, callback records) not entered",
                );
            }
            if imports.values().any(|import| import.name.trim_start_matches('_').starts_with("objc_msgSend")) {
                incomplete.push("Objective-C sends may call methods the walk does not follow".into());
            }
            let mut summary = import_summary(&imports, incomplete, options.offset);
            summary.classes_merged = virtual_index.merged_classes(&merged_calls);
            Some(summary)
        } else {
            None
        };
        let mut imports: Vec<ReachedImport> = imports.into_values().collect();
        imports.sort_by(|a, b| (a.depth, &a.name, a.address).cmp(&(b.depth, &b.name, b.address)));
        imports.truncate(if rows { MAX_REACH_LISTED_IMPORTS } else { 0 });
        // Nearest first; at one depth, direct calls before calls through the vtable.
        order.sort_unstable_by_key(|&(depth, address)| (depth, virtual_targets.contains(&address), address));
        // With limit 0 the offset pages the summary's names.
        let offset = if rows { options.offset.min(order.len()) } else { 0 };
        // Later pages list functions only: the imports are on the first.
        if offset > 0 {
            imports.clear();
        }
        let mut functions: Vec<ReachedFunction> = order[offset..]
            .iter()
            .take(options.limit.min(MAX_REACH_LISTED_FUNCTIONS))
            .map(|&(depth, address)| ReachedFunction {
                address,
                name: reach_name(self.function_name(address)),
                depth,
                r#virtual: virtual_targets.contains(&address),
            })
            .collect();
        let summary_bytes = serde_json::to_string(&import_summary).map_or(0, |text| text.len());
        let over_budget = fit_reach_lists(&mut imports, &mut functions, MAX_REACH_RESULT_BYTES - summary_bytes);
        let next_offset = offset + functions.len();
        // A page always lists a row when one is left, so the next offset is past this one.
        let functions_next_offset = (next_offset < order.len() && next_offset > offset).then_some(next_offset);
        let virtual_tables = match &scope {
            VirtualScope::Tables(tables) | VirtualScope::Own(tables) => virtual_index.table_addresses(tables),
            _ => Vec::new(),
        };
        let mut notes = vec![
            "Direct calls, tail jumps, calls through import slots and, in methods of known vtables, calls through \
             this's vtable (to that slot in each class holding the method; virtual: true) are followed; other \
             indirect calls (function pointers, virtual calls on other objects) are not."
                .to_owned(),
        ];
        if virtual_cut > 0 {
            notes.push(format!(
                "{virtual_cut} virtual-call targets past {} per call were not followed.",
                crate::virtual_calls::MAX_VIRTUAL_TARGETS
            ));
        }
        if depth_limited > 0 {
            notes.push(format!(
                "{depth_limited} functions at depth {max_depth} call further; raise reach_depth to follow them."
            ));
        }
        if capped {
            notes.push(format!("The walk stopped at {MAX_REACH_FUNCTIONS} functions."));
        }
        if let Some(next) = functions_next_offset {
            notes.push(format!("More functions: pass offset {next}."));
        }
        if over_budget {
            notes.push("One function row alone passes the result budget; the result may be refused.".into());
        }
        match options.r#virtual {
            ReachVirtual::All => {
                let classes = virtual_index.merged_classes(&merged_calls);
                if classes > 1 {
                    notes.insert(0, merged_note(&virtual_index, root, classes));
                }
            }
            ReachVirtual::None => notes.push("Calls through this's vtable were not followed (virtual none).".into()),
            _ => notes.push(
                "Calls through this's vtable resolve only in virtual_tables, in methods those tables hold; virtual \
                 calls in other functions are not followed."
                    .into(),
            ),
        }
        // The root's own class may be an abstract base (its slot pure virtual): name the derived ones to pick.
        if !scope_holds_root {
            notes.push(match options.r#virtual {
                ReachVirtual::OwnClass => {
                    "The root is no slot of a known vtable, so own_class followed no call through this's vtable."
                        .to_owned()
                }
                _ => "That vtable does not hold the root, so no call through this's vtable was followed.".to_owned(),
            });
        }
        if fallbacks > 0 {
            notes.push(format!(
                "{fallbacks} virtual calls found only a pure-virtual stub in the own class (an abstract base): they \
                 were followed to the overrides in the other vtables holding the method."
            ));
        }
        if options.r#virtual == ReachVirtual::OwnClass && scope_holds_root {
            let holders = virtual_index.table_addresses(&virtual_index.holder_tables(root));
            let others: Vec<String> = holders
                .iter()
                .filter(|address| !virtual_tables.contains(address))
                .map(|address| format!("{address:#x}"))
                .collect();
            if !others.is_empty() {
                notes.push(format!(
                    "{} other vtables hold this method (it is inherited there); pass one as virtual to follow that \
                     class: {}{}.",
                    others.len(),
                    others.iter().take(MAX_LISTED_OTHER_TABLES).cloned().collect::<Vec<_>>().join(", "),
                    if others.len() > MAX_LISTED_OTHER_TABLES { ", ..." } else { "" }
                ));
            }
        }
        if offset > 0 {
            notes.push("Imports are listed on the first page (offset 0) only.".into());
        } else if !rows {
            notes.push("limit 0: the import and function rows are left out.".into());
        } else if imports.len() < imports_total {
            notes.push(format!(
                "{} of {imports_total} import rows are listed, the nearest first; the deeper ones did not fit the \
                 result (import_summary names every import).",
                imports.len()
            ));
        }
        if let Some(summary) = &import_summary
            && let Some(next) = summary.next_offset
        {
            notes.push(format!(
                "import_summary lists {} of {} import names: limit 0 with offset {next} lists the next.",
                summary.called.len() + summary.only_read.len(),
                next + summary.more
            ));
        }
        Ok(FunctionReach {
            address: root,
            name: self.function_name(root),
            max_depth,
            functions_reached,
            imports_total,
            import_summary,
            truncated: depth_limited > 0
                || capped
                || rows && offset == 0 && imports_total > imports.len()
                || functions_next_offset.is_some(),
            imports,
            functions,
            functions_offset: offset,
            functions_next_offset,
            virtual_tables,
            unknown_targets: unknown.len(),
            virtual_calls,
            depth_limited_functions: depth_limited,
            notes,
        })
    }
}

/// What a default reach adds together: `classes` classes' overrides, and how to follow only one class, naming the
/// tables that hold `root` when it is a method.
fn merged_note(index: &crate::virtual_calls::VirtualIndex, root: u64, classes: usize) -> String {
    let holders = index.holder_tables(root);
    let mut named: Vec<String> = Vec::new();
    for &table in holders.iter().take(MAX_LISTED_ROOT_TABLES) {
        let class = index.table_classes(table).iter().next();
        let class = class.map_or("class unknown".to_owned(), |class| reach_name(class.clone()));
        let address = index.table_addresses(&std::iter::once(table).collect());
        named.extend(address.first().map(|address| format!("{address:#x} ({class})")));
    }
    let more = holders.len().saturating_sub(named.len());
    let restrict = if named.is_empty() {
        "The start is no method of a known class: pass virtual as one vtable's address (class_evidence lists them), \
         or none, to restrict the walk."
            .to_owned()
    } else {
        format!(
            "The start is a method of a known class: for that class alone pass virtual own_class, or one vtable: \
             {}{}.",
            named.join(", "),
            if more > 0 { format!(" and {more} more") } else { String::new() }
        )
    };
    format!(
        "Calls through this's vtable were followed into the overrides of {classes} classes together (classes that only inherit \
         them not counted), so the \
         functions and imports are those of any of them, not of one object. {restrict}"
    )
}

/// The summary of `imports`: names once each, those called anywhere before those only read, from name `offset` within
/// [`MAX_REACH_SUMMARY_BYTES`] (always one at least, cut when it alone passes them).
fn import_summary(
    imports: &std::collections::BTreeMap<u64, ReachedImport>,
    incomplete: Vec<String>,
    offset: usize,
) -> ImportSummary {
    // A stub and a slot of one import are one name.
    let mut names: std::collections::BTreeMap<&str, bool> = std::collections::BTreeMap::new();
    for import in imports.values() {
        *names.entry(&import.full_name).or_default() |= !import.read_only;
    }
    let mut names: Vec<(&str, bool)> = names.into_iter().collect();
    names.sort_by_key(|&(name, called)| (!called, name));
    let offset = offset.min(names.len());
    let (mut called, mut only_read) = (Vec::new(), Vec::new());
    let mut budget = MAX_REACH_SUMMARY_BYTES;
    for &(name, is_called) in &names[offset..] {
        let cost = serde_json::to_string(name).map_or(usize::MAX, |text| text.len() + 1);
        let first = called.is_empty() && only_read.is_empty();
        if cost > budget && !first {
            break;
        }
        let shown = if cost > budget { reach_name(name.to_owned()) } else { name.to_owned() };
        budget = budget.saturating_sub(cost);
        if is_called { called.push(shown) } else { only_read.push(shown) }
    }
    let end = offset + called.len() + only_read.len();
    ImportSummary {
        complete: incomplete.is_empty(),
        incomplete,
        called,
        only_read,
        classes_merged: 0,
        offset,
        more: names.len() - end,
        next_offset: (end < names.len()).then_some(end),
    }
}

/// What in a reach's functions the walk could not follow.
#[derive(Default)]
struct UnresolvedCalls {
    /// Indirect calls and jumps that nothing resolved.
    sites: std::collections::BTreeSet<u64>,
    /// Where discovery stopped at bytes that decode as no instruction (or at none), on a path that leads there.
    undecodable: std::collections::BTreeSet<u64>,
    /// Valid instructions whose successors are unknown.
    gated: std::collections::BTreeSet<u64>,
    /// Functions left unread past [`MAX_REACH_SUMMARY_INSTRUCTIONS`], or that could not be decoded.
    unread: usize,
}

impl Project {
    /// What the walk of `functions` could not follow: code after an undecodable instruction or one with unknown
    /// successors, and the indirect calls and jumps with no reference to a call target or an import slot, that are
    /// no resolved switch and not among `followed` (calls through a vtable).
    fn unresolved_calls(
        &self,
        analysis: &crate::project::Analysis,
        functions: impl Iterator<Item = u64>,
        followed: &std::collections::HashSet<u64>,
    ) -> Result<UnresolvedCalls, ApiError> {
        use rampage_analysis::discover::XrefKind;
        let program = &analysis.program;
        let (xrefs, by_source) = (&program.xrefs, &analysis.xrefs_by_source);
        let resolved = |site: u64| {
            let first = by_source.partition_point(|&index| xrefs[index].from < site);
            by_source[first..]
                .iter()
                .map(|&index| xrefs[index])
                .take_while(|xref| xref.from == site)
                .any(|xref| xref.kind != XrefKind::Data || self.binary.import_slot(xref.to).is_some())
        };
        let mut found = UnresolvedCalls::default();
        let mut decoder = crate::decoder::project_decoder(self)?;
        if self.binary.has_code_modes() {
            decoder.set_code_modes(&program.code_modes);
        }
        // Whether discovery read the code at `address`: part of `function`, or a function of its own.
        let read = |function: &rampage_analysis::discover::DiscoveredFunction, address: u64| {
            function.contains(address) || program.function_at(address).is_some()
        };
        let mut left = MAX_REACH_SUMMARY_INSTRUCTIONS;
        for function in functions {
            let Some(discovered) = program.function_at(function) else { continue };
            if left == 0 {
                found.unread += 1;
                continue;
            }
            let mut unread = false;
            // Where a path leads that discovery did not read: undecodable, unless it decodes now (a literal pool
            // discovery took for data).
            let mut leads = Vec::new();
            if discovered.blocks.is_empty() {
                leads.push(function);
            }
            for block in &discovered.blocks {
                let size = block.end.saturating_sub(block.start);
                let Some(code) = self.binary.code_from(block.start) else {
                    unread = true;
                    continue;
                };
                let code = &code[..code.len().min(usize::try_from(size).unwrap_or(usize::MAX))];
                decoder.begin_run();
                let mut offset = 0;
                // The delay slots left of the last transfer, and whether the block's last transfer or plain
                // instruction goes on past its end.
                let (mut slots, mut goes_on) = (0, false);
                while offset < code.len() {
                    let site = block.start + offset as u64;
                    let instruction = decoder.decode(&code[offset..], site);
                    if decoder.decode_gate().is_some() {
                        found.gated.insert(site);
                        goes_on = false;
                        break;
                    }
                    if instruction.flow == Flow::Invalid {
                        found.undecodable.insert(site);
                        goes_on = false;
                        break;
                    }
                    if slots > 0 {
                        slots -= 1;
                    } else {
                        goes_on = matches!(
                            instruction.flow,
                            Flow::Next | Flow::Call(_) | Flow::IndirectCall | Flow::ConditionalJump(_)
                        ) && !program.is_noreturn_call(site);
                        if !matches!(instruction.flow, Flow::Next | Flow::Halt) {
                            slots = decoder.instruction_delay_slots().unwrap_or(self.binary.arch.delay_slots());
                        }
                        if let Flow::Jump(target) | Flow::ConditionalJump(target) = instruction.flow {
                            leads.push(target);
                        }
                    }
                    let indirect = match instruction.flow {
                        Flow::IndirectCall => true,
                        Flow::IndirectJump => !discovered.switches.iter().any(|switch| switch.jump == site),
                        _ => false,
                    };
                    if indirect && !followed.contains(&site) && !resolved(site) {
                        found.sites.insert(site);
                    }
                    offset += usize::from(instruction.len.max(1));
                    left = left.saturating_sub(1);
                }
                if goes_on {
                    leads.push(block.end);
                }
            }
            for at in leads.into_iter().filter(|&at| !read(discovered, at)) {
                // A word the code loads is its literal pool: a call before it is taken not to come back.
                if program.xrefs_to(at).iter().any(|xref| xref.kind == XrefKind::Data) {
                    continue;
                }
                let Some(code) = self.binary.code_from(at) else {
                    found.undecodable.insert(at);
                    continue;
                };
                decoder.begin_run();
                if decoder.decode(code, at).flow == Flow::Invalid {
                    found.undecodable.insert(at);
                }
            }
            found.unread += usize::from(unread);
        }
        Ok(found)
    }
}

#[cfg(test)]
mod reach_tests {
    use super::*;

    /// An x86-64 image of code regions, with imports as (name, `<name>@plt` stub address); slots from 0x9000.
    fn image_with_imports(regions: &[(u64, &str)], imports: &[(&str, u64)]) -> Project {
        let regions: Vec<_> = regions
            .iter()
            .map(|(address, bytes)| {
                serde_json::json!({
                    "name": format!("code-{address:x}"), "address": format!("{address:#x}"),
                    "permissions": "r-x", "bytes": bytes,
                })
            })
            .collect();
        let snapshot = serde_json::json!({
            "format": "rampage-snapshot-v1", "arch": "x86_64", "big_endian": false,
            "provenance": "Owned reach test bytes; never executed",
            "regions": regions, "entry": "0x1000", "seeds": ["0x1000"],
        });
        let mut binary = rampage_loaders::Binary::from_snapshot_bytes(serde_json::to_vec(&snapshot).unwrap()).unwrap();
        for (index, (name, stub)) in imports.iter().enumerate() {
            binary.import_slots.push(rampage_loaders::ImportSlot {
                address: 0x9000 + 8 * index as u64,
                name: (*name).to_owned(),
                library: None,
            });
            binary.symbols.push(rampage_loaders::Symbol {
                name: format!("{name}@plt"),
                address: *stub,
                size: 6,
                kind: rampage_loaders::SymbolKind::Function,
            });
        }
        Project::new(binary)
    }

    /// `call target` at `site`.
    fn call(site: u64, target: u64) -> String {
        let offset = (target.wrapping_sub(site + 5) as u32).to_le_bytes();
        format!("e8{}", rampage_arch::hex::bytes(&offset))
    }

    fn summary(project: &Project, max_depth: u32) -> ImportSummary {
        project.function_reach(0x1000, max_depth).unwrap().import_summary.unwrap()
    }

    /// Review: imports called by the functions at the depth limit were dropped without a word, so
    /// main -> helper -> puts at depth 1 was "complete" with nothing called.
    #[test]
    fn imports_past_the_depth_limit_make_the_summary_incomplete() {
        let main = call(0x1000, 0x1010) + "c3";
        let helper = call(0x1010, 0x2000) + "c3";
        let project =
            image_with_imports(&[(0x1000, &main), (0x1010, &helper), (0x2000, "ff25fa6f0000")], &[("puts", 0x2000)]);
        let near = summary(&project, 1);
        assert!(!near.complete && near.incomplete[0].contains("raise reach_depth"), "{near:#?}");
        let deep = summary(&project, 2);
        assert!(deep.complete && deep.called == ["puts"], "{deep:#?}");
        // Nothing is left out when the function at the limit calls only what is already listed.
        let main = call(0x1000, 0x1010) + &call(0x1005, 0x2000) + "c3";
        let project =
            image_with_imports(&[(0x1000, &main), (0x1010, &helper), (0x2000, "ff25fa6f0000")], &[("puts", 0x2000)]);
        let near = summary(&project, 1);
        assert!(near.complete && near.called == ["puts"], "{near:#?}");
    }

    /// Review: code past an undecodable instruction (0x06 in 64-bit mode) is not read, and the summary did not say
    /// so: after a call, at a branch target, and after a plain instruction.
    #[test]
    fn undecodable_code_makes_the_summary_incomplete() {
        let after_call = call(0x1000, 0x2000) + "06" + &call(0x1006, 0x2010) + "c3";
        let at_target = call(0x1000, 0x2000) + "740190" + "06c3";
        let after_plain = call(0x1000, 0x2000) + "9006c3";
        for code in [after_call, at_target, after_plain] {
            let regions = [(0x1000, code.as_str()), (0x2000, "ff25fa6f0000"), (0x2010, "ff25f26f0000")];
            let project = image_with_imports(&regions, &[("puts", 0x2000), ("getenv", 0x2010)]);
            let found = summary(&project, 64);
            assert_eq!(found.called, ["puts"], "{code}: {found:#?}");
            assert!(
                !found.complete && found.incomplete.iter().any(|why| why.contains("undecodable")),
                "{code}: {found:#?}"
            );
        }
    }

    /// Review: names were cut to 160 bytes before they were compared, so two long ones became one.
    #[test]
    fn long_import_names_stay_distinct() {
        let long = "x".repeat(200);
        let (first, second) = (format!("{long}_a"), format!("{long}_b"));
        let main = call(0x1000, 0x2000) + &call(0x1005, 0x2010) + "c3";
        let regions = [(0x1000, main.as_str()), (0x2000, "ff25fa6f0000"), (0x2010, "ff25f26f0000")];
        let project = image_with_imports(&regions, &[(&first, 0x2000), (&second, 0x2010)]);
        assert_eq!(summary(&project, 1).called, [first, second]);
    }

    /// Review: names past the summary's byte budget were counted and nowhere to be had. `limit: 0` pages them.
    #[test]
    fn every_import_name_is_reachable_by_paging() {
        let names: Vec<String> = (0..150).map(|index| format!("import_{index:03}_{}", "y".repeat(180))).collect();
        let stubs: Vec<(&str, u64)> =
            names.iter().enumerate().map(|(index, name)| (name.as_str(), 0x2000 + 16 * index as u64)).collect();
        let mut main: String =
            stubs.iter().enumerate().map(|(index, &(_, stub))| call(0x1000 + 5 * index as u64, stub)).collect();
        main.push_str("c3");
        let stub_code: Vec<(u64, String)> = stubs
            .iter()
            .enumerate()
            .map(|(index, &(_, stub))| {
                let offset = (0x9000 + 8 * index as u64 - (stub + 6)) as u32;
                (stub, format!("ff25{}", rampage_arch::hex::bytes(&offset.to_le_bytes())))
            })
            .collect();
        let mut regions = vec![(0x1000, main.as_str())];
        regions.extend(stub_code.iter().map(|(stub, code)| (*stub, code.as_str())));
        let project = image_with_imports(&regions, &stubs);
        let first = project.function_reach(0x1000, 1).unwrap();
        assert!(first.notes.iter().any(|note| note.contains("of 150 import names")), "{:?}", first.notes);
        let (mut paged, mut offset, mut pages) = (Vec::new(), 0, 0);
        loop {
            let options = ReachOptions { offset, limit: 0, ..ReachOptions::depth(1) };
            let page = serde_json::to_value(project.function_reach_with(0x1000, options).unwrap()).unwrap();
            let summary = &page["import_summary"];
            paged.extend(summary["called"].as_array().unwrap().iter().map(|name| name.as_str().unwrap().to_owned()));
            pages += 1;
            let Some(next) = summary["next_offset"].as_u64() else { break };
            offset = next as usize;
        }
        assert_eq!(paged, names);
        assert!(pages > 1);
    }

    /// tests/fixtures/src/vcall-classes.cpp: `Stage::run` calls `shape` through `this`'s vtable; `Smooth`
    /// derives from `Stage`, inherits `run` and overrides `shape` (which calls a helper directly).
    const STAGE_SHAPE: u64 = 0x20474;
    const STAGE_RUN: u64 = 0x20480;
    const SMOOTH_SHAPE: u64 = 0x204b8;
    const ROUND_UP: u64 = 0x20320;

    fn vcall_project() -> Project {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin/vcall-classes-arm.elf");
        Project::new(rampage_loaders::Binary::open(path).unwrap())
    }

    /// Twelfth field run: a virtual root's reach could not be paged, listed virtual targets before direct calls,
    /// and followed every override in the program.
    #[test]
    fn reach_pages_orders_direct_first_and_keeps_to_one_class() {
        let project = vcall_project();
        let options = |r#virtual, offset, limit| ReachOptions { max_depth: 3, offset, limit, r#virtual };
        let all = project.function_reach_with(STAGE_RUN, options(ReachVirtual::All, 0, 100)).unwrap();
        let addresses = |reach: &FunctionReach| reach.functions.iter().map(|row| row.address).collect::<Vec<_>>();
        assert!(addresses(&all).contains(&STAGE_SHAPE) && addresses(&all).contains(&SMOOTH_SHAPE), "{all:#?}");
        let keys: Vec<(u32, bool)> = all.functions.iter().map(|row| (row.depth, row.r#virtual)).collect();
        assert!(keys.windows(2).all(|pair| pair[0] <= pair[1]), "depth, then direct before virtual: {keys:?}");
        assert!(all.functions_next_offset.is_none() && all.virtual_tables.is_empty());
        // Fifteenth field run: the default adds the overrides of every class together and said so nowhere.
        assert!(all.import_summary.as_ref().unwrap().classes_merged >= 2, "{all:#?}");
        let note = &all.notes[0];
        assert!(note.contains("overrides of 2 classes together") && note.contains("virtual own_class"), "{note}");
        assert!(note.contains("(Stage") || note.contains("Stage)"), "{note}");

        // One row a page: each page continues where the last stopped, and together they are the whole list.
        let mut paged = Vec::new();
        let mut offset = 0;
        loop {
            let page = project.function_reach_with(STAGE_RUN, options(ReachVirtual::All, offset, 1)).unwrap();
            paged.extend(addresses(&page));
            assert_eq!(page.functions_offset, offset);
            if offset > 0 {
                assert!(page.imports.is_empty(), "imports are on the first page only");
            }
            match page.functions_next_offset {
                Some(next) => {
                    assert!(page.truncated);
                    offset = next;
                }
                None => break,
            }
        }
        assert_eq!(paged, addresses(&all));

        // `run` is Stage's own: Smooth inherits it, so its own class is Stage alone.
        let own = project.function_reach_with(STAGE_RUN, options(ReachVirtual::OwnClass, 0, 100)).unwrap();
        assert!(addresses(&own).contains(&STAGE_SHAPE) && !addresses(&own).contains(&SMOOTH_SHAPE), "{own:#?}");
        assert_eq!(own.virtual_tables.len(), 1, "{own:#?}");
        assert_eq!(own.import_summary.as_ref().unwrap().classes_merged, 0, "{own:#?}");
        assert!(!own.notes.iter().any(|note| note.contains("classes together")), "{own:#?}");
        assert!(own.notes.iter().any(|note| note.starts_with("1 other vtables hold this method")), "{own:#?}");
        // Naming Smooth's vtable follows its override instead.
        let index = crate::virtual_calls::VirtualIndex::new(&project.binary);
        let smooth = index.table_addresses(&index.own_tables(SMOOTH_SHAPE));
        let [smooth] = smooth[..] else { panic!("{smooth:x?}") };
        let other = project.function_reach_with(STAGE_RUN, options(ReachVirtual::Vtable(smooth), 0, 100)).unwrap();
        assert_eq!(addresses(&other), [SMOOTH_SHAPE, ROUND_UP], "{other:#?}");
        assert_eq!(other.virtual_tables, [smooth]);
        let none = project.function_reach_with(STAGE_RUN, options(ReachVirtual::None, 0, 100)).unwrap();
        assert_eq!(none.virtual_calls, 0);
        assert!(project.function_reach_with(STAGE_RUN, options(ReachVirtual::Vtable(0x10), 0, 100)).is_err());
    }

    /// Review of the twelfth-run fix: with its symbol table, each vtable is found both by RTTI (with bases) and by
    /// its symbol (without); they are one table, so `run`'s own class is still Stage alone, not every holder.
    /// A root that is no vtable slot follows nothing and says so.
    #[test]
    fn own_class_keeps_to_one_class_when_vtables_also_have_symbols() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/bin/vcall-classes-arm-symbols.elf");
        let project = Project::new(rampage_loaders::Binary::open(path).unwrap());
        let options = ReachOptions { max_depth: 3, offset: 0, limit: 100, r#virtual: ReachVirtual::OwnClass };
        let own = project.function_reach_with(STAGE_RUN, options).unwrap();
        let addresses: Vec<u64> = own.functions.iter().map(|row| row.address).collect();
        assert!(addresses.contains(&STAGE_SHAPE) && !addresses.contains(&SMOOTH_SHAPE), "{own:#?}");
        assert_eq!(own.virtual_tables.len(), 1, "{own:#?}");
        let entry = project.binary.entry.unwrap();
        let outside = project.function_reach_with(entry, options).unwrap();
        assert!(outside.notes.iter().any(|note| note.contains("own_class followed no call")), "{outside:#?}");
    }

    /// Review of the twelfth-run fix: an abstract base's slot holds only the pure-virtual stub, so an own-class reach
    /// from a base method followed nothing; it falls back to the overrides. A derived class overriding nothing (equal
    /// slots) is its own table, so it is not taken for the base.
    #[test]
    fn own_class_falls_back_past_a_pure_virtual_slot() {
        use crate::virtual_calls::{VirtualIndex, VirtualScope};
        const PURE: u64 = 0x50;
        let (twice, area_a, area_b) = (0x60, 0x70, 0x80);
        let mut index = VirtualIndex::of(&[
            (0x100, &[0x10, PURE, twice], "Base", &[]),
            (0x200, &[0x20, area_a, twice], "A", &["Base"]),
            (0x300, &[0x30, area_b, twice], "B", &["Base"]),
            (0x400, &[0x10, PURE, twice], "Empty", &["Base"]),
            (0x500, &[0x40, 0x41, PURE], "Other", &[]),
        ]);
        let own = index.own_tables(twice);
        assert_eq!(index.table_addresses(&own), [0x100], "the base alone: the empty derived class has a base");
        assert_eq!(
            index.shared_targets(),
            std::collections::BTreeSet::from([PURE]),
            "the stub sits at two slot indices"
        );
        assert_eq!(index.resolve(twice, 1, &VirtualScope::Tables(own.clone())), (vec![PURE], 0, false));
        index.set_pure(index.shared_targets());
        assert_eq!(index.resolve(twice, 1, &VirtualScope::Own(own.clone())), (vec![area_a, area_b], 0, true));
        assert_eq!(index.resolve(twice, 0, &VirtualScope::Own(own)), (vec![0x10], 0, false));
    }

    /// Review of the ninth-run fix: a reach view of many long C++ names could pass the result limit.
    #[test]
    fn reach_names_are_cut_and_lists_fit_their_budget() {
        let long = "x".repeat(400);
        let cut = reach_name(long);
        assert_eq!((cut.len(), cut.ends_with("...")), (MAX_REACH_NAME_BYTES + 3, true));
        assert_eq!(reach_name("€".repeat(100)).len(), 159 + 3, "cut on a character boundary");
        let name = reach_name("n".repeat(400));
        let mut imports: Vec<ReachedImport> = (0..300)
            .map(|index| ReachedImport {
                name: name.clone(),
                full_name: String::new(),
                library: None,
                address: index,
                depth: 1,
                via: 0,
                via_name: name.clone(),
                read_only: false,
            })
            .collect();
        let mut functions: Vec<ReachedFunction> = (0..100)
            .map(|index| ReachedFunction { address: index, name: name.clone(), depth: 1, r#virtual: false })
            .collect();
        assert!(!fit_reach_lists(&mut imports, &mut functions, MAX_REACH_RESULT_BYTES));
        let bytes = serde_json::to_string(&imports).unwrap().len() + serde_json::to_string(&functions).unwrap().len();
        assert!(bytes <= MAX_REACH_RESULT_BYTES && !imports.is_empty(), "{bytes} bytes, {} imports", imports.len());
        // Review of the twelfth-run fix: a page of mostly imports kept no function, so its next offset was its
        // own and a client following it never advanced. One function row always stays.
        assert_eq!(functions.len(), 1, "functions are cut to one row before imports");
        assert!(imports.len() < 300, "then the deepest imports go");
    }
}
