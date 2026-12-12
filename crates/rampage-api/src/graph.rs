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
/// The deepest call path a reach walk follows.
pub const MAX_REACH_DEPTH: u32 = 64;
/// Bytes of a name a reach view lists; longer (C++) names are cut, marked with `...`.
const MAX_REACH_NAME_BYTES: usize = 160;
/// The JSON bytes a reach view fits its lists to, below the tool result limit.
const MAX_REACH_RESULT_BYTES: usize = 56_000;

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
    /// Only read through its slot, never called directly or through the slot: a data import (`stdout`,
    /// `environ`), or a function the code loads into a register (to call there, or to pass its address on).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub read_only: bool,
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
    /// Function rows to skip.
    pub offset: usize,
    /// Function rows to list, at most [`MAX_REACH_LISTED_FUNCTIONS`].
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
                    virtual_cut += call.cut;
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
                // Only an unvisited internal function would be followed one level deeper.
                depth_limited += usize::from(targets.iter().any(|&(target, _, _)| {
                    !depth_of.contains_key(&target)
                        && !imports.contains_key(&target)
                        && program.function_at(target).is_some()
                        && self.reached_import(analysis, target).is_none()
                }));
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
                            name: reach_name(name),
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
        let mut imports: Vec<ReachedImport> = imports.into_values().collect();
        imports.sort_by(|a, b| (a.depth, &a.name, a.address).cmp(&(b.depth, &b.name, b.address)));
        imports.truncate(MAX_REACH_LISTED_IMPORTS);
        // Nearest first; at one depth, direct calls before calls through the vtable.
        order.sort_unstable_by_key(|&(depth, address)| (depth, virtual_targets.contains(&address), address));
        let offset = options.offset.min(order.len());
        // Later pages list functions only: the imports are on the first.
        if offset > 0 {
            imports.clear();
        }
        let mut functions: Vec<ReachedFunction> = order[offset..]
            .iter()
            .take(options.limit.clamp(1, MAX_REACH_LISTED_FUNCTIONS))
            .map(|&(depth, address)| ReachedFunction {
                address,
                name: reach_name(self.function_name(address)),
                depth,
                r#virtual: virtual_targets.contains(&address),
            })
            .collect();
        let over_budget = fit_reach_lists(&mut imports, &mut functions, MAX_REACH_RESULT_BYTES);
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
            ReachVirtual::All => {}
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
        } else if imports.len() < imports_total {
            notes.push(format!(
                "{} of {imports_total} imports are listed, the nearest first; the deeper ones did not fit the \
                 result.",
                imports.len()
            ));
        }
        Ok(FunctionReach {
            address: root,
            name: self.function_name(root),
            max_depth,
            functions_reached,
            imports_total,
            truncated: depth_limited > 0
                || capped
                || offset == 0 && imports_total > imports.len()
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

#[cfg(test)]
mod reach_tests {
    use super::*;

    /// tests/fixtures/src/vcall-classes.cpp: `Stage::run` calls `shape` through `this`'s vtable; `Smooth`
    /// derives from `Stage`, inherits `run` and overrides `shape` (which calls a helper directly).
    const STAGE_SHAPE: u64 = 0x20474;
    const STAGE_RUN: u64 = 0x20480;
    const SMOOTH_SHAPE: u64 = 0x204b8;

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
        assert!(own.notes.iter().any(|note| note.starts_with("1 other vtables hold this method")), "{own:#?}");
        // Naming Smooth's vtable follows its override instead.
        let index = crate::virtual_calls::VirtualIndex::new(&project.binary);
        let smooth = index.table_addresses(&index.own_tables(SMOOTH_SHAPE));
        let [smooth] = smooth[..] else { panic!("{smooth:x?}") };
        let other = project.function_reach_with(STAGE_RUN, options(ReachVirtual::Vtable(smooth), 0, 100)).unwrap();
        assert_eq!(addresses(&other), [SMOOTH_SHAPE], "{other:#?}");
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
