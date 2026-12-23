use serde::Serialize;

use crate::{ApiError, FunctionGraph, Page, Project, XrefQuery, XrefRow};
use rampage_analysis::ssa::{self, InputBlock, Ssa};

#[derive(Debug, Serialize)]
pub struct FunctionSummary {
    pub graph: FunctionGraph,
    pub references: Page<XrefRow>,
    pub limitations: Vec<String>,
    pub ir: Vec<rampage_arch::ir::LiftedInstruction>,
    pub lifted_instructions: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssa: Option<Ssa>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dataflow: Option<rampage_analysis::dataflow::DataFlow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pseudocode: Option<rampage_analysis::pseudocode::Pseudocode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub control: Option<rampage_analysis::control::ControlFlow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub structured_control: Option<rampage_analysis::structure::StructuredControl>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub structured_pseudocode: Option<rampage_analysis::pseudocode::Pseudocode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_evidence: Option<rampage_analysis::type_evidence::TypeEvidence>,
    pub validated_indirect_targets: Vec<rampage_analysis::dataflow::IndirectTarget>,
}

impl Project {
    pub fn function_summary(&self, address: u64) -> Result<FunctionSummary, ApiError> {
        self.summary_from_graph(self.function_graph(address)?)
    }

    pub(crate) fn function_summary_for_frame(&self, address: u64) -> Result<FunctionSummary, ApiError> {
        self.summary_from_graph(self.function_graph_for_frame(address)?)
    }

    fn summary_from_graph(&self, graph: FunctionGraph) -> Result<FunctionSummary, ApiError> {
        let references = self.xrefs(XrefQuery::From(graph.address), None, Some(1000))?;
        let mut ir = Vec::new();
        let sleigh = self.binary.is_sleigh_raw();
        for line in graph.blocks.iter().flat_map(|block| &block.lines) {
            if sleigh {
                continue;
            }
            let bytes: Vec<_> = line
                .bytes
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .filter_map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
                .collect();
            let insn = rampage_arch::Insn {
                address: line.address,
                len: bytes.len() as u8,
                flow: line.flow,
                data_ref: line.data_ref,
                accesses: line.accesses,
                immediate: line.immediate,
                conditional: false,
            };
            ir.push(rampage_arch::ir::lift(self.binary.arch, &bytes, &insn));
        }
        let lifted_instructions = ir.iter().filter(|instruction| instruction.complete).count();
        let mut limitations = vec![
            "This is a structural summary of decoded blocks and references, not decompiled source.".to_owned(),
            "Unknown indirect transfers and runtime-generated code are not reconstructed.".to_owned(),
            "No source-level types, variable recovery or complete instruction semantics.".to_owned(),
        ];
        let gates =
            graph.blocks.iter().flat_map(|block| &block.lines).filter(|line| line.decode_gate.is_some()).count();
        if sleigh {
            limitations.push(
                "Selected Sleigh Project profiles have structural flow only; native IR/SSA is unavailable.".into(),
            );
        }
        if gates != 0 {
            limitations.push(format!(
                "{gates} valid instructions have unknown successor flow; \
                 retained gates forbid successor and noreturn inference."
            ));
        }
        let ssa = if self.binary.arch == rampage_arch::Arch::Aarch64 {
            let mut offset = 0;
            let blocks: Vec<_> = graph
                .blocks
                .iter()
                .map(|block| {
                    let end = offset + block.lines.len();
                    let instructions = ir[offset..end].to_vec();
                    offset = end;
                    InputBlock { address: block.start, instructions }
                })
                .collect();
            let edges: Vec<_> = graph.edges.iter().map(|edge| (edge.from, edge.to)).collect();
            let result = graph
                .entry()
                .ok_or_else(|| "graph has no entry block".to_owned())
                .and_then(|entry| ssa::build(&blocks, &edges, entry));
            match result {
                Ok(mut ssa) => {
                    let program = &self.analysis()?.program;
                    for statement in ssa.blocks.iter_mut().flat_map(|block| &mut block.statements) {
                        statement.noreturn = program.is_noreturn_call(statement.address);
                    }
                    if let Err(error) = ssa::simplify(&mut ssa) {
                        limitations.push(format!("SSA simplification omitted: {error}"));
                    }
                    Some(ssa)
                }
                Err(error) => {
                    limitations.push(format!("SSA omitted: {error}"));
                    None
                }
            }
        } else {
            None
        };
        let dataflow = match ssa.as_ref().map(rampage_analysis::dataflow::analyze).transpose() {
            Ok(dataflow) => dataflow,
            Err(error) => {
                limitations.push(format!("Dataflow omitted: {error}"));
                None
            }
        };
        let type_evidence = match ssa.as_ref().map(rampage_analysis::type_evidence::analyze).transpose() {
            Ok(evidence) => evidence,
            Err(error) => {
                limitations.push(format!("Type evidence omitted: {error}"));
                None
            }
        };
        let mut validated_indirect_targets = Vec::new();
        if let Some(data) = &dataflow {
            let mut decoder = crate::decoder::project_decoder(self)?;
            for evidence in &data.indirect_targets {
                if evidence.target == 0
                    || evidence.target % 4 != 0
                    || !self.binary.is_code(evidence.target)
                    || self
                        .binary
                        .segment_containing(evidence.target)
                        .is_none_or(|segment| !segment.perms.execute || !segment.perms.read)
                {
                    continue;
                }
                let Some(bytes) = self.binary.code_from(evidence.target).and_then(|bytes| bytes.get(..4)) else {
                    continue;
                };
                decoder.begin_run();
                let instruction = decoder.decode(bytes, evidence.target);
                let gate = decoder.decode_gate();
                if gate.is_some() || instruction.flow == rampage_arch::Flow::Invalid {
                    continue;
                }
                validated_indirect_targets.push(rampage_analysis::dataflow::IndirectTarget {
                    address: evidence.address,
                    target: evidence.target,
                    call: evidence.call,
                    input_definitions: evidence.input_definitions.clone(),
                });
            }
        }
        let edges: Vec<_> = graph.edges.iter().map(|edge| (edge.from, edge.to)).collect();
        let control = match ssa.as_ref().map(|ssa| rampage_analysis::control::analyze(ssa, &edges)).transpose() {
            Ok(control) => control,
            Err(error) => {
                limitations.push(format!("Control analysis omitted: {error}"));
                None
            }
        };
        let switches =
            self.analysis()?.program.function_at(graph.address).map_or(&[][..], |function| &function.switches);
        let pseudocode = match ssa
            .as_ref()
            .map(|ssa| rampage_analysis::pseudocode::render_with_switches(ssa, &edges, switches))
            .transpose()
        {
            Ok(pseudocode) => pseudocode,
            Err(error) => {
                limitations.push(format!("Pseudocode omitted: {error}"));
                None
            }
        };
        let structured_control = match ssa
            .as_ref()
            .map(|ssa| rampage_analysis::structure::analyze_with_switches(ssa, &edges, switches))
            .transpose()
        {
            Ok(structure) => structure,
            Err(error) => {
                limitations.push(format!("Control structuring omitted: {error}"));
                None
            }
        };
        let structured_pseudocode = if structured_control.is_some() {
            match ssa
                .as_ref()
                .map(|ssa| rampage_analysis::pseudocode::render_structured_with_switches(ssa, &edges, switches))
                .transpose()
            {
                Ok(output) => output,
                Err(error) => {
                    limitations.push(format!("Structured pseudocode omitted: {error}"));
                    None
                }
            }
        } else {
            None
        };
        Ok(FunctionSummary {
            graph,
            references,
            ir,
            lifted_instructions,
            ssa,
            dataflow,
            pseudocode,
            control,
            structured_control,
            structured_pseudocode,
            type_evidence,
            validated_indirect_targets,
            limitations,
        })
    }
}

/// Rows each list of a brief function summary holds at most; the totals count every one, and the next offsets page
/// calls and references.
const BRIEF_ROWS: usize = 32;
/// Data words holding the function's address that a brief names.
const BRIEF_DATA_REFERENCES: usize = 3;

/// Rows of a brief to skip. A brief with either set holds only the lists that offset pages.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BriefPage {
    /// Callees, in first-call order.
    pub calls: usize,
    /// Strings, data, constants and notable instructions: each list from this row.
    pub references: usize,
}

/// Mnemonics worth naming in a brief summary: system calls, traps, system-register and interrupt control, waits and
/// barriers that order device access.
fn notable_mnemonic(mnemonic: &str) -> bool {
    const NOTABLE: [&str; 22] = [
        "svc", "swi", "syscall", "sysenter", "int", "hvc", "smc", "bkpt", "brk", "mrs", "msr", "mcr", "mrc", "cpsid",
        "cpsie", "wfi", "wfe", "dmb", "dsb", "isb", "rdtsc", "cpuid",
    ];
    let mnemonic = mnemonic.split('.').next().unwrap_or(mnemonic);
    NOTABLE.contains(&mnemonic) || mnemonic == "in" || mnemonic == "out" || mnemonic == "ud2"
}

impl Project {
    /// A function at a glance, without its block graph: size and shape, the functions and imports it calls (with
    /// counts), the strings and other data it references, the constants it uses and its notable instructions
    /// (indirect transfers, system calls, system registers, barriers).
    pub fn function_brief(&self, address: u64) -> Result<serde_json::Value, ApiError> {
        self.function_brief_page(address, BriefPage::default())
    }

    /// [`Project::function_brief`] from the rows `page` names: `calls_next_offset` and `references_next_offset` say
    /// where the next page of each starts.
    pub fn function_brief_page(&self, address: u64, page: BriefPage) -> Result<serde_json::Value, ApiError> {
        use serde_json::json;
        let graph = self.function_graph(address)?;
        let analysis = self.analysis()?;
        let lines: Vec<&crate::listing::DisassemblyLine> = graph.blocks.iter().flat_map(|block| &block.lines).collect();
        let bytes: usize = lines.iter().map(|line| line.bytes.len() / 2).sum();
        // Each callee in first-call order, with its count (`call_index` finds its row).
        let mut calls: Vec<(u64, usize)> = Vec::new();
        let mut call_index: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
        let mut targets = std::collections::HashSet::new();
        let (mut indirect_calls, mut indirect_jumps, mut returns) = (0, 0, 0);
        let mut notable = Vec::new();
        let mut notable_total = 0;
        // The analysis resolves some indirect calls (a MIPS `jalr $t9` through the GOT, a `call [slot]`): their
        // call references, and reads of an import slot at the call itself, are calls as `xrefs` and `find_main`
        // count them.
        let references = self.xrefs(XrefQuery::From(graph.address), None, None)?;
        let mut called: std::collections::HashMap<u64, Vec<u64>> = std::collections::HashMap::new();
        let mut slots: std::collections::HashMap<u64, Vec<u64>> = std::collections::HashMap::new();
        // An Objective-C send's edges to the methods it may reach are no calls of this function: the send calls
        // the runtime entry it goes through (`objc_msgSend`, by its import slot), as a direct `bl` to its stub would.
        let sends: Vec<(u64, &'static str)> = if references.items.iter().any(|row| row.objc.is_some()) {
            self.objc_dispatch_for_function(graph.address)?
                .map(|dispatch| {
                    dispatch
                        .sends
                        .iter()
                        .filter(|send| send.function == graph.address)
                        .map(|send| (send.site, send.via))
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        for (site, via) in sends {
            let slot =
                self.binary.import_slots.iter().find(|slot| slot.name.strip_prefix('_').unwrap_or(&slot.name) == via);
            if let Some(slot) = slot {
                slots.entry(site).or_default().push(slot.address);
            }
        }
        for row in &references.items {
            if row.objc.is_some() {
                continue;
            }
            if row.kind == rampage_analysis::discover::XrefKind::Call {
                called.entry(row.from).or_default().push(row.to);
            } else if self.binary.import_slot(row.to).is_some() {
                slots.entry(row.from).or_default().push(row.to);
            }
        }
        for targets in slots.values_mut() {
            targets.sort_unstable();
            targets.dedup();
        }
        // A call reference names the callee; else the import slot the call reads.
        let mut resolved = slots;
        resolved.extend(called);
        for line in &lines {
            let callees: Vec<u64> = match line.flow {
                rampage_arch::Flow::Call(target) => vec![target],
                rampage_arch::Flow::IndirectCall => resolved.get(&line.address).cloned().unwrap_or_default(),
                _ => Vec::new(),
            };
            for &target in &callees {
                targets.insert(target);
                let row = *call_index.entry(target).or_insert_with(|| {
                    calls.push((target, 0));
                    calls.len() - 1
                });
                calls[row].1 += 1;
            }
            match line.flow {
                rampage_arch::Flow::IndirectCall if callees.is_empty() => indirect_calls += 1,
                rampage_arch::Flow::IndirectJump => indirect_jumps += 1,
                rampage_arch::Flow::Return => returns += 1,
                _ => {}
            }
            let mnemonic = line.text.split_whitespace().next().unwrap_or_default().to_ascii_lowercase();
            let indirect = match line.flow {
                rampage_arch::Flow::IndirectCall => callees.is_empty(),
                rampage_arch::Flow::IndirectJump => true,
                _ => false,
            };
            if indirect || notable_mnemonic(&mnemonic) {
                notable_total += 1;
                if notable_total > page.references && notable.len() < BRIEF_ROWS {
                    notable.push(json!({"address": format!("{:#x}", line.address), "text": line.text}));
                }
            }
        }
        // Every callee counts toward the imports; only the listed rows are named.
        let reached: Vec<_> = calls.iter().map(|&(target, _)| self.reached_import(analysis, target)).collect();
        let imports: std::collections::BTreeSet<String> =
            reached.iter().flatten().map(|(import, _)| import.to_string()).collect();
        let calls_total = calls.len();
        let calls: Vec<serde_json::Value> = calls
            .iter()
            .zip(reached)
            .skip(page.calls)
            .take(BRIEF_ROWS)
            .map(|(&(target, count), reached)| {
                let mut row =
                    json!({"address": format!("{target:#x}"), "name": self.function_name(target), "calls": count});
                if let Some((import, library)) = reached {
                    row["import"] = json!(import);
                    if let Some(library) = library {
                        row["library"] = json!(library);
                    }
                }
                row
            })
            .collect();
        // Data references: strings by their text, the rest by address and name.
        let mut strings: Vec<String> = Vec::new();
        let mut data: Vec<serde_json::Value> = Vec::new();
        let (mut strings_total, mut data_total) = (0, 0);
        let mut seen = std::collections::HashSet::new();
        let mut texts = std::collections::HashSet::new();
        let line_refs = lines.iter().filter_map(|line| line.data_ref);
        let xref_targets = references
            .items
            .iter()
            .filter(|row| row.kind == rampage_analysis::discover::XrefKind::Data)
            .map(|row| row.to);
        for target in line_refs.chain(xref_targets) {
            if targets.contains(&target) || !seen.insert(target) {
                continue;
            }
            if let Some(text) = crate::listing::string_at(&self.binary, target) {
                if !texts.insert(text.clone()) {
                    continue;
                }
                strings_total += 1;
                if strings_total > page.references && strings.len() < BRIEF_ROWS {
                    strings.push(text);
                }
            } else {
                data_total += 1;
                if data_total > page.references && data.len() < BRIEF_ROWS {
                    let mut row = json!({"address": format!("{target:#x}")});
                    if let Some(name) = self.symbolic_name_at(target) {
                        row["name"] = json!(name);
                    } else if let Some(function) = self.pointed_function(&analysis.program, target) {
                        // A code pointer with its ISA bit set names the function below it.
                        row["name"] = json!(self.function_name(function));
                        row["function"] = json!(format!("{function:#x}"));
                    }
                    data.push(row);
                }
            }
        }
        // Constants: immediates of at least 0x100 that are not addresses in the image (those are references).
        let mut constants: Vec<(u64, usize)> = Vec::new();
        let mut constant_index: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
        for line in &lines {
            let mut values: Vec<u64> = line.immediate.into_iter().collect();
            if let Some(hex) = &line.immediates_hex {
                values.extend(
                    hex.split(',')
                        .filter_map(|value| u64::from_str_radix(value.trim().trim_start_matches("0x"), 16).ok()),
                );
            }
            values.dedup();
            for value in values {
                if value < 0x100
                    || seen.contains(&value)
                    || targets.contains(&value)
                    || self.binary.read(value, 1).is_some()
                {
                    continue;
                }
                let row = *constant_index.entry(value).or_insert_with(|| {
                    constants.push((value, 0));
                    constants.len() - 1
                });
                constants[row].1 += 1;
            }
        }
        let constants_total = constants.len();
        let constants: Vec<serde_json::Value> = constants
            .into_iter()
            .skip(page.references)
            .take(BRIEF_ROWS)
            .map(|(value, uses)| json!({"value": format!("{value:#x}"), "uses": uses}))
            .collect();
        // The switches discovery resolved: each dispatch is what inspect_jump_table takes.
        let resolved_switches =
            analysis.program.function_at(graph.address).map_or(&[][..], |function| function.switches.as_slice());
        let switches: Vec<serde_json::Value> = resolved_switches
            .iter()
            .take(BRIEF_ROWS)
            .map(|switch| {
                json!({
                    "dispatch": format!("{:#x}", switch.jump),
                    "cases": switch.cases.len(),
                    "entries": switch.layout.entries,
                    "table": format!("{:#x}", switch.layout.table),
                    "encoding": crate::jumptable::encoding(&switch.layout),
                })
            })
            .collect();
        let mut brief = json!({
            "address": format!("{:#x}", graph.address),
            "name": graph.name,
            "bytes": bytes,
            "blocks": graph.blocks.len(),
            "instructions": lines.len(),
            "edges": graph.edges.len(),
            "returns": returns,
            "calls": calls,
            "calls_total": calls_total,
            "imports": imports.into_iter().collect::<Vec<_>>(),
            "indirect_calls": indirect_calls,
            "indirect_jumps": indirect_jumps,
            "strings": strings,
            "strings_total": strings_total,
            "data": data,
            "data_total": data_total,
            "constants": constants,
            "constants_total": constants_total,
            "notable": notable,
            "notable_total": notable_total,
            "switches": switches,
            "next": "view summary, code or full gives the block graph (function_graph is the graph tool); decompile \
                     gives C",
        });
        if resolved_switches.len() > BRIEF_ROWS {
            brief["switches_total"] = json!(resolved_switches.len());
        }
        let next = |offset: usize, total: usize| {
            let end = offset.saturating_add(BRIEF_ROWS);
            (end < total).then_some(end)
        };
        let longest = strings_total.max(data_total).max(constants_total).max(notable_total);
        if let Some(offset) = next(page.calls, calls_total) {
            brief["calls_next_offset"] = json!(offset);
        }
        if let Some(offset) = next(page.references, longest) {
            brief["references_next_offset"] = json!(offset);
        }
        if page != BriefPage::default() {
            // A later page repeats none of what the first one said: only the lists it pages.
            let calls = ["calls", "calls_total", "calls_next_offset"];
            let references = [
                "strings",
                "strings_total",
                "data",
                "data_total",
                "constants",
                "constants_total",
                "notable",
                "notable_total",
                "references_next_offset",
            ];
            if let Some(fields) = brief.as_object_mut() {
                fields.retain(|key, _| {
                    let key = key.as_str();
                    matches!(key, "address" | "name")
                        || page.calls != 0 && calls.contains(&key)
                        || page.references != 0 && references.contains(&key)
                });
            }
            return Ok(brief);
        }
        // Who holds this function's address: code never names a handler that only a table names.
        if let Some(held) = self.data_references(graph.address, 0, Some(BRIEF_DATA_REFERENCES))?
            && (held.total > 0 || held.not_counted.is_some())
        {
            brief["data_references"] = json!({"total": held.total, "first": held.items});
            if let Some(left_out) = held.not_counted {
                brief["data_references"]["not_counted"] = json!(left_out);
            }
            if held.total > held.items.len() {
                brief["data_references"]["next"] = json!("xrefs to this function lists them all");
            }
        }
        if lines.iter().any(|line| line.decode_gate.is_some()) {
            brief["note"] = json!("some instructions have unknown successors: the graph may stop early there");
        }
        Ok(brief)
    }
}
