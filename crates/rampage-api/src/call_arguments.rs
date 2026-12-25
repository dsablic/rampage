//! What a call passes in registers: for each call site, the argument registers its block writes before the call,
//! with the constant (and string or float) each holds when the block fixes it, and the instruction that wrote it.
//! Decoded with the bundled p-code emulation profile, one block at a time from its start. An argument register the
//! block copies from another register (`mov r2, r4`, `vmov.f32 s0, s16`) is followed back through the copies, within
//! the block and then from dominator to dominator while no block between writes it (bounded), to the constant it
//! holds, or to the incoming parameter or call result it is (`from`). Callee-saved registers keep their value across
//! calls; a write to part of the traced register, or a call that may change it, ends the walk.

use std::collections::{BTreeMap, HashMap};

use rampage_analysis::discover::XrefKind;
use rampage_arch::Arch;
use rampage_decompiler::sleigh_decode::{DecodeStatus, PcodeOp};
use serde::Serialize;

use crate::peripherals::{Evaluator, Values, emulation_setup};
use crate::{ApiError, Project};

/// Call sites one request reads arguments for.
pub(crate) const MAX_ARGUMENT_SITES: usize = 64;
/// Instructions read from a block's start to a call in it.
const MAX_BLOCK_INSTRUCTIONS: usize = 1024;

/// One argument register a call's block writes before the call.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CallArgument {
    /// The register written (`r1`, `s0`, `d0`, `x2`, `RSI`, `XMM0_Da`).
    pub register: String,
    /// Its value at the call, when the block fixes it.
    #[serde(serialize_with = "rampage_arch::hex::optional_address", skip_serializing_if = "Option::is_none")]
    pub value: Option<u64>,
    /// The string the value points at.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub string: Option<String>,
    /// A floating-point register's value as a float.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub float: Option<String>,
    /// The instruction that last wrote it: `0x1234: mov r0, r5`, or `result of 0x1230: bl 0x2000` for the previous
    /// call's result.
    pub set_by: String,
    /// Where a register copy's value comes from, when it is not a constant: `r1@0x1000` (the register as the
    /// function at 0x1000 received it, a parameter) or `s0@0x1230` (the result of the call at 0x1230).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
}

/// One argument register: its profile name, storage and whether it carries floats.
#[derive(Debug, Clone, Copy)]
struct Slot {
    name: &'static str,
    space: u32,
    offset: u64,
    size: u32,
    float: bool,
}

/// A register varnode: `(space, offset, size)`.
type Node = (u32, u64, u32);

/// The last write to an argument slot: the instruction, its text, the varnode written and, for a plain register
/// copy, the register it copied.
type SlotWrite = (u64, String, Node, Option<Node>);

/// Blocks a copy is followed back through, the call's own included.
const MAX_TRACE_BLOCKS: usize = 64;
/// Blocks of a function whose graph is built to follow a copy into a dominating block.
const MAX_GRAPH_BLOCKS: usize = 4096;
/// Copies one argument is followed back through.
const MAX_TRACE_COPIES: usize = 8;

/// What is known in a block up to an instruction: varnode values and each slot's last write.
#[derive(Clone)]
struct BlockState {
    values: Values,
    writes: Vec<Option<SlotWrite>>,
}

impl BlockState {
    /// Runs `ops` of the instruction at `here`: a write that starts at or below a slot's first byte and covers it
    /// sets the slot (`movss xmm0` then zeroing xmm0's upper bytes, or `fmov s0` then clearing the rest of q0,
    /// leave the low write as the slot's).
    fn step(&mut self, evaluator: &Evaluator, slots: &[Slot], ops: &[PcodeOp], here: u64, text: &str) {
        let register_space = evaluator.register_space();
        let constant = evaluator.constant_space();
        for op in ops {
            let Some(output) = &op.output else { continue };
            let Some(offset) = output.offset else { continue };
            if Some(output.space) != register_space {
                continue;
            }
            for (slot, write) in slots.iter().zip(self.writes.iter_mut()) {
                let covers_start = slot.space == output.space
                    && offset <= slot.offset
                    && slot.offset < offset + u64::from(output.size);
                if covers_start {
                    *write = Some((
                        here,
                        text.to_owned(),
                        (output.space, offset, output.size),
                        register_copy(op, output, constant),
                    ));
                }
            }
        }
        evaluator.step_stores(ops, &mut self.values, |_, _, _, _| {});
    }
}

/// The float a register's `size`-byte value is, for 4- and 8-byte writes.
pub(crate) fn float_text(value: u64, size: u32) -> Option<String> {
    match size {
        4 => Some(format!("{:?}", f32::from_bits(value as u32))),
        8 => Some(format!("{:?}", f64::from_bits(value))),
        _ => None,
    }
}

/// The register `op` copies whole into `output`, when it is a plain register-to-register copy: a COPY, or an OR,
/// add or XOR with the constant 0 (MIPS `move` is `or rd, rs, zero`).
fn register_copy(op: &PcodeOp, output: &rampage_decompiler::sleigh_decode::Varnode, constant: u32) -> Option<Node> {
    let zero = |node: &rampage_decompiler::sleigh_decode::Varnode| node.space == constant && node.offset == Some(0);
    let input = match (op.name.as_str(), op.inputs.as_slice()) {
        ("COPY", [input]) => input,
        ("INT_OR" | "INT_ADD" | "INT_XOR", [input, other]) if zero(other) => input,
        ("INT_OR" | "INT_ADD" | "INT_XOR", [other, input]) if zero(other) => input,
        _ => return None,
    };
    (input.space == output.space && input.size == output.size).then_some((input.space, input.offset?, input.size))
}

/// Whether `written` and `node` share a byte.
fn overlaps(written: Node, node: Node) -> bool {
    written.0 == node.0 && written.1 < node.1 + u64::from(node.2) && node.1 < written.1 + u64::from(written.2)
}

/// Whether `outer` holds all of `node`.
fn contains(outer: Node, node: Node) -> bool {
    outer.0 == node.0 && outer.1 <= node.1 && node.1 + u64::from(node.2) <= outer.1 + u64::from(outer.2)
}

/// Whether `node` lies inside one of `registers`.
fn inside(registers: &[Node], node: Node) -> bool {
    registers.iter().any(|&(space, offset, size)| {
        space == node.0 && offset <= node.1 && node.1 + u64::from(node.2) <= offset + u64::from(size)
    })
}

/// Registers a callee preserves, in the emulation profile's spelling: a copy into one of them before a call still
/// holds after it.
fn preserved_registers(arch: Arch, pe: bool) -> Vec<String> {
    let range = |prefix: &str, numbers: std::ops::RangeInclusive<u32>| {
        numbers.map(move |number| format!("{prefix}{number}")).collect::<Vec<_>>()
    };
    match arch {
        Arch::Arm => [range("r", 4..=11), range("s", 16..=31), range("d", 8..=15)].concat(),
        Arch::Aarch64 => [range("x", 19..=28), range("d", 8..=15)].concat(),
        Arch::X86_64 => {
            let mut names: Vec<String> =
                ["RBX", "RBP", "R12", "R13", "R14", "R15"].iter().map(|name| (*name).to_owned()).collect();
            if pe {
                names.extend(["RSI", "RDI"].iter().map(|name| (*name).to_owned()));
                names.extend(range("XMM", 6..=15));
            }
            names
        }
        Arch::Mips | Arch::Mips64 => range("s", 0..=7),
        Arch::Riscv32 | Arch::Riscv64 => range("s", 1..=11),
        Arch::PowerPc | Arch::PowerPc64 => range("r", 14..=31),
        _ => Vec::new(),
    }
}

/// Registers a call returns its result in, in the emulation profile's spelling.
fn result_registers(arch: Arch) -> &'static [&'static str] {
    match arch {
        Arch::Arm => &["r0", "s0"],
        Arch::Aarch64 => &["x0", "q0"],
        Arch::X86_64 => &["RAX", "XMM0"],
        Arch::Mips | Arch::Mips64 => &["v0"],
        Arch::Riscv32 | Arch::Riscv64 => &["a0"],
        Arch::PowerPc | Arch::PowerPc64 => &["r3"],
        _ => &[],
    }
}

/// What following a register copy back found.
enum Traced {
    /// A fixed value, written by the instruction at the address.
    Value(u64),
    /// The register as the function received it, or as the call at the address returned it.
    From(Node, u64),
}

fn instruction_text(instruction: &rampage_decompiler::sleigh_decode::DecodedInstruction) -> String {
    format!("{} {}", instruction.mnemonic, instruction.operand_text).trim().to_owned()
}

impl Project {
    /// The argument registers each of `sites` (call instructions) has set in its block before the call, in
    /// register order. Sites in no discovered block, on an architecture without a register convention here, or
    /// past [`MAX_ARGUMENT_SITES`] are left out.
    pub(crate) fn call_arguments(&self, sites: &[u64]) -> Result<HashMap<u64, Vec<CallArgument>>, ApiError> {
        let binary = &self.binary;
        let Some(abi) = crate::call_abi::call_abi(binary) else { return Ok(HashMap::new()) };
        if sites.is_empty() {
            return Ok(HashMap::new());
        }
        let arm = binary.arch == Arch::Arm;
        let (mut decoder, evaluator) = emulation_setup(binary, "call argument")?;
        let slots: Vec<Slot> = abi
            .core
            .iter()
            .map(|name| (name, false))
            .chain(abi.float.iter().map(|name| (name, true)))
            .filter_map(|(name, float)| {
                decoder.register(name).map(|storage| Slot {
                    name,
                    space: storage.space,
                    offset: storage.offset,
                    size: storage.size,
                    float,
                })
            })
            .collect();
        if slots.is_empty() {
            return Ok(HashMap::new());
        }
        let returns_in_first = abi.returns_in_first && !slots[0].float;
        let analysis = self.analysis()?;
        let program = &analysis.program;
        let mut by_block: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        let mut by_function: HashMap<u64, &rampage_analysis::discover::DiscoveredFunction> = HashMap::new();
        for &site in sites.iter().take(MAX_ARGUMENT_SITES) {
            let Some(function) = analysis.function_containing(site) else { continue };
            let Some(discovered) = program.function_at(function) else { continue };
            if let Some(block) = discovered.blocks.iter().find(|block| block.start <= site && site < block.end) {
                by_block.entry(block.start).or_default().push(site);
                by_function.insert(block.start, discovered);
            }
        }
        let nodes = |decoder: &rampage_decompiler::sleigh_decode::SleighDecoder, names: &[&str]| -> Vec<Node> {
            names
                .iter()
                .filter_map(|name| decoder.register(name))
                .map(|storage| (storage.space, storage.offset, storage.size))
                .collect()
        };
        let preserved_names = preserved_registers(binary.arch, binary.format == rampage_loaders::Format::Pe);
        let preserved = nodes(&decoder, &preserved_names.iter().map(String::as_str).collect::<Vec<_>>());
        let results = nodes(&decoder, result_registers(binary.arch));
        let mut graphs = HashMap::new();
        let argument_nodes: Vec<Node> = slots.iter().map(|slot| (slot.space, slot.offset, slot.size)).collect();
        let decode = |decoder: &mut rampage_decompiler::sleigh_decode::SleighDecoder, address: u64| {
            let bytes = binary.read_to_segment_end(address)?;
            let instruction = decoder.decode_instruction(&bytes[..bytes.len().min(16)], address);
            (instruction.status == DecodeStatus::Valid && instruction.length > 0).then_some(instruction)
        };
        let result_of = |slot: Slot, call: u64, text: &str| {
            Some((call, format!("result of {call:#x}: {text}"), (slot.space, slot.offset, slot.size), None))
        };
        let mut found = HashMap::new();
        for (start, block_sites) in by_block {
            let last = block_sites.iter().copied().max().unwrap_or(start);
            if arm {
                let thumb = crate::peripherals::thumb_at(binary, &program.code_modes, start);
                decoder.set_context_variable("TMode", u32::from(thumb));
            }
            let mut state = BlockState { values: Values::new(), writes: vec![None; slots.len()] };
            // A block that begins right after a call it is the fall-through of (no jump enters it, and the call
            // returns) begins with that call's result in the first argument register, where the convention
            // returns it there.
            let entered_by_jump = program.xrefs_to(start).iter().any(|xref| xref.kind == XrefKind::Jump);
            if returns_in_first && !entered_by_jump {
                let (xrefs, by_source) = (&program.xrefs, &analysis.xrefs_by_source);
                let first = by_source.partition_point(|&index| xrefs[index].from < start.saturating_sub(16));
                let end = by_source.partition_point(|&index| xrefs[index].from < start);
                let call = by_source[first..end]
                    .iter()
                    .map(|&index| xrefs[index])
                    .filter(|xref| xref.kind == XrefKind::Call && !program.is_noreturn_call(xref.from))
                    .map(|xref| xref.from)
                    .max();
                if let Some(call) = call
                    && let Some(instruction) = decode(&mut decoder, call)
                    && call + u64::from(instruction.length) == start
                {
                    state.writes[0] = result_of(slots[0], call, &instruction_text(&instruction));
                }
            }
            let mut address = start;
            // On MIPS the instruction after a call is its delay slot: it ran before that call, not the next one.
            let mut delay_slot_of_call = false;
            for _ in 0..MAX_BLOCK_INSTRUCTIONS {
                if address > last {
                    break;
                }
                let Some(instruction) = decode(&mut decoder, address) else { break };
                let here = address;
                let text = instruction_text(&instruction);
                let call_at = instruction.pcode.iter().position(|op| matches!(op.name.as_str(), "CALL" | "CALLIND"));
                if block_sites.contains(&here) {
                    // What the call instruction itself sets before transferring (a delay slot Sleigh folds into
                    // it), and on MIPS the delay slot after it when Sleigh does not.
                    let mut at_call = state.clone();
                    let before_call = &instruction.pcode[..call_at.unwrap_or(0)];
                    let length = u64::from(instruction.length);
                    let delay = abi.delay_slot.then(|| decode(&mut decoder, here + length)).flatten();
                    match delay {
                        // Sleigh ran the delay slot inside the call's p-code: its writes are the delay slot's.
                        Some(delay) if instruction.translated_extent > instruction.length => {
                            at_call.step(&evaluator, &slots, before_call, here + length, &instruction_text(&delay));
                        }
                        Some(delay) => {
                            at_call.step(&evaluator, &slots, before_call, here, &text);
                            at_call.step(&evaluator, &slots, &delay.pcode, here + length, &instruction_text(&delay));
                        }
                        None => at_call.step(&evaluator, &slots, before_call, here, &text),
                    }
                    let mut arguments = self.listed_arguments(&decoder, &slots, &at_call);
                    let tracer = Tracer {
                        decoder: &mut decoder,
                        evaluator: &evaluator,
                        function: by_function.get(&start).copied(),
                        preserved: &preserved,
                        results: &results,
                        arm,
                        delay_slot: abi.delay_slot,
                        arguments: &argument_nodes,
                        graphs: &mut graphs,
                    };
                    tracer.follow_copies(self, here, &slots, &at_call, &mut arguments);
                    found.insert(here, arguments);
                    // Tracing decodes other blocks, which may be in the other instruction set.
                    if arm {
                        let thumb = crate::peripherals::thumb_at(binary, &program.code_modes, start);
                        decoder.set_context_variable("TMode", u32::from(thumb));
                    }
                }
                if delay_slot_of_call {
                    // Its writes are the previous call's arguments; only the values flow on.
                    evaluator.step_stores(&instruction.pcode, &mut state.values, |_, _, _, _| {});
                    delay_slot_of_call = false;
                } else {
                    state.step(&evaluator, &slots, &instruction.pcode, here, &text);
                }
                // A call in the block sets the arguments of the next one afresh, its result aside.
                if call_at.is_some() {
                    state.writes.iter_mut().for_each(|write| *write = None);
                    if returns_in_first {
                        state.writes[0] = result_of(slots[0], here, &text);
                    }
                    delay_slot_of_call = abi.delay_slot;
                }
                address += u64::from(instruction.length);
            }
        }
        Ok(found)
    }

    /// The written slots of `state`, in slot order; a wide write covering several slots (`d0`) is listed once.
    fn listed_arguments(
        &self,
        decoder: &rampage_decompiler::sleigh_decode::SleighDecoder,
        slots: &[Slot],
        state: &BlockState,
    ) -> Vec<CallArgument> {
        let mut arguments = Vec::new();
        let mut listed: Vec<(u64, (u32, u64, u32))> = Vec::new();
        for (slot, write) in slots.iter().zip(&state.writes) {
            let Some((at, text, node, _)) = write else { continue };
            if listed.contains(&(*at, *node)) {
                continue;
            }
            listed.push((*at, *node));
            let register = decoder
                .register_name(node.0, node.1, node.2)
                .filter(|(_, base)| *base == node.1)
                .map_or_else(|| slot.name.to_owned(), |(name, _)| name);
            let value = state.values.get(node).copied();
            let string = value.filter(|_| !slot.float).and_then(|value| crate::listing::string_at(&self.binary, value));
            let float = value.filter(|_| slot.float).and_then(|value| float_text(value, node.2));
            let set_by = if text.starts_with("result of ") { text.clone() } else { format!("{at:#x}: {text}") };
            arguments.push(CallArgument { register, value, string, float, set_by, from: None });
        }
        arguments
    }
}

/// Follows argument register copies back within one function (see the module documentation).
struct Tracer<'a> {
    decoder: &'a mut rampage_decompiler::sleigh_decode::SleighDecoder,
    evaluator: &'a Evaluator<'a>,
    function: Option<&'a rampage_analysis::discover::DiscoveredFunction>,
    preserved: &'a [Node],
    results: &'a [Node],
    arm: bool,
    delay_slot: bool,
    /// Argument registers: what a function receives in them is a parameter.
    arguments: &'a [Node],
    graphs: &'a mut HashMap<u64, Option<BlockGraph>>,
}

impl Tracer<'_> {
    /// Gives each argument whose value is not fixed in its block, and which the block set by a register copy, the
    /// value or origin that copy's source has.
    fn follow_copies(
        mut self,
        project: &Project,
        site: u64,
        slots: &[Slot],
        state: &BlockState,
        arguments: &mut [CallArgument],
    ) {
        let Some(function) = self.function else { return };
        for (slot, write) in slots.iter().zip(&state.writes) {
            let Some((at, _, node, Some(source))) = write else { continue };
            let Some(argument) =
                arguments.iter_mut().find(|argument| argument.set_by.starts_with(&format!("{at:#x}: ")))
            else {
                continue;
            };
            if argument.value.is_some() {
                continue;
            }
            let Some(block) = function.blocks.iter().find(|block| block.start <= site && site < block.end) else {
                continue;
            };
            // A copy in the call's delay slot ran before the call: what its source holds there is what it held
            // just before the call instruction.
            match self.trace(project, function, *source, block.start, (*at).min(site)) {
                Some(Traced::Value(value)) => {
                    argument.value = Some(value);
                    argument.string = if slot.float { None } else { crate::listing::string_at(&project.binary, value) };
                    argument.float = if slot.float { float_text(value, node.2) } else { None };
                }
                Some(Traced::From(origin, address)) => {
                    let name = self
                        .decoder
                        .register_name(origin.0, origin.1, origin.2)
                        .filter(|(_, base)| *base == origin.1)
                        .map(|(name, _)| name);
                    if let Some(name) = name {
                        argument.from = Some(format!("{name}@{address:#x}"));
                    }
                }
                None => {}
            }
        }
    }

    /// What `node` holds just before `before` in the block at `start`: followed through register copies, and back
    /// into the block's immediate dominator when no block between the two writes it.
    fn trace(
        &mut self,
        project: &Project,
        function: &rampage_analysis::discover::DiscoveredFunction,
        mut node: Node,
        mut start: u64,
        mut before: u64,
    ) -> Option<Traced> {
        let mut copies = 0;
        let mut blocks = 1;
        loop {
            match self.last_write(project, node, start, before)? {
                LastWrite::Value(value) => return Some(Traced::Value(value)),
                LastWrite::Copy(source, at) => {
                    copies += 1;
                    if copies > MAX_TRACE_COPIES {
                        return None;
                    }
                    node = source;
                    before = at;
                }
                LastWrite::Result(call) => return Some(Traced::From(node, call)),
                LastWrite::Unknown => return None,
                LastWrite::None => {
                    if start == function.address {
                        // A parameter: an argument register, in an entry block no jump returns to.
                        let graph = self.graph(project, function)?;
                        let reentered = graph.index(start).is_none_or(|entry| !graph.predecessors[entry].is_empty());
                        return (!reentered && inside(self.arguments, node))
                            .then_some(Traced::From(node, function.address));
                    }
                    let (dominator, between) = {
                        let graph = self.graph(project, function)?;
                        let block = graph.index(start)?;
                        let dominator = graph.idom[block]?;
                        // Every block on a path from the dominator to this one: each must leave the register alone.
                        let between: Vec<(u64, u64)> = graph
                            .between(dominator, block)?
                            .into_iter()
                            .map(|index| (graph.starts[index], graph.ends[index]))
                            .collect();
                        ((graph.starts[dominator], graph.ends[dominator]), between)
                    };
                    blocks += between.len() + 1;
                    if blocks > MAX_TRACE_BLOCKS {
                        return None;
                    }
                    for (from, to) in between {
                        if !matches!(self.last_write(project, node, from, to)?, LastWrite::None) {
                            return None;
                        }
                    }
                    (start, before) = dominator;
                }
            }
        }
    }

    /// The function's block graph, built once per request.
    fn graph(
        &mut self,
        project: &Project,
        function: &rampage_analysis::discover::DiscoveredFunction,
    ) -> Option<&BlockGraph> {
        if !self.graphs.contains_key(&function.address) {
            let graph = self.build_graph(project, function);
            self.graphs.insert(function.address, graph);
        }
        self.graphs.get(&function.address)?.as_ref()
    }

    /// Blocks and edges (fall-through, jumps, switch cases) of `function`, with immediate dominators; none for a
    /// function too large, or with a block a jump from outside it enters.
    fn build_graph(
        &mut self,
        project: &Project,
        function: &rampage_analysis::discover::DiscoveredFunction,
    ) -> Option<BlockGraph> {
        if function.blocks.len() > MAX_GRAPH_BLOCKS {
            return None;
        }
        let analysis = project.analysis().ok()?;
        let program = &analysis.program;
        let mut order: Vec<&rampage_analysis::discover::Block> = function.blocks.iter().collect();
        order.sort_by_key(|block| block.start);
        let starts: Vec<u64> = order.iter().map(|block| block.start).collect();
        let ends: Vec<u64> = order.iter().map(|block| block.end).collect();
        let index = |address: u64| starts.binary_search(&address).ok();
        let containing = |address: u64| {
            let at = starts.partition_point(|&start| start <= address).checked_sub(1)?;
            (address < ends[at]).then_some(at)
        };
        let mut successors: Vec<Vec<usize>> = vec![Vec::new(); starts.len()];
        for (at, block) in order.iter().enumerate() {
            if self.arm {
                let thumb = crate::peripherals::thumb_at(&project.binary, &program.code_modes, block.start);
                self.decoder.set_context_variable("TMode", u32::from(thumb));
            }
            let mut address = block.start;
            let mut last = None;
            for _ in 0..MAX_BLOCK_INSTRUCTIONS {
                if address >= block.end {
                    break;
                }
                let instruction = self.decode(project, address)?;
                last = Some((address, instruction.pcode));
                address += u64::from(instruction.length);
            }
            // A block longer than that is not read to its end: its edges are not known.
            if address < block.end {
                return None;
            }
            // A call that never returns (a throw, abort) ends its block without falling into the next.
            let falls = last.is_some_and(|(at, pcode)| {
                (!pcode.iter().any(|op| matches!(op.name.as_str(), "BRANCH" | "BRANCHIND" | "RETURN"))
                    || pcode.iter().any(|op| op.name == "CBRANCH"))
                    && !program.is_noreturn_call(at)
            });
            if falls && let Some(next) = index(block.end) {
                successors[at].push(next);
            }
        }
        for xref in &program.xrefs {
            if xref.kind != XrefKind::Jump {
                continue;
            }
            let Some(to) = index(xref.to) else { continue };
            // A jump into the function from elsewhere is an entry this graph does not see.
            successors[containing(xref.from)?].push(to);
        }
        for switch in &function.switches {
            let from = containing(switch.jump)?;
            for case in &switch.cases {
                if let Some(to) = index(*case) {
                    successors[from].push(to);
                }
            }
        }
        let mut predecessors: Vec<Vec<usize>> = vec![Vec::new(); starts.len()];
        for (from, targets) in successors.iter().enumerate() {
            for &to in targets {
                if !predecessors[to].contains(&from) {
                    predecessors[to].push(from);
                }
            }
        }
        let entry = index(function.address)?;
        let idom = dominators(entry, &successors, &predecessors);
        Some(BlockGraph { starts, ends, predecessors, idom })
    }

    fn decode(
        &mut self,
        project: &Project,
        address: u64,
    ) -> Option<rampage_decompiler::sleigh_decode::DecodedInstruction> {
        let bytes = project.binary.read_to_segment_end(address)?;
        let instruction = self.decoder.decode_instruction(&bytes[..bytes.len().min(16)], address);
        (instruction.status == DecodeStatus::Valid && instruction.length > 0).then_some(instruction)
    }

    /// The last write to `node` in the block at `start` before `before`, as the block computes it from its start.
    fn last_write(&mut self, project: &Project, node: Node, start: u64, before: u64) -> Option<LastWrite> {
        if self.arm {
            let analysis = project.analysis().ok()?;
            let thumb = crate::peripherals::thumb_at(&project.binary, &analysis.program.code_modes, start);
            self.decoder.set_context_variable("TMode", u32::from(thumb));
        }
        let mut values = Values::new();
        let mut last = LastWrite::None;
        let mut conditional_write = false;
        let mut pending_call: Option<u64> = None;
        let mut folded_delay = false;
        let mut address = start;
        for _ in 0..MAX_BLOCK_INSTRUCTIONS {
            if address >= before {
                break;
            }
            let instruction = self.decode(project, address)?;
            let here = address;
            address += u64::from(instruction.length);
            if std::mem::take(&mut folded_delay) {
                // A delay slot Sleigh already ran inside the call before it: its values only.
                self.evaluator.step_stores(&instruction.pcode, &mut values, |_, _, _, _| {});
                continue;
            }
            let mut written = None;
            let mut partial = false;
            let mut call = false;
            // A write after a branch inside the instruction (ARM conditional execution) may not happen.
            let mut conditional = false;
            for op in &instruction.pcode {
                call |= matches!(op.name.as_str(), "CALL" | "CALLIND");
                if let Some(output) = &op.output
                    && let Some(offset) = output.offset
                    && overlaps((output.space, offset, output.size), node)
                {
                    let output_node = (output.space, offset, output.size);
                    // A write to part of the register (`s17` of `d8`, `bh` of `rbx`) leaves it neither copied nor
                    // known; a copy into a register holding it (`d8` holding `s17`) copies the same part of the
                    // source.
                    partial = !contains(output_node, node);
                    written = Some(
                        register_copy(op, output, self.evaluator.constant_space())
                            .map(|source| (source.0, source.1 + node.1.saturating_sub(offset), node.2))
                            .filter(|source| *source != node && !conditional && !partial),
                    );
                    conditional_write = conditional;
                }
                conditional |= op.name == "CBRANCH";
            }
            self.evaluator.step_stores(&instruction.pcode, &mut values, |_, _, _, _| {});
            if let Some(copy) = written {
                last = match (copy, self.evaluator.register_value(node, &values)) {
                    _ if conditional_write || partial => LastWrite::Unknown,
                    (_, Some(value)) => LastWrite::Value(value),
                    (Some(source), None) => LastWrite::Copy(source, here),
                    (None, None) => LastWrite::Unknown,
                };
            }
            // On MIPS the instruction after a call (its delay slot) runs before the callee: the call's effect on
            // the register comes after it, or here when Sleigh folded the delay slot into the call.
            let mut called = pending_call.take();
            if call {
                if !self.delay_slot {
                    called = Some(here);
                } else if instruction.translated_extent > instruction.length {
                    called = Some(here);
                    folded_delay = true;
                } else {
                    pending_call = Some(here);
                }
            }
            if let Some(call) = called
                && !inside(self.preserved, node)
            {
                last = if inside(self.results, node) { LastWrite::Result(call) } else { LastWrite::Unknown };
            }
        }
        // Read only part of the way: a write after that is not seen. (A call whose delay slot lies at or past
        // `before` has not run yet: the delay slot is where the copy being traced is.)
        if address < before {
            return Some(LastWrite::Unknown);
        }
        Some(last)
    }
}

/// A function's blocks in address order, their predecessors and immediate dominators (`None`: the entry, or a block
/// the entry does not reach).
struct BlockGraph {
    starts: Vec<u64>,
    ends: Vec<u64>,
    predecessors: Vec<Vec<usize>>,
    idom: Vec<Option<usize>>,
}

impl BlockGraph {
    fn index(&self, start: u64) -> Option<usize> {
        self.starts.binary_search(&start).ok()
    }

    /// The blocks other than `dominator` that lie on a path from it to `block`: those `block` is reached from
    /// backwards without passing `dominator`, `block` itself when it is in a loop that avoids `dominator` (what its
    /// end writes reaches its start again). None when one of them is the function's entry or unreachable.
    fn between(&self, dominator: usize, block: usize) -> Option<Vec<usize>> {
        let mut seen = vec![false; self.starts.len()];
        seen[dominator] = true;
        let mut queue: Vec<usize> = self.predecessors[block].clone();
        let mut found = Vec::new();
        while let Some(at) = queue.pop() {
            if std::mem::replace(&mut seen[at], true) {
                continue;
            }
            self.idom[at]?;
            found.push(at);
            if found.len() > MAX_TRACE_BLOCKS {
                return None;
            }
            queue.extend(self.predecessors[at].iter().copied());
        }
        Some(found)
    }
}

/// Immediate dominators from `entry` (Cooper, Harvey and Kennedy's iteration over reverse postorder).
fn dominators(entry: usize, successors: &[Vec<usize>], predecessors: &[Vec<usize>]) -> Vec<Option<usize>> {
    let count = successors.len();
    let mut postorder = Vec::with_capacity(count);
    let mut visited = vec![false; count];
    let mut stack = vec![(entry, 0usize)];
    visited[entry] = true;
    while let Some((node, child)) = stack.pop() {
        if let Some(&next) = successors[node].get(child) {
            stack.push((node, child + 1));
            if !visited[next] {
                visited[next] = true;
                stack.push((next, 0));
            }
        } else {
            postorder.push(node);
        }
    }
    let mut rank = vec![usize::MAX; count];
    for (position, &node) in postorder.iter().enumerate() {
        rank[node] = position;
    }
    let mut idom: Vec<Option<usize>> = vec![None; count];
    idom[entry] = Some(entry);
    let mut changed = true;
    while changed {
        changed = false;
        for &node in postorder.iter().rev().filter(|&&node| node != entry) {
            let mut chosen: Option<usize> = None;
            for &previous in &predecessors[node] {
                if idom[previous].is_none() {
                    continue;
                }
                chosen = Some(match chosen {
                    None => previous,
                    Some(mut a) => {
                        let mut b = previous;
                        while a != b {
                            while rank[a] < rank[b] {
                                a = idom[a].expect("processed");
                            }
                            while rank[b] < rank[a] {
                                b = idom[b].expect("processed");
                            }
                        }
                        a
                    }
                });
            }
            if chosen.is_some() && idom[node] != chosen {
                idom[node] = chosen;
                changed = true;
            }
        }
    }
    idom[entry] = None;
    idom
}

/// The last write to a register in a block before a point.
enum LastWrite {
    /// Not written there.
    None,
    /// Set to a fixed value.
    Value(u64),
    /// Copied from another register by the instruction at the address.
    Copy(Node, u64),
    /// The result of the call at the address.
    Result(u64),
    /// Written with a value not known here, or lost at a call.
    Unknown,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 0 -> 1 -> {2, 3} -> 4, and 4 -> 4 (a loop on itself): 4's dominator is 1, the blocks between are 2 and 3,
    /// and the loop puts 4 itself among them.
    #[test]
    fn blocks_between_a_dominator_include_a_loop_back_into_the_block() {
        let successors = vec![vec![1], vec![2, 3], vec![4], vec![4], vec![4]];
        let mut predecessors = vec![Vec::new(); 5];
        for (from, targets) in successors.iter().enumerate() {
            for &to in targets {
                predecessors[to].push(from);
            }
        }
        let idom = dominators(0, &successors, &predecessors);
        assert_eq!(idom, [None, Some(0), Some(1), Some(1), Some(1)]);
        let graph = BlockGraph { starts: (0..5).collect(), ends: (1..6).collect(), predecessors, idom };
        let mut between = graph.between(1, 4).unwrap();
        between.sort_unstable();
        assert_eq!(between, [2, 3, 4]);
        assert_eq!(graph.between(0, 1).unwrap(), Vec::<usize>::new());
    }

    #[test]
    fn floats_read_at_their_width() {
        assert_eq!(float_text(0x3f80_0000, 4).as_deref(), Some("1.0"));
        assert_eq!(float_text(0x4000_0000_0000_0000, 8).as_deref(), Some("2.0"));
        assert_eq!(float_text(1, 2), None);
    }
}

/// The same constructor call (`this`, "plain", 32, 22050.0, 0.25) in the x86-64 and AArch64 builds of
/// tests/fixtures/src/vcall-classes.cpp: floats are set by a 32-bit write to the low part of a vector register.
#[cfg(test)]
mod fixture_tests {
    use crate::Project;

    fn arguments(fixture: &str, site: u64) -> Vec<super::CallArgument> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin").join(fixture);
        let project = Project::new(rampage_loaders::Binary::open(path).unwrap());
        project.call_arguments(&[site]).unwrap().remove(&site).unwrap()
    }

    #[test]
    fn x86_64_and_aarch64_floats_read_their_low_lanes() {
        let x64 = arguments("vcall-classes-x64.elf", 0x20147d);
        let arm64 = arguments("vcall-classes-arm64.elf", 0x21046c);
        let by_register = |arguments: &[super::CallArgument], name: &str| {
            arguments.iter().find(|argument| argument.register == name).cloned().unwrap_or_else(|| {
                panic!("{name} in {arguments:#?}");
            })
        };
        // movss writes the low 32 bits, then clears the rest: the low write is the argument.
        assert_eq!(by_register(&x64, "XMM0_Da").float.as_deref(), Some("22050.0"));
        assert_eq!(by_register(&x64, "XMM1_Da").float.as_deref(), Some("0.25"));
        assert_eq!(by_register(&x64, "RSI").string.as_deref(), Some("plain"));
        assert_eq!(by_register(&x64, "RDX").value, Some(32));
        // fmov s1, #imm and fmov s0, w8 (w8 built by mov and movk) are named and read at 32 bits.
        assert_eq!(by_register(&arm64, "s1").float.as_deref(), Some("0.25"));
        assert_eq!(by_register(&arm64, "s0").float.as_deref(), Some("22050.0"));
        assert_eq!(by_register(&arm64, "x1").string.as_deref(), Some("plain"));
        assert_eq!(by_register(&arm64, "x2").value, Some(32));
        assert!(arm64.iter().chain(&x64).all(|argument| !argument.register.contains(':')), "{arm64:#?}");
    }

    /// tests/fixtures/src/float-args.cpp: every argument of the constructor calls is a copy of a callee-saved
    /// register, kept across other calls.
    #[test]
    fn copies_of_callee_saved_registers_reach_their_origins() {
        const MAKE_VOICE: u64 = 0x20174;
        const SCALED_CALL: u64 = 0x2018c;
        let by_register = |arguments: &[super::CallArgument], name: &str| {
            arguments.iter().find(|argument| argument.register == name).cloned().unwrap_or_else(|| {
                panic!("{name} in {arguments:#?}");
            })
        };
        // make_voice's parameters (r0-r2, s0) and scaled()'s result, through r4-r6, s16 and s18 across two calls.
        let made = arguments("float-args-arm.elf", 0x201b0);
        let from = |name: &str| by_register(&made, name).from;
        assert_eq!(from("r0"), Some(format!("r0@{MAKE_VOICE:#x}")), "{made:#?}");
        assert_eq!(from("r1"), Some(format!("r1@{MAKE_VOICE:#x}")));
        assert_eq!(from("r2"), Some(format!("r2@{MAKE_VOICE:#x}")));
        assert_eq!(from("s0"), Some(format!("s0@{SCALED_CALL:#x}")));
        assert_eq!(from("s1"), Some(format!("s0@{MAKE_VOICE:#x}")));
        assert!(made.iter().all(|argument| argument.value.is_none()), "{made:#?}");
        // pair's second construction: literal-pool floats loaded into s16 and s18 before two calls.
        let second = arguments("float-args-arm.elf", 0x20214);
        assert_eq!(by_register(&second, "s0").float.as_deref(), Some("44100.0"), "{second:#?}");
        assert_eq!(by_register(&second, "s1").float.as_deref(), Some("0.3"));
        assert_eq!(by_register(&second, "r1").string.as_deref(), Some("right"));
        assert_eq!(by_register(&second, "r2").value, Some(64));
        assert!(second.iter().all(|argument| argument.from.is_none()), "{second:#?}");
    }

    fn register(arguments: &[super::CallArgument], name: &str) -> super::CallArgument {
        arguments
            .iter()
            .find(|argument| argument.register == name)
            .cloned()
            .unwrap_or_else(|| panic!("{name} in {arguments:#?}"))
    }

    /// tests/fixtures/src/call-copies.c on MIPS: `jal alloc; move s0, a0; move s1, v0; jal keep; move a0, v0`. The
    /// delay-slot copy into keep's a0 ran before keep, so it is alloc's result, not keep's; fill's a0 is alloc's
    /// result kept in s1 across keep, and its a2 the parameter copied into s0 in alloc's delay slot.
    #[test]
    fn a_mips_delay_slot_copy_takes_the_previous_calls_result() {
        const FRESH: u64 = 0x20180;
        const ALLOC_CALL: u64 = 0x20190;
        let keep = arguments("call-copies-mips.elf", 0x2019c);
        let first = register(&keep, "a0");
        assert!(first.set_by.starts_with("0x201a0: "), "{keep:#?}");
        assert_eq!(first.from, Some(format!("v0@{ALLOC_CALL:#x}")), "{keep:#?}");
        let fill = arguments("call-copies-mips.elf", 0x201ac);
        assert_eq!(register(&fill, "a0").from, Some(format!("v0@{ALLOC_CALL:#x}")), "{fill:#?}");
        assert_eq!(register(&fill, "a1").value, Some(0));
        assert_eq!(register(&fill, "a2").from, Some(format!("a0@{FRESH:#x}")), "{fill:#?}");
    }

    /// `branches(which, size)`: size goes into a callee-saved register in the entry block, then through an if/else
    /// whose arms both call but leave it alone (first fill: the parameter), then through an arm that reloads it
    /// (second fill: nothing known). On MIPS the heap address in s2 crosses that arm too.
    #[test]
    fn a_copy_crosses_branches_that_leave_the_register_alone() {
        for (fixture, entry, first, second, size) in [
            ("call-copies-mips.elf", 0x201cc_u64, 0x20220_u64, 0x20250_u64, "a2"),
            ("call-copies-arm.elf", 0x201d4, 0x20210, 0x20240, "r2"),
        ] {
            let parameter = if size == "a2" { "a1" } else { "r1" };
            let kept = arguments(fixture, first);
            assert_eq!(register(&kept, size).from, Some(format!("{parameter}@{entry:#x}")), "{fixture}: {kept:#?}");
            let changed = arguments(fixture, second);
            let reloaded = register(&changed, size);
            assert_eq!((reloaded.value, reloaded.from.as_deref()), (None, None), "{fixture}: {changed:#?}");
        }
        let changed = arguments("call-copies-mips.elf", 0x20250);
        assert_eq!(register(&changed, "a0").value, Some(0x302b0), "{changed:#?}");
    }

    /// A32 `fresh`: fill's r0 is alloc's result kept in r5 across keep, its r2 the parameter kept in r4.
    #[test]
    fn an_arm_result_and_parameter_survive_a_call_in_callee_saved_registers() {
        let fill = arguments("call-copies-arm.elf", 0x201c8);
        assert_eq!(register(&fill, "r0").from, Some("r0@0x201b0".to_owned()), "{fill:#?}");
        assert_eq!(register(&fill, "r2").from, Some("r0@0x201a8".to_owned()), "{fill:#?}");
    }

    /// VFP aliases: `vmov.f64 d8, d1; vmov.f32 s0, s17` passes s3 (s17 is d8's upper half, d1's is s3), and
    /// `vmov.f64 d8, d2; vmov.f32 s17, s6; vmov.f64 d0, d8` passes a d8 no longer a copy of d2.
    #[test]
    fn a_vfp_copy_follows_the_same_half_and_a_partial_write_ends_it() {
        let halves = arguments("call-copies-arm.elf", 0x20290);
        assert_eq!(register(&halves, "s0").from, Some("s3@0x20280".to_owned()), "{halves:#?}");
        let part = arguments("call-copies-arm.elf", 0x202b0);
        let wide = register(&part, "d0");
        assert_eq!((wide.value, wide.from.as_deref()), (None, None), "{part:#?}");
    }

    /// `jalr $25` with `addiu $4, ...` in its delay slot: the delay slot sets the call's first argument.
    #[test]
    fn a_mips_delay_slot_sets_the_call_arguments() {
        let arguments = arguments("hello-mips.elf", 0x2049c);
        let first = arguments.iter().find(|argument| argument.register == "a0").expect("a0");
        assert!(first.set_by.starts_with("0x204a0: "), "{arguments:#?}");
    }
}
