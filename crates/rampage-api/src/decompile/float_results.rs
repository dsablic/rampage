//! Which functions return a float or a double, from their callers, for hard-float 32-bit ARM ELF. A function that
//! stores its result and also leaves it in `s0` reads as `void` from its own code alone: `s0` might be scratch. A
//! caller that reads `s0` after the call before anything writes it settles it, since a call may clobber `s0`
//! (AAPCS-VFP), so what it holds there is the callee's result. So does one that leaves `s0` alone up to its next call
//! or tail call, where the function called there takes a float in `s0`: its own code reads the register before writing
//! it, or passes it on to one that does, or it is an import the C library's prototypes say so of. A double in `d0`,
//! which is `s0` and `s1`, is found the same way. Where a caller reads `s1` by itself too, the result is two floats,
//! which no one value is, and nothing is said. Only straight-line code after a direct call is read; a result that is
//! only returned again, one passed on to a call through a pointer, and one of a function called through a pointer only,
//! are not found.
//!
//! The other way round, a function whose last call returns a float ends with that in `s0`, as if it returned it. Where
//! every caller is known (no pointer to the function, no export) and none can read `s0` after the call, it does not.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use rampage_analysis::discover::XrefKind;
use rampage_arch::Arch;
use rampage_decompiler::sleigh_decode::{DecodeStatus, DecodedInstruction, PcodeOp, SleighDecoder, Varnode};
use rampage_decompiler::worker::WorkerOperation;

use crate::Project;

/// Call sites read for one function.
const MAX_SITES: usize = 256;
/// Instructions read after one call.
const MAX_INSTRUCTIONS: usize = 16;
/// Instructions read after `s0` was, for a use of `s1`.
const MAX_LATER: usize = 256;
/// Functions a value is followed through, each passing it on in place to the next.
const MAX_PASSED: usize = 4;
/// Callers looked at in turn, where each ends with `s0` as the one before left it.
const MAX_CALLERS: usize = 4;

/// `ResultRegister` operations for those of `functions` whose callers read `s0` or `d0` as their result, and
/// `IgnoredResult` ones for those whose callers are known not to.
pub(super) fn plan(project: &Project, functions: &[u64]) -> Vec<WorkerOperation> {
    let binary = &project.binary;
    if binary.arch != Arch::Arm || !crate::evaluate::elf_arm_hard_float(binary) {
        return Vec::new();
    }
    let Ok(analysis) = project.analysis() else { return Vec::new() };
    let program = &analysis.program;
    let mut reader = None;
    let mut operations = Vec::new();
    for &address in functions {
        let references = program.xrefs_to(address);
        if references.iter().all(|xref| xref.kind == XrefKind::Data) {
            continue;
        }
        let sites = references.iter().filter(|xref| xref.kind == XrefKind::Call).map(|xref| xref.from);
        if reader.is_none() {
            let Ok((decoder, evaluator)) = crate::peripherals::emulation_setup(binary, "float result") else { break };
            let (Some(space), Some(s0)) = (evaluator.register_space(), decoder.register("s0")) else { break };
            let s0 = s0.offset;
            let imports = rampage_analysis::functions::stub_names(binary).into_iter().collect();
            let handlers = super::handlers::vector_handlers(binary, program);
            let (taken, ignored) = (HashMap::new(), HashMap::new());
            reader = Some(Reader { project, program, decoder, space, s0, imports, handlers, taken, ignored });
        }
        let Some(reader) = reader.as_mut() else { break };
        // One caller that takes two floats outweighs any number that use the first only, and callers that differ on
        // whether it is a float or a double say nothing.
        let mut found: Vec<Read> =
            sites.take(MAX_SITES).map(|site| reader.result_read(site)).filter(|&read| read != Read::No).collect();
        found.dedup();
        let register = match found[..] {
            [Read::Single] => Some("s0"),
            [Read::Double] => Some("d0"),
            _ => None,
        };
        if let Some(register) = register {
            operations.push(WorkerOperation::ResultRegister { address, register: register.to_owned() });
        } else if found.is_empty() && reader.is_ignored(address, 0) {
            // `d0` is `s0` and `s1`.
            operations.push(WorkerOperation::IgnoredResult { address, register: "d0".to_owned() });
        }
    }
    operations
}

/// The start of the discovered block holding `site`, where its instruction mode is known.
pub(super) fn mode_start(project: &Project, site: u64) -> u64 {
    let Ok(analysis) = project.analysis() else { return site };
    analysis
        .function_containing(site)
        .and_then(|function| analysis.program.function_at(function))
        .and_then(|function| function.blocks.iter().find(|block| block.start <= site && site < block.end))
        .map_or(site, |block| block.start)
}

/// What the code after a call says about the function called.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Read {
    /// It reads `s0` before writing it or branching away, or passes it on to a function that takes a float there.
    Single,
    /// It reads `d0` first, or passes it on to a function that takes a double there.
    Double,
    /// It reads `s1` too: two floats come back (`float _Complex`, `struct { float x, y; }`), or a double by halves.
    Wide,
    /// It says nothing, or whether it reads `s1` later is not known.
    No,
}

/// What a function does with one float register its caller left something in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Taken {
    /// It reads the register as a float before writing it: a parameter.
    Float,
    /// It reads it as the first half of `d0`: a double.
    Double,
    /// It reads it as another part of something wider.
    Wider,
    /// It writes it first, or never uses it.
    Unread,
    /// No read was found, but there is more code than is read, or a path leaves for an unknown place.
    Unknown,
}

/// Reads code around calls. The decoder's instruction mode is that of the code read last.
struct Reader<'a> {
    project: &'a Project,
    program: &'a rampage_analysis::discover::Program,
    decoder: SleighDecoder,
    /// The register space, and where `s0` is in it.
    space: u32,
    s0: u64,
    imports: BTreeMap<u64, String>,
    /// The functions only the processor calls, which takes no result.
    handlers: BTreeSet<u64>,
    /// What functions do with a register, by entry and register offset.
    taken: HashMap<(u64, u64), Taken>,
    /// Whether no caller reads what functions leave in `s0` and `s1`, by entry.
    ignored: HashMap<u64, bool>,
}

impl Reader<'_> {
    /// Whether `node` holds any of the float register at `start`.
    fn touches(&self, node: &Varnode, start: u64) -> bool {
        node.space == self.space && node.offset.is_some_and(|at| at < start + 4 && start < at + u64::from(node.size))
    }

    fn is_float(&self, node: &Varnode, start: u64) -> bool {
        node.space == self.space && node.offset == Some(start) && node.size == 4
    }

    /// Whether `node` holds the float register at `start` and the next one, as a double does.
    fn is_double(&self, node: &Varnode, start: u64) -> bool {
        node.space == self.space && node.offset == Some(start) && node.size == 8
    }

    /// Makes the decoder read code as at `address`, a function's or a discovered block's start.
    fn set_mode(&mut self, address: u64) {
        let thumb = crate::peripherals::thumb_at(&self.project.binary, &self.program.code_modes, address);
        self.decoder.set_context_variable("TMode", u32::from(thumb));
    }

    fn decode(&mut self, address: u64) -> Option<DecodedInstruction> {
        let bytes = self.project.binary.read_to_segment_end(address)?;
        let instruction = self.decoder.decode_instruction(&bytes[..bytes.len().min(16)], address);
        (instruction.status == DecodeStatus::Valid && instruction.length != 0).then_some(instruction)
    }

    /// What the code after the call at `site` reads as its result.
    fn result_read(&mut self, site: u64) -> Read {
        self.set_mode(mode_start(self.project, site));
        let mut address = site;
        let (s0, s1) = (self.s0, self.s0 + 4);
        // Whether `s1` may still hold what the call left there.
        let mut other = true;
        for index in 0..=MAX_INSTRUCTIONS {
            let Some(instruction) = self.decode(address) else { return Read::No };
            address += u64::from(instruction.length);
            let has = |name: &str| instruction.pcode.iter().any(|op| op.name == name);
            if index == 0 {
                // A conditional call (`blne f`) may not have run: s0 may still hold what the caller put there. After a
                // tail call (`b f`) comes another function.
                if has("CBRANCH") || !has("CALL") {
                    return Read::No;
                }
                continue;
            }
            for op in &instruction.pcode {
                let wide = |input: &Varnode| self.touches(input, s1) && !self.is_double(input, s0);
                if other && !first_lane(&instruction) && op.inputs.iter().any(wide) {
                    return Read::Wide;
                }
                if op.inputs.iter().any(|input| self.is_float(input, s0)) {
                    // The rest of this instruction (`vmov r0, r1, d0` reads a double as its halves), then all the code
                    // after it.
                    let later = instruction.pcode.iter().flat_map(|op| &op.inputs).any(|node| self.touches(node, s1));
                    let mut outputs = instruction.pcode.iter().filter_map(|op| op.output.as_ref());
                    if other && later {
                        return Read::Wide;
                    }
                    if !other || outputs.any(|node| self.touches(node, s1)) {
                        return Read::Single;
                    }
                    return match self.read_later(instruction.address, s1) {
                        Some(true) => Read::Wide,
                        Some(false) => Read::Single,
                        None => Read::No,
                    };
                }
                // Unless an instruction reads the one half only, where its p-code reads both.
                if other && !first_lane(&instruction) && op.inputs.iter().any(|input| self.is_double(input, s0)) {
                    return Read::Double;
                }
                // Any other overlap (a write of s0 or d0, a vector read) says nothing.
                if op.inputs.iter().chain(&op.output).any(|node| self.touches(node, s0)) {
                    return Read::No;
                }
                if op.output.as_ref().is_some_and(|out| self.touches(out, s1)) && !has("CBRANCH") {
                    other = false;
                }
                match op.name.as_str() {
                    // The next function called finds s0 as this one left it.
                    "CALL" | "BRANCH" => {
                        return match self.callee(&instruction, op) {
                            Some(callee) => self.passed_on(callee, other),
                            None => Read::No,
                        };
                    }
                    "CALLIND" | "BRANCHIND" | "RETURN" => return Read::No,
                    _ => {}
                }
            }
        }
        Read::No
    }

    /// The function a call or a jump of `instruction` goes to.
    fn callee(&self, instruction: &DecodedInstruction, op: &PcodeOp) -> Option<u64> {
        let target = op.inputs.first().filter(|input| input.space == instruction.code_space)?.offset?;
        let known = op.name == "CALL" || self.imports.contains_key(&target);
        (known || self.program.function_at(target).is_some()).then_some(target)
    }

    /// What a call of `callee` with `s0` as an earlier call left it, and `s1` too if `other`, says of that call.
    fn passed_on(&mut self, callee: u64, other: bool) -> Read {
        match self.takes(callee, self.s0, 0) {
            Taken::Float => {}
            Taken::Double if other => return Read::Double,
            _ => return Read::No,
        }
        if !other {
            return Read::Single;
        }
        match self.takes(callee, self.s0 + 4, 0) {
            Taken::Float | Taken::Double | Taken::Wider => Read::Wide,
            Taken::Unread => Read::Single,
            Taken::Unknown => Read::No,
        }
    }

    /// What the function at `entry` does with what its caller left in `register`.
    fn takes(&mut self, entry: u64, register: u64, depth: usize) -> Taken {
        if let Some(&taken) = self.taken.get(&(entry, register)) {
            return taken;
        }
        if let Some(name) = self.imports.get(&entry) {
            return import_takes(name, ((register - self.s0) / 4) as usize);
        }
        // One that calls itself says nothing new.
        self.taken.insert((entry, register), Taken::Unread);
        let taken = self.takes_in_code(entry, register, depth);
        self.taken.insert((entry, register), taken);
        taken
    }

    fn takes_in_code(&mut self, entry: u64, register: u64, depth: usize) -> Taken {
        self.set_mode(entry);
        let (mut float, mut double) = (false, false);
        let mut passed = BTreeSet::new();
        let known = self.walk(entry, &mut |reader, instruction, op| {
            if op.inputs.iter().any(|input| reader.touches(input, register)) {
                // `first_lane` is about the lane s0 is.
                let lane = register == reader.s0 && first_lane(instruction);
                if lane || op.inputs.iter().any(|input| reader.is_float(input, register)) {
                    float = true;
                } else if op.inputs.iter().any(|input| reader.is_double(input, register)) {
                    double = true;
                } else {
                    return Step::Stop;
                }
                return Step::End;
            }
            if matches!(op.name.as_str(), "CALL" | "BRANCH")
                && let Some(callee) = reader.callee(instruction, op)
                && callee != entry
            {
                passed.insert(callee);
                return Step::End;
            }
            reader.passes(op, register)
        });
        match known {
            Walk::Stopped => return Taken::Wider,
            _ if float && double => return Taken::Wider,
            _ if float => return Taken::Float,
            _ if double => return Taken::Double,
            Walk::Known | Walk::Unknown => {}
        }
        if depth < MAX_PASSED {
            for callee in passed {
                let taken = self.takes(callee, register, depth + 1);
                if matches!(taken, Taken::Float | Taken::Double | Taken::Wider) {
                    return taken;
                }
            }
        }
        if known == Walk::Known { Taken::Unread } else { Taken::Unknown }
    }

    /// Whether every caller of `function` is known and none reads what it leaves in `s0` or `s1`.
    fn is_ignored(&mut self, function: u64, depth: usize) -> bool {
        if self.handlers.contains(&function) {
            return true;
        }
        if let Some(&ignored) = self.ignored.get(&function) {
            return ignored;
        }
        // A cycle of callers adds none; a later no takes back what rested on this.
        self.ignored.insert(function, true);
        let ignored = depth <= MAX_CALLERS && self.callers_ignore(function, depth);
        if !ignored {
            self.ignored.retain(|_, ignored| !*ignored);
            self.ignored.insert(function, false);
        }
        ignored
    }

    fn callers_ignore(&mut self, function: u64, depth: usize) -> bool {
        let binary = &self.project.binary;
        let named = |address: u64| address & !1 == function;
        let (project, program) = (self.project, self.program);
        let references = project.references_to(program, function);
        if references.is_empty()
            || references.len() > MAX_SITES
            || references.iter().any(|xref| xref.kind == XrefKind::Data)
            || binary.entry.is_some_and(named)
            || binary.exports.iter().any(|export| named(export.address))
            || !project.data_pointers().is_ok_and(|pointers| pointers.never_held(function))
        {
            return false;
        }
        references.iter().all(|xref| {
            let Ok(Some(caller)) = project.function_containing(xref.from) else { return false };
            match xref.kind {
                XrefKind::Call => self.site_ignores(xref.from, caller, depth),
                // A loop back to its own start, or a tail call, whose result is the caller's.
                _ => caller == function || self.is_ignored(caller, depth + 1),
            }
        })
    }

    /// Whether no path after the call at `site`, in `caller`, reads what it leaves in `s0` or `s1`.
    fn site_ignores(&mut self, site: u64, caller: u64, depth: usize) -> bool {
        self.set_mode(mode_start(self.project, site));
        let Some(call) = self.decode(site) else { return false };
        // Nothing runs after a call that does not return.
        if self.program.is_noreturn_call(site) {
            return true;
        }
        let (s0, s1) = (self.s0, self.s0 + 4);
        let mut passed = BTreeSet::new();
        let mut returns = false;
        let walk = self.walk(site + u64::from(call.length), &mut |reader, instruction, op| {
            if op.inputs.iter().any(|input| reader.touches(input, s0) || reader.touches(input, s1)) {
                return Step::Stop;
            }
            match op.name.as_str() {
                "CALLIND" => return Step::Stop,
                "RETURN" => returns = true,
                "CALL" | "BRANCH" => {
                    if let Some(callee) = reader.callee(instruction, op) {
                        passed.insert(callee);
                        // A tail call: what the one called leaves is returned, not what this call left.
                        return Step::End;
                    }
                }
                _ => {}
            }
            reader.passes(op, s0)
        });
        walk == Walk::Known
            && passed.into_iter().all(|callee| [s0, s1].iter().all(|&at| self.takes(callee, at, 0) == Taken::Unread))
            && (!returns || self.is_ignored(caller, depth + 1))
    }

    /// Whether some path from after the instruction at `start` reads `register` before writing it, calling or
    /// returning; not known (`None`) where none was found but there is more code than is read, or a path leaves for an
    /// unknown place.
    fn read_later(&mut self, start: u64, register: u64) -> Option<bool> {
        let walk = self.walk(start, &mut |reader, instruction, op| {
            let reads = op.inputs.iter().any(|input| reader.touches(input, register));
            if instruction.address != start && !first_lane(instruction) && reads {
                return Step::Stop;
            }
            reader.passes(op, register)
        });
        match walk {
            Walk::Stopped => Some(true),
            Walk::Known => Some(false),
            Walk::Unknown => None,
        }
    }

    /// Whether what `register` holds is still there after `op`.
    fn passes(&self, op: &PcodeOp, register: u64) -> Step {
        let ends = matches!(op.name.as_str(), "CALL" | "CALLIND" | "RETURN")
            || op.output.as_ref().is_some_and(|out| self.touches(out, register));
        if ends { Step::End } else { Step::On }
    }

    /// Follows every path from `start`, asking `visit` of each operation how to go on.
    fn walk(&mut self, start: u64, visit: &mut dyn FnMut(&Self, &DecodedInstruction, &PcodeOp) -> Step) -> Walk {
        let mut known = true;
        let mut visited = BTreeSet::from([start]);
        let mut pending = vec![start];
        while let Some(address) = pending.pop() {
            if visited.len() > MAX_LATER {
                return Walk::Unknown;
            }
            let Some(instruction) = self.decode(address) else {
                known = false;
                continue;
            };
            let next = address + u64::from(instruction.length);
            let mut follow = Vec::new();
            // After a CBRANCH inside the instruction (conditional execution) the rest may not happen.
            let mut ends = false;
            for op in &instruction.pcode {
                match visit(self, &instruction, op) {
                    Step::Stop => return Walk::Stopped,
                    Step::End => ends = true,
                    Step::On => {}
                }
                if ends {
                    break;
                }
                // A branch within the instruction, past what a condition skips, goes on to the next one.
                let target = op.inputs.first().map(|input| match input.offset {
                    Some(target) if input.space == instruction.code_space => target,
                    _ => next,
                });
                match op.name.as_str() {
                    "CBRANCH" => follow.extend(target),
                    "BRANCH" => {
                        follow.extend(target);
                        ends = true;
                    }
                    "BRANCHIND" => {
                        known = false;
                        ends = true;
                    }
                    _ => {}
                }
                if ends {
                    break;
                }
            }
            if !ends {
                follow.push(next);
            }
            pending.extend(follow.into_iter().filter(|&address| visited.insert(address)));
        }
        if known { Walk::Known } else { Walk::Unknown }
    }
}

/// How a walk goes on after an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    On,
    /// This path ends.
    End,
    /// The walk ends.
    Stop,
}

/// How a walk ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Walk {
    Stopped,
    /// Every path was followed to its end.
    Known,
    Unknown,
}

/// What the C library's prototype for the import `name` says of float register `index`. A `double` takes two registers:
/// only one that is the first is told apart.
fn import_takes(name: &str, index: usize) -> Taken {
    let name = name.split('@').next().unwrap_or(name);
    let Some(prototype) = rampage_decompiler::c_prototype(name) else { return Taken::Unknown };
    let Some((_, parameters)) = prototype.split_once('(') else { return Taken::Unknown };
    // Those of a variadic function go in core registers.
    if parameters.contains("...") {
        return Taken::Unread;
    }
    let mut floats =
        parameters.split([',', ')']).filter(|parameter| !parameter.contains('*')).filter_map(|parameter| {
            parameter.split_whitespace().find(|word| matches!(*word, "float" | "double" | "float4" | "float8"))
        });
    match floats.nth(index) {
        Some("float" | "float4") => Taken::Float,
        Some(_) if index == 0 => Taken::Double,
        Some(_) => Taken::Wider,
        None => Taken::Unread,
    }
}

/// Whether an instruction reads the low half of `d0`, `s0`, by its lane (`vdup.32 q9, d0[0]`) and no more of it: its
/// p-code reads all of `d0`.
fn first_lane(instruction: &DecodedInstruction) -> bool {
    let mut registers = instruction.operand_text.split([',', '{', '}', ' ']);
    registers.clone().any(|name| name == "d0[0x0]") && !registers.any(|name| matches!(name, "d0" | "q0" | "s1"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_read_after_a_real_call_is_evidence() {
        let planned = |name: &str, function: u64| {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin").join(name);
            let project = Project::new(rampage_loaders::Binary::open(path).unwrap());
            let operations = plan(&project, &[function]);
            operations.iter().filter(|operation| matches!(operation, WorkerOperation::ResultRegister { .. })).count()
        };
        // `step`, whose caller uses s0; `settle`, whose caller writes it first.
        assert_eq!(planned("passed-args-arm.elf", 0x414518), 1);
        assert_eq!(planned("passed-args-arm.elf", 0x414534), 0);
        // A tail call `b 0x20164`, then the next function, which starts by reading s0.
        assert_eq!(planned("float-args-arm.elf", 0x20164), 0);
        // Not ARM.
        assert_eq!(planned("hello-arm64.elf", 0x20164), 0);
    }

    #[test]
    fn a_library_prototype_says_which_float_registers_it_takes() {
        assert_eq!([0, 1].map(|index| import_takes("ceilf@plt", index)), [Taken::Float, Taken::Unread]);
        assert_eq!([0, 1].map(|index| import_takes("powf", index)), [Taken::Float, Taken::Float]);
        assert_eq!(import_takes("floor", 0), Taken::Double);
        assert_eq!(import_takes("printf", 0), Taken::Unread);
        assert_eq!(import_takes("memcpy", 0), Taken::Unread);
        // Not one there is a prototype for.
        assert_eq!(import_takes("mixer_level", 0), Taken::Unknown);
    }
}
