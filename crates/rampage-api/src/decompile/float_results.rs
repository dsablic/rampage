//! Which functions return a float, from their callers, for hard-float 32-bit ARM ELF. A function that stores its
//! result and also leaves it in `s0` reads as `void` from its own code alone: `s0` might be scratch. A caller that
//! reads `s0` after the call before anything writes it settles it, since a call may clobber `s0` (AAPCS-VFP), so what
//! it holds there is the callee's result. Where one also reads `s1` so, the result is two floats, which one register
//! does not hold, and nothing is said. Only straight-line code after a direct call is read; a result that is only
//! passed on to another call or returned again, and one of a function called through a pointer only, is not found.

use rampage_analysis::discover::XrefKind;
use rampage_arch::Arch;
use rampage_decompiler::sleigh_decode::{DecodeStatus, DecodedInstruction, SleighDecoder, Varnode};
use rampage_decompiler::worker::WorkerOperation;

use crate::Project;

/// Call sites read for one function.
const MAX_SITES: usize = 256;
/// Instructions read after one call.
const MAX_INSTRUCTIONS: usize = 16;
/// Instructions read after `s0` was, for a use of `s1`.
const MAX_LATER: usize = 256;

/// `ResultRegister` operations for those of `functions` whose callers read `s0` as their result.
pub(super) fn plan(project: &Project, functions: &[u64]) -> Vec<WorkerOperation> {
    let binary = &project.binary;
    if binary.arch != Arch::Arm || !crate::evaluate::elf_arm_hard_float(binary) {
        return Vec::new();
    }
    let Ok(analysis) = project.analysis() else { return Vec::new() };
    let program = &analysis.program;
    let mut engine = None;
    let mut operations = Vec::new();
    for &address in functions {
        let sites = program.xrefs_to(address);
        let mut sites = sites.iter().filter(|xref| xref.kind == XrefKind::Call).map(|xref| xref.from).peekable();
        if sites.peek().is_none() {
            continue;
        }
        if engine.is_none() {
            let Ok((decoder, evaluator)) = crate::peripherals::emulation_setup(binary, "float result") else { break };
            let (Some(space), Some(s0)) = (evaluator.register_space(), decoder.register("s0")) else { break };
            engine = Some((decoder, space, s0.offset));
        }
        let Some((decoder, space, s0)) = engine.as_mut() else { break };
        let mut reads = sites.take(MAX_SITES).map(|site| {
            let thumb = crate::peripherals::thumb_at(binary, &program.code_modes, mode_start(project, site));
            decoder.set_context_variable("TMode", u32::from(thumb));
            result_read(project, decoder, *space, *s0, site)
        });
        // One caller that takes two floats outweighs any number that use the first only.
        let mut single = false;
        let wide = reads.any(|read| {
            single |= read == Read::Single;
            read == Read::Wide
        });
        if single && !wide {
            operations.push(WorkerOperation::ResultRegister { address, register: "s0".to_owned() });
        }
    }
    operations
}

/// The start of the discovered block holding `site`, where its instruction mode is known.
fn mode_start(project: &Project, site: u64) -> u64 {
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
    /// It reads `s0` before writing it, branching away or calling.
    Single,
    /// It reads `s1` too: two floats or a double come back (`float _Complex`, `struct { float x, y; }`).
    Wide,
    /// It says nothing, or whether it reads `s1` later is not known.
    No,
}

/// What the code after the call at `site` reads as its result.
fn result_read(project: &Project, decoder: &mut SleighDecoder, space: u32, s0: u64, site: u64) -> Read {
    let mut address = site;
    let s1 = s0 + 4;
    let touches = |node: &Varnode, start: u64| {
        node.space == space && node.offset.is_some_and(|at| at < start + 4 && start < at + u64::from(node.size))
    };
    // Whether `s1` may still hold what the call left there.
    let mut other = true;
    for index in 0..=MAX_INSTRUCTIONS {
        let Some(instruction) = decode(project, decoder, address) else { return Read::No };
        let next = address + u64::from(instruction.length);
        address = next;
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
            if other && !first_lane(&instruction) && op.inputs.iter().any(|input| touches(input, s1)) {
                return Read::Wide;
            }
            if op.inputs.iter().any(|input| input.space == space && input.offset == Some(s0) && input.size == 4) {
                // The rest of this instruction (`vmov r0, r1, d0` reads a double as its halves), then all the code
                // after it.
                let later = instruction.pcode.iter().any(|op| op.inputs.iter().any(|input| touches(input, s1)));
                let written = instruction.pcode.iter().filter_map(|op| op.output.as_ref()).any(|out| touches(out, s1));
                if other && later {
                    return Read::Wide;
                }
                if !other || written {
                    return Read::Single;
                }
                return match read_later(project, decoder, instruction.address, &|node| touches(node, s1)) {
                    Some(true) => Read::Wide,
                    Some(false) => Read::Single,
                    None => Read::No,
                };
            }
            // Any other overlap (a write of s0 or d0, a double or vector read) says nothing about a float. A
            // double result is left out: Ghidra's ARM model recovers `d0` as its low half only, and half a value
            // reads worse than none.
            if op.inputs.iter().chain(&op.output).any(|node| touches(node, s0)) {
                return Read::No;
            }
            if op.output.as_ref().is_some_and(|out| touches(out, s1)) && !has("CBRANCH") {
                other = false;
            }
            if matches!(op.name.as_str(), "CALL" | "CALLIND" | "BRANCH" | "BRANCHIND" | "RETURN") {
                return Read::No;
            }
        }
    }
    Read::No
}

fn decode(project: &Project, decoder: &mut SleighDecoder, address: u64) -> Option<DecodedInstruction> {
    let bytes = project.binary.read_to_segment_end(address)?;
    let instruction = decoder.decode_instruction(&bytes[..bytes.len().min(16)], address);
    (instruction.status == DecodeStatus::Valid && instruction.length != 0).then_some(instruction)
}

/// Whether an instruction reads the low half of `d0`, `s0`, by its lane (`vdup.32 q9, d0[0]`) and no more of it: its
/// p-code reads all of `d0`.
fn first_lane(instruction: &DecodedInstruction) -> bool {
    let mut registers = instruction.operand_text.split([',', '{', '}', ' ']);
    registers.clone().any(|name| name == "d0[0x0]") && !registers.any(|name| matches!(name, "d0" | "q0" | "s1"))
}

/// Whether some path from after the instruction at `start` reads what `touches` accepts before writing it, calling or
/// returning; not known (`None`) where none was found but there is more code than is read, or a path leaves for an
/// unknown place.
fn read_later(
    project: &Project,
    decoder: &mut SleighDecoder,
    start: u64,
    touches: &dyn Fn(&Varnode) -> bool,
) -> Option<bool> {
    let mut known = true;
    let mut visited = std::collections::BTreeSet::from([start]);
    let mut pending = vec![start];
    while let Some(address) = pending.pop() {
        if visited.len() > MAX_LATER {
            return None;
        }
        let Some(instruction) = decode(project, decoder, address) else {
            known = false;
            continue;
        };
        let next = address + u64::from(instruction.length);
        let mut follow = Vec::new();
        // After a CBRANCH inside the instruction (conditional execution) the rest may not happen.
        let mut ends = false;
        for op in &instruction.pcode {
            if address != start && !first_lane(&instruction) && op.inputs.iter().any(touches) {
                return Some(true);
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
                "CALL" | "CALLIND" | "RETURN" => ends = true,
                _ => ends = op.output.as_ref().is_some_and(touches),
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
    known.then_some(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_read_after_a_real_call_is_evidence() {
        let planned = |name: &str, function: u64| {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin").join(name);
            let project = Project::new(rampage_loaders::Binary::open(path).unwrap());
            plan(&project, &[function]).len()
        };
        // `step`, whose caller uses s0; `settle`, whose caller writes it first.
        assert_eq!(planned("passed-args-arm.elf", 0x414518), 1);
        assert_eq!(planned("passed-args-arm.elf", 0x414534), 0);
        // A tail call `b 0x20164`, then the next function, which starts by reading s0.
        assert_eq!(planned("float-args-arm.elf", 0x20164), 0);
        // Not ARM.
        assert_eq!(planned("hello-arm64.elf", 0x20164), 0);
    }
}
