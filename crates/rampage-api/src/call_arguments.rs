//! What a call passes in registers: for each call site, the argument registers its block writes before the call,
//! with the constant (and string or float) each holds when the block fixes it, and the instruction that wrote it.
//! Decoded with the bundled p-code emulation profile, one block at a time from its start; nothing is assumed on
//! the block's entry, so an argument set in an earlier block is not listed.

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

/// The last write to an argument slot: the instruction, its text and the varnode `(space, offset, size)` written.
type SlotWrite = (u64, String, (u32, u64, u32));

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
                    *write = Some((here, text.to_owned(), (output.space, offset, output.size)));
                }
            }
        }
        evaluator.step_stores(ops, &mut self.values, |_, _, _, _| {});
    }
}

/// The float a register's `size`-byte value is, for 4- and 8-byte writes.
fn float_text(value: u64, size: u32) -> Option<String> {
    match size {
        4 => Some(format!("{:?}", f32::from_bits(value as u32))),
        8 => Some(format!("{:?}", f64::from_bits(value))),
        _ => None,
    }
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
        for &site in sites.iter().take(MAX_ARGUMENT_SITES) {
            let Some(function) = analysis.function_containing(site) else { continue };
            let Some(discovered) = program.function_at(function) else { continue };
            if let Some(block) = discovered.blocks.iter().find(|block| block.start <= site && site < block.end) {
                by_block.entry(block.start).or_default().push(site);
            }
        }
        let decode = |decoder: &mut rampage_decompiler::sleigh_decode::SleighDecoder, address: u64| {
            let bytes = binary.read_to_segment_end(address)?;
            let instruction = decoder.decode_instruction(&bytes[..bytes.len().min(16)], address);
            (instruction.status == DecodeStatus::Valid && instruction.length > 0).then_some(instruction)
        };
        let result_of = |slot: Slot, call: u64, text: &str| {
            Some((call, format!("result of {call:#x}: {text}"), (slot.space, slot.offset, slot.size)))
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
                    found.insert(here, self.listed_arguments(&decoder, &slots, &at_call));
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
            let Some((at, text, node)) = write else { continue };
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
            arguments.push(CallArgument { register, value, string, float, set_by });
        }
        arguments
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    /// `jalr $25` with `addiu $4, ...` in its delay slot: the delay slot sets the call's first argument.
    #[test]
    fn a_mips_delay_slot_sets_the_call_arguments() {
        let arguments = arguments("hello-mips.elf", 0x2049c);
        let first = arguments.iter().find(|argument| argument.register == "a0").expect("a0");
        assert!(first.set_by.starts_with("0x204a0: "), "{arguments:#?}");
    }
}
