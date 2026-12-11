//! What a call passes in registers: for each call site, the argument registers its block writes before the call,
//! with the constant (and string or float) each holds when the block fixes it, and the instruction that wrote it.
//! Decoded with the bundled p-code emulation profile, one block at a time from its start; nothing is assumed on
//! the block's entry, so an argument set in an earlier block is not listed.

use std::collections::{BTreeMap, HashMap};

use rampage_arch::Arch;
use rampage_decompiler::sleigh_decode::DecodeStatus;
use serde::Serialize;

use crate::peripherals::{Values, emulation_setup};
use crate::{ApiError, Project};

/// Call sites one request reads arguments for.
pub(crate) const MAX_ARGUMENT_SITES: usize = 64;
/// Instructions read from a block's start to a call in it.
const MAX_BLOCK_INSTRUCTIONS: usize = 1024;

/// One argument register a call's block writes before the call.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CallArgument {
    /// The register written (`r1`, `s0`, `d0`, `x2`, `RSI`, `XMM0_Qa`).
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
    /// The instruction that last wrote it: `0x1234: mov r0, r5`.
    pub set_by: String,
}

/// The argument registers of the calling convention: core (integer) ones, then floating-point ones, which are
/// listed only where the convention passes floats in them.
fn argument_registers(binary: &rampage_loaders::Binary) -> (Vec<&'static str>, Vec<&'static str>) {
    const ARM_VFP: [&str; 16] =
        ["s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "s12", "s13", "s14", "s15"];
    match binary.arch {
        Arch::Arm => {
            let vfp = if crate::evaluate::elf_arm_hard_float(binary) { ARM_VFP.to_vec() } else { Vec::new() };
            (vec!["r0", "r1", "r2", "r3"], vfp)
        }
        Arch::Aarch64 => {
            (vec!["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"], vec!["q0", "q1", "q2", "q3", "q4", "q5", "q6", "q7"])
        }
        Arch::X86_64 if binary.format == rampage_loaders::Format::Pe => {
            (vec!["RCX", "RDX", "R8", "R9"], vec!["XMM0", "XMM1", "XMM2", "XMM3"])
        }
        Arch::X86_64 => (
            vec!["RDI", "RSI", "RDX", "RCX", "R8", "R9"],
            vec!["XMM0", "XMM1", "XMM2", "XMM3", "XMM4", "XMM5", "XMM6", "XMM7"],
        ),
        Arch::Mips | Arch::Mips64 => (vec!["a0", "a1", "a2", "a3"], Vec::new()),
        Arch::Riscv32 | Arch::Riscv64 => (vec!["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"], Vec::new()),
        Arch::PowerPc | Arch::PowerPc64 => (vec!["r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10"], Vec::new()),
        _ => (Vec::new(), Vec::new()),
    }
}

/// The last write to an argument slot: the instruction, its text and the varnode `(space, offset, size)` written.
type SlotWrite = (u64, String, (u32, u64, u32));

/// The float a register's `size`-byte value is, for 4- and 8-byte writes.
fn float_text(value: u64, size: u32) -> Option<String> {
    match size {
        4 => Some(format!("{:?}", f32::from_bits(value as u32))),
        8 => Some(format!("{:?}", f64::from_bits(value))),
        _ => None,
    }
}

impl Project {
    /// The argument registers each of `sites` (call instructions) has set in its block before the call, in
    /// register order. Sites in no discovered block, on an architecture without a register convention here, or
    /// past [`MAX_ARGUMENT_SITES`] are left out.
    pub(crate) fn call_arguments(&self, sites: &[u64]) -> Result<HashMap<u64, Vec<CallArgument>>, ApiError> {
        let binary = &self.binary;
        let (core, float) = argument_registers(binary);
        if core.is_empty() || sites.is_empty() {
            return Ok(HashMap::new());
        }
        let target = binary.target();
        let arm = binary.arch == Arch::Arm;
        let (mut decoder, evaluator) = emulation_setup(binary, "call argument")?;
        let register_space = evaluator.register_space();
        // (space, offset, size, float) of each argument register the profile knows, in order.
        let slots: Vec<(u32, u64, u32, bool)> = core
            .iter()
            .map(|name| (name, false))
            .chain(float.iter().map(|name| (name, true)))
            .filter_map(|(name, is_float)| {
                decoder.register(name).map(|storage| (storage.space, storage.offset, storage.size, is_float))
            })
            .collect();
        // ARM, AArch64, RISC-V and PowerPC return a call's result in the first argument register.
        let returns_in_first = matches!(
            binary.arch,
            Arch::Arm | Arch::Aarch64 | Arch::Riscv32 | Arch::Riscv64 | Arch::PowerPc | Arch::PowerPc64
        ) && slots.first().is_some_and(|slot| !slot.3);
        let analysis = self.analysis()?;
        let modes = &analysis.program.code_modes;
        let mut by_block: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        for &site in sites.iter().take(MAX_ARGUMENT_SITES) {
            let Some(function) = analysis.function_containing(site) else { continue };
            let Some(discovered) = analysis.program.function_at(function) else { continue };
            if let Some(block) = discovered.blocks.iter().find(|block| block.start <= site && site < block.end) {
                by_block.entry(block.start).or_default().push(site);
            }
        }
        let mut found = HashMap::new();
        for (start, block_sites) in by_block {
            let last = block_sites.iter().copied().max().unwrap_or(start);
            if arm {
                let thumb = modes
                    .binary_search_by_key(&start, |&(address, _)| address)
                    .map_or_else(|_| binary.m_profile() || target.is_thumb(start), |index| modes[index].1);
                decoder.set_context_variable("TMode", u32::from(thumb));
            }
            let mut values = Values::new();
            // The last write to each argument slot: the instruction, its text and the varnode written.
            let mut writes: Vec<Option<SlotWrite>> = vec![None; slots.len()];
            // A block that starts right after a call (its fall-through) begins with the call's result in the first
            // argument register, where the convention returns it there.
            if returns_in_first
                && let Some(call) = {
                    let (xrefs, by_source) = (&analysis.program.xrefs, &analysis.xrefs_by_source);
                    let first = by_source.partition_point(|&index| xrefs[index].from < start.saturating_sub(16));
                    let last = by_source.partition_point(|&index| xrefs[index].from < start);
                    by_source[first..last]
                        .iter()
                        .map(|&index| xrefs[index])
                        .filter(|xref| xref.kind == rampage_analysis::discover::XrefKind::Call)
                        .map(|xref| xref.from)
                        .max()
                }
                && let Some(bytes) = binary.read_to_segment_end(call)
            {
                let instruction = decoder.decode_instruction(&bytes[..bytes.len().min(16)], call);
                if instruction.status == DecodeStatus::Valid && call + u64::from(instruction.length) == start {
                    let text = format!("{} {}", instruction.mnemonic, instruction.operand_text).trim().to_owned();
                    let slot = slots[0];
                    writes[0] = Some((call, format!("result of {text}"), (slot.0, slot.1, slot.2)));
                }
            }
            let mut address = start;
            for _ in 0..MAX_BLOCK_INSTRUCTIONS {
                if address > last {
                    break;
                }
                let Some(bytes) = binary.read_to_segment_end(address) else { break };
                let instruction = decoder.decode_instruction(&bytes[..bytes.len().min(16)], address);
                if instruction.status != DecodeStatus::Valid || instruction.length == 0 {
                    break;
                }
                if block_sites.contains(&address) {
                    let mut arguments: Vec<CallArgument> = Vec::new();
                    let mut listed: Vec<(u64, (u32, u64, u32))> = Vec::new();
                    for (slot, write) in slots.iter().zip(&writes) {
                        let Some((at, text, node)) = write else { continue };
                        // A wide write (`d0`, `XMM0_Qa`) covering several slots is listed once.
                        if listed.contains(&(*at, *node)) {
                            continue;
                        }
                        listed.push((*at, *node));
                        let register = decoder
                            .register_name(node.0, node.1, node.2)
                            .filter(|(_, base)| *base == node.1)
                            .map_or_else(|| format!("{:#x}:{}", node.1, node.2), |(name, _)| name);
                        let value = values.get(node).copied();
                        let string =
                            value.filter(|_| !slot.3).and_then(|value| crate::listing::string_at(binary, value));
                        let float = value.filter(|_| slot.3).and_then(|value| float_text(value, node.2));
                        arguments.push(CallArgument {
                            register,
                            value,
                            string,
                            float,
                            set_by: format!("{at:#x}: {text}"),
                        });
                    }
                    found.insert(address, arguments);
                }
                let here = address;
                let text = format!("{} {}", instruction.mnemonic, instruction.operand_text).trim().to_owned();
                let mut called = false;
                for op in &instruction.pcode {
                    called |= matches!(op.name.as_str(), "CALL" | "CALLIND");
                    let Some(output) = &op.output else { continue };
                    let Some(offset) = output.offset else { continue };
                    if Some(output.space) != register_space {
                        continue;
                    }
                    for (slot, write) in slots.iter().zip(writes.iter_mut()) {
                        let overlaps = slot.0 == output.space
                            && offset < slot.1.saturating_add(u64::from(slot.2))
                            && slot.1 < offset.saturating_add(u64::from(output.size));
                        if overlaps {
                            *write = Some((here, text.clone(), (output.space, offset, output.size)));
                        }
                    }
                }
                evaluator.step_stores(&instruction.pcode, &mut values, |_, _, _, _| {});
                // A call in the block sets the arguments of the next one afresh, its result aside.
                if called {
                    writes.iter_mut().for_each(|write| *write = None);
                    if returns_in_first {
                        let slot = slots[0];
                        writes[0] = Some((here, format!("result of {text}"), (slot.0, slot.1, slot.2)));
                    }
                }
                address += u64::from(instruction.length);
            }
        }
        Ok(found)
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
