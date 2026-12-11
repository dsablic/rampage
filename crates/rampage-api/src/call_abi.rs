//! The register side of each calling convention the call-site, virtual-call and slot-role readers share: argument
//! registers (as the emulation profile spells them), and `this`, the second argument and the result registers as
//! the disassembler prints them.

use rampage_arch::Arch;

/// One calling convention's registers.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CallAbi {
    /// Integer argument registers in order, in the emulation profile's (Sleigh) spelling.
    pub core: &'static [&'static str],
    /// Float argument registers in order (Sleigh), where the convention passes floats in registers.
    pub float: &'static [&'static str],
    /// Disassembly names of the first argument register (`this`), every width.
    pub this: &'static [&'static str],
    /// Disassembly names of the registers the second argument arrives in (integer, or the first float when the
    /// first argument is `this`), every width.
    pub second: &'static [&'static str],
    /// Disassembly names of the result registers, every width.
    pub results: &'static [&'static str],
    /// The result returns in the first argument register.
    pub returns_in_first: bool,
    /// A call's delay slot runs before the callee (MIPS).
    pub delay_slot: bool,
}

const ARM_VFP: &[&str] =
    &["s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "s12", "s13", "s14", "s15"];

/// The convention of `binary`'s code, when one is modelled.
pub(crate) fn call_abi(binary: &rampage_loaders::Binary) -> Option<CallAbi> {
    let pe = binary.format == rampage_loaders::Format::Pe;
    let hard_float = binary.arch == Arch::Arm && crate::evaluate::elf_arm_hard_float(binary);
    abi_for(binary.arch, pe, hard_float)
}

/// The convention of `arch` code, in a PE image (`pe`, Microsoft x64) or with ARM hard-float (`hard`).
pub(crate) fn abi_for(arch: Arch, pe: bool, hard: bool) -> Option<CallAbi> {
    let none: &'static [&'static str] = &[];
    Some(match arch {
        Arch::Arm => CallAbi {
            core: &["r0", "r1", "r2", "r3"],
            float: if hard { ARM_VFP } else { none },
            this: &["r0"],
            second: if hard { &["r1", "s0", "d0"] } else { &["r1"] },
            results: if hard { &["r0", "s0", "d0"] } else { &["r0"] },
            returns_in_first: true,
            delay_slot: false,
        },
        Arch::Aarch64 => CallAbi {
            core: &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
            float: &["q0", "q1", "q2", "q3", "q4", "q5", "q6", "q7"],
            this: &["x0"],
            second: &["x1", "w1", "s0", "d0"],
            results: &["x0", "w0", "s0", "d0"],
            returns_in_first: true,
            delay_slot: false,
        },
        Arch::X86_64 if pe => CallAbi {
            core: &["RCX", "RDX", "R8", "R9"],
            float: &["XMM0", "XMM1", "XMM2", "XMM3"],
            this: &["rcx"],
            // The second position: rdx, or xmm1 for a float.
            second: &["rdx", "edx", "dx", "dl", "xmm1"],
            results: &["rax", "eax", "ax", "al", "xmm0"],
            returns_in_first: false,
            delay_slot: false,
        },
        Arch::X86_64 => CallAbi {
            core: &["RDI", "RSI", "RDX", "RCX", "R8", "R9"],
            float: &["XMM0", "XMM1", "XMM2", "XMM3", "XMM4", "XMM5", "XMM6", "XMM7"],
            this: &["rdi"],
            // The second integer argument, or the first float (floats count separately).
            second: &["rsi", "esi", "si", "sil", "xmm0"],
            results: &["rax", "eax", "ax", "al", "xmm0"],
            returns_in_first: false,
            delay_slot: false,
        },
        Arch::Mips => CallAbi {
            core: &["a0", "a1", "a2", "a3"],
            float: none,
            this: none,
            second: none,
            results: none,
            returns_in_first: false,
            delay_slot: true,
        },
        // n32 and n64 pass eight integer arguments.
        Arch::Mips64 => CallAbi {
            core: &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"],
            float: none,
            this: none,
            second: none,
            results: none,
            returns_in_first: false,
            delay_slot: true,
        },
        Arch::Riscv32 | Arch::Riscv64 => CallAbi {
            core: &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"],
            float: none,
            this: none,
            second: none,
            results: none,
            returns_in_first: true,
            delay_slot: false,
        },
        Arch::PowerPc | Arch::PowerPc64 => CallAbi {
            core: &["r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10"],
            float: none,
            this: none,
            second: none,
            results: none,
            returns_in_first: true,
            delay_slot: false,
        },
        _ => return None,
    })
}

/// The 64-bit register a narrower name writes (`w3` is `x3`, `eax` is `rax`, `r8d` is `r8`), so a 32-bit write
/// clears what was tracked in the whole register; other names are returned as they are.
pub(crate) fn canonical_register(name: &str) -> String {
    let name = name.trim().to_ascii_lowercase();
    if let Some(number) = name.strip_prefix('w').filter(|number| number.parse::<u32>().is_ok()) {
        return format!("x{number}");
    }
    if let Some(base) = name.strip_prefix('r').and_then(|rest| rest.strip_suffix(['d', 'w', 'b']))
        && base.parse::<u32>().is_ok()
    {
        return format!("r{base}");
    }
    const X86: &[(&[&str], &str)] = &[
        (&["eax", "ax", "al", "ah"], "rax"),
        (&["ebx", "bx", "bl", "bh"], "rbx"),
        (&["ecx", "cx", "cl", "ch"], "rcx"),
        (&["edx", "dx", "dl", "dh"], "rdx"),
        (&["esi", "si", "sil"], "rsi"),
        (&["edi", "di", "dil"], "rdi"),
        (&["ebp", "bp", "bpl"], "rbp"),
    ];
    X86.iter().find(|(names, _)| names.contains(&name.as_str())).map_or(name, |(_, whole)| (*whole).to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn narrow_names_are_their_whole_registers() {
        assert_eq!(canonical_register("w3"), "x3");
        assert_eq!(canonical_register("eax"), "rax");
        assert_eq!(canonical_register("r8d"), "r8");
        assert_eq!(canonical_register("sil"), "rsi");
        assert_eq!(canonical_register("r3"), "r3");
        assert_eq!(canonical_register("x19"), "x19");
        assert_eq!(canonical_register("rdi"), "rdi");
    }
}
