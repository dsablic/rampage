//! How the image's code passes floats to functions. The C library's math functions get their prototypes by it: with the
//! wrong one a call shows registers that hold no argument.

use rampage_arch::Arch;
use rampage_decompiler::FloatAbi;
use rampage_decompiler::worker::WorkerOperation;
use rampage_loaders::{Binary, Format};

/// The operation that tells the engine, where it is not as the compiler specification has it.
pub(super) fn operation(binary: &Binary) -> Option<WorkerOperation> {
    let abi = of(binary);
    (abi != FloatAbi::Specification).then_some(WorkerOperation::FloatAbi { abi })
}

/// From what the file says itself: ELF header flags and attribute sections. Architectures with one convention for floats
/// need none, and code for soft-float MIPS, PowerPC and RISC-V has no model in Ghidra's specifications.
pub(crate) fn of(binary: &Binary) -> FloatAbi {
    let elf = binary.format == Format::Elf;
    let known = |registers: bool| if registers { FloatAbi::Specification } else { FloatAbi::Unknown };
    match binary.arch {
        Arch::Arm if elf => arm(binary),
        // Windows on ARM passes floats in VFP registers, 32-bit iOS in core registers.
        Arch::Arm if binary.format == Format::Pe => FloatAbi::Specification,
        Arch::Arm if binary.format == Format::MachO => FloatAbi::CoreRegisters,
        Arch::Arm => FloatAbi::Unknown,
        // Fp_abi of `Elf_MIPS_ABIFlags_v0`, and Tag_GNU_MIPS_ABI_FP: 3 is soft float.
        Arch::Mips | Arch::Mips64 if elf => {
            let flags = section(binary, ".MIPS.abiflags").and_then(|flags| flags.get(7).copied()).map(u64::from);
            known(flags.or_else(|| gnu(binary)).is_some_and(|abi| abi != 3))
        }
        Arch::Mips | Arch::Mips64 => FloatAbi::Unknown,
        // Tag_GNU_Power_ABI_FP, whose low two bits are for `double`: 2 is soft float. Clang writes no tag; without one
        // it is hard float, the norm there, which is not so for MIPS.
        Arch::PowerPc => known(gnu(binary).is_none_or(|abi| abi & 3 != 2)),
        // EF_RISCV_FLOAT_ABI: 0 is soft float, 2 passes `float` alone in float registers.
        Arch::Riscv32 | Arch::Riscv64 => known(elf && header_flags(binary).is_some_and(|flags| flags & 6 == 4)),
        _ => FloatAbi::Specification,
    }
}

fn arm(binary: &Binary) -> FloatAbi {
    const EF_ARM_ABI_FLOAT_SOFT: u32 = 0x200;
    if crate::evaluate::elf_arm_hard_float(binary) {
        return FloatAbi::Specification;
    }
    if header_flags(binary).is_some_and(|flags| flags & EF_ARM_ABI_FLOAT_SOFT != 0) {
        return FloatAbi::CoreRegisters;
    }
    // An object file, or an old linker's output.
    match section(binary, ".ARM.attributes")
        .and_then(|bytes| rampage_loaders::arm_attributes::vfp_arguments(bytes, binary.big_endian).ok())
    {
        Some(None | Some(0)) => FloatAbi::CoreRegisters,
        Some(Some(1)) => FloatAbi::Specification,
        _ => FloatAbi::Unknown,
    }
}

fn gnu(binary: &Binary) -> Option<u64> {
    let bytes = section(binary, ".gnu.attributes")?;
    rampage_loaders::arm_attributes::gnu_float_abi(bytes, binary.big_endian).ok()?
}

/// `e_flags`.
fn header_flags(binary: &Binary) -> Option<u32> {
    let bytes = binary.image_bytes();
    let at = if bytes.get(4)? == &2 { 0x30 } else { 0x24 };
    let flags = bytes.get(at..at + 4)?.try_into().ok()?;
    Some(if bytes.get(5)? == &2 { u32::from_be_bytes(flags) } else { u32::from_le_bytes(flags) })
}

/// The file's bytes of a section, none where it is missing or lies outside the file.
fn section<'a>(binary: &'a Binary, name: &str) -> Option<&'a [u8]> {
    let section = binary.sections.iter().find(|section| section.name == name)?;
    let start = usize::try_from(section.file_offset?).ok()?;
    let length = usize::try_from(section.file_size).ok()?;
    binary.image_bytes().get(start..start.checked_add(length)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_says_how_floats_are_passed() {
        use FloatAbi::{CoreRegisters, Specification, Unknown};
        for (path, expected) in [
            ("bin/math-args-arm.elf", Specification),
            ("bin/math-args-arm-soft.elf", CoreRegisters),
            ("firmware/embedded-libs-m0.elf", CoreRegisters),
            ("firmware/embedded-libs-m4f.elf", Specification),
            ("bin/math-args-mips-soft.elf", Unknown),
            ("bin/hello-mips.elf", Specification),
            ("bin/hello-ppc.elf", Specification),
            ("bin/hello-ppc64le.elf", Specification),
            ("bin/hello-riscv64.elf", Specification),
            ("bin/hello-x64.elf", Specification),
        ] {
            let path = format!("{}/../../tests/fixtures/{path}", env!("CARGO_MANIFEST_DIR"));
            assert_eq!(of(&Binary::open(&path).unwrap()), expected, "{path}");
        }
    }

    #[test]
    fn a_missing_marker_is_no_evidence() {
        let path = format!("{}/../../tests/fixtures/bin/hello-mips.elf", env!("CARGO_MANIFEST_DIR"));
        let mut binary = Binary::open(path).unwrap();
        binary.sections.retain(|section| section.name != ".MIPS.abiflags" && section.name != ".gnu.attributes");
        assert_eq!(of(&binary), FloatAbi::Unknown);
        let path = format!("{}/../../tests/fixtures/bin/math-args-mips-soft.elf", env!("CARGO_MANIFEST_DIR"));
        let mut binary = Binary::open(path).unwrap();
        for section in &mut binary.sections {
            section.file_offset = Some(u64::MAX);
        }
        assert_eq!(of(&binary), FloatAbi::Unknown);
    }
}
