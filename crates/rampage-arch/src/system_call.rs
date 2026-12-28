//! The instructions by which programs call the kernel.

use crate::Arch;

/// Those of `arch`, as its instruction words are written, x86's as bytes; none where rampage knows no kernel's way in.
fn instructions(arch: Arch, thumb: bool) -> &'static [&'static [u8]] {
    match arch {
        Arch::X86_64 => &[&[0x0f, 0x05]],
        // `int 0x80`, or `call gs:[0x10]`, where the C library keeps the kernel's own way in.
        Arch::X86 => &[&[0xcd, 0x80], &[0x65, 0xff, 0x15, 0x10, 0x00, 0x00, 0x00]],
        // `svc 0`.
        Arch::Arm if thumb => &[&[0xdf, 0x00]],
        Arch::Arm => &[&[0xef, 0x00, 0x00, 0x00]],
        Arch::Aarch64 => &[&[0xd4, 0x00, 0x00, 0x01]],
        Arch::Mips | Arch::Mips64 => &[&[0x00, 0x00, 0x00, 0x0c]],
        Arch::PowerPc | Arch::PowerPc64 => &[&[0x44, 0x00, 0x00, 0x02]],
        Arch::Riscv32 | Arch::Riscv64 => &[&[0x00, 0x00, 0x00, 0x73]],
        _ => &[],
    }
}

/// Whether `code` starts with such an instruction.
pub fn calls_system(arch: Arch, code: &[u8], big_endian: bool, thumb: bool) -> bool {
    let swapped = !big_endian && !matches!(arch, Arch::X86 | Arch::X86_64);
    instructions(arch, thumb).iter().any(|wanted| {
        code.get(..wanted.len())
            .is_some_and(|bytes| if swapped { bytes.iter().rev().eq(wanted.iter()) } else { bytes == *wanted })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_calls_are_read_in_the_byte_order_of_the_code() {
        assert!(calls_system(Arch::X86_64, &[0x0f, 0x05, 0xc3], false, false));
        assert!(calls_system(Arch::X86, &[0xcd, 0x80], false, false));
        assert!(calls_system(Arch::Aarch64, &[0x01, 0x00, 0x00, 0xd4], false, false));
        assert!(calls_system(Arch::Mips, &[0x00, 0x00, 0x00, 0x0c], true, false));
        assert!(!calls_system(Arch::Mips, &[0x00, 0x00, 0x00, 0x0c], false, false));
        assert!(calls_system(Arch::Arm, &[0x00, 0xdf], false, true));
        assert!(!calls_system(Arch::Arm, &[0x00, 0xdf, 0x00, 0x00], false, false));
        assert!(!calls_system(Arch::Riscv64, &[0x73, 0x00], false, false));
    }
}
