//! Which functions a jump calls. The decompiler follows a jump wherever it leads, so without this a function that ends
//! in `b log` shows what `log` does in place of the call, or nothing where `log` is an empty stub.

use std::collections::{BTreeMap, BTreeSet};

use rampage_analysis::discover::{Program, XrefKind};
use rampage_arch::Arch;
use rampage_loaders::{Binary, SymbolKind};

/// The functions a direct jump from another function calls, in address order: those something calls, those the image
/// names (a symbol, an export, an import's stub or extern: `named`), and those that start by making a frame. Any other
/// that is only ever jumped to may be a piece of the one that jumps, on its frame, so its code is still followed.
pub(super) fn called_functions(binary: &Binary, program: &Program, named: &BTreeMap<u64, String>) -> Vec<u64> {
    let called: BTreeSet<u64> =
        program.xrefs.iter().filter(|xref| xref.kind == XrefKind::Call).map(|xref| xref.to).collect();
    // One address can have several names; any that says it is a piece of another function decides.
    let pieces: BTreeSet<u64> = binary
        .symbols
        .iter()
        .filter(|symbol| symbol.kind == SymbolKind::Function && !is_function_of_its_own(&symbol.name))
        .map(|symbol| symbol.address)
        .collect();
    named
        .iter()
        .filter(|(address, name)| {
            let own = if name.is_empty() { makes_frame(binary, **address) } else { is_function_of_its_own(name) };
            called.contains(address) || own && !pieces.contains(address)
        })
        .map(|(&address, _)| address)
        .collect()
}

/// Those of `called` that certainly start a function of their own, which the code before them does not run into: the
/// image names them as a function, an import's stub or an extern, or their code starts as functions do. A call alone is
/// not enough: GCC reaches far labels of a large Thumb-1 function with `bl`.
pub(super) fn separate_functions(binary: &Binary, called: &[u64], named: &BTreeMap<u64, String>) -> Vec<u64> {
    let is_named = |address: &u64| named.get(address).is_some_and(|name| !name.is_empty());
    called.iter().copied().filter(|address| is_named(address) || starts_with_prologue(binary, *address)).collect()
}

/// Whether the first instruction at `address` moves the stack pointer down or saves registers below it.
fn makes_frame(binary: &Binary, address: u64) -> bool {
    let code = |length| binary.read(address, length);
    let moves = match binary.arch {
        // sub sp, sp, #n; stp x, y, [sp, #-n]!; str x, [sp, #-n]!
        Arch::Aarch64 => {
            let word = code(4).and_then(|bytes| Some(u32::from_le_bytes(*bytes.first_chunk()?)));
            word.is_some_and(|word| {
                word & 0xff80_03ff == 0xd100_03ff
                    || word & 0xffe0_03e0 == 0xa9a0_03e0
                    || word & 0xfff0_0fe0 == 0xf810_0fe0
            })
        }
        // push rbx, rbp, rsi, rdi; sub esp, n
        Arch::X86 | Arch::X86_64 if code(1).is_some_and(|bytes| matches!(bytes[0], 0x53 | 0x55..=0x57)) => true,
        Arch::X86 => code(2).is_some_and(|bytes| matches!(bytes[..2], [0x81 | 0x83, 0xec])),
        // push r12 to r15; sub rsp, n
        Arch::X86_64 => {
            code(2).is_some_and(|bytes| matches!(bytes[..2], [0x41, 0x54..=0x57]))
                || code(3).is_some_and(|bytes| matches!(bytes[..3], [0x48, 0x81 | 0x83, 0xec]))
        }
        _ => false,
    };
    moves || starts_with_prologue(binary, address)
}

/// Whether the first instruction at `address` makes a frame or saves the return address, as only a function's first
/// ones do.
fn starts_with_prologue(binary: &Binary, address: u64) -> bool {
    let word = || {
        let bytes = *binary.read(address, 4)?.first_chunk::<4>()?;
        Some(if binary.big_endian { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) })
    };
    let half = || {
        let bytes = *binary.read(address, 2)?.first_chunk::<2>()?;
        Some(if binary.big_endian { u16::from_be_bytes(bytes) } else { u16::from_le_bytes(bytes) })
    };
    match binary.arch {
        // push {..., lr}: T16, T32 (whose first halfword comes first), A32, and str lr, [sp, #-4]!
        Arch::Arm => {
            half().is_some_and(|half| half & 0xff00 == 0xb500)
                || half() == Some(0xe92d) && word().is_some_and(|word| word >> 16 & 0x4000 != 0)
                || word().is_some_and(|word| word & 0xffff_4000 == 0xe92d_4000 || word == 0xe52d_e004)
        }
        // paciasp, or stp x29, x30, [sp, #-n]!
        Arch::Aarch64 => word().is_some_and(|word| word == 0xd503_233f || word & 0xffe0_7fff == 0xa9a0_7bfd),
        // addiu $sp, $sp, -n
        Arch::Mips => word().is_some_and(|word| word & 0xffff_8000 == 0x27bd_8000),
        // stwu r1, -n(r1)
        Arch::PowerPc => word().is_some_and(|word| word & 0xffff_8000 == 0x9421_8000),
        // endbr64, endbr32
        Arch::X86 | Arch::X86_64 => word().is_some_and(|word| matches!(word, 0xfa1e_0ff3 | 0xfb1e_0ff3)),
        _ => false,
    }
}

/// Whether a symbol's name is that of a function, not of code that belongs to the functions that jump to it: the cold
/// part a compiler split off (`parse.cold`, `parse.cold.0`), or a runtime routine that ends its caller by popping its
/// frame or returning for it.
fn is_function_of_its_own(name: &str) -> bool {
    const ENDINGS: [&str; 6] =
        ["__riscv_restore_", "_restgpr", "_restfpr", "_rest32gpr", "_restvr", "__x86_return_thunk"];
    let split = name.split('.').skip(1).any(|part| part == "cold");
    !split && !ENDINGS.iter().any(|ending| name.starts_with(ending))
}

#[cfg(test)]
mod tests {
    use super::is_function_of_its_own;

    #[test]
    fn split_parts_and_shared_endings_are_not_functions_of_their_own() {
        for name in ["parse.cold", "parse.cold.0", "parse.part.0.cold", "__riscv_restore_4", "_restgpr_30_x"] {
            assert!(!is_function_of_its_own(name), "{name}");
        }
        for name in ["parse", "parse.part.0", "parse.constprop.0", "cold", "cold.isra.0", "scold.llvm.12", "restgpr"] {
            assert!(is_function_of_its_own(name), "{name}");
        }
    }
}
