//! Which functions a jump calls. The decompiler follows a jump wherever it leads, so without this a function that ends
//! in `b log` shows what `log` does in place of the call, or nothing where `log` is an empty stub.

use std::collections::{BTreeMap, BTreeSet};

use rampage_analysis::discover::{Program, XrefKind};
use rampage_loaders::{Binary, SymbolKind};

/// The functions a direct jump from another function calls, in address order: those something calls, and those the
/// image names (a symbol, an export, an import's stub or extern: `named`). A function that is only ever jumped to and
/// has no name may be a piece of the one that jumps, on its frame, so its code is still followed.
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
            called.contains(address) || !name.is_empty() && is_function_of_its_own(name) && !pieces.contains(address)
        })
        .map(|(&address, _)| address)
        .collect()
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
