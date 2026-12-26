//! Functions of stripped 32-bit ARM and MIPS shared libraries that only relocated data names, and those only the cases
//! of a Thumb switch call: tests/fixtures/src/relocated-tables.c.

use std::collections::BTreeMap;

use rampage_loaders::{Binary, SymbolKind};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/bin/relocated-tables-");

/// Fails unless the stripped `build` has exactly the functions its build with symbols names, import stubs aside.
fn assert_same_functions(build: &str) {
    let truth: BTreeMap<u64, String> = Binary::open(format!("{DIR}{build}-symbols.so"))
        .unwrap()
        .symbols
        .iter()
        // The linker's veneer for a jump to an import is part of the one function that jumps there.
        .filter(|symbol| symbol.kind == SymbolKind::Function && !symbol.name.starts_with("__ThumbV7PILongThunk_"))
        .map(|symbol| (symbol.address, symbol.name.clone()))
        .collect();
    let binary = Binary::open(format!("{DIR}{build}.so")).unwrap();
    let stubs = binary.sections.iter().find(|section| section.name == ".plt");
    let stubs = stubs.map_or(0..0, |stubs| stubs.address..stubs.address + stubs.size);
    let program = rampage_analysis::functions::analyze(&binary).unwrap();
    let found: Vec<u64> =
        program.functions.iter().map(|function| function.address).filter(|address| !stubs.contains(address)).collect();
    let missed: Vec<&String> =
        truth.iter().filter(|(address, _)| !found.contains(address)).map(|(_, name)| name).collect();
    let invented: Vec<String> =
        found.iter().filter(|&address| !truth.contains_key(address)).map(|at| format!("{at:#x}")).collect();
    assert!(missed.is_empty() && invented.is_empty(), "{build}: missed {missed:?}, invented {invented:?}");
}

/// The methods of a table, the handlers of commands and what only they call; no label of the interpreter. The cases of
/// the switch are Thumb, as the code that jumps to them is.
#[test]
fn a_stripped_thumb_library_has_exactly_the_functions_its_symbols_name() {
    assert_same_functions("thumb");
}

#[test]
fn a_stripped_arm_library_has_exactly_the_functions_its_symbols_name() {
    assert_same_functions("arm");
}

#[test]
fn a_stripped_mips_library_has_exactly_the_functions_its_symbols_name() {
    assert_same_functions("mips");
}
