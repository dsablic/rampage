//! Functions of stripped 32-bit ARM and MIPS shared libraries that only relocated data names, and those only the cases
//! of a Thumb switch call: tests/fixtures/src/relocated-tables.c. The same of a 32-bit Windows program:
//! tests/fixtures/src/relocated-tables-x86.s. Also those between the exports of a Thumb library:
//! tests/fixtures/src/thumb-between-exports.c.

use std::collections::BTreeMap;

use rampage_loaders::{Binary, SymbolKind};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/bin/");

/// Fails unless the stripped `build` has exactly the functions its build with symbols names, import stubs aside.
fn assert_same_functions(build: &str) {
    assert_same_functions_of(build, "so");
}

fn assert_same_functions_of(build: &str, extension: &str) {
    let truth: BTreeMap<u64, String> = Binary::open(format!("{DIR}{build}-symbols.{extension}"))
        .unwrap()
        .symbols
        .iter()
        // The linker's veneer for a jump to an import is part of the one function that jumps there.
        .filter(|symbol| symbol.kind == SymbolKind::Function && !symbol.name.starts_with("__ThumbV7PILongThunk_"))
        .map(|symbol| (symbol.address, symbol.name.clone()))
        .collect();
    let binary = Binary::open(format!("{DIR}{build}.{extension}")).unwrap();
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
    assert_same_functions("relocated-tables-thumb");
}

#[test]
fn a_stripped_arm_library_has_exactly_the_functions_its_symbols_name() {
    assert_same_functions("relocated-tables-arm");
}

#[test]
fn a_stripped_mips_library_has_exactly_the_functions_its_symbols_name() {
    assert_same_functions("relocated-tables-mips");
}

/// The initialisers a table names, what an instruction names, and a function reached only by a jump; no case of the
/// switch and no block of the `__try`, which words name too.
#[test]
fn a_stripped_x86_windows_program_has_exactly_the_functions_its_symbols_name() {
    assert_same_functions_of("relocated-tables-x86", "exe");
}

/// The switch's table of words is no function, though its address is formed as one's would be; the A32 function that
/// only a pointer names is one, though the code around it is Thumb.
#[test]
fn a_stripped_library_has_exactly_the_functions_between_its_thumb_exports() {
    assert_same_functions("thumb-between-exports");
}

/// The size of an exported function does not end the Thumb code: those up to the next one are Thumb too.
#[test]
fn code_between_thumb_exports_is_thumb() {
    let symbols = Binary::open(format!("{DIR}thumb-between-exports-symbols.so")).unwrap();
    let at = |name: &str| symbols.symbol_by_name(name).unwrap().address;
    let stripped = Binary::open(format!("{DIR}thumb-between-exports.so")).unwrap();
    assert!(stripped.symbol_by_name("apply").is_none());
    for name in ["first", "pick", "apply", "last"] {
        assert!(symbols.target().is_thumb(at(name)) && stripped.target().is_thumb(at(name)), "{name}");
    }
    // With mapping symbols nothing is guessed.
    assert!(!symbols.target().is_thumb(at("scale")));
}
