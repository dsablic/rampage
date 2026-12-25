//! Functions that only a Cortex-M ELF's data names are found without symbols: tests/fixtures/src/handler-tables.c.

use std::collections::BTreeMap;

use rampage_loaders::{Binary, SymbolKind};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/");

fn open(name: &str) -> Binary {
    Binary::open(format!("{DIR}{name}.elf")).unwrap()
}

/// The functions the symbol table of `name` gives.
fn truth(name: &str) -> BTreeMap<u64, String> {
    open(name)
        .symbols
        .iter()
        .filter(|symbol| symbol.kind == SymbolKind::Function)
        .map(|symbol| (symbol.address, symbol.name.clone()))
        .collect()
}

fn discovered(name: &str) -> Vec<u64> {
    let program = rampage_analysis::functions::analyze(&open(name)).unwrap();
    program.functions.iter().map(|function| function.address).collect()
}

/// Every command, handler, device operation and initializer, and nothing else: not a label of the computed goto, a
/// case of the switch or an address one of the odd constants happens to equal. The M0 build keeps its read-only data
/// in the code section.
#[test]
fn a_stripped_image_has_exactly_the_functions_its_symbols_name() {
    for build in ["m0", "m4"] {
        let truth = truth(&format!("bin/handler-tables-{build}-symbols"));
        assert_eq!(truth.len(), 34, "{build}");
        let found = discovered(&format!("bin/handler-tables-{build}"));
        let missed: Vec<&String> =
            truth.iter().filter(|(address, _)| !found.contains(address)).map(|(_, name)| name).collect();
        let invented: Vec<String> =
            found.iter().filter(|&address| !truth.contains_key(address)).map(|at| format!("{at:#x}")).collect();
        assert!(missed.is_empty() && invented.is_empty(), "{build}: missed {missed:?}, invented {invented:?}");
    }
}

/// With symbols the same functions are found, and no other.
#[test]
fn symbols_and_tables_agree() {
    for build in ["m0", "m4"] {
        let name = format!("bin/handler-tables-{build}-symbols");
        assert_eq!(discovered(&name), truth(&name).into_keys().collect::<Vec<_>>(), "{build}");
    }
}

/// A jump target two functions share is a function of its own, but not once only one jumps to it: here a block of
/// newlib's `_svfprintf_r`. The function a data table names there is found.
#[test]
fn a_tail_with_one_jumper_left_is_no_function() {
    let found = discovered("firmware/embedded-libs-m0");
    assert!(found.contains(&0x0800_81a0), "_svfprintf_r");
    assert!(!found.contains(&(0x0800_81a0 + 0x13a)), "a block of _svfprintf_r");
    assert!(found.contains(&0x0800_c44c), "__ascii_mbtowc");
}
