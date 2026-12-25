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

/// Thumb-1 code jumps further than 2 KiB with `bl`, and dispatches its switches through words it moves to PC, often
/// past a default out of a branch's reach. Newlib's printf, `_dtoa_r` and libgcc's floating point fell into 290 pieces,
/// each listed as a function.
#[test]
fn large_thumb1_functions_stay_whole() {
    let truth = std::fs::read_to_string(format!("{DIR}data/eval-truth-embedded-m0.json")).unwrap();
    let truth: BTreeMap<String, String> = serde_json::from_str(&truth).unwrap();
    let truth: BTreeMap<u64, String> = truth
        .into_iter()
        .map(|(address, name)| (u64::from_str_radix(address.trim_start_matches("0x"), 16).unwrap(), name))
        .collect();
    let found = discovered("firmware/embedded-libs-m0");
    let known = found.iter().filter(|address| truth.contains_key(address)).count();
    assert!(known >= 222, "{known} of {}", truth.len());
    // The image's own code comes first and is not in the truth.
    let first = *truth.keys().next().unwrap();
    let invented: Vec<String> = found
        .iter()
        .filter(|&&address| address > first && !truth.contains_key(&address))
        .map(|address| format!("{address:#x}"))
        .collect();
    assert!(invented.len() <= 3, "{invented:?}");
}
