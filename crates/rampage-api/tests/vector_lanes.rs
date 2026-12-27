//! Many alike variables at one instruction: tests/fixtures/src/vector-lanes.c.

use std::collections::BTreeSet;

use rampage_api::Project;

/// Ghidra tells at most 8 variables that one instruction makes in the same way apart, and gave up on the function.
#[test]
fn all_the_bytes_of_a_vector_get_a_variable() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/bin/vector-lanes-x64.elf");
    let project = Project::new(rampage_loaders::Binary::open(path).unwrap());
    let symbol = project.binary.symbols.iter().find(|symbol| symbol.name == "contains").unwrap();
    let code = project.decompile(symbol.address).unwrap().code;
    // `axVar65[3] = -(cVar67 == axVar47[3]);`
    let compared: Vec<_> = code.lines().filter_map(|line| line.split_once("= -(")?.1.split_once(" == ")).collect();
    let bytes: BTreeSet<_> = compared.iter().map(|(byte, _)| byte).collect();
    assert_eq!((compared.len(), bytes.len()), (32, 32), "{code}");
}
