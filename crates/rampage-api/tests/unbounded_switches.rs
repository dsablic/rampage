//! Switches with no comparison right before the jump through their table: tests/fixtures/src/unbounded-switches.c.

use rampage_api::Project;
use rampage_loaders::Binary;

fn open() -> Binary {
    Binary::open(concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/bin/unbounded-switches-x64.so")).unwrap()
}

fn export(binary: &Binary, name: &str) -> u64 {
    binary.exports.iter().find(|export| export.name == name).unwrap().address
}

/// Only the reference to the next table, or the end of the function, shows where such a table ends.
#[test]
fn a_table_of_offsets_ends_before_the_next_one() {
    let binary = open();
    let program = rampage_analysis::functions::analyze(&binary).unwrap();
    for (name, entries, cases, size) in [("weigh", 8, 6, 101), ("price", 6, 6, 132), ("rate", 6, 6, 96)] {
        let function = program.function_at(export(&binary, name)).unwrap();
        let [switch] = &function.switches[..] else { panic!("{name}: {function:?}") };
        assert_eq!((switch.table.len(), switch.cases.len()), (entries, cases), "{name}");
        assert!(switch.layout.open_ended, "{name}");
        let bytes: u64 = function.blocks.iter().map(|block| block.end - block.start).sum();
        assert_eq!(bytes, size, "{name}");
    }
    let settle = program.function_at(export(&binary, "settle")).unwrap();
    assert_eq!(settle.switches[0].table.len(), 6);
    assert!(!settle.switches[0].layout.open_ended);
}

/// Ghidra finds no end of any of these tables, for `settle` as the comparison is too far from the jump.
#[test]
fn the_c_has_the_cases_that_discovery_found() {
    let binary = open();
    let addresses = ["weigh", "price", "rate", "settle"].map(|name| (name, export(&binary, name)));
    let project = Project::new(binary);
    for (name, address) in addresses {
        let code = project.decompile(address).unwrap().code;
        assert!(code.contains("switch(") && !code.contains("indirect jump"), "{name}: {code}");
        assert!(code.contains("No bound of this switch is known here"), "{name}: {code}");
        let cases = |values: &[u32]| values.iter().all(|value| code.contains(&format!("case {value}:")));
        match name {
            // The default is the target with the most entries: 0, 4 and 7.
            "weigh" => assert!(cases(&[1, 2, 3, 5, 6]) && code.contains("default:"), "{code}"),
            // Ruled out by the source, 2 leads to the padding behind the function: no case, and no code of `settle`.
            "rate" => assert!(cases(&[0, 1, 3, 4, 5]) && !cases(&[2]) && !code.contains("0x28"), "{code}"),
            _ => assert!(cases(&[0, 1, 2, 3, 4, 5]) && !code.contains("case 6:"), "{code}"),
        }
    }
}
