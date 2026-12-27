//! Switches with no comparison right before the jump through their table: tests/fixtures/src/unbounded-switches.c.

use rampage_api::Project;
use rampage_loaders::Binary;

const IMAGES: [&str; 3] = ["x64.so", "arm64.so", "arm64.dylib"];

fn open(image: &str) -> Binary {
    let bin = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/bin");
    Binary::open(format!("{bin}/unbounded-switches-{image}")).unwrap()
}

fn export(binary: &Binary, name: &str) -> Option<u64> {
    let named = |found: &str| found.strip_prefix('_').unwrap_or(found) == name;
    binary.exports.iter().find(|export| named(&export.name)).map(|export| export.address)
}

/// Only the reference to the next table, the end of the function or that of the section shows where such a table ends.
#[test]
fn a_table_of_offsets_ends_before_the_next_one() {
    for image in IMAGES {
        let binary = open(image);
        let program = rampage_analysis::functions::analyze(&binary).unwrap();
        for (name, entries, cases) in [("weigh", 8, 6), ("price", 6, 6), ("rate", 6, 6)] {
            let start = export(&binary, name).unwrap();
            let function = program.function_at(start).unwrap();
            let [switch] = &function.switches[..] else { panic!("{image} {name}: {function:?}") };
            assert_eq!((switch.table.len(), switch.cases.len()), (entries, cases), "{image} {name}");
            assert!(switch.layout.open_ended, "{image} {name}");
            // No part of the function is left out, up to the padding behind it.
            let end = function.blocks.iter().map(|block| block.end).max().unwrap();
            let covered: u64 = function.blocks.iter().map(|block| block.end - block.start).sum();
            assert_eq!(covered, end - start, "{image} {name}");
            let next = program.functions.iter().map(|function| function.address).find(|&address| address > start);
            assert!(next.is_none_or(|next| next - end < 16), "{image} {name}: {end:#x}");
        }
        let Some(settle) = export(&binary, "settle") else { continue };
        let settle = program.function_at(settle).unwrap();
        assert_eq!(settle.switches[0].table.len(), 6, "{image}");
        assert!(!settle.switches[0].layout.open_ended, "{image}");
    }
}

/// Ghidra finds no end of any of these tables, for `settle` as the comparison is too far from the jump.
#[test]
fn the_c_has_the_cases_that_discovery_found() {
    for image in IMAGES {
        let binary = open(image);
        let names = ["weigh", "price", "rate", "settle"];
        let addresses: Vec<_> = names.iter().filter_map(|&name| Some((name, export(&binary, name)?))).collect();
        assert!(addresses.len() == 4 || image == "arm64.dylib");
        let project = Project::new(binary);
        for (name, address) in addresses {
            let code = project.decompile(address).unwrap().code;
            assert!(code.contains("switch(") && !code.contains("indirect jump"), "{image} {name}: {code}");
            let cases = |values: &[u32]| values.iter().all(|value| code.contains(&format!("case {value}:")));
            match (name, image) {
                // The default is the target with the most entries: 0, 4 and 7.
                ("weigh", _) => assert!(cases(&[1, 2, 3, 5, 6]) && code.contains("default:"), "{image}: {code}"),
                // Ruled out by the source, 2 leads to a trap here.
                ("rate", "arm64.dylib") => assert!(cases(&[1, 2, 3, 4, 5]) && !cases(&[6]), "{image}: {code}"),
                // Elsewhere it leads to the padding behind the function: no case, and no code of `settle`.
                ("rate", _) => {
                    assert!(cases(&[0, 1, 3, 4, 5]) && !cases(&[2]) && !code.contains("0x28"), "{image}: {code}");
                }
                _ => assert!(cases(&[0, 1, 2, 3, 4, 5]) && !code.contains("case 6:"), "{image}: {code}"),
            }
        }
    }
}
