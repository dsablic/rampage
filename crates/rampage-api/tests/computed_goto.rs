//! Jumps through tables of label addresses that the loader writes, with no comparison to bound the index:
//! tests/fixtures/src/computed-goto.c.

use rampage_api::Project;
use rampage_loaders::Binary;

fn open(arch: &str) -> Binary {
    let path = format!("{}/../../tests/fixtures/bin/computed-goto-{arch}.so", env!("CARGO_MANIFEST_DIR"));
    Binary::open(path).unwrap()
}

fn export(binary: &Binary, name: &str) -> u64 {
    binary.exports.iter().find(|export| export.name == name).unwrap().address
}

#[test]
fn a_table_ends_where_no_label_follows() {
    for arch in ["x64", "i386"] {
        let binary = open(arch);
        let program = rampage_analysis::functions::analyze(&binary).unwrap();
        let project = Project::new(open(arch));
        // Each label but the last ends with a jump of its own.
        for (name, entries, labels) in [("run_masked", 5, 5), ("run_bytes", 256, 5)] {
            let function = program.function_at(export(&binary, name)).unwrap();
            assert_eq!(function.switches.len(), 5, "{arch} {name}");
            for switch in &function.switches {
                let table = project.inspect_jump_table(switch.jump, None, None).unwrap();
                let mut targets: Vec<u64> = table.entries.iter().map(|entry| entry.target).collect();
                assert_eq!(targets.len(), entries, "{arch} {name}");
                assert!(targets.iter().all(|&target| function.contains(target)), "{arch} {name}");
                targets.sort_unstable();
                targets.dedup();
                assert_eq!(targets.len(), labels, "{arch} {name}");
            }
        }
    }
}

/// A jump through a table of functions calls one of them. Clang makes a switch of it, whose cases jump to them.
#[test]
fn a_table_of_functions_holds_no_labels() {
    for arch in ["x64", "i386"] {
        let binary = open(arch);
        let program = rampage_analysis::functions::analyze(&binary).unwrap();
        let dispatch = export(&binary, "dispatch");
        let [switch] = &program.function_at(dispatch).unwrap().switches[..] else { panic!("{arch}") };
        assert_eq!(switch.table.len(), 5, "{arch}");
        assert!(switch.cases.iter().all(|&case| program.function_at(case).is_none()), "{arch}");
        let behind = program.functions.iter().filter(|function| function.address > dispatch).count();
        assert_eq!(behind, 5, "{arch}");
    }
}

/// Ghidra took the string addresses behind the labels for cases and gave up on the function. In the x86-64 image the
/// table is 0 in the file, as LLVM's linker leaves the words of `RELA` relocations.
#[test]
fn the_c_has_the_cases_of_a_table_shorter_than_its_mask() {
    for arch in ["x64", "i386"] {
        let binary = open(arch);
        let address = export(&binary, "run_masked");
        let c = Project::new(binary).decompile(address).unwrap().code;
        assert!(c.contains("& 7) {") && c.contains("case 4:") && !c.contains("case 5:"), "{arch}: {c}");
    }
}
