//! Switches and functions nothing refers to in stripped 64-bit MIPS, PowerPC, z/Architecture and RISC-V programs:
//! tests/fixtures/src/switch-loop.c and unreferenced-ppc.s.

use std::collections::BTreeSet;

use rampage_analysis::functions::analyze;
use rampage_api::Project;
use rampage_loaders::Binary;

fn open(name: &str) -> Project {
    let path = format!("{}/../../tests/fixtures/bin/{name}.elf", env!("CARGO_MANIFEST_DIR"));
    Project::new(Binary::open(&path).unwrap())
}

/// The table's address is in a register for as long as the loop runs, over calls and joins; 32-bit PowerPC loads it
/// from the table of addresses that `r30` points into.
#[test]
fn a_switch_in_a_loop_leads_to_the_calls_of_its_cases() {
    for (name, serve, called) in [
        ("switch-loop-mips64el", 0x104f0, [0x10648, 0x106c0, 0x10738, 0x107b0, 0x10828, 0x108a0]),
        ("switch-loop-ppc", 0x102b4, [0x1037c, 0x103ec, 0x10460, 0x104d4, 0x10548, 0x105bc]),
        ("switch-loop-ppc64le", 0x10400, [0x104f0, 0x10580, 0x10620, 0x106c0, 0x10760, 0x10800]),
        ("switch-loop-s390x", 0x13c0, [0x1490, 0x14d0, 0x1510, 0x1550, 0x1590, 0x15d0]),
        ("switch-loop-riscv64", 0x13f4, [0x146e, 0x14a2, 0x14d6, 0x150a, 0x153e, 0x1572]),
    ] {
        let project = open(name);
        let program = analyze(&project.binary).unwrap();
        let function = program.functions.iter().find(|function| function.address == serve).unwrap();
        let cases: Vec<usize> = function.switches.iter().map(|switch| switch.cases.len()).collect();
        assert_eq!(cases, [6], "{name}");
        let calls: BTreeSet<u64> = program
            .xrefs
            .iter()
            .filter(|xref| function.blocks.iter().any(|block| (block.start..block.end).contains(&xref.from)))
            .map(|xref| xref.to)
            .collect();
        assert!(called.iter().all(|address| calls.contains(address)), "{name}: {calls:x?}");
    }
}

/// Position-independent 32-bit PowerPC code loads a string's address from the table: the load refers to the string.
#[test]
fn a_load_from_powerpc_s_address_table_refers_to_what_it_names() {
    let project = open("switch-loop-ppc");
    let program = analyze(&project.binary).unwrap();
    let strings: Vec<&str> = program
        .xrefs
        .iter()
        .filter_map(|xref| project.binary.read(xref.to, 9))
        .filter_map(|bytes| std::str::from_utf8(bytes).ok())
        .collect();
    for text in ["open_door", "ring_bell"] {
        assert!(strings.contains(&text), "{text}: {strings:?}");
    }
}

/// `nop` behind a call is where a linker had no more use for an instruction, not the padding behind a function, and a
/// function that jumps through a table ends no search either.
#[test]
fn functions_nothing_refers_to_are_found_one_behind_the_other() {
    let functions = analyze(&open("unreferenced-ppc").binary).unwrap().functions;
    let found: Vec<u64> = functions.iter().map(|function| function.address).collect();
    assert_eq!(found, [0x1001_00c4, 0x1001_00d8, 0x1001_00e0, 0x1001_011c, 0x1001_017c]);
    assert_eq!(functions[3].switches.iter().map(|switch| switch.cases.len()).collect::<Vec<_>>(), [4]);
}
