//! Position-independent m68k and SPARC programs, whose functions find data, strings and each other through an offset
//! table: tests/fixtures/src/offset-table-*.s.

use rampage_api::Project;
use rampage_loaders::Binary;

fn open(arch: &str) -> Project {
    let path = format!("{}/../../tests/fixtures/bin/offset-table-{arch}.elf", env!("CARGO_MANIFEST_DIR"));
    Project::new(Binary::open(&path).unwrap())
}

fn functions(project: &Project) -> Vec<u64> {
    let functions = rampage_analysis::functions::analyze(&project.binary).unwrap().functions;
    functions.iter().map(|function| function.address).collect()
}

fn code(project: &Project, address: u64) -> String {
    project.decompile(address).unwrap().code.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// `main` is only in the offset table, four functions are only called in cases of its `switch`, one is only passed on,
/// and two are only in a table of pointers. The strings and the `switch`'s table among the code are no functions.
#[test]
fn functions_an_m68k_program_names_through_its_offset_table() {
    let project = open("m68k");
    let expected: [u64; 17] = [
        0x8000_0124,
        0x8000_0138,
        0x8000_014c,
        0x8000_0160,
        0x8000_018a,
        0x8000_01f8,
        0x8000_0204,
        0x8000_0208,
        0x8000_020c,
        0x8000_0210,
        0x8000_0214,
        0x8000_021a,
        0x8000_0228,
        0x8000_023c,
        0x8000_0250,
        0x8000_0290,
        0x8000_0294,
    ];
    assert_eq!(functions(&project), expected);
    let main = code(&project, 0x8000_018a);
    for part in [
        "puts@plt(\"offset table\"); switch(param_1) {",
        "case 0: sub_80000204();",
        "case 1: case 5: sub_80000208();",
        "case 4: sub_80000210(); }",
        "sub_8000021a(sub_80000214);",
    ] {
        assert!(main.contains(part), "{part}: {main}");
    }
}

/// The same on SPARC, where functions add their own address to the table's distance by a call.
#[test]
fn functions_a_sparc_program_names_through_its_offset_table() {
    let project = open("sparc64");
    let functions = functions(&project);
    let code_starts: Vec<u64> = functions.iter().copied().filter(|&address| address < 0x10_0000).collect();
    let expected: [u64; 16] = [
        0x288, 0x2b4, 0x2bc, 0x35c, 0x370, 0x378, 0x380, 0x388, 0x390, 0x398, 0x3ac, 0x3d4, 0x3e8, 0x468, 0x470, 0x478,
    ];
    assert_eq!(code_starts, expected);
    let main = code(&project, 0x2bc);
    for part in [
        "puts@plt(\"offset table\"); switch(param_1) {",
        "case 0: sub_370();",
        "case 1: case 5: sub_378();",
        "case 4: sub_388(); }",
    ] {
        assert!(main.contains(part), "{part}: {main}");
    }
    // What the specification does for an interpreter's sake is no code of the program's.
    assert!(!main.contains("unreachable"), "{main}");
}

/// A call changes `%o0`: what follows gets its result, not what was there before.
#[test]
fn a_sparc_call_returns_its_result() {
    let project = open("sparc64");
    let caller = code(&project, 0x3d4);
    assert!(caller.contains("Var1 = sub_398(param_1); return"), "{caller}");
    let caller = code(&project, 0x398);
    assert!(caller.contains("Var1 = (*param_1)(3); return"), "{caller}");
}

/// Nothing refers to these functions, and their `switch` compares the low byte of a register. On SPARC the table's
/// address is formed behind a join and stays in a register for as long as the loop runs, except on the way to `exit`,
/// which no code follows.
#[test]
fn a_switch_on_a_byte_in_a_function_nothing_refers_to() {
    for (arch, address) in [("sparc64", 0x3e8), ("m68k", 0x8000_0250)] {
        let program = rampage_analysis::functions::analyze(&open(arch).binary).unwrap();
        let listener = program.function_at(address).unwrap();
        assert_eq!(listener.switches.iter().map(|switch| switch.cases.len()).collect::<Vec<_>>(), [3], "{arch}");
    }
    let project = open("sparc64");
    let listener = code(&project, 0x3e8);
    for part in [
        "switch(*param_1) { case 0: case 3: sub_468();",
        "case 1: /* WARNING: Subroutine does not return */ exit@plt(2); case 2: sub_470(); return",
    ] {
        assert!(listener.contains(part), "{part}: {listener}");
    }
    let listener = code(&open("m68k"), 0x8000_0250);
    for part in ["switch(*param_1) { case 0x61: sub_80000290(); break;", "case 99: sub_80000294();"] {
        assert!(listener.contains(part), "{part}: {listener}");
    }
}

/// Discovery knows where the table ends, which Ghidra does not see, as the comparison is of the index's low half alone.
#[test]
fn the_decompiler_gets_the_cases_discovery_found() {
    let chooser = code(&open("sparc64"), 0x478);
    for part in ["switch(param_1) {", "return 0x11;", "case 1: return 0x22; case 2: return 0x33;"] {
        assert!(chooser.contains(part), "{part}: {chooser}");
    }
    assert!(!chooser.contains("WARNING"), "{chooser}");
}
