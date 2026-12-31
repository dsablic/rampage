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
    let expected: [u64; 14] = [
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
    let expected: [u64; 12] = [0x238, 0x264, 0x26c, 0x30c, 0x320, 0x328, 0x330, 0x338, 0x340, 0x348, 0x35c, 0x384];
    assert_eq!(code_starts, expected);
    let main = code(&project, 0x26c);
    for part in [
        "puts@plt(\"offset table\"); switch(param_1) {",
        "case 0: sub_320();",
        "case 1: case 5: sub_328();",
        "case 4: sub_338(); }",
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
    let caller = code(&project, 0x384);
    assert!(caller.contains("Var1 = sub_348(param_1); return"), "{caller}");
    let caller = code(&project, 0x348);
    assert!(caller.contains("Var1 = (*param_1)(3); return"), "{caller}");
}
