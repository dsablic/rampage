//! 32-bit PowerPC firmware: an e500 program whose read-only data lies behind its code in one segment. And 64-bit
//! programs of the ELFv1 ABI, where a pointer to a function is the address of its descriptor.

use rampage_api::Project;
use rampage_loaders::Binary;

const FIRMWARE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/bin/ppc-firmware.elf");

/// `isel`, which not every variant of the specification has, is a choice by one condition bit.
#[test]
fn isel_is_a_choice_between_two_registers() {
    let project = Project::new(Binary::open(FIRMWARE).unwrap());
    let code = |name: &str| {
        let symbol = project.binary.symbols.iter().find(|symbol| symbol.name == name).unwrap();
        let code = project.decompile(symbol.address).unwrap().code;
        code.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    for (name, body) in [
        ("pick", "if (param_1 < param_2) { param_2 = param_3; } return param_2;"),
        ("unless_equal", "if (param_1 == param_2) { param_2 = 0; } return param_2;"),
        ("larger", "if (param_2 < param_1) { param_2 = param_1; } return param_2;"),
    ] {
        let code = code(name);
        assert!(code.contains(body), "{name}: {code}");
    }
}

/// musl's `_start` begins with a `bl` over a word, whose address it takes from the link register.
#[test]
fn a_call_over_a_word_goes_on_in_the_same_function() {
    let project = Project::new(Binary::open(FIRMWARE).unwrap());
    let entry = project.binary.symbols.iter().find(|symbol| symbol.name == "_start").unwrap();
    let functions = rampage_analysis::functions::analyze(&project.binary).unwrap().functions;
    let inside = entry.address + 1..entry.address + entry.size;
    assert!(functions.iter().all(|function| !inside.contains(&function.address)), "{functions:?}");
    let code = project.decompile(entry.address).unwrap().code;
    let dynamic = project.binary.sections.iter().find(|section| section.name == ".dynamic").unwrap().address;
    assert!(code.contains("start(") && code.contains(&format!("{dynamic:#x});")), "{code}");
    assert!(!code.contains("halt_baddata"), "{code}");
}

/// A table whose address the code forms is no function where the file has no section headers to say so: it lies behind
/// `DT_FINI`, the last of the code.
#[test]
fn data_behind_the_code_of_a_sectionless_program_is_no_function() {
    let mut data = std::fs::read(FIRMWARE).unwrap();
    let starts = |data: Vec<u8>| {
        let binary = Binary::from_owned_native_bytes(data, rampage_arch::Arch::PowerPc).unwrap();
        let sections = binary.sections.len();
        let functions = rampage_analysis::functions::analyze(&binary).unwrap().functions;
        (sections, functions.iter().map(|function| function.address).collect::<Vec<_>>())
    };
    let (_, expected) = starts(data.clone());
    // As `sstrip` leaves a file: e_shoff, e_shnum and e_shstrndx are 0.
    data[32..36].fill(0);
    data[48..52].fill(0);
    assert_eq!(starts(data), (0, expected));
}

/// In an ELFv1 program the entry point, function symbols and callbacks are addresses of descriptors, and an import's
/// stub loads two words of its slot.
#[test]
fn function_descriptors_stand_for_the_code_they_name() {
    for (file, names) in [
        ("descriptors-ppc64", ["signal_stub", "exit_stub", "_start", "on_signal"]),
        ("descriptors-ppc64-stripped", ["signal@plt", "_exit@plt", "entry", "sub_103d0"]),
    ] {
        let path = format!("{}/../../tests/fixtures/bin/{file}.elf", env!("CARGO_MANIFEST_DIR"));
        let project = Project::new(Binary::open(&path).unwrap());
        let functions = rampage_analysis::functions::analyze(&project.binary).unwrap().functions;
        let found: Vec<u64> = functions.iter().map(|function| function.address).collect();
        assert_eq!(found, [0x10360, 0x10380, 0x103a0, 0x103d0], "{file}");
        assert_eq!(project.binary.entry, Some(0x103a0), "{file}");
        let descriptors: Vec<(u64, u64)> =
            project.binary.function_descriptors().iter().map(|(&at, &code)| (at, code)).collect();
        assert_eq!(descriptors, [(0x304e0, 0x103a0), (0x304f8, 0x103d0)], "{file}");
        let [signal, exit, _, handler] = names;
        let code = project.decompile(0x103a0).unwrap().code;
        assert!(code.contains(&format!("{signal}(2,{handler});")), "{file}: {code}");
        assert!(code.contains(&format!("{exit}(0);")) && !code.contains("halt_baddata"), "{file}: {code}");
    }
}
