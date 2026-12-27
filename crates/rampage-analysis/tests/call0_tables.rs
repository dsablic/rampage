//! Functions of Xtensa code: tests/fixtures/xtensa/call0-tables.c and call0-records.c (the ESP8266's ABI), and
//! windowed-padding.S (the ESP32's).

use rampage_loaders::Binary;

/// Six handlers that only a table names, which load their literals before anything else, and a function behind its
/// own literal, whose bytes would read as two loads ahead of the stack adjustment.
#[test]
fn a_table_names_its_handlers_and_a_literal_starts_no_function() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/xtensa/call0-tables.elf");
    let program = rampage_analysis::functions::analyze(&Binary::open(path).unwrap()).unwrap();
    let starts: Vec<u64> = program.functions.iter().map(|function| function.address).collect();
    let handlers = [0x4020_1028, 0x4020_1054, 0x4020_1080, 0x4020_10ac, 0x4020_10d0, 0x4020_10f8];
    let respond = 0x4020_1014;
    let (respond_text, pooled, call_user_start) = (0x4020_1120, 0x4020_1134, 0x4020_1174);
    let mut expected = vec![respond];
    expected.extend(handlers);
    expected.extend([respond_text, pooled, call_user_start]);
    assert_eq!(starts, expected, "{starts:#x?}");
}

fn starts(fixture: &str) -> Vec<u64> {
    let path = format!("{}/../../tests/fixtures/xtensa/{fixture}.elf", env!("CARGO_MANIFEST_DIR"));
    let program = rampage_analysis::functions::analyze(&Binary::open(&path).unwrap()).unwrap();
    program.functions.iter().map(|function| function.address).collect()
}

/// The functions the fixture's twin with symbols names.
fn truth(fixture: &str) -> Vec<u64> {
    let path = format!("{}/../../tests/fixtures/xtensa/{fixture}-sym.elf", env!("CARGO_MANIFEST_DIR"));
    let functions = rampage_analysis::functions::from_symbols(&Binary::open(&path).unwrap());
    functions.iter().map(|function| function.address).collect()
}

/// Acceptance (MicroPython for the ESP8266): a record of a type and its handler names each handler once, which was
/// found only where the type beside it happened to read as code; and the types, arguments and zeros that code loads
/// the address of were listed as functions.
#[test]
fn one_pointer_names_a_handler_and_objects_are_no_functions() {
    let (found, truth) = (starts("call0-records"), truth("call0-records"));
    assert_eq!(truth.len(), 6);
    assert_eq!(found, truth, "{found:#x?}");
}

/// Acceptance (0x400d29db in MicroPython for the ESP32): zeros after a call that does not come back were read as an
/// instruction that reaches into the next function, whose jumps then counted twice and made its join a function.
#[test]
fn padding_after_a_last_call_does_not_run_into_the_next_function() {
    let (found, truth) = (starts("windowed-padding"), truth("windowed-padding"));
    assert_eq!(truth.len(), 6);
    assert_eq!(found, truth, "{found:#x?}");
}
