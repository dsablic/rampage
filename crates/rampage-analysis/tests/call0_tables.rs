//! Functions of call0 Xtensa code (the ESP8266's ABI): tests/fixtures/xtensa/call0-tables.c.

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
