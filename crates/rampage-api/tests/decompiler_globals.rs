use rampage_api::Project;
use rampage_loaders::Binary;

#[test]
fn typed_global_annotations_validate_complete_mapping_and_undo_cleanly() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/data/runtime-x64-string-boundary.snapshot.json");
    let project = Project::new(Binary::open(path).unwrap());
    project.set_global(0x3000, Some("char captured[3];")).unwrap();
    assert_eq!(project.annotation_list().globals.len(), 1);
    project.set_global(0x3000, None).unwrap();
    assert!(project.set_global(0x3002, Some("int4 incomplete;")).is_err());
    project.set_global(0x3000, Some("char captured[3];")).unwrap();
    assert!(project.set_global(0x1000, Some("int4 code;")).is_err());
    project.undo().unwrap();
    assert!(project.annotation_list().globals.is_empty());
    project.redo().unwrap();
    assert_eq!(project.annotation_list().globals.len(), 1);
}

#[test]
fn name_edits_cannot_invalidate_registered_global_objects() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/data/runtime-x64-string-boundary.snapshot.json");
    let project = Project::new(Binary::open(path).unwrap());
    project.set_global(0x3000, Some("char counter[3];")).unwrap();
    assert!(project.rename(0x1000, Some("counter")).is_err());
    assert_eq!(project.name_at(0x1000).as_deref(), Some("entry"));
    project.decompile(0x1000).unwrap();
    project.rename(0x1000, Some("safe_name")).unwrap();
    project.undo().unwrap();
    project.redo().unwrap();
    assert!(project.decompile(0x1000).unwrap().code.contains("safe_name("));
}

/// No path leads from an endless loop to a return, and what the function wrote before or in it stays in the C
/// (tests/fixtures/src/endless-loops.c).
#[test]
fn writes_of_globals_before_and_in_an_endless_loop_stay() {
    for name in ["x64", "arm64", "thumb"] {
        let path = format!("{}/../../tests/fixtures/bin/endless-loops-{name}.elf", env!("CARGO_MANIFEST_DIR"));
        let project = rampage_api::Project::new(rampage_loaders::Binary::open(path).unwrap());
        let code = |function: &str| {
            let symbol = project.binary.symbols.iter().find(|symbol| symbol.name == function).unwrap();
            project.decompile(symbol.address & !1).unwrap().code
        };
        let order = |code: &str, write: &str, start: &str| {
            let (write, start) = (code.find(write), code.find(start));
            assert!(write.is_some() && write < start, "{name}: {code}");
        };
        order(&code("fixed"), "fault = 7;", "do {");
        order(&code("checked"), "fault = param_1;", "do {");
        let beating = code("beating");
        order(&beating, "fault = 9;", "do {");
        order(&beating, "do {", "beats = 1;");
    }
}

/// A zero written before an endless loop shows once: what keeps it for the loop is no second write.
#[test]
fn a_zero_written_before_an_endless_loop_shows_once() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/firmware/cortex-m3.elf");
    let project = rampage_api::Project::new(rampage_loaders::Binary::open(path).unwrap());
    let code = project.decompile(0x5c).unwrap().code;
    assert_eq!(code.matches("counter = 0;").count(), 1, "{code}");
}

/// Position-independent code loads the addresses of its own variables from the global offset table. The C names the
/// variables, not the table's words (tests/fixtures/src/own-variables.c).
#[test]
fn variables_reached_through_the_offset_table_are_shown_themselves() {
    for (name, step, label, [counter, limit, pointer]) in [
        ("arm", 0x101d8, 0x10210, ["Ram000302d0", "Ram000302c8", "Ram000302cc"]),
        ("arm64", 0x102b0, 0x102e4, ["Ram0000000000030418", "Ram0000000000030408", "Ram0000000000030410"]),
        ("riscv64", 0x12e6, 0x130a, ["Ram0000000000003438", "Ram0000000000003428", "Ram0000000000003430"]),
    ] {
        let path = format!("{}/../../tests/fixtures/bin/own-variables-{name}.elf", env!("CARGO_MANIFEST_DIR"));
        let project = rampage_api::Project::new(rampage_loaders::Binary::open(path).unwrap());
        let code = |address| project.decompile(address).unwrap().code;
        let (step, entry) = (code(step), code(project.binary.entry.unwrap()));
        for text in [&step, &entry] {
            assert!(text.contains(&format!("{counter} = ")) && text.contains(limit), "{name}: {text}");
            assert!(!text.contains("*piRam"), "{name}: {text}");
        }
        let label = code(label);
        assert!(label.contains(&format!("return x{pointer};")), "{name}: {label}");
    }
}

/// The start code's last call is of a function that only loops, and its code ends there: that function never returns.
/// The start code failed to decompile, as it seemed to go on behind the call.
#[test]
fn start_code_that_ends_in_a_call_of_an_endless_loop_decompiles() {
    let bin = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures");
    let mut files = vec![format!("{bin}/firmware/elf-cortex-m-crc16.elf")];
    for name in ["aarch64", "mips64", "ppc", "riscv32", "riscv64", "x86_64"] {
        files.push(format!("{bin}/bin/lone-tail-calls-{name}-stripped.elf"));
    }
    for file in files {
        let project = rampage_api::Project::new(rampage_loaders::Binary::open(&file).unwrap());
        let code =
            project.decompile(project.binary.entry.unwrap() & !1).unwrap_or_else(|error| panic!("{file}: {error}"));
        assert!(code.code.contains("Subroutine does not return"), "{file}: {}", code.code);
    }
}

/// The address of a global that the code passes, stores or returns reads as `&name` (tests/fixtures/src/addresses.c),
/// and as a number where it is a part of a calculation or lies inside another global.
#[test]
fn the_address_of_a_named_global_shows_its_name() {
    for name in ["x64", "arm64", "thumb"] {
        let path = format!("{}/../../tests/fixtures/bin/addresses-{name}.elf", env!("CARGO_MANIFEST_DIR"));
        let project = rampage_api::Project::new(rampage_loaders::Binary::open(path).unwrap());
        let code = |function: &str| {
            let symbol = project.binary.symbols.iter().find(|symbol| symbol.name == function).unwrap();
            project.decompile(symbol.address & !1).unwrap().code
        };
        for (function, shown) in [
            ("passed", "take(&counter)"),
            ("several", "(2,&table,&pair"),
            ("returned", "return &counter;"),
            ("stored", "= &counter;"),
        ] {
            let code = code(function);
            assert!(code.contains(shown), "{name}: {code}");
        }
        let indexed = code("indexed");
        assert!(!indexed.contains("&table +"), "{name}: {indexed}");
    }
}
