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
