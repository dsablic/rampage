//! Decompiled C shows what a constant structure holds where its address is passed to a function.
//! tests/fixtures/src/constant-structures.c says what each function is there for.

use rampage_api::tools;
use rampage_api::{Project, Session};
use serde_json::json;

const ALL: [&str; 4] = ["thumb", "mips", "arm64", "x64"];

fn project(target: &str) -> Project {
    let path = format!("{}/../../tests/fixtures/bin/constant-structures-{target}.elf", env!("CARGO_MANIFEST_DIR"));
    Project::new(rampage_loaders::Binary::open(path).unwrap())
}

fn decompile(project: &Project, arguments: serde_json::Value) -> serde_json::Value {
    let (text, failed) = tools::call(&tools::tools(), project, "decompile", arguments);
    assert!(!failed, "{text}");
    serde_json::from_str(&text).unwrap()
}

fn code(project: &Project, at: &str) -> String {
    decompile(project, json!({"at": at}))["code"].as_str().unwrap().to_owned()
}

/// The line of `code` that calls `callee` with an argument, from the call on.
fn call<'a>(code: &'a str, callee: &str) -> &'a str {
    let at = code.find(&format!("{callee}(")).unwrap_or_else(|| panic!("no call of {callee}: {code}"));
    code[at..].lines().next().unwrap()
}

const SCL: &str = "{0x0: 0x40020400, 0x4: 0x40, 0x6: 0x2, 0x7: 0x1}";
const SDA: &str = "{0x0: 0x40020800, 0x4: 0x80, 0x6: 0x3, 0x7: 0x0}";

/// The bus structure's comment, its pointers of `width` bytes.
fn bus(width: usize) -> String {
    let at = |index: usize| format!("{:#x}", 8 + index * width);
    let rest = |offset: usize| format!("{:#x}", 8 + 4 * width + offset);
    format!(
        " /* sensor_bus: {{0x0: 0x40005400, 0x4: 0x61a80, {}: scl_pin {SCL}, {}: sda_pin {SDA}, {}: \"sensor bus\", \
         {}: bus_done, {}: 0x3fc00000, {}: 0x3e8, {}: 0x68, {}: 0x1f}} */",
        at(0),
        at(1),
        at(2),
        at(3),
        rest(0),
        rest(4),
        rest(6),
        rest(7)
    )
}

#[test]
fn a_structure_passed_by_address_shows_its_fields_as_the_callee_reads_them() {
    for target in ALL {
        let project = project(target);
        let width = usize::from(project.binary.arch.default_pointer_size().unwrap());
        let code = code(&project, "board_init");
        let pin = call(&code, "pin_init");
        assert!(pin.ends_with(&format!("; /* sda_pin: {SDA} */")), "{target}: {pin}");
        // The pins it points at are read by the function the callee passes them to.
        let opened = call(&code, "bus_open");
        assert!(opened.ends_with(&bus(width)), "{target}: {opened}\n{}", bus(width));
        // A null pointer is no structure, nor is the header an image may have there.
        assert_eq!(code.matches("/*").count(), 2, "{target}: {code}");
    }
}

#[test]
fn a_structure_is_followed_through_a_function_that_passes_it_on() {
    for target in ALL {
        let project = project(target);
        let code = code(&project, "board_retry");
        let retried = call(&code, "bus_retry");
        assert!(retried.contains(&format!("scl_pin {SCL}")), "{target}: {code}");
    }
}

#[test]
fn a_structure_the_program_can_write_is_left_alone() {
    for target in ALL {
        let code = code(&project(target), "board_live");
        assert!(call(&code, "pin_init").ends_with(';'), "{target}: {code}");
    }
}

#[test]
fn the_comments_are_tokens_and_the_stored_c_stays_plain() {
    let project = project("thumb");
    let value = decompile(&project, json!({"at": "board_init", "view": "full"}));
    let code = value["code"].as_str().unwrap();
    let tokens = value["tokens"].as_array().unwrap();
    assert_eq!(tokens.iter().filter(|token| token["kind"] == "comment").count(), 2);
    for token in tokens.iter().filter(|token| token["span"].is_array()) {
        let at = |index: usize| token["span"][index].as_u64().unwrap() as usize;
        assert_eq!(&code[at(0)..at(1)], token["text"].as_str().unwrap());
    }
    let address = project.resolve("board_init").unwrap();
    assert!(!project.decompile(address).unwrap().code.contains("/*"));
}

/// A flash image without symbols: the case the comments are for.
#[test]
fn a_raw_image_shows_its_structures_by_address() {
    let elf = project("thumb").binary;
    let end = elf.sections.iter().filter(|s| s.name.starts_with(".rodata") || s.name == ".text");
    let base = elf.sections.iter().filter(|s| s.address > 0).map(|s| s.address).min().unwrap() & !0xfff;
    let mut image = vec![0; (end.map(|s| s.address + s.size).max().unwrap() - base) as usize];
    for section in elf.sections.iter().filter(|s| s.name.starts_with(".rodata") || s.name == ".text") {
        let at = (section.address - base) as usize;
        image[at..at + section.size as usize].copy_from_slice(elf.read(section.address, section.size).unwrap());
    }
    let path = std::env::temp_dir().join(format!("rampage-constant-structures-{}.bin", std::process::id()));
    std::fs::write(&path, &image).unwrap();
    let address = |name: &str| elf.symbol_by_name(name).unwrap().address & !1;
    let request = json!({
        "profile": "cortex-m4", "offset": 0, "length": image.len(), "base_address": format!("{base:#x}"),
        "entry": format!("{:#x}", address("main")),
    });
    let project = Session::default().open_raw(&path, &serde_json::from_value(request).unwrap()).unwrap();
    let code = code(&project, &format!("{:#x}", address("board_init")));
    std::fs::remove_file(&path).unwrap();
    let (pin, scl) = (address("sda_pin"), address("scl_pin"));
    assert!(code.contains(&format!("/* {pin:#x}: {SDA} */")), "{code}");
    assert!(code.contains(&format!(": {scl:#x} {SCL}")), "{code}");
}
