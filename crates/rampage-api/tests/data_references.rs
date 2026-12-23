//! Functions whose address stands only in data: the words of vtables, handler tables, constructor lists and factory
//! pointers, listed by `xrefs` apart from code references.

use std::path::PathBuf;

use object::{Object, ObjectSection};
use rampage_api::{Project, tools};
use rampage_loaders::{Binary, Symbol, SymbolKind};
use serde_json::{Value, json};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures").join(name)
}

fn call(project: &Project, name: &str, args: Value) -> Value {
    let (text, failed) = tools::call(&tools::tools(), project, name, args);
    assert!(!failed, "{name}: {text}");
    serde_json::from_str(&text).unwrap()
}

fn hex(address: u64) -> String {
    format!("{address:#x}")
}

/// Two functions no code names, the second's address only in `.data`-like regions built by `data`.
fn image(data: &[(u64, &str, &str)]) -> Binary {
    let mut regions = vec![json!({"name": "text", "address": "0x401000", "permissions": "r-x",
        "bytes": "c390909090909090909090909090909031c0c3"})];
    regions.extend(data.iter().map(|(address, permissions, bytes)| {
        json!({"name": format!("data{address:x}"), "address": hex(*address), "permissions": permissions, "bytes": bytes})
    }));
    let snapshot = json!({"format": "rampage-snapshot-v1", "arch": "x86_64",
        "provenance": "owned data-reference fixture; never executed",
        "seeds": ["0x401000", "0x401010"], "regions": regions});
    Binary::from_snapshot_bytes(serde_json::to_vec(&snapshot).unwrap()).unwrap()
}

/// Fifteenth field run: `xrefs` said nothing refers to a function whose pointer a byte search found in `.data`.
#[test]
fn a_function_named_only_by_a_data_word_has_a_data_reference() {
    // At 0x403008 the pointer; at 0x403011 the same bytes unaligned; at 0x403020 the address one past the entry.
    let bytes = "00000000000000001010400000000000\
                 00101040000000000000000000000000\
                 1110400000000000";
    let mut binary = image(&[(0x403000, "rw-", bytes)]);
    binary.symbols.push(Symbol { name: "registry".into(), address: 0x403000, size: 16, kind: SymbolKind::Data });
    let project = Project::new(binary);
    let result = call(&project, "xrefs", json!({"to": "0x401010"}));
    assert_eq!(result["total"], 0, "data words are no code references: {result:#}");
    let data = &result["data_references"];
    assert_eq!(data["total"], 1, "{result:#}");
    assert_eq!(data["items"][0]["at"], "0x403008", "{result:#}");
    assert_eq!(data["items"][0]["holder"], "registry+0x8", "{result:#}");
    assert_eq!(data["items"][0]["evidence"], "word_value", "{result:#}");
    let notes = result["notes"].to_string();
    assert!(notes.contains("1 data word holds its address"), "{notes}");
    // The other function stands nowhere, and the note says what was searched.
    let result = call(&project, "xrefs", json!({"to": "0x401000"}));
    assert!(result.get("data_references").is_none(), "{result:#}");
    let notes = result["notes"].to_string();
    assert!(notes.contains("no aligned word of the image's 1 KiB of data holds its address"), "{notes}");
    let brief = call(&project, "function_summary", json!({"at": "0x401010"}));
    assert_eq!(brief["data_references"]["total"], 1, "{brief:#}");
    assert_eq!(brief["data_references"]["first"][0]["at"], "0x403008", "{brief:#}");
}

/// Code rows come first and data rows continue the same numbering, so one offset pages both.
#[test]
fn data_references_page_after_code_references() {
    let bytes = "1010400000000000".repeat(5);
    let project = Project::new(image(&[(0x403000, "rw-", &bytes)]));
    let mut seen = Vec::new();
    let mut offset = 0;
    loop {
        let page = call(&project, "xrefs", json!({"to": "0x401010", "offset": offset, "limit": 2}));
        let data = &page["data_references"];
        assert_eq!(data["total"], 5, "{page:#}");
        seen.extend(data["items"].as_array().unwrap().iter().map(|row| row["at"].as_str().unwrap().to_owned()));
        let Some(next) = page["next_offset"].as_u64() else { break };
        assert_eq!(next, offset + 2, "{page:#}");
        offset = next;
    }
    assert_eq!(seen, ["0x403000", "0x403008", "0x403010", "0x403018", "0x403020"]);
}

/// Words equal to an entry inside compressed data are not counted, and the note names them.
#[test]
fn words_in_packed_data_are_refused_and_named() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut noise: Vec<u8> = (0..1024)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect();
    noise[512..520].copy_from_slice(&0x401010u64.to_le_bytes());
    let project = Project::new(image(&[(0x403000, "r--", &rampage_arch::hex::bytes(&noise))]));
    let result = call(&project, "xrefs", json!({"to": "0x401010"}));
    assert!(result.get("data_references").is_none(), "{result:#}");
    let notes = result["notes"].to_string();
    assert!(notes.contains("0x403200 (in compressed or encrypted data)"), "{notes}");
}

/// A function at a round address equals flags and table constants: 0x410000 alone is refused, beside another
/// function's pointer it counts.
#[test]
fn a_round_number_counts_only_beside_a_function_pointer() {
    let snapshot = |data: &str| {
        let regions = json!([
            {"name": "text", "address": "0x410000", "permissions": "r-x", "bytes": "c3909090909090909090909090909090c3"},
            {"name": "data", "address": "0x420000", "permissions": "rw-", "bytes": data}]);
        let image = json!({"format": "rampage-snapshot-v1", "arch": "x86_64", "regions": regions,
            "provenance": "owned data-reference fixture; never executed", "seeds": ["0x410000", "0x410010"]});
        Project::new(Binary::from_snapshot_bytes(serde_json::to_vec(&image).unwrap()).unwrap())
    };
    let alone = call(&snapshot("00004100000000000000200000000000"), "xrefs", json!({"to": "0x410000"}));
    assert!(alone.get("data_references").is_none(), "{alone:#}");
    assert!(alone["notes"].to_string().contains("0x420000 (a multiple of 0x10000"), "{alone:#}");
    let table = call(&snapshot("00004100000000001000410000000000"), "xrefs", json!({"to": "0x410000"}));
    assert_eq!(table["data_references"]["total"], 1, "{table:#}");
}

/// Each constructor in `.init_array`, in both byte orders and widths, with MIPS16e's ISA bit, by value or relocation.
#[test]
fn constructor_lists_are_data_references_on_every_target() {
    for (name, compressed) in [
        ("mips/router16-gnu-mips.elf", true),
        ("mips/router16-gnu-mipsel.elf", true),
        ("bin/startup-init-thumb.elf", true),
        ("bin/startup-init-x64-pie.elf", false),
    ] {
        let path = fixture(name);
        let bytes = std::fs::read(&path).unwrap();
        let file = object::File::parse(&*bytes).unwrap();
        let project = Project::new(Binary::open(&path).unwrap());
        let width: usize = if file.is_64() { 8 } else { 4 };
        let mut found = 0;
        for section in file.sections().filter(|section| section.name() == Ok(".init_array")) {
            for index in 0..section.size() as usize / width {
                let at = section.address() + (index * width) as u64;
                let stored = &section.data().unwrap()[index * width..][..width];
                let fold = |value: u64, byte: &u8| value << 8 | u64::from(*byte);
                let value = if file.is_little_endian() {
                    stored.iter().rev().fold(0, fold)
                } else {
                    stored.iter().fold(0, fold)
                };
                // A RELA image keeps the pointer in the relocation.
                let moved = file.dynamic_relocations().into_iter().flatten().find(|&(place, _)| place == at);
                let addend = moved.map(|(_, relocation)| relocation.addend()).filter(|&addend| addend != 0);
                let value = addend.map_or(value, |addend| addend as u64);
                let to = if compressed { value & !1 } else { value };
                let result = call(&project, "xrefs", json!({"to": hex(to)}));
                let rows = result["data_references"]["items"].as_array();
                let rows = rows.unwrap_or_else(|| panic!("{name} {at:#x} -> {value:#x}: {result:#}"));
                let row = rows.iter().find(|row| row["at"] == hex(at));
                assert_eq!(row.unwrap_or_else(|| panic!("{name}: {result:#}"))["section"], ".init_array");
                // The pointer itself, ISA bit and all, asks for the same function.
                let odd = call(&project, "xrefs", json!({"to": hex(value)}));
                assert_eq!(odd["data_references"]["items"], result["data_references"]["items"], "{name}");
                found += 1;
            }
        }
        assert!(found > 0, "{name}");
    }
}

/// A virtual method is held by its class's vtable, and the row says so.
#[test]
fn a_virtual_method_names_the_vtable_that_holds_it() {
    let project = Project::new(Binary::open(fixture("bin/vcall-classes-arm.elf")).unwrap());
    let result = call(&project, "xrefs", json!({"to": "0x204b8"}));
    let rows = result["data_references"]["items"].as_array().unwrap_or_else(|| panic!("{result:#}"));
    assert_eq!(rows.len(), 1, "{result:#}");
    let holder = rows[0]["holder"].as_str().unwrap();
    assert!(holder.starts_with("vtable of ") && holder.contains("Smooth") && holder.contains("slot "), "{result:#}");
}

/// A reach names the handlers that only a table the code reads holds, and does not walk them as calls.
#[test]
fn a_reach_says_which_functions_stand_in_data_it_refers_to() {
    // lea rax, [rip+0x1ff9] (0x403000); ret
    let mut binary = image(&[(0x403000, "rw-", "1010400000000000")]);
    let text = binary.segments.iter().position(|segment| segment.address == 0x401000).unwrap();
    assert_eq!(binary.segments[text].file_size, 19);
    let snapshot = json!({"format": "rampage-snapshot-v1", "arch": "x86_64",
        "provenance": "owned data-reference fixture; never executed", "seeds": ["0x401000", "0x401010"],
        "regions": [
            {"name": "text", "address": "0x401000", "permissions": "r-x",
             "bytes": "488d05f91f0000c39090909090909090" .to_owned() + "31c0c3"},
            {"name": "data", "address": "0x403000", "permissions": "rw-", "bytes": "1010400000000000"}]});
    binary = Binary::from_snapshot_bytes(serde_json::to_vec(&snapshot).unwrap()).unwrap();
    let project = Project::new(binary);
    let graph = call(&project, "function_graph", json!({"at": "0x401000", "reach_depth": 2}));
    let text = graph.to_string();
    assert!(text.contains("whose address stands in data the code refers to"), "{graph:#}");
    assert!(text.contains("0x401010"), "{graph:#}");
}

/// A MIPS16e function pointer, ISA bit set, names its function where a summary or a data read shows it.
#[test]
fn an_isa_bit_pointer_names_its_function() {
    let path = fixture("mips/router16-gnu-mipsel.elf");
    let bytes = std::fs::read(&path).unwrap();
    let file = object::File::parse(&*bytes).unwrap();
    let section = file.section_by_name(".init_array").unwrap();
    let last = section.address() + section.size() - 4;
    let project = Project::new(Binary::open(&path).unwrap());
    let read = call(&project, "read_data", json!({"at": hex(last), "size": 4}));
    let word = &read["raw"]["words"][0];
    let raw = u64::from_str_radix(word["raw_value"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    assert_eq!(raw & 1, 1, "{read:#}");
    assert_eq!(word["points_to"]["address"], hex(raw & !1), "{read:#}");
    assert!(word["points_to"]["function"].is_string(), "{read:#}");
    // The startup code passes `main` as such a pointer, which its brief showed as unnamed data.
    let entry = project.binary.entry.unwrap();
    let brief = call(&project, "function_summary", json!({"at": hex(entry & !1)}));
    let row = brief["data"].as_array().unwrap().iter().find(|row| row.get("function").is_some());
    let row = row.unwrap_or_else(|| panic!("{brief:#}"));
    let (address, function) = (row["address"].as_str().unwrap(), row["function"].as_str().unwrap());
    let number = |text: &str| u64::from_str_radix(text.trim_start_matches("0x"), 16).unwrap();
    assert_eq!(number(address), number(function) + 1, "{row}");
    assert!(row["name"].is_string(), "{row}");
}

/// A constant record passed by address shows its pointers' names and the first words behind each, in one read.
#[test]
fn a_constant_record_shows_what_its_pointers_lead_to() {
    // {0x403100 -> {0x20, handler}, handler, 3}
    let mut binary = image(&[
        (0x403000, "r--", "003140000000000010104000000000000300000000000000"),
        (0x403100, "r--", "20000000000000001010400000000000"),
    ]);
    // A snapshot's words are shown bare; the same bytes in an executable are pointers.
    binary.format = rampage_loaders::Format::Elf;
    let project = Project::new(binary);
    let read = call(&project, "read_data", json!({"at": "0x403000", "size": 24}));
    let words = read["raw"]["words"].as_array().unwrap();
    let behind = &words[0]["points_to"];
    assert_eq!(behind["address"], "0x403100", "{read:#}");
    assert_eq!(behind["words"][0]["value"], "0x20", "{read:#}");
    assert!(behind["words"][1]["name"].is_string(), "{read:#}");
    assert!(words[1]["points_to"]["function"].is_string(), "{read:#}");
    assert!(words[2].get("points_to").is_none(), "{read:#}");
}
