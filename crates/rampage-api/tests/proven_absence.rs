//! "Not imported", "no word holds it" and "complete" are said only where the image proves them, and what was not
//! searched is named. Fixtures of tests/fixtures/pointers (built by its build.sh) and synthetic snapshots.

use std::path::PathBuf;

use rampage_api::{Project, tools};
use rampage_loaders::{Binary, Import};
use serde_json::{Value, json};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures").join(name)
}

fn open(name: &str) -> Project {
    Project::new(Binary::open(fixture(name)).unwrap())
}

fn text(project: &Project, name: &str, args: Value) -> String {
    let (text, failed) = tools::call(&tools::tools(), project, name, args);
    assert!(!failed, "{name}: {text}");
    text
}

fn call(project: &Project, name: &str, args: Value) -> Value {
    serde_json::from_str(&text(project, name, args)).unwrap()
}

fn import_users(project: &Project, name: &str) -> Value {
    let mode = json!({"kind": "functions_referencing", "reference": {"kind": "import", "name": name}});
    call(project, "search", json!({"mode": mode}))
}

fn number(value: &Value) -> u64 {
    u64::from_str_radix(value.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

/// The words `xrefs` lists as holding `to`'s address.
fn held_at(project: &Project, to: &str) -> Vec<u64> {
    let result = call(project, "xrefs", json!({"to": to}));
    let rows = result["data_references"]["items"].as_array();
    rows.unwrap_or_else(|| panic!("{to}: {result:#}")).iter().map(|row| number(&row["at"])).collect()
}

fn snapshot(arch: &str, seeds: &[u64], regions: &[(u64, &str, Vec<u8>)]) -> Project {
    let hex = |address: &u64| format!("{address:#x}");
    let regions: Vec<Value> = regions
        .iter()
        .map(|(address, permissions, bytes)| {
            json!({"name": format!("r{address:x}"), "address": hex(address), "permissions": permissions,
                "bytes": rampage_arch::hex::bytes(bytes)})
        })
        .collect();
    let image = json!({"format": "rampage-snapshot-v1", "arch": arch, "regions": regions,
        "provenance": "owned data-reference fixture; never executed",
        "seeds": seeds.iter().map(hex).collect::<Vec<_>>()});
    Project::new(Binary::from_snapshot_bytes(serde_json::to_vec(&image).unwrap()).unwrap())
}

/// GNU ld writes symbol offset 1 into the GNU hash table of a program that exports nothing. Without section headers
/// that was taken for the length of the symbol table: no import was listed and `foo`, which `_start` calls, was
/// "not imported".
#[test]
fn an_empty_gnu_hash_table_does_not_empty_the_import_table() {
    let project = open("pointers/empty-gnu-hash-x64.elf");
    let listed = call(&project, "list_imports", json!({}));
    let mut names: Vec<&str> =
        listed["items"].as_array().unwrap().iter().map(|row| row["name"].as_str().unwrap()).collect();
    names.sort_unstable();
    assert_eq!(names, ["_ZN2ns3barEi", "foo"], "{listed:#}");
    let users = import_users(&project, "foo");
    assert_eq!(users["total"], 1, "{users:#}");
    // Symbols no relocation names may follow, so another name's absence is not proven.
    let absent = import_users(&project, "no_such_import");
    assert_eq!(absent["total_is_exact"], false, "{absent:#}");
    assert!(absent["import_note"].as_str().unwrap().contains("DT_GNU_HASH"), "{absent:#}");
}

/// The names rampage itself prints for an import find its users, and its stub is never "defined in the image".
#[test]
fn printed_names_of_an_import_find_it() {
    let project = open("pointers/empty-gnu-hash-x64.elf");
    for (name, import) in [
        ("ns::bar(int)", "_ZN2ns3barEi"),
        ("ns::bar", "_ZN2ns3barEi"),
        ("_ZN2ns3barEi@plt", "_ZN2ns3barEi"),
        ("foo@plt", "foo"),
        ("__imp_foo", "foo"),
    ] {
        let users = import_users(&project, name);
        assert_eq!(users["total"], 1, "{name}: {users:#}");
        let note = users["import_note"].as_str().unwrap_or_else(|| panic!("{name}: {users:#}"));
        assert!(note.contains(import) && !note.contains("is defined"), "{name}: {note}");
    }
    // Known by name only: still the import, not a missing one.
    let mut binary = Binary::open(fixture("bin/hello-arm64.macho")).unwrap();
    binary.imports.push(Import { library: None, name: "__Znwm".into() });
    let project = Project::new(binary);
    for name in ["operator new(unsigned long)", "operator new"] {
        let users = import_users(&project, name);
        assert_eq!(users["total_is_exact"], false, "{users:#}");
        let note = users["import_note"].as_str().unwrap();
        assert!(note.contains("__Znwm") && !note.contains("Not imported"), "{note}");
    }
}

/// A static PIE has a dynamic section and no imports: library code is linked in, as in any static program.
#[test]
fn a_static_pie_does_not_prove_a_name_absent() {
    let project = open("bin/startup-init-x64-pie.elf");
    let users = import_users(&project, "puts");
    assert_eq!(users["total_is_exact"], false, "{users:#}");
    let note = users["import_note"].as_str().unwrap();
    assert!(note.contains("statically linked") && note.contains("identify_functions"), "{note}");
}

/// A weak function the image defines is bound, not rebased, in chained fixups; its pointer is a data reference.
#[test]
fn a_bind_to_a_symbol_the_image_defines_is_a_data_reference() {
    let project = open("pointers/weak-binds-x64.dylib");
    assert_eq!(held_at(&project, "_plain"), [0x1008]);
    assert_eq!(held_at(&project, "_hook"), [0x1000]);
}

/// Fixups that cannot be read prove nothing: the answer says so instead of "no pointer the relocations place".
#[test]
fn unreadable_fixups_are_named() {
    let mut bytes = std::fs::read(fixture("pointers/weak-binds-x64.dylib")).unwrap();
    let word = |bytes: &[u8], at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let mut command = 32;
    // LC_DYLD_CHAINED_FIXUPS; its header's imports_format is the sixth word.
    while word(&bytes, command) != 0x8000_0034 {
        command += word(&bytes, command + 4) as usize;
    }
    let header = word(&bytes, command + 8) as usize;
    bytes[header + 20..header + 24].copy_from_slice(&99u32.to_le_bytes());
    let binary = Binary::from_owned_native_bytes(bytes, rampage_arch::Arch::X86_64).unwrap();
    let project = Project::new(binary);
    let notes = call(&project, "xrefs", json!({"to": "_use"}))["notes"].to_string();
    assert!(notes.contains("fixup") && notes.contains("not read"), "{notes}");
}

/// Android's packed relocations are not decoded, so a word they would fill is not known to hold nothing.
#[test]
fn packed_android_relocations_are_named_as_not_decoded() {
    let mut bytes = std::fs::read(fixture("bin/startup-init-x64-pie.elf")).unwrap();
    // The dynamic section's DT_RELA (7) becomes DT_ANDROID_RELA; the table's bytes no longer matter.
    let headers = u64::from_le_bytes(bytes[32..40].try_into().unwrap()) as usize;
    let dynamic = (0..usize::from(bytes[56]))
        .map(|index| headers + index * 56)
        .find(|&at| bytes[at..at + 4] == 2u32.to_le_bytes())
        .map(|at| u64::from_le_bytes(bytes[at + 8..at + 16].try_into().unwrap()) as usize)
        .unwrap();
    let entry = (0..).map(|index| dynamic + index * 16).find(|&at| bytes[at..at + 8] == 7u64.to_le_bytes()).unwrap();
    bytes[entry..entry + 8].copy_from_slice(&0x6000_0011u64.to_le_bytes());
    let binary = Binary::from_owned_native_bytes(bytes, rampage_arch::Arch::X86_64).unwrap();
    let entry = format!("{:#x}", binary.entry.unwrap());
    let notes = call(&Project::new(binary), "xrefs", json!({"to": entry}))["notes"].to_string();
    assert!(notes.contains("DT_ANDROID_RELA") && notes.contains("not decoded"), "{notes}");
}

/// The vector table lies in the code section; every slot holding a handler is listed.
#[test]
fn a_vector_table_in_a_code_section_holds_its_handlers() {
    let project = open("firmware/cortex-m3.elf");
    let result = call(&project, "xrefs", json!({"to": "default_handler"}));
    let rows = result["data_references"]["items"].as_array().unwrap_or_else(|| panic!("{result:#}"));
    let at: Vec<u64> = rows.iter().map(|row| number(&row["at"])).collect();
    assert_eq!(at, [0x8, 0xc, 0x10, 0x14, 0x18, 0x2c, 0x30, 0x38, 0x3c], "{result:#}");
    assert!(rows.iter().all(|row| row["holder"].as_str().unwrap().starts_with("vector table")), "{result:#}");
}

/// Constants merged into the code section, by value or by relocation.
#[test]
fn a_table_merged_into_the_code_section_is_found() {
    for name in ["merged-rodata-x64.elf", "merged-rodata-x86.elf", "merged-rdata-x86.dll"] {
        let project = open(&format!("pointers/{name}"));
        let (first, second) = (held_at(&project, "first"), held_at(&project, "second"));
        let width = u64::from(project.binary.arch.default_pointer_size().unwrap());
        assert_eq!((first.len(), second.len()), (1, 1), "{name}: {first:x?} {second:x?}");
        assert_eq!(second[0], first[0] + width, "{name}");
    }
}

/// A table discovery took for a function (here because the file's entry point is wrong) is still the object its symbol
/// says it is.
#[test]
fn a_table_taken_for_code_is_still_searched() {
    let mut binary = Binary::open(fixture("pointers/merged-rodata-x86.elf")).unwrap();
    let table = binary.symbols.iter().find(|symbol| symbol.name == "table").unwrap().address;
    binary.entry = Some(table);
    let project = Project::new(binary);
    let functions = call(&project, "list_functions", json!({})).to_string();
    assert!(functions.contains(&format!("{table:#x}")), "{functions}");
    assert_eq!(held_at(&project, "first"), [table]);
    assert_eq!(held_at(&project, "second"), [table + 4]);
}

/// An instruction's operand in code discovery did not reach equals an entry too: it is no data word, and the note
/// says the place was not counted.
#[test]
fn an_operand_in_undiscovered_code_is_no_data_reference() {
    // ret; ... at 0x401010 (undiscovered): nop; nop; nop; push 0x401000; ret.
    let mut code = vec![0x90u8; 32];
    code[0] = 0xc3;
    code[0x13] = 0x68;
    code[0x14..0x18].copy_from_slice(&0x40_1000u32.to_le_bytes());
    code[0x18] = 0xc3;
    let project = snapshot("x86", &[0x40_1000], &[(0x40_1000, "r-x", code), (0x40_3000, "rw-", vec![0; 16])]);
    let result = call(&project, "xrefs", json!({"to": "0x401000"}));
    assert!(result.get("data_references").is_none(), "{result:#}");
    let notes = result["notes"].to_string();
    assert!(notes.contains("0x401014") && notes.contains("part of an instruction"), "{notes}");
}

/// A function discovery did not reach is named only by a pointer in data: the word is found for it too.
#[test]
fn an_address_that_is_no_discovered_function_is_searched_for() {
    let mut code = vec![0x90u8; 48];
    code[0] = 0xc3;
    let mut data = vec![0u8; 16];
    data[8..].copy_from_slice(&0x40_1020u64.to_le_bytes());
    let project = snapshot("x86_64", &[0x40_1000], &[(0x40_1000, "r-x", code), (0x40_3000, "rw-", data)]);
    let result = call(&project, "xrefs", json!({"to": "0x401020"}));
    assert_eq!(result["data_references"]["items"][0]["at"], "0x403008", "{result:#}");
    let notes = result["notes"].to_string();
    assert!(notes.contains("no discovered function starts"), "{notes}");
    let result = call(&project, "xrefs", json!({"to": "0x401028"}));
    let notes = result["notes"].to_string();
    assert!(notes.contains("of data holds its address"), "{notes}");
}

/// Where relocations name every pointer, a number equal to an address stays a number, a relocated word below 64 KiB
/// is still a pointer, and a symbol the image defines is no import.
#[test]
fn a_record_of_numbers_and_pointers_reads_as_its_relocations_say() {
    let project = open("pointers/constants-x64.so");
    let read = call(&project, "read_data", json!({"at": "record", "size": 32}));
    let words = read["raw"]["words"].as_array().unwrap();
    assert_eq!(words[0]["raw_value"], "0x11000", "{read:#}");
    assert!(words[0].get("points_to").is_none() && words[1].get("points_to").is_none(), "{read:#}");
    assert_eq!(words[2]["points_to"]["name"], "pad", "{read:#}");
    assert!(number(&words[2]["points_to"]["address"]) < 0x1_0000, "{read:#}");
    assert_eq!(words[3]["points_to"]["function"], "big", "{read:#}");
    assert!(words[3]["import"].is_null(), "{read:#}");
    // The object behind `pad` goes on past the words shown.
    assert_eq!(words[2]["points_to"]["words_more"], 4, "{read:#}");
}

/// Code rows and data rows are one list: walked at any page size, each row comes once.
#[test]
fn code_and_data_references_page_as_one_list() {
    // 0x400000: call 0x410100 seven times; ret. Five data words hold 0x410100.
    let project = calls_and_words(7, 5);
    for limit in [1, 2, 3, 5, 7, 8, 1000] {
        let (code, data) = walk(&project, limit);
        assert_eq!((code.len(), data.len()), (7, 5), "limit {limit}");
    }
}

/// A page of a thousand rows does not fit the result: it is cut to whole rows, and `next_offset` goes on.
#[test]
fn a_page_past_the_result_limit_is_cut_to_whole_rows() {
    let project = calls_and_words(1000, 1000);
    let (code, data) = walk(&project, 1000);
    assert_eq!((code.len(), data.len()), (1000, 1000));
}

/// A function calling 0x410100 `calls` times, and `words` data words holding that address.
fn calls_and_words(calls: usize, words: usize) -> Project {
    let mut code = Vec::new();
    for index in 0..calls {
        code.push(0xe8);
        code.extend((0x41_0100u32 - (0x40_0000 + 5 * index as u32 + 5)).to_le_bytes());
    }
    code.push(0xc3);
    let data = 0x41_0110u64.to_le_bytes().into_iter().chain(0x41_0100u64.to_le_bytes().repeat(words)).collect();
    let mut callee = vec![0x90u8; 32];
    (callee[0], callee[16]) = (0xc3, 0xc3);
    let regions = [(0x40_0000, "r-x", code), (0x41_0100, "r-x", callee), (0x42_0000, "rw-", data)];
    snapshot("x86_64", &[0x40_0000, 0x41_0100, 0x41_0110], &regions)
}

/// Every code site and data word `xrefs` lists for 0x410100, `limit` rows a page; no row comes twice.
fn walk(project: &Project, limit: usize) -> (Vec<u64>, Vec<u64>) {
    let (mut code, mut data) = (Vec::new(), Vec::new());
    let mut offset = 0;
    loop {
        let text = text(project, "xrefs", json!({"to": "0x410100", "offset": offset, "limit": limit}));
        assert!(text.len() <= 60_000, "{} bytes", text.len());
        let page: Value = serde_json::from_str(&text).unwrap();
        code.extend(page["items"].as_array().unwrap().iter().map(|row| number(&row["from"])));
        let rows = page["data_references"]["items"].as_array();
        data.extend(rows.into_iter().flatten().map(|row| number(&row["at"])));
        let Some(next) = page["next_offset"].as_u64() else { break };
        assert_eq!(next as usize, code.len() + data.len(), "limit {limit}: {}", page["data_references"]);
        assert!(next > offset, "limit {limit}");
        offset = next;
    }
    assert!(code.is_sorted_by(|a, b| a < b) && data.is_sorted_by(|a, b| a < b), "limit {limit}");
    (code, data)
}

/// Words left out as unproven are named next to the rows that were counted.
#[test]
fn refused_words_are_named_beside_counted_ones() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut noise: Vec<u8> = (0..1024)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect();
    noise[512..520].copy_from_slice(&0x40_1000u64.to_le_bytes());
    let table = 0x40_1000u64.to_le_bytes().to_vec();
    let regions = [(0x40_1000, "r-x", vec![0xc3]), (0x40_3000, "r--", noise), (0x40_5000, "r--", table)];
    let result = call(&snapshot("x86_64", &[0x40_1000], &regions), "xrefs", json!({"to": "0x401000"}));
    let data = &result["data_references"];
    assert_eq!(data["total"], 1, "{result:#}");
    assert!(data["not_counted"].as_str().unwrap_or_default().contains("0x403200"), "{result:#}");
}

/// Six classes hold the calling method, but only three give the called one a body of their own.
#[test]
fn merged_classes_are_those_that_override() {
    let project = open("pointers/inheriting-classes-x64.elf");
    let reach = call(&project, "function_graph", json!({"at": "_ZN4Base3runEi", "reach_depth": 3}));
    assert_eq!(reach["import_summary"]["classes_merged"], 3, "{reach:#}");
    assert!(reach["notes"][0].as_str().unwrap().contains("3 classes"), "{reach:#}");
}

/// Every address in `text` that a refusal names: `0x401014 (why)`.
fn refused_at(text: &str) -> Vec<u64> {
    let named = text.split("0x").skip(1).filter_map(|part| part.split_once(" ("));
    named.filter_map(|(digits, _)| u64::from_str_radix(digits, 16).ok()).collect()
}

/// A Thumb or MIPS16e function is referred to by its odd code pointer as well as its even address: both are its
/// references, once each, whichever is asked for.
#[test]
fn references_through_an_isa_bit_pointer_are_the_functions() {
    for (name, function, from) in
        [("firmware/embedded-libs-m4f.elf", 0x800_00c0u64, 0x800_03dau64), ("mips/router16-gnu-mips.elf", 0x760, 0x85c)]
    {
        let project = open(name);
        for to in [function, function + 1] {
            let result = call(&project, "xrefs", json!({"to": format!("{to:#x}")}));
            let rows = result["items"].as_array().unwrap();
            assert_eq!(rows.iter().filter(|row| number(&row["from"]) == from).count(), 1, "{name} {to:#x}: {result:#}");
            assert!(rows.iter().all(|row| !row["to_name"].is_null()), "{name}: {result:#}");
            assert!(!result["notes"].to_string().contains("No direct reference"), "{name}: {result:#}");
        }
        let mode = json!({"kind": "functions_referencing",
            "reference": {"kind": "address", "target": format!("{function:#x}")}});
        let users = call(&project, "search", json!({"mode": mode})).to_string();
        assert!(users.contains(&format!("{from:#x}")), "{name}: {users}");
    }
}

/// A literal pool word code loads to refer to a function shows as that code reference only: never as a data word too,
/// nor as one left out.
#[test]
fn a_literal_pool_word_is_its_loads_code_reference() {
    for name in ["embedded-libs-m4f.elf", "cortex-m3.elf"] {
        let project = open(&format!("firmware/{name}"));
        let functions = call(&project, "list_functions", json!({"limit": 1000}));
        let mut pools = 0;
        for function in functions["items"].as_array().unwrap() {
            let result = call(&project, "xrefs", json!({"to": function["address"], "limit": 1000}));
            let odd = format!("{:#x}", number(&function["address"]) + 1);
            let odd = call(&project, "xrefs", json!({"to": odd, "limit": 1000}));
            let rows = [&result, &odd].map(|page| page["items"].as_array().unwrap());
            let sources: Vec<u64> = rows.into_iter().flatten().map(|row| number(&row["from"])).collect();
            let data = &result["data_references"];
            let mut words: Vec<u64> =
                data["items"].as_array().into_iter().flatten().map(|row| number(&row["at"])).collect();
            words.extend(refused_at(&data["not_counted"].to_string()));
            words.extend(refused_at(&result["notes"].to_string()));
            for word in words {
                let loads = call(&project, "xrefs", json!({"to": format!("{word:#x}")}));
                for load in loads["items"].as_array().unwrap() {
                    pools += 1;
                    assert!(!sources.contains(&number(&load["from"])), "{name}: {word:#x} {result:#}");
                }
            }
        }
        println!("{name}: {pools} words read by code that does not name the function");
    }
}

/// Records in the code section of a stripped image name functions discovery did not reach. Code refers to where each
/// record starts, and from there on every word is an address or a small number: a record, not instructions, also where
/// its bytes happen to decode.
#[test]
fn records_merged_into_the_code_of_a_stripped_image_are_found() {
    for (name, width) in [("x64", 8), ("x86", 4), ("arm", 4), ("thumb", 4)] {
        let project = open(&format!("pointers/tables-{name}.elf"));
        for (function, at) in [
            (0x10_0100, 0x10_0200 + width),
            (0x10_0120, 0x10_0200 + 4 * width),
            (0x10_0140, 0x10_0200 + 7 * width),
            (0x10_0160, 0x10_0280 + width),
            (0x10_0180, 0x10_0280 + 2 * width),
        ] {
            assert_eq!(held_at(&project, &format!("{function:#x}")), [at], "{name} {function:#x}");
        }
    }
}

/// A word in code that discovery did not reach is not proven to be a pointer; nothing says it is chance. It is named
/// next to code references too.
#[test]
fn an_unproven_word_is_named_beside_code_references() {
    // 0x401000: ret. 0x401010: call 0x401000; ret. 0x401028: the lone word.
    let mut code = vec![0xccu8; 64];
    code[0] = 0xc3;
    code[0x10..0x16].copy_from_slice(&[0xe8, 0xeb, 0xff, 0xff, 0xff, 0xc3]);
    code[0x28..0x30].copy_from_slice(&0x40_1000u64.to_le_bytes());
    let project = snapshot("x86_64", &[0x40_1000, 0x40_1010], &[(0x40_1000, "r-x", code)]);
    let result = call(&project, "xrefs", json!({"to": "0x401000"}));
    assert_eq!(result["total"], 1, "{result:#}");
    assert_eq!(result["data_references"]["total"], 0, "{result:#}");
    let left_out = result["data_references"]["not_counted"].as_str().unwrap();
    assert!(left_out.contains("0x401028") && left_out.contains("not proven"), "{left_out}");
    assert!(!result.to_string().contains("by chance"), "{result:#}");
    assert!(result.get("next_offset").is_none(), "{result:#}");
}

/// The vector table ends where its symbol does, or at the next object: the command table behind it is no interrupt
/// vector.
#[test]
fn a_vector_table_ends_before_the_next_object() {
    let path = fixture("pointers/vectors-thumb.elf");
    let mut unsized_table = Binary::open(&path).unwrap();
    unsized_table.symbols.iter_mut().find(|symbol| symbol.name == "vectors").unwrap().size = 0;
    for binary in [Binary::open(&path).unwrap(), unsized_table] {
        let project = Project::new(binary);
        for (function, at) in [("first", 0x800_0040), ("second", 0x800_0044), ("third", 0x800_0048)] {
            let result = call(&project, "xrefs", json!({"to": function}));
            let row = &result["data_references"]["items"][0];
            assert_eq!(number(&row["at"]), at, "{result:#}");
            assert!(row["holder"].as_str().unwrap().starts_with("commands"), "{result:#}");
        }
        assert_eq!(held_at(&project, "tick"), [0x800_0008, 0x800_000c, 0x800_003c]);
    }
}

/// A weak definition is bound by name: at run time another library's may be used, so the import stays visible.
#[test]
fn a_weak_bind_may_be_satisfied_elsewhere() {
    let project = open("pointers/weak-binds-x64.dylib");
    let result = call(&project, "xrefs", json!({"to": "_hook"}));
    let bound = result["data_references"]["items"][0]["bound_by_name"].as_str().unwrap_or_default();
    assert!(bound.contains("another library"), "{result:#}");
    let plain = call(&project, "xrefs", json!({"to": "_plain"}));
    assert!(plain["data_references"]["items"][0].get("bound_by_name").is_none(), "{plain:#}");
    let read = call(&project, "read_data", json!({"at": "0x1000", "size": 16}));
    let words = read["raw"]["words"].as_array().unwrap();
    assert_eq!(words[0]["import"]["name"], "_hook", "{read:#}");
    assert_eq!(words[0]["points_to"]["function"], "_hook", "{read:#}");
    assert!(words[0]["points_to"]["bound_by_name"].as_str().unwrap().contains("another library"), "{read:#}");
    assert!(words[1]["import"].is_null() && words[1]["points_to"].get("bound_by_name").is_none(), "{read:#}");
}

/// A relocation naming a symbol far past the table must not turn the string table into imports.
#[test]
fn a_hostile_symbol_index_invents_no_imports() {
    let path = fixture("pointers/empty-gnu-hash-x64.elf");
    let mut bytes = std::fs::read(&path).unwrap();
    let relocations: Vec<usize> = (0..bytes.len() - 24)
        .step_by(8)
        .filter(|&at| bytes[at + 8..at + 12] == 7u32.to_le_bytes() && matches!(bytes[at + 12], 1 | 2))
        .filter(|&at| bytes[at + 13..at + 24].iter().all(|&byte| byte == 0))
        .collect();
    assert_eq!(relocations.len(), 2, "{relocations:x?}");
    bytes[relocations[1] + 12..relocations[1] + 16].copy_from_slice(&24u32.to_le_bytes());
    let binary = Binary::from_owned_native_bytes(bytes, rampage_arch::Arch::X86_64).unwrap();
    let mut names: Vec<&str> = binary.imports.iter().map(|import| import.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, ["_ZN2ns3barEi", "foo"]);
    assert!(binary.warnings.iter().any(|warning| warning.contains("symbol 24")), "{:?}", binary.warnings);
}

/// The version in `foo@V9` is not compared, and the note says so.
#[test]
fn a_symbol_version_is_not_compared_and_the_note_says_so() {
    let project = open("pointers/empty-gnu-hash-x64.elf");
    let users = import_users(&project, "foo@V9");
    let note = users["import_note"].as_str().unwrap();
    assert!(note.contains("V9") && note.contains("not compared"), "{note}");
    let plain = import_users(&project, "foo@plt");
    assert!(!plain["import_note"].as_str().unwrap().contains("not compared"), "{plain:#}");
}

/// Return type, template arguments and trailing qualifiers of a demangled import may be left out; an import that
/// shares the name without matching keeps the total from being exact.
#[test]
fn a_qualified_name_finds_its_import_however_it_is_printed() {
    let project = open("pointers/overloads-x64.elf");
    let (convert, method) = ("_ZN2ns7convertIiEET_S1_", "_ZNK2ns1S6methodEi");
    for (name, import, function) in [
        ("ns::convert", convert, "use_convert"),
        ("ns::convert<int>", convert, "use_convert"),
        ("ns::convert<int>(int)", convert, "use_convert"),
        ("int ns::convert<int>(int)", convert, "use_convert"),
        ("ns::S::method(int)", method, "use_method"),
        ("ns::S::method(int) const", method, "use_method"),
        ("ns::S::method", method, "use_method"),
        ("ns::bar(int)", "_ZN2ns3barEi", "use_bar"),
        ("ns::S::operator()(int)", "_ZN2ns1SclEi", "use_call"),
        ("ns::S::operator()", "_ZN2ns1SclEi", "use_call"),
        ("ns::S::operator<", "_ZNK2ns1SltEi", "use_less"),
        ("ns::S::operator<(int)", "_ZNK2ns1SltEi", "use_less"),
    ] {
        let users = import_users(&project, name);
        assert_eq!(users["total"], 1, "{name}: {users:#}");
        assert!(users["hits"].to_string().contains(function), "{name}: {users:#}");
        let note = users["import_note"].as_str().unwrap();
        assert!(note.contains(import), "{name}: {note}");
    }
    assert_eq!(import_users(&project, "ns::bar")["total"], 2);
    for name in ["ns::bar(long)", "ns::convert<char>", "ns::convert<int>(char)"] {
        let users = import_users(&project, name);
        assert_eq!((&users["total"], &users["total_is_exact"]), (&json!(0), &json!(false)), "{name}: {users:#}");
        let note = users["import_note"].as_str().unwrap();
        assert!(note.contains("_ZN2ns") && !note.contains("Not imported"), "{name}: {note}");
    }
}

/// Bytes of a data object that discovery decoded as code may read like the load of a table's word; the symbols say
/// they are data, so the word stays a data word.
#[test]
fn a_load_decoded_inside_a_data_object_makes_no_literal_pool() {
    let mut bytes = std::fs::read(fixture("pointers/vectors-thumb.elf")).unwrap();
    // In a zero slot of `vectors`: ldr r0, [pc, #44] (the first word of `commands`); bx lr.
    let table = (0..bytes.len() - 8).step_by(4).find(|&at| bytes[at..at + 4] == 0x2001_0000u32.to_le_bytes()).unwrap();
    bytes[table + 0x10..table + 0x14].copy_from_slice(&0x4770_480bu32.to_le_bytes());
    bytes[0x18..0x1c].copy_from_slice(&0x0800_0011u32.to_le_bytes());
    let project = Project::new(Binary::from_owned_native_bytes(bytes, rampage_arch::Arch::Arm).unwrap());
    let loads = call(&project, "xrefs", json!({"to": "0x8000040"}));
    assert_eq!(number(&loads["items"][0]["from"]), 0x800_0010, "{loads:#}");
    assert_eq!(held_at(&project, "first"), [0x800_0040]);
}

/// A number repeated in code, as in a table of small values, does not vouch for itself; two different pointers do. A
/// round constant code loads stays a number too.
#[test]
fn a_repeated_or_round_number_in_code_is_no_pointer() {
    // 0x410000: mov rax, [0x410040]; ret.
    let mut code = vec![0xccu8; 0x80];
    code[..9].copy_from_slice(&[0x48, 0x8b, 0x04, 0x25, 0x40, 0x00, 0x41, 0x00, 0xc3]);
    code[0x10] = 0xc3;
    for (at, value) in [(0x20, 0x41_0010u64), (0x28, 0x41_0010), (0x40, 0x41_0000)] {
        code[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    let image = |code: Vec<u8>| snapshot("x86_64", &[0x41_0000, 0x41_0010], &[(0x41_0000, "r-x", code)]);
    let project = image(code.clone());
    for (to, left_out) in [("0x410010", "0x410020"), ("0x410000", "0x410040")] {
        let result = call(&project, "xrefs", json!({"to": to}));
        assert!(result.get("data_references").is_none_or(|data| data["total"] == 0), "{result:#}");
        assert!(result.to_string().contains(&format!("{left_out} (")), "{result:#}");
    }
    // Nor when code refers to where the repetition starts (0x410018 holds 0): mov rax, [0x410018].
    let mut referenced = code.clone();
    referenced[4] = 0x18;
    referenced[0x18..0x20].fill(0);
    let result = call(&image(referenced), "xrefs", json!({"to": "0x410010"}));
    assert!(result.get("data_references").is_none_or(|data| data["total"] == 0), "{result:#}");
    code[0x28..0x30].copy_from_slice(&0x41_0000u64.to_le_bytes());
    assert_eq!(held_at(&image(code), "0x410010"), [0x41_0020]);
}

/// Firmware linked at address 0: a function's address is a plausible number too. Tables of functions are found, tables
/// of numbers that equal functions are not, in an ELF with and without symbols and in the raw bytes.
#[test]
fn numbers_in_firmware_at_address_zero_are_no_pointers() {
    let mut stripped = Binary::open(fixture("pointers/low-thumb.elf")).unwrap();
    stripped.symbols.retain(|symbol| symbol.kind != rampage_loaders::SymbolKind::Data);
    let raw = json!({"profile": "cortex-m4", "offset": 0, "base_address": "0x0", "vector_table": true,
        "seeds": ["0x201", "0x301", "0x341", "0x381", "0x401", "0x441", "0x481", "0x501", "0x541", "0x581", "0x901"],
        "length": std::fs::metadata(fixture("pointers/low-thumb.bin")).unwrap().len()});
    let session = rampage_api::Session::default().with_analysis_store(None);
    let raw = session.open_raw(&fixture("pointers/low-thumb.bin"), &serde_json::from_value(raw).unwrap()).unwrap();
    let images = [
        ("symbols", std::sync::Arc::new(open("pointers/low-thumb.elf"))),
        ("stripped", std::sync::Arc::new(Project::new(stripped))),
        ("raw", raw),
    ];
    for (image, project) in images {
        for (function, at) in [
            ("0x300", 0x604u64),
            ("0x340", 0x610),
            ("0x380", 0x61c),
            ("0x400", 0x640),
            ("0x440", 0x644),
            ("0x480", 0x648),
            ("0x500", 0x664),
            ("0x540", 0x668),
        ] {
            assert_eq!(held_at(&project, function), [at], "{image} {function}");
        }
        // `dividers`, `pins` and `limits` hold 0x201, 0x301 and 0x401.
        let clock = call(&project, "xrefs", json!({"to": "0x200"}));
        assert!(clock.get("data_references").is_none_or(|data| data["total"] == 0), "{image}: {clock:#}");
        let text = clock.to_string();
        assert!(text.contains("not proven to be pointers") && text.contains(" more"), "{image}: {text}");
        // A callback alone in its record cannot be told from a number: it is named, not counted.
        let alarm = call(&project, "xrefs", json!({"to": "0x580"})).to_string();
        assert!(alarm.contains("0x684 ("), "{image}: {alarm}");
        assert_eq!(held_at(&project, "0x110"), [0x3c], "{image}: the vector table");
    }
}

/// Stored zeros are no pointers to a function at address 0, and small numbers none to the functions behind it; however
/// many there are, they are counted and the answer stays complete.
#[test]
fn zeros_are_no_pointers_to_a_function_at_address_zero() {
    let mut code = vec![0u8; 0x400];
    code[..2].copy_from_slice(&[0x70, 0x47]); // bx lr
    code[0x10..0x12].copy_from_slice(&[0x70, 0x47]);
    let mut numbers = vec![0u8; 0x60000];
    for (index, word) in numbers.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        *word = [0u32, 1, 0x11, 0x10001][index % 4].to_le_bytes();
    }
    let project = snapshot("arm", &[0x1, 0x11], &[(0, "r-x", code), (0x10_0000, "r--", numbers)]);
    for (to, words) in [("0x0", 0x6000 * 2), ("0x10", 0x6000)] {
        let result = call(&project, "xrefs", json!({"to": to}));
        assert!(result.get("data_references").is_none_or(|data| data["total"] == 0), "{result:#}");
        let text = result.to_string();
        let more: usize =
            text.split(" and ").filter_map(|part| part.split_once(" more")?.0.parse::<usize>().ok()).sum();
        assert!(more + 4 >= words, "{to}: {more} of {words}: {text}");
        assert!(!text.contains("lower_bound") && !text.contains("limit"), "{text}");
    }
}

/// Where only the words' values speak for a pointer, the note says that much and no more.
#[test]
fn a_note_about_word_values_states_no_pointer_as_fact() {
    let result = call(&open("pointers/low-thumb.elf"), "xrefs", json!({"to": "0x440"}));
    let notes = result["notes"].to_string();
    assert!(notes.contains("1 data word holds its address") && notes.contains("not proven"), "{notes}");
    assert!(!notes.contains("is reached through"), "{notes}");
    let result = call(&open("pointers/low-thumb.elf"), "xrefs", json!({"to": "0x110"}));
    assert!(result["notes"].to_string().contains("is reached through"), "{result:#}");
}

/// A special symbol (vtable, type information, guard, thunk) is one of its kind, whichever demangler's spelling is
/// asked for; the name it belongs to is another symbol.
#[test]
fn special_names_match_their_own_kind_in_either_spelling() {
    let project = open("pointers/special-x64.elf");
    for (name, function) in [
        ("vtable for ns::T", "use_vtable"),
        ("{vtable(ns::T)}", "use_vtable"),
        ("typeinfo for ns::Q", "use_typeinfo"),
        ("typeinfo name for ns::T", "use_typeinfo_name"),
        ("vtable for ns::V<int>", "use_template_vtable"),
        ("vtable for ns::V", "use_template_vtable"),
        ("vtable for __cxxabiv1::__class_type_info", "use_abi_vtable"),
        ("guard variable for ns::counter()::kept", "use_guard"),
        ("ns::counter()::kept", "use_static"),
        ("non-virtual thunk to ns::D::g()", "use_thunk"),
        ("non-virtual thunk to ns::D::g", "use_thunk"),
        ("operator new", "use_new"),
        ("operator new(unsigned long)", "use_new"),
        ("operator new[]", "use_new_array"),
        ("ns::C::operator int()", "use_int"),
        ("ns::C::operator unsigned long", "use_long"),
        ("ns::C::tagged()", "use_tagged"),
        ("ns::C::tagged[abi:v2]()", "use_tagged"),
    ] {
        let users = import_users(&project, name);
        assert_eq!((&users["total"], &users["total_is_exact"]), (&json!(1), &json!(true)), "{name}: {users:#}");
        assert!(users["hits"].to_string().contains(&format!("\"{function}\"")), "{name}: {users:#}");
    }
    for name in [
        "vtable for ns::Q",
        "{vtable(ns::Q)}",
        "typeinfo for ns::T",
        "VTT for ns::T",
        "typeinfo name for ns::Q",
        "virtual thunk to ns::D::g()",
        "ns::counter()",
        "ns::D::g()",
        "ns::T",
        "guard variable for ns::counter()",
    ] {
        let users = import_users(&project, name);
        assert_eq!(users["total"], 0, "{name}: {users:#}");
        assert!(!users["import_note"].as_str().unwrap().contains("was taken for"), "{name}: {users:#}");
    }
}
