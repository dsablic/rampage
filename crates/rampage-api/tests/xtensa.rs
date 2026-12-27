//! Xtensa firmware (tests/fixtures/xtensa, built from esp.c): an ESP32 application (windowed ABI) and an ESP8266
//! one (call0 ABI), as ELF files and as the app images and flash dumps a device holds. -mlongcalls makes calls into
//! ROM `l32r` + `callx`, and every string, global and constant is an `l32r` literal. Each -sym ELF is the truth.

use rampage_api::{Project, XrefQuery};
use rampage_loaders::Binary;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/xtensa/");

/// Each chip's ELF, and the Raw request that maps the same application from its flash dump.
const APPS: [(&str, &str); 2] = [
    ("esp32-app", r#"{"path":"esp32-flash.bin","profile":"esp32","format":"esp","offset":"0x10000"}"#),
    ("esp8266-app", r#"{"path":"esp8266-flash.bin","profile":"esp8266","format":"esp"}"#),
];

fn truth(name: &str, symbol: &str) -> u64 {
    let binary = Binary::open(format!("{DIR}{name}-sym.elf")).unwrap();
    binary.symbol_by_name(symbol).unwrap_or_else(|| panic!("{name}: no {symbol}")).address
}

fn truth_functions(name: &str) -> Vec<u64> {
    let binary = Binary::open(format!("{DIR}{name}-sym.elf")).unwrap();
    let mut starts: Vec<u64> = binary
        .symbols
        .iter()
        .filter(|symbol| symbol.kind == rampage_loaders::SymbolKind::Function && binary.is_code(symbol.address))
        .map(|symbol| symbol.address)
        .collect();
    starts.sort_unstable();
    starts.dedup();
    starts
}

fn elf(name: &str) -> Project {
    Project::new(Binary::open(format!("{DIR}{name}.elf")).unwrap())
}

fn flash(request: &str) -> Project {
    let mut request: serde_json::Value = serde_json::from_str(request).unwrap();
    let path = format!("{DIR}{}", request["path"].as_str().unwrap());
    request.as_object_mut().unwrap().remove("path");
    let request: rampage_api::RawProjectRequest = serde_json::from_value(request).unwrap();
    Project::new(rampage_api::open_raw_binary(std::path::Path::new(&path), &request).unwrap())
}

/// Both views of each application: the stripped ELF and the app image in the flash dump.
fn views() -> Vec<(&'static str, &'static str, Project)> {
    APPS.iter().flat_map(|&(name, request)| [(name, "elf", elf(name)), (name, "flash", flash(request))]).collect()
}

fn string(project: &Project, text: &str) -> u64 {
    let binary = &project.binary;
    let needle = [text.as_bytes(), &[0]].concat();
    binary
        .segments
        .iter()
        .find_map(|segment| {
            let bytes = binary.read(segment.address, segment.size.min(segment.file_size))?;
            let at = bytes.windows(needle.len()).position(|window| window == needle)?;
            Some(segment.address + at as u64)
        })
        .unwrap_or_else(|| panic!("{text:?} not in the image"))
}

fn referencing_functions(project: &Project, address: u64) -> Vec<String> {
    let rows = project.xrefs(XrefQuery::To(address), None, None).unwrap();
    rows.items.into_iter().filter_map(|row| row.from_function).collect()
}

/// Every function is found without symbols: windowed ones from their `entry` prologue or a call, call0 ones from
/// their stack adjustment (before which GCC schedules argument moves), and those reached only through a pointer
/// (the task entry, the command handlers) from those prologues. Nothing else is taken for a function.
#[test]
fn discovery_finds_every_function_and_nothing_else() {
    for (name, view, project) in views() {
        let found = project.functions(&rampage_api::FunctionsQuery { limit: Some(1000), ..Default::default() });
        let mut found: Vec<u64> = found.unwrap().items.iter().map(|function| function.address).collect();
        found.sort_unstable();
        assert_eq!(found, truth_functions(name), "{name} {view}");
    }
}

/// The segments of the ESP32 application image: load address and bytes.
fn esp32_segments() -> Vec<(u32, Vec<u8>)> {
    let image = std::fs::read(format!("{DIR}esp32-app.bin")).unwrap();
    let word = |at: usize| u32::from_le_bytes(image[at..at + 4].try_into().unwrap());
    let mut at = 24;
    let segments = (0..image[1]).map(|_| {
        let (address, start) = (word(at), at + 8);
        at = start + word(at + 4) as usize;
        (address, image[start..at].to_vec())
    });
    segments.collect()
}

/// An application image with `segments` in this order and the fixture's header, opened.
fn esp32_image(segments: &[(u32, &[u8])], label: &str) -> Project {
    let mut image = std::fs::read(format!("{DIR}esp32-app.bin")).unwrap()[..24].to_vec();
    (image[1], image[23]) = (segments.len() as u8, 0); // no SHA-256 behind the checksum
    let mut checksum = 0xef;
    for (address, bytes) in segments {
        image.extend(address.to_le_bytes());
        image.extend((bytes.len() as u32).to_le_bytes());
        image.extend(*bytes);
        checksum = bytes.iter().fold(checksum, |sum, byte| sum ^ byte);
    }
    image.resize(image.len() + 15 - image.len() % 16, 0);
    image.push(checksum);
    let path = std::env::temp_dir().join(format!("rampage-esp32-{label}-{}.bin", std::process::id()));
    std::fs::write(&path, image).unwrap();
    let request = serde_json::from_value(serde_json::json!({"profile": "esp32", "format": "esp"})).unwrap();
    let binary = rampage_api::open_raw_binary(&path, &request);
    std::fs::remove_file(&path).unwrap();
    Project::new(binary.unwrap())
}

/// esptool can split a section between two segments at any byte, with others between them in the file (the IRAM of
/// MicroPython 1.24 for the ESP32): the code reads as if it were one, whichever half comes first or holds the entry.
#[test]
fn code_split_between_two_segments_reads_as_one() {
    let segments = esp32_segments();
    let whole: Vec<(u32, &[u8])> = segments.iter().map(|(address, bytes)| (*address, &bytes[..])).collect();
    let project = esp32_image(&whole, "whole");
    let expected = rampage_api::program_digest(&project).unwrap();
    let app_main = truth("esp32-app", "app_main");
    let code = project.decompile(app_main).unwrap().code;
    let lines = |project: &Project| -> Vec<(u64, String)> {
        let lines = project.disassemble(Some(&format!("{app_main:#x}")), 24).unwrap();
        lines.into_iter().map(|line| (line.address, line.text)).collect()
    };
    let listing = lines(&project);
    let split = |address: u64| {
        let index = whole
            .iter()
            .position(|&(base, bytes)| (u64::from(base)..u64::from(base) + bytes.len() as u64).contains(&address))
            .unwrap();
        let (base, bytes) = whole[index];
        let (first, second) = bytes.split_at((address - u64::from(base)) as usize);
        let mut others = whole.clone();
        others.remove(index);
        ((base, first), (address as u32, second), others)
    };
    // app_main at every byte of its first instructions, and the segment holding the entry just before it.
    for at in (app_main + 1..app_main + 14).chain([project.binary.entry.unwrap()]) {
        let (first, second, others) = split(at);
        let orders = [[&[first], &others[..], &[second]].concat(), [&[second], &others[..], &[first]].concat()];
        for (order, segments) in orders.iter().enumerate() {
            let project = esp32_image(segments, "split");
            let label = format!("split at {at:#x}, order {order}");
            assert_eq!(lines(&project), listing, "{label}");
            assert_eq!(rampage_api::program_digest(&project).unwrap(), expected, "{label}");
            if at == app_main + 4 {
                assert_eq!(project.decompile(app_main).unwrap().code, code, "{label}");
            }
        }
    }
}

/// Data split so reads as one too: a string or a table of constants across the border is found whole.
#[test]
fn data_split_between_two_segments_reads_as_one() {
    let segments = esp32_segments();
    let whole: Vec<(u32, &[u8])> = segments.iter().map(|(address, bytes)| (*address, &bytes[..])).collect();
    let database = rampage_constants::ConstantDb::bundled_with(&[]);
    let found = |project: &Project| {
        let strings = rampage_analysis::strings::scan(&project.binary, 5);
        (strings, serde_json::to_value(rampage_constants::scan_binary(&project.binary, &database)).unwrap())
    };
    let project = esp32_image(&whole, "data");
    let text = "https://telemetry.example.com/v1/report";
    let url = string(&project, text);
    let expected = found(&project);
    assert!(expected.0.iter().any(|string| string.address == url && string.text == text));
    let table = expected.1[0]["address"].as_str().and_then(|address| address.strip_prefix("0x"));
    let table = u64::from_str_radix(table.unwrap(), 16).unwrap();
    for at in [url + 1, url + 8, url + 20, url + text.len() as u64, table + 1, table + 8] {
        let index = whole
            .iter()
            .position(|&(base, bytes)| (u64::from(base)..u64::from(base) + bytes.len() as u64).contains(&at))
            .unwrap();
        let (base, bytes) = whole[index];
        let (first, second) = bytes.split_at((at - u64::from(base)) as usize);
        let mut others = whole.clone();
        others.remove(index);
        let project = esp32_image(&[&[(base, first)], &others[..], &[(at as u32, second)]].concat(), "data");
        assert_eq!(found(&project), expected, "split at {at:#x}");
    }
}

/// Strings are reached through `l32r` literals: each is referenced from the function that loads it.
#[test]
fn strings_are_referenced_through_literals() {
    for (name, view, project) in views() {
        for (text, function) in
            [("https://telemetry.example.com/v1/report", "handle_report"), ("admin unlocked\n", "app_main")]
        {
            let from = referencing_functions(&project, string(&project, text));
            let expected = format!("sub_{:x}", truth(name, function));
            assert!(from.contains(&expected), "{name} {view}: {text:?} referenced from {from:?}");
        }
    }
}

/// `l32r a8, ets_printf; callx8 a8` is a call to the ROM address, and ESP-IDF's main_task leads to app_main.
#[test]
fn find_main_takes_app_main_from_main_task() {
    for (name, view, project) in views() {
        let report = project.find_main(rampage_api::ReportLimits::default(), false).unwrap();
        let report = serde_json::to_value(&report).unwrap();
        let candidate = &report["sections"][0]["findings"][0];
        assert_eq!(candidate["address"], format!("{:#x}", truth(name, "app_main")), "{name} {view}: {report:#}");
        assert_eq!(candidate["confidence"], "high", "{name} {view}");
    }
}

/// Literals fold to what they hold: calls name their targets, and no literal-pool slot is left as a variable.
#[test]
fn decompiled_code_folds_literals() {
    for (name, view, project) in views() {
        let code = project.decompile(truth(name, "app_main")).unwrap().code;
        let crc = format!("sub_{:x}(0,", truth(name, "crc32_le"));
        assert!(code.contains(&crc), "{name} {view}: {code}");
        assert!(!code.contains("Ram40"), "{name} {view}: {code}");
        let rom = if name == "esp32-app" { "0x40007d54" } else { "0x400024cc" };
        assert!(code.contains(rom), "{name} {view}: {code}");
    }
}

/// evaluate_function runs both ABIs: a windowed call's result comes back in the caller's a10, and the ESP32's
/// zero-overhead loop iterates.
#[test]
fn evaluation_runs_windowed_and_call0_code() {
    for (name, view, project) in views() {
        let evaluate = |symbol: &str, args: serde_json::Value| {
            let request = serde_json::json!({ "at": format!("{:#x}", truth(name, symbol)), "args": args });
            let report = project.evaluate_function(&serde_json::from_value(request).unwrap()).unwrap();
            let report = serde_json::to_value(report).unwrap();
            assert_eq!(report["stop"], "returned", "{name} {view} {symbol}: {report}");
            report["result"]["unsigned"].as_u64().unwrap()
        };
        let text = |text: &str| serde_json::json!({ "buffer": { "text": text } });
        assert_eq!(evaluate("crc32_le", serde_json::json!([0, text("123456789"), 9])), 0xcbf4_3926, "{name} {view}");
        assert_eq!(evaluate("check_password", serde_json::json!([text("hunter2-esp")])), 1, "{name} {view}");
        assert_eq!(evaluate("check_password", serde_json::json!([text("hunter3-esp")])), 0, "{name} {view}");
        assert_eq!(evaluate("scale_add", serde_json::json!([5, 2, 1])), 16, "{name} {view}");
        // Each level adds its depth after its own call: 0 + 1 + 2 + 3. The base case branches to the code after
        // the recursive call, which must not be taken for the call returning.
        assert_eq!(evaluate("walk", serde_json::json!([3])), 6, "{name} {view}");
    }
}

/// The CRC-32 polynomial an `l32r` loads is a searchable constant and names the routine in integrity_checks.
#[test]
fn literal_constants_are_searchable() {
    let registry = rampage_api::tools::tools();
    for (name, view, project) in views() {
        let mut project = std::sync::Arc::new(project);
        let mode = serde_json::json!({ "kind": "functions_referencing", "reference": { "kind": "constant", "immediate": { "value": { "kind": "unsigned", "value": 0xedb8_8320u32 } } } });
        let (text, failed) =
            rampage_api::tools::call_shared(&registry, &mut project, "search", serde_json::json!({ "mode": mode }));
        assert!(!failed, "{text}");
        let report: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(report["hits"][0]["address"], format!("{:#x}", truth(name, "crc32_le")), "{name} {view}");
        let (text, failed) =
            rampage_api::tools::call_shared(&registry, &mut project, "integrity_checks", serde_json::json!({}));
        let crc = format!("\"address\":\"{:#x}\"", truth(name, "crc32_le"));
        assert!(!failed && text.contains("polynomial 0xedb88320") && text.contains(&crc), "{name} {view}: {text}");
    }
}

/// binary_info reports what the app image states and whether its digests hold.
#[test]
fn app_image_facts_are_reported() {
    let project = flash(APPS[0].1);
    let summary = serde_json::to_value(project.summary()).unwrap();
    let esp = &summary["raw"]["esp"];
    assert_eq!(esp["chip"], "esp32", "{esp:#}");
    assert_eq!(
        (&esp["abi"], &esp["entry"]),
        (&"windowed".into(), &format!("{:#x}", truth("esp32-app", "call_start_cpu0")).into())
    );
    assert_eq!((&esp["checksum"]["valid"], &esp["sha256"]["valid"]), (&true.into(), &true.into()));
    assert_eq!(esp["app_desc"]["project_name"], "thermostat");
    assert_eq!(project.binary.entry, Some(truth("esp32-app", "call_start_cpu0")));
    let esp8266 = flash(APPS[1].1);
    assert!(esp8266.binary.xtensa_call0());
    // The rest of the ESP8266 flash maps as IROM at 0x40200000 plus its offset.
    assert!(esp8266.binary.is_code(truth("esp8266-app", "app_main")));
    assert!(!project.binary.xtensa_call0() && elf("esp8266-app").binary.xtensa_call0());
}

/// Review: without `.xtensa.info`, the prologues decide the ABI, of an ELF and of plain Raw bytes alike.
#[test]
fn the_abi_is_voted_from_prologues_without_a_note() {
    for (name, call0) in [("esp8266-app", true), ("esp32-app", false)] {
        let mut bytes = std::fs::read(format!("{DIR}{name}.elf")).unwrap();
        let at = bytes.windows(12).position(|window| window == b".xtensa.info").unwrap();
        bytes[at + 11] = b'x';
        let path = std::env::temp_dir().join(format!("rampage-{name}-{}.elf", std::process::id()));
        std::fs::write(&path, bytes).unwrap();
        let binary = Binary::open(&path);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(binary.unwrap().xtensa_call0(), call0, "{name}");
    }
    // The ESP8266 flash's IROM as plain bytes, with no image header to name the chip.
    let request =
        serde_json::json!({ "profile": "xtensa", "offset": "0x10000", "length": 4096, "base_address": "0x40210000" });
    let request: rampage_api::RawProjectRequest = serde_json::from_value(request).unwrap();
    let path = format!("{DIR}esp8266-flash.bin");
    let binary = rampage_api::open_raw_binary(std::path::Path::new(&path), &request).unwrap();
    assert!(binary.xtensa_call0());
}

/// The headerless hint names the selector for each application of a flash dump, and for an app image.
#[test]
fn headerless_hints_name_the_esp_selector() {
    let hint = rampage_api::headerless_guidance_for(std::path::Path::new(&format!("{DIR}esp32-flash.bin")));
    assert!(
        hint.contains("factory with \"raw\":{\"profile\":\"xtensa\",\"format\":\"esp\",\"offset\":\"0x10000\"}"),
        "{hint}"
    );
    assert!(hint.contains("nvs (data/nvs) at 0x9000"), "{hint}");
    let hint = rampage_api::headerless_guidance_for(std::path::Path::new(&format!("{DIR}esp32-app.bin")));
    assert!(hint.starts_with("The file starts with an ESP32 app image"), "{hint}");
}

/// Acceptance (Tasmota: Arduino's eboot loader at 0, the application in the next sector): the hint gave the loader
/// alone, and file_layout took the application for the bootloader.
#[test]
fn an_esp8266_loader_and_the_application_behind_it_are_told_apart() {
    let boot = std::fs::read(format!("{DIR}esp8266-app-0x00000.bin")).unwrap();
    let mut flash = boot.clone();
    flash.resize(0x1000, 0xff);
    flash.extend(boot);
    let path = std::env::temp_dir().join(format!("rampage-esp8266-eboot-{}.bin", std::process::id()));
    std::fs::write(&path, &flash).unwrap();
    let hint = rampage_api::headerless_guidance_for(&path);
    let layout = rampage_api::file_layout(&path, &rampage_api::FileLayoutRequest::default());
    std::fs::remove_file(&path).unwrap();
    assert!(hint.contains("an ESP8266 bootloader image at 0x0 and the application it starts at 0x1000"), "{hint}");
    assert!(
        hint.contains(
            "the one at 0x1000 with \"raw\":{\"profile\":\"xtensa\",\"format\":\"esp\",\"offset\":\"0x1000\"}"
        ),
        "{hint}"
    );
    let hints = layout.unwrap().hints;
    let images: Vec<_> =
        hints.iter().filter(|hint| hint.kind.starts_with("esp_")).map(|hint| (hint.kind, hint.offset)).collect();
    assert_eq!(images, [("esp_bootloader", 0), ("esp_app_image", 0x1000)]);
}

/// Acceptance (MicroPython's ESP32 release files start at flash 0x1000; an agent looked for the application at the
/// table's 0x10000 and found no image): on esp32-flash.bin cut to start at its bootloader, the open guidance and
/// file_layout give the application at file 0xf000 and say the dump starts at flash 0x1000.
#[test]
fn a_dump_from_flash_0x1000_names_the_application_at_its_file_offset() {
    let flash = std::fs::read(format!("{DIR}esp32-flash.bin")).unwrap();
    let path = std::env::temp_dir().join(format!("rampage-esp32-from-0x1000-{}.bin", std::process::id()));
    std::fs::write(&path, &flash[0x1000..]).unwrap();
    let hint = rampage_api::headerless_guidance_for(&path);
    let layout = rampage_api::file_layout(&path, &rampage_api::FileLayoutRequest::default());
    std::fs::remove_file(&path).unwrap();
    assert!(
        hint.contains("factory with \"raw\":{\"profile\":\"xtensa\",\"format\":\"esp\",\"offset\":\"0xf000\"}"),
        "{hint}"
    );
    assert!(hint.contains("starts at flash offset 0x1000"), "{hint}");
    let hints = layout.unwrap().hints;
    let table = hints.iter().find(|hint| hint.kind == "esp_partition_table").unwrap();
    assert_eq!(table.offset, 0x7000);
    assert!(table.evidence.iter().any(|line| line.contains("starts at flash offset 0x1000")), "{:?}", table.evidence);
    let app = hints.iter().find(|hint| hint.kind == "esp_app_image").expect("an application hint");
    assert_eq!(app.offset, 0xf000);
}
