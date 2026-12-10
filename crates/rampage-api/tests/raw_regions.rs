//! Multi-region Raw projects: a two-stage Cortex-M image whose first stage in flash puts a second stage into SRAM
//! (copied, or LZSS-decoded through the decoder provider) and calls it, mapped as separate regions; and the same
//! image as Intel HEX and S-records.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rampage_api::tools::{call_shared, tools};
use rampage_api::{RawProjectRequest, Session};
use serde_json::{Value, json};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/firmware").join(name)
}

fn truth(name: &str) -> u64 {
    truth_in("raw-cortex-m-stages.elf", name)
}

fn truth_in(elf: &str, name: &str) -> u64 {
    let elf = rampage_loaders::Binary::open(fixture(elf)).unwrap();
    elf.symbol_by_name(name).unwrap().address & !1
}

fn request(value: Value) -> RawProjectRequest {
    serde_json::from_value(value).unwrap()
}

/// Stage 1 in flash, stage 2 (code) at its SRAM base from flash 0x400, its initialised data as RAM from flash
/// 0x800, and unbacked RAM above it.
fn stages(stage2: Value) -> Value {
    json!({
        "profile": "cortex-m3",
        "offset": 0,
        "length": 1024,
        "base_address": "0x8000000",
        "vector_table": true,
        "regions": [
            stage2,
            { "kind": "ram", "base_address": "0x20000800", "offset": "0x800", "length": 8 },
            { "kind": "ram", "base_address": "0x20001000", "length": "0x4000" },
        ],
    })
}

fn copied() -> Value {
    stages(json!({ "kind": "code", "base_address": "0x20000000", "offset": "0x400", "length": 128 }))
}

fn decoded() -> Value {
    stages(json!({
        "kind": "code", "base_address": "0x20000000", "offset": "0x408", "length": 128,
        "decode": { "codec": "lzss-4k", "expected_output_size": 128 },
    }))
}

fn refusal(path: &Path, value: Value) -> String {
    let error = Session::default().open_raw(path, &request(value)).err().expect("Raw open must refuse");
    let mut text = error.to_string();
    let mut source = std::error::Error::source(&error);
    while let Some(cause) = source {
        text.push_str(&format!(": {cause}"));
        source = cause.source();
    }
    text
}

fn call(project: &mut Arc<rampage_api::Project>, name: &str, input: Value) -> String {
    let (text, failed) = call_shared(&tools(), project, name, input);
    assert!(!failed, "{name}: {text}");
    text
}

/// Every function of both stages is found from the vector table alone: stage 2 through the literal-pool pointer
/// stage 1 calls, and the flash routine stage 2 calls back through its own literal pool.
fn assert_cross_region_resolution(project: &mut Arc<rampage_api::Project>, elf: &str) {
    let truth = |name: &str| truth_in(elf, name);
    let functions = project.functions(&rampage_api::FunctionsQuery::default()).unwrap();
    let found: Vec<u64> = functions.items.iter().map(|function| function.address).collect();
    for name in ["reset_handler", "copy_bytes", "flash_service", "stage2_entry", "stage2_step", "stage2_mix"] {
        assert!(found.contains(&truth(name)), "{name} at {:#x} missing from {found:x?}", truth(name));
    }
    // Stage 1's literal pool holds stage 2's Thumb pointer; stage 2's direct call and its literal-pool pointer to
    // flash both resolve across regions.
    let xrefs = call(project, "xrefs", json!({ "to": format!("{:#x}", truth("stage2_entry") | 1) }));
    assert!(xrefs.contains("\"from_function\":\"entry\""), "{xrefs}");
    let xrefs = call(project, "xrefs", json!({ "to": format!("{:#x}", truth("flash_service") | 1) }));
    assert!(xrefs.contains(&format!("sub_{:x}", truth("stage2_entry"))), "{xrefs}");
    let xrefs = call(project, "xrefs", json!({ "to": format!("{:#x}", truth("stage2_step")) }));
    assert!(xrefs.contains("\"kind\":\"call\""), "{xrefs}");
    // Stage 2 decompiles; it calls into flash by name, and its counter in writable RAM is never folded to the
    // initial value its region holds.
    let c = call(project, "decompile", json!({ "at": format!("{:#x}", truth("stage2_entry")) }));
    assert!(c.contains(&format!("sub_{:x}(", truth("flash_service"))), "{c}");
    assert!(c.contains(&format!("sub_{:x}(", truth("stage2_step"))), "{c}");
    let c = call(project, "decompile", json!({ "at": format!("{:#x}", truth("stage2_step")) }));
    assert!(c.contains("ram_20000800 + 1") && !c.contains("0x1235"), "{c}");
    let c = call(project, "decompile", json!({ "at": format!("{:#x}", truth("reset_handler")) }));
    assert!(c.contains(&format!("sub_{:x}(1)", truth("stage2_entry"))), "{c}");
}

#[test]
fn a_copied_second_stage_maps_at_its_ram_base_and_references_resolve_across_regions() {
    let path = fixture("raw-cortex-m-stages.bin");
    let session = Session::default();
    let mut project = session.open_raw(&path, &request(copied())).unwrap();
    let summary = serde_json::to_value(project.summary()).unwrap();
    let regions = summary["raw"]["regions"].as_array().unwrap();
    let shape: Vec<(&str, &str, &str, u64)> = regions
        .iter()
        .map(|region| {
            let text = |key: &str| region[key].as_str().unwrap();
            (text("name"), text("kind"), text("base_address"), region["length"].as_u64().unwrap())
        })
        .collect();
    assert_eq!(
        shape,
        [
            ("raw.code", "code", "0x8000000", 1024),
            ("raw.code.1", "code", "0x20000000", 128),
            ("raw.ram.2", "ram", "0x20000800", 8),
            ("raw.ram.3", "ram", "0x20001000", 0x4000),
        ]
    );
    assert_eq!(regions[1]["source"], json!({ "type": "file_range", "offset": 1024, "length": 128 }));
    assert_eq!(regions[3]["source"], json!({ "type": "unbacked" }));
    assert!(regions[3].get("sha256").is_none());
    assert_eq!(summary["segments"][2]["perms"], json!({ "read": true, "write": true, "execute": false }));
    assert_cross_region_resolution(&mut project, "raw-cortex-m-stages.elf");
}

/// The LZSS-compressed second stage decodes through the decoder provider in memory: the same bytes, a receipt
/// linking them to the source range, and no file written.
#[test]
fn a_compressed_second_stage_maps_from_the_decoder_provider_with_its_receipt() {
    let path = fixture("raw-cortex-m-stages-lzss.bin");
    let session = Session::default();
    let mut project = session.open_raw(&path, &request(decoded())).unwrap();
    let summary = serde_json::to_value(project.summary()).unwrap();
    let region = &summary["raw"]["regions"][1];
    let copied = Session::default().open_raw(&fixture("raw-cortex-m-stages.bin"), &request(copied())).unwrap();
    let plain = serde_json::to_value(copied.summary()).unwrap();
    assert_eq!(region["sha256"], plain["raw"]["regions"][1]["sha256"]);
    let receipt = &region["source"]["receipt"];
    assert_eq!(region["source"]["type"], "decoded");
    assert_eq!((receipt["codec"].as_str(), receipt["source_offset"].as_u64()), (Some("lzss-4k"), Some(0x408)));
    assert_eq!(receipt["output_sha256"], region["sha256"]);
    assert_eq!(receipt["input_fully_consumed"], true);
    assert!(receipt.get("file_path").is_none() && receipt.get("preview").is_none());
    assert_cross_region_resolution(&mut project, "raw-cortex-m-stages-lzss.elf");
    // A bad decode is refused with the provider's reason, and nothing is mapped.
    let mut bad = decoded();
    bad["regions"][0]["decode"]["expected_output_size"] = json!(4096);
    assert!(refusal(&path, bad).contains("regions[0]: decode"));
}

/// The whole flash image as the primary region, stage 2 and its data mapped at their run addresses as copies of
/// the primary region's bytes: the same bytes as the file-range mapping, with the slice as the source.
fn sliced() -> Value {
    json!({
        "profile": "cortex-m3",
        "offset": 0,
        "length": 2056,
        "base_address": "0x8000000",
        "vector_table": true,
        "regions": [
            { "kind": "code", "base_address": "0x20000000", "length": 128, "from": { "region": "primary", "offset": "0x400" } },
            { "kind": "ram", "base_address": "0x20000800", "length": 8, "from": { "region": 0, "offset": "0x800" } },
            { "kind": "ram", "base_address": "0x20001000", "length": "0x4000" },
        ],
    })
}

#[test]
fn a_region_copied_from_a_slice_of_another_maps_at_its_run_address_with_its_receipt() {
    let path = fixture("raw-cortex-m-stages.bin");
    let mut project = Session::default().open_raw(&path, &request(sliced())).unwrap();
    let summary = serde_json::to_value(project.summary()).unwrap();
    let regions = &summary["raw"]["regions"];
    assert_eq!(regions[1]["source"], json!({ "type": "slice", "region": "raw.code", "offset": 1024, "length": 128 }));
    assert_eq!(regions[2]["source"], json!({ "type": "slice", "region": "raw.code", "offset": 2048, "length": 8 }));
    let copied = Session::default().open_raw(&path, &request(copied())).unwrap();
    let plain = serde_json::to_value(copied.summary()).unwrap();
    for index in [1, 2] {
        assert_eq!(regions[index]["sha256"], plain["raw"]["regions"][index]["sha256"], "{index}");
    }
    // Slices count against the backed-byte cap: the primary region's 2056 bytes and both copies.
    let raw = project.binary.raw_code_image().unwrap();
    assert_eq!(raw.backed_bytes(), 2056 + 128 + 8);
    assert_cross_region_resolution(&mut project, "raw-cortex-m-stages.elf");

    // A slice of a later region names it by number or name; the selector round-trips through serde.
    let mut chained = sliced();
    chained["regions"][2] = json!({ "kind": "data", "base_address": "0x30000000", "length": 4,
                                    "from": { "region": "raw.code.1", "offset": 2 } });
    let binary = rampage_api::open_raw_binary(&path, &request(chained.clone())).unwrap();
    let region = &binary.raw_code_image().unwrap().regions()[3];
    assert_eq!(
        serde_json::to_value(&region.source).unwrap(),
        json!({ "type": "slice", "region": "raw.code.1", "offset": 2, "length": 4 })
    );
    chained["regions"][2]["from"]["region"] = json!(1);
    let again = rampage_api::open_raw_binary(&path, &request(chained)).unwrap();
    assert_eq!(again.raw_interpretation_identity().unwrap(), binary.raw_interpretation_identity().unwrap());

    // Out-of-range, forward, unbacked and over-budget slices are refused before anything is copied.
    let refused = |pointer: &str, value: Value| {
        let mut changed = sliced();
        *changed.pointer_mut(pointer).unwrap() = value;
        refusal(&path, changed)
    };
    let error = refused("/regions/0/from/offset", json!(2000));
    assert!(error.contains("is not inside the 0x808 bytes of raw.code"), "{error}");
    // A name states the kind too; it must match the region it numbers.
    let error = refused("/regions/1/from/region", json!("raw.ram.1"));
    assert!(error.contains("from.region raw.ram.1 names a ram region, but regions[0] is code: raw.code.1"), "{error}");
    let error = refused("/regions/0/from/region", json!(2));
    assert!(
        error.contains("regions[0]: from.region 2 must name the primary region (0) or an earlier region"),
        "{error}"
    );
    let error = refused(
        "/regions/2",
        json!({ "kind": "ram", "base_address": "0x30000000", "length": 4,
                                              "from": { "region": 3, "offset": 0 } }),
    );
    assert!(error.contains("must name the primary region"), "{error}");
    let mut unbacked = sliced();
    unbacked["regions"][1] = json!({ "kind": "ram", "base_address": "0x30000000", "length": 4,
                                     "from": { "region": "raw.ram.2", "offset": 0 } });
    unbacked["regions"].as_array_mut().unwrap().swap(1, 2);
    let error = refusal(&path, unbacked);
    assert!(error.contains("slice source raw.ram.2 is unbacked"), "{error}");
    let error = refused("/regions/0/length", json!(64 * 1024 * 1024));
    assert!(error.contains("all backed regions together hold at most 67108864 bytes"), "{error}");
    let mut misnamed = sliced();
    misnamed["regions"][0]["from"]["region"] = json!("raw.rom.1");
    let error = serde_json::from_value::<RawProjectRequest>(misnamed).unwrap_err().to_string();
    assert!(error.contains("from.region \"raw.rom.1\""), "{error}");
    let mut both = sliced();
    both["regions"][0]["offset"] = json!(0);
    let error = refusal(&path, both);
    assert!(error.contains("omit offset and decode"), "{error}");
    // Patches go to the source region, never into a copy of it.
    let original = std::fs::read(&path).unwrap()[0x400..0x402].to_vec();
    let error = project.patch_bytes(0x2000_0000, &original, &[0x00, 0xbf], false).err().unwrap().to_string();
    assert!(error.contains("is a copy of raw.code's bytes"), "{error}");
}

#[test]
fn every_region_input_changes_the_interpretation_identity() {
    let path = fixture("raw-cortex-m-stages.bin");
    let identity = |value: Value| {
        let binary = rampage_api::open_raw_binary(&path, &request(value)).unwrap();
        let identity = binary.raw_interpretation_identity().unwrap().unwrap();
        assert_eq!(identity.schema, "rampage-raw-interpretation-v7");
        identity.sha256
    };
    let base = identity(copied());
    let mut variants = vec![base.clone()];
    for (pointer, value) in [
        ("/regions/0/base_address", json!("0x20000100")),
        ("/regions/0/kind", json!("data")),
        ("/regions/1/kind", json!("data")),
        ("/regions/2/length", json!("0x2000")),
        ("/regions/0/length", json!(120)),
    ] {
        let mut changed = copied();
        *changed.pointer_mut(pointer).unwrap() = value;
        variants.push(identity(changed));
    }
    let mut fewer = copied();
    fewer["regions"].as_array_mut().unwrap().pop();
    variants.push(identity(fewer));
    let unique: std::collections::BTreeSet<_> = variants.iter().collect();
    assert_eq!(unique.len(), variants.len(), "{variants:?}");
    assert_eq!(identity(copied()), base);
    // The same stage-2 bytes from a decoder receipt are another interpretation than from a plain file range.
    let decoded = rampage_api::open_raw_binary(&fixture("raw-cortex-m-stages-lzss.bin"), &request(decoded())).unwrap();
    let decoded = decoded.raw_interpretation_identity().unwrap().unwrap().sha256;
    assert_ne!(decoded, base);
    // The decode deadline is not part of the interpretation: the same bytes are the same project.
    let mut slower = self::decoded();
    slower["regions"][0]["decode"]["timeout_ms"] = json!(9000);
    let slower = rampage_api::open_raw_binary(&fixture("raw-cortex-m-stages-lzss.bin"), &request(slower)).unwrap();
    assert_eq!(slower.raw_interpretation_identity().unwrap().unwrap().sha256, decoded);
}

#[test]
fn overlaps_misplaced_seeds_and_other_profiles_are_refused() {
    let path = fixture("raw-cortex-m-stages.bin");
    let mut overlap = copied();
    overlap["regions"][1]["base_address"] = json!("0x2000007c");
    let error = refusal(&path, overlap);
    assert!(error.contains("Raw regions overlap: raw.code.1 0x20000000..0x20000080 and raw.ram.2"), "{error}");
    let mut overlap = copied();
    overlap["regions"][0]["base_address"] = json!("0x8000300");
    assert!(refusal(&path, overlap).contains("overlap"));
    // Seeds may lie in any code region, never in RAM.
    let mut seeded = copied();
    seeded["seeds"] = json!(["0x20000015"]);
    Session::default().open_raw(&path, &request(seeded)).unwrap();
    let mut seeded = copied();
    seeded["seeds"] = json!(["0x20000800"]);
    assert!(refusal(&path, seeded).contains("backed by code bytes"));
    // Only a RAM region may be unbacked.
    let mut unbacked = copied();
    unbacked["regions"][0].as_object_mut().unwrap().remove("offset");
    assert!(refusal(&path, unbacked).contains("only a ram region"));
    // Additional regions are for the natively decoded Cortex-M profile only.
    let msp430 = fixture("../sleigh/msp430.bin");
    let error = refusal(
        &msp430,
        json!({ "profile": "msp430", "offset": 0, "length": 16, "base_address": "0x4400",
                "regions": [{ "kind": "ram", "base_address": "0x200", "length": 16 }] }),
    );
    assert!(error.contains("only for the ARM, MIPS and Xtensa profiles"), "{error}");
    let mut many = copied();
    many["regions"] = json!(
        (0..16)
            .map(|index| json!({ "kind": "ram", "base_address": 0x3000_0000 + index * 16, "length": 16 }))
            .collect::<Vec<_>>()
    );
    assert!(refusal(&path, many).contains("at most 16 regions"));
}

/// Intel HEX states flash load addresses, S-records here state the run addresses: each contiguous run of records
/// is a code region, and the start-address record is the entry, reported with its verdict.
#[test]
fn intel_hex_and_s_records_map_their_record_runs_and_start_address() {
    let open = |name: &str, value: Value| Session::default().open_raw(&fixture(name), &request(value)).unwrap();
    let hex = open("raw-cortex-m-stages.hex", json!({ "profile": "cortex-m3", "format": "ihex" }));
    let summary = serde_json::to_value(hex.summary()).unwrap();
    assert_eq!(summary["entry"], format!("{:#x}", truth("reset_handler")));
    let records = &summary["raw"]["records"];
    assert_eq!(
        (records["format"].as_str(), records["start_address"]["status"].as_str()),
        (Some("ihex"), Some("accepted"))
    );
    let bases: Vec<&str> = summary["raw"]["regions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|region| region["base_address"].as_str().unwrap())
        .collect();
    // The reset code copies stage 2 and its data from flash to SRAM, so both are mapped where they run too.
    assert_eq!(bases, ["0x8000000", "0x8000400", "0x8000800", "0x20000000", "0x20000800"]);
    assert_eq!(summary["raw"]["regions"][1]["source"], json!({ "type": "records", "format": "ihex" }));
    assert_eq!(
        summary["raw"]["regions"][3]["source"],
        json!({ "type": "scatter_load", "copy": 0, "region": "raw.code.1", "offset": 0 })
    );
    assert_eq!(summary["raw"]["regions"][3]["kind"], "code");

    // The S-records' stage-2 data run is stated writable RAM by a `regions` entry matching it exactly.
    let srec = json!({
        "profile": "cortex-m3", "format": "srec", "vector_table": "0x8000000",
        "regions": [{ "kind": "ram", "base_address": "0x20000800", "length": 8 }],
    });
    let mut project = open("raw-cortex-m-stages.srec", srec);
    let summary = serde_json::to_value(project.summary()).unwrap();
    let kinds: Vec<(&str, &str)> = summary["raw"]["regions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|region| (region["base_address"].as_str().unwrap(), region["kind"].as_str().unwrap()))
        .collect();
    // The rest of the SRAM below the initial SP is unbacked RAM around them, the stack's gap first.
    assert_eq!(
        kinds,
        [
            ("0x8000000", "code"),
            ("0x20000000", "code"),
            ("0x20000800", "ram"),
            ("0x20000808", "ram"),
            ("0x20000080", "ram")
        ]
    );
    assert_eq!(summary["raw"]["records"]["start_address"]["target"], format!("{:#x}", truth("reset_handler")));
    let functions = project.functions(&rampage_api::FunctionsQuery::default()).unwrap();
    let found: Vec<u64> = functions.items.iter().map(|function| function.address).collect();
    for name in ["flash_service", "stage2_entry", "stage2_step", "stage2_mix"] {
        assert!(found.contains(&truth(name)), "{name} missing from {found:x?}");
    }
    let c = call(&mut project, "decompile", json!({ "at": format!("{:#x}", truth("stage2_step")) }));
    assert!(c.contains("ram_20000800 + 1"), "{c}");

    // Regions of record input never read the record text itself.
    for region in [
        json!({ "kind": "code", "base_address": "0x30000000", "offset": 0, "length": 16 }),
        json!({ "kind": "code", "base_address": "0x30000000", "offset": 0, "length": 16,
                "decode": { "codec": "lzss-4k", "expected_output_size": 16 } }),
    ] {
        let error = refusal(
            &fixture("raw-cortex-m-stages.srec"),
            json!({ "profile": "cortex-m3", "format": "srec", "regions": [region] }),
        );
        assert!(error.contains("regions[0]: format srec reads record text"), "{error}");
    }
    let unbacked = json!({ "profile": "cortex-m3", "format": "srec",
        "regions": [{ "kind": "ram", "base_address": "0x30000000", "length": 16 }] });
    Session::default().open_raw(&fixture("raw-cortex-m-stages.srec"), &request(unbacked)).unwrap();

    // Record input takes no offset/length/base_address; a refused start address is reported, not used.
    let error =
        refusal(&fixture("raw-cortex-m-stages.hex"), json!({ "profile": "cortex-m3", "format": "ihex", "offset": 0 }));
    assert!(error.contains("omit offset, length, base_address and decode"), "{error}");
    let error = refusal(&fixture("raw-cortex-m-stages.bin"), json!({ "profile": "cortex-m3", "format": "srec" }));
    assert!(error.contains("srec record line 1"), "{error}");
}

/// Field gap: on a Cortex-M0 image only the RAM the reset code copied to was mapped; .bss, the heap and the stack
/// below the vector table's initial SP were not. The SRAM up to the SP is now unbacked RAM around the other
/// regions, unless the request maps the RAM holding the stack top itself.
#[test]
fn sram_below_the_initial_sp_is_mapped_unless_the_request_maps_the_stack() {
    let initial_sp = |value: &Value| -> Vec<(String, u64)> {
        let project =
            Session::default().open_raw(&fixture("raw-cortex-m-stages.bin"), &request(value.clone())).unwrap();
        let summary = serde_json::to_value(project.summary()).unwrap();
        summary["raw"]["regions"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|region| region["source"]["type"] == "initial_sp")
            .inspect(|region| assert_eq!(region["source"]["initial_sp"], "0x20005000", "{region}"))
            .map(|region| (region["base_address"].as_str().unwrap().to_owned(), region["length"].as_u64().unwrap()))
            .collect()
    };
    assert!(initial_sp(&copied()).is_empty(), "the request maps 0x20001000..0x20005000");
    let mut value = copied();
    value["regions"].as_array_mut().unwrap().pop();
    assert_eq!(initial_sp(&value), [("0x20000808".to_owned(), 0x47f8), ("0x20000080".to_owned(), 0x780)]);
}

/// Intel HEX text for `runs` (address, bytes): an extended linear address record per run, 16-byte data records and
/// the end record.
fn intel_hex(runs: &[(u32, Vec<u8>)]) -> String {
    let record = |kind: u8, address: u16, data: &[u8]| {
        let mut bytes = vec![data.len() as u8, (address >> 8) as u8, address as u8, kind];
        bytes.extend_from_slice(data);
        let sum = bytes.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte));
        bytes.push(sum.wrapping_neg());
        format!(":{}\n", bytes.iter().map(|byte| format!("{byte:02X}")).collect::<String>())
    };
    let mut text = String::new();
    for (address, bytes) in runs {
        text += &record(4, 0, &((address >> 16) as u16).to_be_bytes());
        for (index, chunk) in bytes.chunks(16).enumerate() {
            text += &record(0, (*address as u16).wrapping_add(16 * index as u16), chunk);
        }
    }
    text + ":00000001FF\n"
}

/// Seventh field run: an i.MX RT image as Intel HEX whose first record run is only the 512-byte FlexSPI
/// configuration block, with the IVT and the vector table in later runs. `vector_table: true` follows the boot
/// header across the runs, and an explicit address in a later run is read there.
#[test]
fn vector_table_reads_the_boot_header_and_table_across_record_runs() {
    let words = |words: &[u32]| words.iter().flat_map(|word| word.to_le_bytes()).collect::<Vec<u8>>();
    let base = 0x6000_0000u32;
    let entry = base + 0x2001;
    let elsewhere = base + 0x1_0001;
    let mut fcfb = vec![0u8; 0x200];
    fcfb[..4].copy_from_slice(b"FCFB");
    let mut ivt = vec![0xd1, 0x00, 0x20, 0x41];
    ivt.extend(words(&[entry, 0, 0, base + 0x1020, base + 0x1000, 0, 0, base, 0x3000, 0]));
    // SP in SRAM, Reset at the entry, NMI in another run, HardFault in ITCM (outside the image), empty slots, two
    // IRQs in the other run.
    let mut system = vec![0u32; 16];
    system[..4].copy_from_slice(&[0x2005_0000, entry, elsewhere, 0x1235]);
    system.extend([elsewhere, elsewhere]);
    let system = words(&system);
    // In the record runs, an IRQ handler outside every run (copied memory) ends the table, then code.
    let mut table = system.clone();
    table.extend(words(&[0x8002_1905]));
    table.resize(0x2000 - 0x1460, 0);
    table.extend([0x70, 0x47, 0x70, 0x47]);
    let code = vec![0x70, 0x47, 0x70, 0x47];
    let text = intel_hex(&[
        (base, fcfb.clone()),
        (base + 0x1000, ivt.clone()),
        (base + 0x1460, table),
        (base + 0x1_0000, code.clone()),
    ]);
    let directory = std::env::temp_dir().join(format!("rampage-api-hex-runs-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("runs.hex");
    std::fs::write(&path, text).unwrap();
    let open = |vector_table: Value| {
        let value = json!({ "profile": "cortex-m7", "format": "ihex", "vector_table": vector_table });
        serde_json::to_value(Session::default().open_raw(&path, &request(value)).unwrap().summary()).unwrap()
    };
    for vector_table in [json!(true), json!("0x60001460")] {
        let summary = open(vector_table.clone());
        let table = &summary["raw"]["vector_table"];
        assert_eq!(table["address"], "0x60001460", "{vector_table}: {table:#}");
        assert!(table["refused_reason"].is_null(), "{vector_table}: {table:#}");
        assert_eq!(summary["entry"], "0x60002000", "{vector_table}");
        // A handler in another run than the table's is accepted.
        assert_eq!(table["vectors"][2]["status"], "accepted", "{table:#}");
        assert_eq!(table["vectors"][2]["target"], "0x60010000", "{table:#}");
        assert_eq!((table["words_read"].as_u64(), table["stop_reason"].as_str()), (Some(18), Some("non_handler_word")));
    }
    // The scan has nothing to find when the handlers lie outside every mapped region; the note names them, the
    // external one the table stopped at included.
    let value = json!({ "profile": "cortex-m7", "format": "ihex", "vector_table": true });
    let project = Session::default().open_raw(&path, &request(value)).unwrap();
    let _ = project.functions(&rampage_api::FunctionsQuery::default()).unwrap();
    let note = project.pointer_tables_note().unwrap_or_default();
    assert!(note.contains("names 2 handler addresses outside every mapped region (lowest 0x1234)"), "{note}");
    let located = open(json!(true))["raw"]["vector_table"]["located"].to_string();
    assert!(located.contains("its Reset equal to the IVT entry"), "{located}");
    let error = refusal(&path, json!({ "profile": "cortex-m7", "format": "ihex", "vector_table": "0x60000800" }));
    assert!(error.contains("inside a mapped code region (0x60000000..0x60000200, 0x60001000"), "{error}");

    // The same layout as a flat file mapped by explicit `regions`, the table's region ending right after its two
    // IRQs and the next region starting there with more handler-like words: the table ends with its region.
    let mut flat = vec![0u8; 0x1_0010];
    flat[..0x200].copy_from_slice(&fcfb);
    flat[0x1000..0x1000 + ivt.len()].copy_from_slice(&ivt);
    flat[0x1460..0x1460 + system.len()].copy_from_slice(&system);
    let after = 0x1460 + system.len();
    flat[after..after + 32].copy_from_slice(&words(&[elsewhere; 8]));
    flat[0x2000..0x2004].copy_from_slice(&code);
    flat[0x1_0000..0x1_0004].copy_from_slice(&code);
    let flat_path = directory.join("flat.bin");
    std::fs::write(&flat_path, &flat).unwrap();
    let region = |at: usize, end: usize| json!({ "kind": "code", "base_address": format!("{:#x}", base as usize + at), "offset": at, "length": end - at });
    let value = json!({
        "profile": "cortex-m7", "offset": 0, "length": 0x200, "base_address": format!("{base:#x}"),
        "vector_table": true,
        "regions": [region(0x1000, after), region(after, 0x2010), region(0x1_0000, 0x1_0010)],
    });
    let summary =
        serde_json::to_value(Session::default().open_raw(&flat_path, &request(value)).unwrap().summary()).unwrap();
    let table = &summary["raw"]["vector_table"];
    assert_eq!(table["address"], "0x60001460", "{table:#}");
    assert!(table["refused_reason"].is_null(), "{table:#}");
    assert_eq!((table["words_read"].as_u64(), table["stop_reason"].as_str()), (Some(18), Some("image_end")));
    assert_eq!(summary["entry"], "0x60002000");
    std::fs::remove_dir_all(&directory).ok();
}

/// A load-stream block header with signature 0xa5 whose bytes XOR to zero.
fn load_block(flags: u32, address: u32, count: u32, argument: u32) -> Vec<u8> {
    let mut header: Vec<u8> =
        [0xa500_0000 | flags, address, count, argument].iter().flat_map(|word| word.to_le_bytes()).collect();
    header[2] = header.iter().fold(0, |sum, byte| sum ^ byte);
    header
}

/// A load stream: the first block (entry, the stream's length after it), then data blocks and one zero fill.
fn load_stream(entry: u32, data: &[(u32, Vec<u8>)], fill: (u32, u32)) -> Vec<u8> {
    let mut body = Vec::new();
    for (address, bytes) in data {
        body.extend(load_block(0x0002, *address, bytes.len() as u32, 0));
        body.extend(bytes);
    }
    body.extend(load_block(0x0102, fill.0, fill.1, 0));
    let mut stream = load_block(0x5002, entry, 0, body.len() as u32);
    stream.extend(body);
    stream
}

/// Eighth field run: an effects unit's decoded update is a stream of load records per core, one after another. Each
/// stream opens with `format: load_records` at its offset (the code at its run addresses, the header's entry), and
/// file_layout lists every stream with that selector.
#[test]
fn load_record_streams_open_at_their_offsets_and_file_layout_lists_them() {
    let thumb = [0x80, 0xb5, 0x00, 0xaf, 0x00, 0xbf, 0x80, 0xbd].repeat(8);
    let first = load_stream(
        0x4000_0001,
        &[(0x4000_0000, thumb.clone()), (0x4000_0040, vec![0x11; 0x40]), (0x4800_0000, vec![0x22; 0x20])],
        (0x4000_0080, 0x80),
    );
    let second = load_stream(0x1000, &[(0x1000, vec![0x33; 0x10]), (0x2000, vec![0x44; 0x10])], (0x3000, 0x10));
    // A stream for another core: its entry lies in none of its runs.
    let third = load_stream(
        0xbb_8000,
        &[(0x2008_4000, vec![0x55; 0x10]), (0x2008_5000, vec![0x66; 0x10])],
        (0x2008_6000, 0x10),
    );
    let directory = std::env::temp_dir().join(format!("rampage-api-load-records-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("streams.bin");
    std::fs::write(&path, [first.clone(), second.clone(), third.clone()].concat()).unwrap();

    let value = json!({ "profile": "cortex-a-thumb", "format": "load_records" });
    let summary = serde_json::to_value(Session::default().open_raw(&path, &request(value)).unwrap().summary()).unwrap();
    assert_eq!(summary["entry"], "0x40000000", "{summary:#}");
    let regions: Vec<(&str, u64)> = summary["raw"]["regions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|region| (region["base_address"].as_str().unwrap(), region["length"].as_u64().unwrap()))
        .collect();
    // Data and the zero fill after it are one run; the block elsewhere is another.
    assert_eq!(regions, [("0x40000000", 0x100), ("0x48000000", 0x20)]);
    assert_eq!(
        summary["raw"]["regions"][0]["source"],
        json!({ "type": "records", "format": "load_records", "offset": 0 })
    );
    let records = &summary["raw"]["records"];
    assert_eq!(
        (records["data_records"].as_u64(), records["trailing_bytes"].as_u64()),
        (Some(4), Some((second.len() + third.len()) as u64))
    );
    // Ninth field run: where the next stream starts had to be worked out from trailing_bytes.
    let next = format!("{:#x}", first.len());
    assert_eq!(records["next_stream_offset"], next.as_str(), "{records:#}");
    let note = records["trailing_note"].as_str().unwrap();
    assert!(
        note.contains(&format!("raw.offset {next}")) && note.contains("raw.length") && note.contains("file_layout"),
        "{note}"
    );
    assert_eq!(summary["warnings"], json!([]), "{summary:#}");

    let value = json!({ "profile": "cortex-m4", "format": "load_records", "offset": first.len() });
    let summary = serde_json::to_value(Session::default().open_raw(&path, &request(value)).unwrap().summary()).unwrap();
    let next = format!("{:#x}", first.len() + second.len());
    assert_eq!(summary["raw"]["records"]["next_stream_offset"], next.as_str(), "{summary:#}");
    let bases: Vec<&str> = summary["raw"]["regions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|region| region["base_address"].as_str().unwrap())
        .collect();
    assert_eq!(bases[..3], ["0x1000", "0x2000", "0x3000"], "{summary:#}");

    // Eighth field run: the other core's stream opened with no entry, no functions and no warning.
    let value = json!({ "profile": "cortex-a-thumb", "format": "load_records", "offset": first.len() + second.len() });
    let summary = serde_json::to_value(Session::default().open_raw(&path, &request(value)).unwrap().summary()).unwrap();
    assert_eq!(summary["entry"], Value::Null, "{summary:#}");
    let warning = summary["warnings"][0].as_str().unwrap_or_default();
    assert!(
        warning.contains("start address 0xbb8000 lies in none of the mapped code runs (0x20084000..0x20084010")
            && warning.contains("another processor"),
        "{summary:#}"
    );

    let error = refusal(&path, json!({ "profile": "cortex-m4", "format": "load_records", "offset": 4 }));
    assert!(error.contains("not a load stream"), "{error}");
    let error = refusal(&path, json!({ "profile": "cortex-m4", "format": "load_records", "base_address": 0 }));
    assert!(error.contains("omit length, base_address and decode"), "{error}");

    let request = rampage_api::file_layout::FileLayoutRequest::default();
    let layout = rampage_api::file_layout::file_layout(&path, &request).unwrap();
    let hint = layout.hints.iter().find(|hint| hint.kind == "load_record_stream").expect("load stream hint");
    assert_eq!(hint.evidence.len(), 3, "{:#?}", hint.evidence);
    assert!(hint.evidence[0].contains("4 blocks (1 fill), entry 0x40000001, 2 address runs"), "{}", hint.evidence[0]);
    assert!(hint.evidence[0].contains("the profile of the processor the stream is for"), "{}", hint.evidence[0]);
    assert!(
        hint.evidence[2].contains("entry 0xbb8000 (in none of its runs: the stream may be for another processor"),
        "{}",
        hint.evidence[2]
    );
    assert!(
        hint.evidence[1].contains(&format!("\"offset\":\"{:#x}\"", first.len()))
            && hint.evidence[1].contains("load_records"),
        "{}",
        hint.evidence[1]
    );
    // A stream whose stated length disagrees with its blocks is no stream.
    let mut broken = first.clone();
    broken[12] = broken[12].wrapping_add(16);
    broken[2] ^= 16;
    std::fs::write(&path, &broken).unwrap();
    let layout = rampage_api::file_layout::file_layout(&path, &request).unwrap();
    assert!(!layout.hints.iter().any(|hint| hint.kind == "load_record_stream"));
    std::fs::remove_dir_all(&directory).unwrap();
}

/// A HEX start record outside every run (boot ROM, say) warns that it was not used, without the load stream's
/// "another processor" wording; with an entry given, no advice to give one.
#[test]
fn a_hex_start_address_outside_every_run_warns_neutrally() {
    let thumb = [0x80, 0xb5, 0x00, 0xaf, 0x00, 0xbf, 0x80, 0xbd].repeat(8);
    let mut text = intel_hex(&[(0x0800_0000, thumb)]).replace(":00000001FF\n", "");
    let start = [4u8, 0, 0, 5, 0x00, 0x20, 0x00, 0x41];
    let sum = start.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte)).wrapping_neg();
    text += &format!(":{}{sum:02X}\n:00000001FF\n", start.iter().map(|byte| format!("{byte:02X}")).collect::<String>());
    let directory = std::env::temp_dir().join(format!("rampage-api-hex-start-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("rom-start.hex");
    std::fs::write(&path, text).unwrap();
    let open = |value: Value| {
        serde_json::to_value(Session::default().open_raw(&path, &request(value)).unwrap().summary()).unwrap()
    };
    let summary = open(json!({ "profile": "cortex-m4", "format": "ihex", "scatter_load": false }));
    assert_eq!(summary["raw"]["records"]["start_address"]["refused_reason"], "outside_code", "{summary:#}");
    let warning = summary["warnings"][0].as_str().unwrap_or_default();
    assert!(
        warning.contains("start address 0x200041 lies in none of the mapped code runs (0x8000000..0x8000040)")
            && warning.contains("boot ROM")
            && !warning.contains("another processor")
            && warning.contains("give \"entry\""),
        "{summary:#}"
    );
    let summary =
        open(json!({ "profile": "cortex-m4", "format": "ihex", "entry": "0x8000001", "scatter_load": false }));
    let warning = summary["warnings"][0].as_str().unwrap_or_default();
    assert!(warning.contains("the entry is 0x8000000") && !warning.contains("give \"entry\""), "{summary:#}");
    std::fs::remove_dir_all(&directory).unwrap();
}

/// Record files with more runs than the region cap open with the closest runs merged, their gaps zero-filled and
/// reported, and export the records they were read from unchanged.
#[test]
fn record_runs_past_the_region_cap_are_merged_across_their_smallest_gaps() {
    let runs: Vec<(u32, Vec<u8>)> = (0..24u32)
        .map(|index| (0x0800_0000 + index * 0x40 + (index / 8) * 0x1000, vec![index as u8 + 1; 0x20]))
        .collect();
    let directory = std::env::temp_dir().join(format!("rampage-api-many-runs-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("runs.hex");
    std::fs::write(&path, intel_hex(&runs)).unwrap();
    let value = json!({ "profile": "cortex-m4", "format": "ihex", "entry": "0x8000000", "scatter_load": false });
    let mut project = Session::default().open_raw(&path, &request(value)).unwrap();
    let summary = serde_json::to_value(project.summary()).unwrap();
    let records = &summary["raw"]["records"];
    // 24 runs, three groups of eight 0x20-byte gaps apart, the groups about 4 KiB apart: the 21 small gaps fill.
    assert_eq!(
        (records["gaps_filled"].as_u64(), records["gap_bytes"].as_u64()),
        (Some(21), Some(21 * 0x20)),
        "{records:#}"
    );
    let regions = summary["raw"]["regions"].as_array().unwrap();
    assert_eq!(regions.len(), 3, "{regions:#?}");
    assert_eq!(project.binary.read(0x0800_0020, 0x24), Some(&[[0u8; 0x20].as_slice(), &[2; 4]].concat()[..]));
    let exported = directory.join("exported.hex");
    let receipt = call(&mut project, "export_image", json!({ "destination": exported }));
    assert!(receipt.contains("\"records_rewritten\":0"), "{receipt}");
    assert_eq!(std::fs::read(&exported).unwrap(), std::fs::read(&path).unwrap());
    let export = |project: &Arc<rampage_api::Project>, name: &str| {
        let revision = project.patch_receipt().unwrap().revision_sha256;
        json!({ "destination": directory.join(name), "expected_revision": revision })
    };
    // A patch inside a run is rewritten into its record.
    let mut patched = project.patch_bytes(0x0800_0000, &[1], &[0x42], true).unwrap().project;
    let input = export(&patched, "run.hex");
    let receipt = call(&mut patched, "export_image", input);
    assert!(receipt.contains("\"records_rewritten\":1"), "{receipt}");
    // A patch in a zero-filled gap is in no record: export refuses rather than drop it.
    let mut patched = patched.patch_bytes(0x0800_0020, &[0], &[0x42], true).unwrap().project;
    let input = export(&patched, "gap.hex");
    let (text, failed) = call_shared(&tools(), &mut patched, "export_image", input);
    assert!(failed && text.contains("in a gap between record runs"), "{text}");

    // Exactly 16 runs, the old cap, open unmerged as they always did; so do 15 with one stated RAM region, and a
    // statement of a run's kind adds no region. One more region than that merges.
    let open = |count: u32, regions: Value| {
        let runs: Vec<(u32, Vec<u8>)> =
            (0..count).map(|index| (0x0800_0000 + index * 0x40, vec![index as u8 + 1; 0x20])).collect();
        std::fs::write(&path, intel_hex(&runs)).unwrap();
        let value = json!({ "profile": "cortex-m4", "format": "ihex", "entry": "0x8000000", "scatter_load": false,
                            "regions": regions });
        let summary = serde_json::to_value(Session::default().open_raw(&path, &request(value)).unwrap().summary());
        let summary = summary.unwrap();
        (summary["raw"]["regions"].as_array().unwrap().len(), summary["raw"]["records"]["gaps_filled"].as_u64())
    };
    let ram = json!({ "kind": "ram", "base_address": "0x20000000", "length": 256 });
    let statement = json!({ "kind": "data", "base_address": "0x8000040", "length": 32 });
    assert_eq!(open(15, json!([])), (15, None));
    assert_eq!(open(15, json!([ram])), (16, None));
    assert_eq!(open(15, json!([statement])), (15, None));
    assert_eq!(open(16, json!([])), (16, None));
    // Every gap is as small, so all of them fill.
    assert_eq!(open(16, json!([ram])), (2, Some(15)));
    // Gaps holding a stated region stay gaps: the runs around 0x8000020 are not merged over it.
    let unbacked = json!({ "kind": "ram", "base_address": "0x8000020", "length": 32 });
    assert_eq!(open(16, json!([unbacked])), (3, Some(14)));

    // A run that executes elsewhere (copied by an earlier stage) is mapped there with `from`, naming the run as
    // binary_info lists it.
    let path = directory.join("two.hex");
    std::fs::remove_file(directory.join("runs.hex")).ok();
    std::fs::write(&path, intel_hex(&[(0x0800_0000, vec![0x70, 0x47, 0, 0]), (0x0810_0000, vec![0x70, 0x47, 0, 0])]))
        .unwrap();
    let slice = |region: Value| {
        json!({ "profile": "cortex-m4", "format": "ihex", "entry": "0x8000000",
                "regions": [{ "kind": "code", "base_address": "0x80000000", "length": 4, "from": { "region": region, "offset": 0 } }] })
    };
    let project = Session::default().open_raw(&path, &request(slice(json!("raw.code.1")))).unwrap();
    let summary = serde_json::to_value(project.summary()).unwrap();
    assert_eq!(
        summary["raw"]["regions"][2]["source"],
        json!({ "type": "slice", "region": "raw.code.1", "offset": 0, "length": 4 }),
        "{summary:#}"
    );
    assert_eq!(project.binary.read(0x8000_0000, 2), Some(&[0x70, 0x47][..]));
    let error = refusal(&path, slice(json!(2)));
    assert!(error.contains("from.region 2: the ihex records form 2 runs"), "{error}");
    std::fs::remove_dir_all(&directory).unwrap();
}

/// Hostile counts are refused from the headers and run addresses, before anything that size is allocated: a fill
/// block of nearly 4 GiB, and one-byte record runs whose zero-filled gaps would add up past the profile's bytes.
#[test]
fn hostile_fill_counts_and_gap_merges_are_refused_before_allocating() {
    let directory = std::env::temp_dir().join(format!("rampage-api-hostile-records-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("fill.bin");
    std::fs::write(
        &path,
        load_stream(0x1000, &[(0x1000, vec![0x33; 0x10]), (0x2000, vec![0x44; 0x10])], (0x3000, 0xffff_0000)),
    )
    .unwrap();
    let request_default = rampage_api::file_layout::FileLayoutRequest::default();
    let layout = rampage_api::file_layout::file_layout(&path, &request_default).unwrap();
    let hint = layout.hints.iter().find(|hint| hint.kind == "load_record_stream").expect("load stream hint");
    assert!(hint.evidence[0].contains("0x3000..0xffff3000"), "{}", hint.evidence[0]);
    let error = refusal(&path, json!({ "profile": "cortex-m4", "format": "load_records" }));
    assert!(error.contains("hold more than"), "{error}");

    let runs: Vec<(u32, Vec<u8>)> = (0..300u32).map(|index| (index * 0x3_ffff, vec![0x11])).collect();
    let path = directory.join("sparse.hex");
    std::fs::write(&path, intel_hex(&runs)).unwrap();
    let error = refusal(&path, json!({ "profile": "cortex-m4", "format": "ihex", "entry": 0 }));
    assert!(error.contains("zero-filled gap bytes merging them would hold more than"), "{error}");
    std::fs::remove_dir_all(&directory).unwrap();
}
