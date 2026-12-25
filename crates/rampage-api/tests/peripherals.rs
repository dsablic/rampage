//! CMSIS-SVD peripheral maps on headerless Cortex-M images: tests/fixtures/firmware/raw-cortex-m-svd.c drives the
//! timers of tests/fixtures/svd/ARM_Example.svd through raw MMIO addresses (movw/movt), and
//! raw-cortex-m-decompile.c reaches tests/fixtures/svd/edge-cases.svd's CTRL block through literal pools.

use std::collections::BTreeSet;

use rampage_api::{ImportSvdRequest, PeripheralAccessQuery, PeripheralMapQuery, Project, XrefQuery};
use rampage_loaders::{Binary, RawCodeOptions, RawProfile};

const FIRMWARE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/firmware/");
const SVD: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/svd/");

fn project(name: &str) -> Project {
    let image = std::fs::read(format!("{FIRMWARE}{name}.bin")).unwrap();
    let options = RawCodeOptions {
        profile: RawProfile::CortexM,
        base: 0x0800_0000,
        entry: None,
        seeds: vec![],
        vector_table: Some(0x0800_0000),
        pointer_tables: false,
        vector_table_search: false,
    };
    Project::new(Binary::from_raw_code(image, options).unwrap())
}

fn truth(name: &str, symbol: &str) -> u64 {
    let elf = Binary::open(format!("{FIRMWARE}{name}.elf")).unwrap();
    elf.symbol_by_name(symbol).unwrap().address & !1
}

fn import(project: &Project, svd: &str, apply: bool) -> rampage_api::ImportSvdReport {
    project.import_svd(&ImportSvdRequest { svd: format!("{SVD}{svd}").into(), apply }).unwrap()
}

#[test]
fn import_previews_then_applies_and_undoes() {
    let project = project("raw-cortex-m-svd");
    let preview = import(&project, "ARM_Example.svd", false);
    assert_eq!((preview.device.as_str(), preview.peripherals, preview.added), ("ARM_Example", 3, 3));
    assert!(project.resolve("TIMER0.CR").is_err(), "a preview stores nothing");
    let applied = import(&project, "ARM_Example.svd", true);
    assert!(applied.applied && applied.untyped.is_empty(), "{applied:?}");
    assert_eq!(project.resolve("TIMER1.COUNT").unwrap(), 0x4001_0120);
    assert_eq!(project.resolve("TIMER0").unwrap(), 0x4001_0000);
    assert_eq!(project.name_at(0x4001_0058).as_deref(), Some("TIMER0.RELOAD[2]"));
    assert_eq!(project.name_at(0x4001_0002).as_deref(), Some("TIMER0.CR+2"));
    // Re-importing the same map changes nothing; another map replaces it.
    let again = import(&project, "ARM_Example.svd", true);
    assert_eq!((again.added, again.replaced, again.removed, again.unchanged), (0, 0, 0, 3));
    let replaced = import(&project, "edge-cases.svd", true);
    assert_eq!((replaced.added, replaced.removed), (2, 3));
    assert!(project.resolve("TIMER0").is_err());
    project.undo().unwrap();
    assert_eq!(project.resolve("TIMER0").unwrap(), 0x4001_0000);
}

#[test]
fn decompiled_register_accesses_read_as_peripheral_fields() {
    let project = project("raw-cortex-m-svd");
    let decompile = |symbol: &str| project.decompile(truth("raw-cortex-m-svd", symbol)).unwrap().code;
    let before = decompile("timer0_start");
    assert!(before.contains("periph_40010000"), "{before}");
    import(&project, "ARM_Example.svd", true);
    let code = decompile("timer0_start");
    assert!(code.contains("TIMER0.MATCH = param_1;"), "{code}");
    // Registers are volatile: the read-modify-write keeps its read as its own statement.
    assert!(code.contains("uVar1 = TIMER0.CR;"), "{code}");
    assert!(code.contains("TIMER0.CR = uVar1 | 0x21; /* CR: EN|MODE=Single_MATCH */"), "{code}");
    let code = decompile("timer0_stop");
    assert!(code.contains("/* CR: ~(EN) */"), "{code}");
    let code = decompile("timer0_wait");
    assert!(code.contains("TIMER0.SR") && code.contains("TIMER0.COUNT"), "{code}");
    // The compiler tests SR.MATCH by shifting it into the sign bit; a shift count names no field.
    assert!(!code.contains("/*"), "{code}");
    let code = decompile("timer0_reload");
    assert!(code.contains("TIMER0.RELOAD[2] = param_1;"), "{code}");
    let code = decompile("timer1_count");
    assert!(code.contains("uVar1 = TIMER1.COUNT;"), "{code}");
}

#[test]
fn literal_pool_accesses_resolve_to_registers() {
    let project = project("raw-cortex-m-decompile");
    import(&project, "edge-cases.svd", true);
    let at = truth("raw-cortex-m-decompile", "advance_cursor");
    let code = project.decompile(at).unwrap().code;
    assert!(code.contains("uVar1 = CTRL.STATUS;") && code.contains("CTRL.CONTROL = uVar1 | 0x100;"), "{code}");
    let listing = project.function_listing(at).unwrap();
    let comments: Vec<String> = listing.blocks.iter().flatten().filter_map(|line| line.comment.clone()).collect();
    assert!(comments.iter().any(|comment| comment.contains("=CTRL.STATUS")), "{comments:?}");
    assert!(comments.iter().any(|comment| comment.contains("CTRL.CONTROL")), "{comments:?}");
}

#[test]
fn xrefs_and_access_listing_name_the_functions_touching_a_register() {
    let project = project("raw-cortex-m-svd");
    import(&project, "ARM_Example.svd", true);
    let function = |address: u64| project.function_name(project.function_containing(address).unwrap().unwrap());
    let cr = project.xrefs(XrefQuery::To(project.resolve("TIMER0.CR").unwrap()), None, None).unwrap();
    let mut users: Vec<String> = cr.items.iter().map(|row| function(row.from)).collect();
    users.sort();
    users.dedup();
    let start = project.function_name(truth("raw-cortex-m-svd", "timer0_start"));
    let stop = project.function_name(truth("raw-cortex-m-svd", "timer0_stop"));
    let mut expected = vec![start.clone(), stop];
    expected.sort();
    assert_eq!(users, expected);
    assert!(cr.items.iter().any(|row| row.access == Some("write")));
    assert!(cr.items.iter().all(|row| row.to_name.as_deref() == Some("TIMER0.CR")));
    // A peripheral's name covers all its registers.
    let all = project.xrefs(project.xref_query_to("TIMER0").unwrap(), None, None).unwrap();
    assert!(all.total > cr.total);
    assert!(all.items.iter().all(|row| row.to_name.as_deref().is_some_and(|name| name.starts_with("TIMER0."))));
    let timer1 = project.xrefs(project.xref_query_to("TIMER1").unwrap(), None, None).unwrap();
    assert_eq!(timer1.total, 1);
    assert_eq!(function(timer1.items[0].from), project.function_name(truth("raw-cortex-m-svd", "timer1_count")));

    let listing = project.peripheral_access(&PeripheralAccessQuery { peripheral: None, offset: 0, limit: 10 }).unwrap();
    assert_eq!(listing.total, 3);
    let timer2 = listing.peripherals.iter().find(|row| row.name == "TIMER2").unwrap();
    assert_eq!((timer2.reads, timer2.writes, timer2.functions), (0, 0, 0));
    let registers = project
        .peripheral_access(&PeripheralAccessQuery { peripheral: Some("TIMER0".into()), offset: 0, limit: 100 })
        .unwrap();
    let cr = registers.registers.iter().find(|row| row.name == "CR").unwrap();
    assert_eq!((cr.reads, cr.writes), (2, 2));
    assert!(cr.functions.contains(&start));
    assert!(cr.fields.contains(&"MODE[6:4]".to_owned()) && cr.fields.contains(&"EN[0]".to_owned()));
    let count = registers.registers.iter().find(|row| row.name == "COUNT").unwrap();
    assert_eq!((count.reads, count.writes), (1, 0));
}

#[test]
fn disassembly_names_register_accesses() {
    let project = project("raw-cortex-m-svd");
    import(&project, "ARM_Example.svd", true);
    let at = truth("raw-cortex-m-svd", "timer0_start");
    let lines = project.disassemble(Some(&format!("{at:#x}")), 8).unwrap();
    let comments: Vec<String> = lines.iter().filter_map(|line| line.comment.clone()).collect();
    assert!(comments.iter().any(|comment| comment == "TIMER0.MATCH"), "{comments:?}");
    assert!(comments.iter().any(|comment| comment == "TIMER0.CR"), "{comments:?}");
}

#[test]
fn evaluation_names_registers_and_reads_supplied_values() {
    let project = project("raw-cortex-m-svd");
    import(&project, "ARM_Example.svd", true);
    let request = |mmio: serde_json::Value| -> rampage_api::evaluate::EvaluateRequest {
        serde_json::from_value(serde_json::json!({"at": "0x800006c", "mmio": mmio})).unwrap()
    };
    let wait = truth("raw-cortex-m-svd", "timer0_wait");
    assert_eq!(wait, 0x0800_006c);
    let report = serde_json::to_value(project.evaluate_function(&request(serde_json::json!([]))).unwrap()).unwrap();
    assert_eq!(report["stop"], "unmapped_read", "{report}");
    assert!(report.to_string().contains("(TIMER0.SR)"), "{report}");
    // With SR.MATCH set and COUNT given, the poll ends and COUNT is returned.
    let mmio = serde_json::json!([{"at": "TIMER0.SR", "value": "0x100"}, {"at": "TIMER0.COUNT", "value": 1234}]);
    let report = serde_json::to_value(project.evaluate_function(&request(mmio)).unwrap()).unwrap();
    assert_eq!(report["stop"], "returned", "{report}");
    assert_eq!(report["result"]["unsigned"], 1234, "{report}");
}

#[test]
fn refuses_files_that_are_not_svd() {
    let project = project("raw-cortex-m-svd");
    let error = project
        .import_svd(&ImportSvdRequest { svd: format!("{FIRMWARE}raw-cortex-m-svd.c").into(), apply: false })
        .unwrap_err();
    assert!(error.to_string().contains("XML") || error.to_string().contains("SVD"), "{error}");
}

/// Peripheral registers are volatile: two consecutive writes both stay, and a read right after a write reads the
/// register rather than the value written.
#[test]
fn register_stores_and_loads_are_volatile() {
    let project = project("raw-cortex-m-svd-volatile");
    import(&project, "ARM_Example.svd", true);
    let decompile = |symbol: &str| project.decompile(truth("raw-cortex-m-svd-volatile", symbol)).unwrap().code;
    let pulse = decompile("timer0_pulse");
    assert!(pulse.contains("TIMER0.CR = 2;") && pulse.contains("TIMER0.CR = 1;"), "{pulse}");
    let echo = decompile("timer0_echo");
    assert!(echo.contains("TIMER0.MATCH = param_1;") && echo.contains("uVar1 = TIMER0.MATCH;"), "{echo}");
}

/// A name both a symbol and an imported peripheral use is refused rather than silently picking one.
#[test]
fn a_name_shared_by_a_symbol_and_a_peripheral_is_ambiguous() {
    let project = project("raw-cortex-m-svd");
    import(&project, "ARM_Example.svd", true);
    project.rename(truth("raw-cortex-m-svd", "scale"), Some("TIMER1")).unwrap();
    for error in [project.resolve("TIMER1").unwrap_err(), project.xref_query_to("TIMER1").unwrap_err()] {
        assert!(error.to_string().contains("ambiguous"), "{error}");
    }
    assert_eq!(project.resolve("TIMER0").unwrap(), 0x4001_0000);
}

// peripheral_map: tests/fixtures/firmware/raw-cortex-m-peripherals.c reaches a UART-like block, a GPIO-like block
// and the Cortex-M core blocks through literal-pool bases; its `routing` table holds address-like words that are
// never dereferenced.

fn map(project: &Project, query: PeripheralMapQuery) -> rampage_api::PeripheralMapReport {
    project.map_peripherals(&PeripheralMapQuery { limit: 100, ..query }).unwrap()
}

fn block(report: &rampage_api::PeripheralMapReport, base: u64) -> &rampage_api::PeripheralBlockRow {
    report.blocks.iter().find(|block| block.base == base).unwrap_or_else(|| panic!("{base:#x}: {report:#?}"))
}

fn registers(block: &rampage_api::PeripheralBlockRow) -> Vec<(u64, Option<&str>, &str, u8)> {
    block.registers.iter().map(|r| (r.offset, r.name.as_deref(), r.access, r.width)).collect()
}

#[test]
fn peripheral_map_without_an_svd_groups_loads_and_stores_into_blocks() {
    let project = project("raw-cortex-m-peripherals");
    let truth = |symbol: &str| truth("raw-cortex-m-peripherals", symbol);
    let report = map(&project, PeripheralMapQuery::default());
    let bases: Vec<(u64, &str, &str)> =
        report.blocks.iter().map(|block| (block.base, block.name.as_str(), block.source)).collect();
    // The routing table's 0x40030000 and 0x4003ff00 are never dereferenced, so no block holds them.
    assert_eq!(
        bases,
        [
            (0x4001_5800, "periph_40015800", "address"),
            (0x4002_0000, "periph_40020000", "address"),
            (0xe000_e010, "SysTick", "core"),
            (0xe000_e100, "NVIC", "core"),
            (0xe000_ed00, "SCB", "core"),
        ]
    );
    assert_eq!((report.counts.blocks, report.counts.functions), (5, 5));
    // Bases 0x40015804 (offset -4) and 0x40015818 (loaded once, used in a loop) both land in one block.
    let uart = block(&report, 0x4001_5800);
    assert_eq!(
        registers(uart),
        [
            (0x0, None, "w", 4),
            (0x4, None, "rw", 4),
            (0xc, None, "w", 4),
            (0x10, None, "w", 4),
            (0x14, None, "w", 4),
            (0x18, None, "r", 4),
            (0x20, None, "w", 4)
        ]
    );
    let configure = project.function_name(truth("uart_configure"));
    let write = project.function_name(truth("uart_write"));
    assert_eq!(uart.registers[0].functions, std::slice::from_ref(&configure));
    assert_eq!(uart.registers[6].functions, [write]);
    let gpio = block(&report, 0x4002_0000);
    assert_eq!(registers(gpio), [(0x10, None, "r", 1), (0x18, None, "w", 2)]);
    assert_eq!(registers(block(&report, 0xe000_ed00)), [(0x8, Some("VTOR"), "w", 4)]);
    assert_eq!(registers(block(&report, 0xe000_e100)), [(0x0, Some("ISER0"), "w", 4)]);
    assert_eq!(registers(block(&report, 0xe000_e010)), [(0x0, Some("CTRL"), "w", 4), (0x4, Some("LOAD"), "w", 4)]);
    // The function writing the most registers is the one to read first.
    assert!(
        report.next.as_deref().is_some_and(|next| next.starts_with(&format!("decompile {configure}"))),
        "{report:?}"
    );

    // Per function: core_setup touches the three core blocks.
    let by_function = map(&project, PeripheralMapQuery { by_function: true, ..PeripheralMapQuery::default() });
    let core = by_function.functions.iter().find(|row| row.address == truth("core_setup")).unwrap();
    let touched: Vec<(&str, Vec<&str>)> = core
        .blocks
        .iter()
        .map(|block| (block.name.as_str(), block.offsets.iter().map(String::as_str).collect()))
        .collect();
    assert_eq!(
        touched,
        [("SysTick", vec!["0x0 CTRL w", "0x4 LOAD w"]), ("NVIC", vec!["0x0 ISER0 w"]), ("SCB", vec!["0x8 VTOR w"])]
    );
    assert_eq!((core.reads, core.writes), (0, 4));
    assert_eq!(by_function.functions[0].address, truth("core_setup"), "most blocks first");

    // Filters: one function, and an address range; then paging.
    let one = map(&project, PeripheralMapQuery { function: Some(truth("gpio_set")), ..PeripheralMapQuery::default() });
    assert_eq!((one.counts.accesses, one.counts.writes, one.blocks.len()), (1, 1, 1));
    let range =
        PeripheralMapQuery { start: Some(0xe000_0000), end: Some(0xe010_0000), ..PeripheralMapQuery::default() };
    assert_eq!(map(&project, range).counts.blocks, 3);
    let paged =
        project.map_peripherals(&PeripheralMapQuery { offset: 1, limit: 2, ..PeripheralMapQuery::default() }).unwrap();
    assert_eq!((paged.total, paged.offset, paged.blocks.len(), paged.blocks[0].base), (5, 1, 2, 0x4002_0000));
}

#[test]
fn peripheral_map_takes_block_and_register_names_from_an_imported_svd() {
    let project = project("raw-cortex-m-svd");
    let before = map(&project, PeripheralMapQuery::default());
    // Without the SVD the two timers 0x100 apart share one 1 KiB block.
    let timers = block(&before, 0x4001_0000);
    assert_eq!(timers.source, "address");
    let offsets: Vec<u64> = timers.registers.iter().map(|register| register.offset).collect();
    assert_eq!(offsets, [0x0, 0x4, 0x20, 0x24, 0x58, 0x120]);
    import(&project, "ARM_Example.svd", true);
    let after = map(&project, PeripheralMapQuery::default());
    let names: Vec<(&str, &str)> = after.blocks.iter().map(|block| (block.name.as_str(), block.source)).collect();
    assert_eq!(names, [("TIMER0", "svd"), ("TIMER1", "svd")]);
    let timer0 = block(&after, 0x4001_0000);
    assert_eq!(
        registers(timer0),
        [
            (0x0, Some("CR"), "rw", 4),
            (0x4, Some("SR"), "r", 2),
            (0x20, Some("COUNT"), "r", 4),
            (0x24, Some("MATCH"), "w", 4),
            (0x58, Some("RELOAD[2]"), "w", 4)
        ]
    );
    assert_eq!(timer0.registers[3].functions, [project.function_name(truth("raw-cortex-m-svd", "timer0_start"))]);
    assert_eq!(registers(block(&after, 0x4001_0100)), [(0x20, Some("COUNT"), "r", 4)]);
}

#[test]
fn peripheral_map_reads_an_elf_cortex_m_image_as_it_reads_the_raw_one() {
    let elf = Project::new(Binary::open(format!("{FIRMWARE}raw-cortex-m-peripherals.elf")).unwrap());
    let report = map(&elf, PeripheralMapQuery::default());
    let names: Vec<&str> = report.blocks.iter().map(|block| block.name.as_str()).collect();
    assert_eq!(names, ["periph_40015800", "periph_40020000", "SysTick", "NVIC", "SCB"]);
    assert_eq!(block(&report, 0x4001_5800).accessed_by, ["uart_write", "uart_configure"]);
    // Discovery admits field references into device space for an M-profile ELF as for a Raw project.
    let raw = map(&project("raw-cortex-m-peripherals"), PeripheralMapQuery::default());
    let counts = |report: &rampage_api::PeripheralMapReport| {
        (report.counts.accesses, report.counts.reads, report.counts.writes, report.counts.blocks)
    };
    assert_eq!(counts(&report), counts(&raw));
}

#[test]
fn peripheral_map_keeps_blocks_and_offsets_whatever_the_filter() {
    let project = project("raw-cortex-m-peripherals");
    let all = map(&project, PeripheralMapQuery::default());
    let rows = |report: &rampage_api::PeripheralMapReport| -> Vec<(u64, u64, String)> {
        let mut rows = Vec::new();
        for block in &report.blocks {
            for register in &block.registers {
                rows.extend(register.functions.iter().map(|function| (block.base, register.offset, function.clone())));
            }
        }
        rows
    };
    let every = rows(&all);
    for function in ["uart_configure", "uart_write", "gpio_read", "core_setup"] {
        let address = truth("raw-cortex-m-peripherals", function);
        let one = map(&project, PeripheralMapQuery { function: Some(address), ..PeripheralMapQuery::default() });
        assert!(!one.blocks.is_empty(), "{function}");
        for row in rows(&one) {
            assert!(every.contains(&row), "{function}: {row:x?} not in {every:x?}");
        }
    }
    // A range starting inside a block keeps the block's base and offsets.
    let ranged = PeripheralMapQuery { start: Some(0x4001_5810), end: Some(0x4001_5900), ..Default::default() };
    let ranged = map(&project, ranged);
    let offsets: Vec<u64> = block(&ranged, 0x4001_5800).registers.iter().map(|register| register.offset).collect();
    assert_eq!(offsets, [0x10, 0x14, 0x18, 0x20]);
    let empty =
        PeripheralMapQuery { start: Some(0x4002_0000), end: Some(0x4002_0000), limit: 10, ..Default::default() };
    let refused = project.map_peripherals(&empty);
    assert!(matches!(refused, Err(rampage_api::ApiError::Invalid(_))), "{refused:?}");
}

#[test]
fn peripheral_map_leaves_out_data_decoded_as_code() {
    // A few "functions" in this image are assert strings decoded as Thumb; their stores reach nonsense addresses.
    let project = Project::new(Binary::open(format!("{FIRMWARE}embedded-libs-m0.elf")).unwrap());
    let report = map(&project, PeripheralMapQuery::default());
    let names: Vec<&str> = report.blocks.iter().map(|block| block.name.as_str()).collect();
    assert_eq!(names, ["SysTick", "SCB"], "{report:#?}");
    let by_function = map(&project, PeripheralMapQuery { by_function: true, ..PeripheralMapQuery::default() });
    assert!(by_function.functions.iter().all(|row| row.address != 0x0800_eb8c), "{by_function:#?}");
    assert!(report.notes.iter().any(|note| note.contains("data decoded as code")), "{:?}", report.notes);
    // next names the routine that programs SysTick.
    let next = report.next.as_deref().unwrap();
    let systick = block(&report, 0xe000_e010);
    assert_eq!(systick.accessed_by.len(), 1);
    assert!(next.starts_with(&format!("decompile {}:", systick.accessed_by[0])), "{next}");
}

#[test]
fn peripheral_access_counts_what_peripheral_map_counts() {
    let project = project("raw-cortex-m-svd");
    import(&project, "ARM_Example.svd", true);
    let listing = project.peripheral_access(&PeripheralAccessQuery { peripheral: None, offset: 0, limit: 10 }).unwrap();
    let mapped = map(&project, PeripheralMapQuery::default());
    for row in &listing.peripherals {
        let found = mapped.blocks.iter().find(|block| block.name == row.name);
        let (reads, writes) = found.map_or((0, 0), |block| (block.reads, block.writes));
        assert_eq!((row.reads, row.writes), (reads, writes), "{}", row.name);
    }
}

#[test]
fn peripheral_map_gives_up_when_cancelled_and_scans_again_later() {
    let project = project("raw-cortex-m-peripherals");
    let cancel = std::sync::atomic::AtomicBool::new(true);
    let query = PeripheralMapQuery { limit: 10, ..Default::default() };
    let cancelled = project.map_peripherals_controlled(&query, Some(&cancel));
    assert!(cancelled.is_err(), "{cancelled:?}");
    assert_eq!(map(&project, PeripheralMapQuery::default()).counts.blocks, 5);
}

#[test]
fn peripheral_map_on_a_hosted_binary_is_empty_with_a_note() {
    // A dynamic ARM program, a static musl Thumb program (no interpreter, but libc's start routine) and x86-64.
    for name in ["hello-arm.elf", "hello-thumb.elf", "hello-x64.elf"] {
        let path = format!("{}/../../tests/fixtures/bin/{name}", env!("CARGO_MANIFEST_DIR"));
        let project = Project::new(Binary::open(path).unwrap());
        let report = map(&project, PeripheralMapQuery::default());
        assert_eq!((report.counts.accesses, report.total), (0, 0), "{name}");
        assert!(report.blocks.is_empty() && report.next.is_none(), "{name}");
        assert_eq!(report.notes.len(), 1, "{name}: {report:?}");
    }
}

fn peripherals_raw_and_elf() -> [Project; 2] {
    [
        project("raw-cortex-m-peripherals"),
        Project::new(Binary::open(format!("{FIRMWARE}raw-cortex-m-peripherals.elf")).unwrap()),
    ]
}

/// `from`: per call reset_handler makes, in call order, the blocks the callee and its own calls reach.
#[test]
fn peripheral_map_from_lists_each_calls_blocks_in_call_order() {
    let truth = |symbol: &str| truth("raw-cortex-m-peripherals", symbol);
    for project in peripherals_raw_and_elf() {
        let reset = truth("reset_handler");
        let report = map(&project, PeripheralMapQuery { from: Some(reset), ..PeripheralMapQuery::default() });
        let from = report.from.as_ref().unwrap();
        assert_eq!(from.address, reset);
        let calls: Vec<(u64, Vec<&str>)> =
            report.calls.iter().map(|row| (row.address, row.blocks.iter().map(String::as_str).collect())).collect();
        let expected = [
            (truth("core_setup"), vec!["SysTick w", "NVIC w", "SCB w"]),
            (truth("gpio_read"), vec!["periph_40020000 r"]),
            (truth("route"), vec![]),
            (truth("uart_configure"), vec!["periph_40015800 rw"]),
            (truth("uart_write"), vec!["periph_40015800 rw"]),
            (truth("gpio_set"), vec!["periph_40020000 w"]),
        ];
        assert_eq!(calls, expected, "{report:#?}");
        assert!(report.calls.windows(2).all(|pair| pair[0].call < pair[1].call));
        assert_eq!((report.total, from.calls), (6, 6));
        // Paged: the second page starts at the third call.
        let query = PeripheralMapQuery { from: Some(reset), offset: 2, limit: 2, ..Default::default() };
        let page = project.map_peripherals(&query).unwrap();
        let addresses: Vec<u64> = page.calls.iter().map(|row| row.address).collect();
        assert_eq!(addresses, [truth("route"), truth("uart_configure")]);
        assert!(page.next.as_deref().is_some_and(|next| next.contains("offset=4")), "{:?}", page.next);
    }
}

/// `vectors`: every slot of the table with its handler and function, the shared default handler and its slots.
#[test]
fn vector_table_report_lists_every_slot_and_the_shared_default_handler() {
    let truth = |symbol: &str| truth("raw-cortex-m-peripherals", symbol);
    for project in peripherals_raw_and_elf() {
        let report = project.vector_table_report(0, 100).unwrap();
        assert_eq!((report.address, report.slots, report.total), (0x0800_0000, 16, 16));
        let names: Vec<&str> = report.rows.iter().map(|row| row.name.as_str()).collect();
        assert_eq!(&names[..4], ["initial_sp", "Reset", "NMI", "HardFault"]);
        assert_eq!(names[15], "SysTick");
        assert_eq!(report.rows[1].handler, Some(truth("reset_handler")));
        let systick = project.function_name(truth("systick_handler"));
        assert_eq!(report.rows[15].function.as_deref(), Some(systick.as_str()));
        assert_eq!(report.rows[7].status.as_deref(), Some("empty"));
        let default = report.default_handler.as_ref().unwrap();
        assert_eq!((default.handler, default.slots), (truth("default_handler"), 8));
        assert!(default.self_loop, "{default:?}");
        assert_eq!(&default.vectors[..2], ["NMI", "HardFault"]);
        assert!(report.rows[2].default && !report.rows[15].default && !report.rows[1].default);
        assert!(report.shared_handlers.is_empty());
        assert_eq!(report.unique_handlers, 1, "SysTick; Reset is never grouped");
        let page = project.vector_table_report(14, 1).unwrap();
        assert_eq!((page.rows.len(), page.rows[0].name.as_str(), page.next_offset), (1, "PendSV", Some(15)));
    }
    // Not M-profile: refused.
    let path = format!("{}/../../tests/fixtures/bin/hello-arm.elf", env!("CARGO_MANIFEST_DIR"));
    assert!(Project::new(Binary::open(path).unwrap()).vector_table_report(0, 10).is_err());
}

/// A synthetic table at 0x08000000: Reset `b .` at 0x100, a distinct `bx lr` stub per core handler, then the IRQs
/// given as (slot, handler) pairs; `b .` at 0x190 and `movs r0, #1; bx lr` at 0x180 and 0x1a0.
fn synthetic_table(irqs: &[u32]) -> Project {
    let base = 0x0800_0000u32;
    let mut image = vec![0u8; 0x200];
    let mut put = |at: usize, word: u32| image[at..at + 4].copy_from_slice(&word.to_le_bytes());
    put(0, 0x2000_1000);
    put(4, base + 0x101);
    for slot in [2usize, 3, 4, 5, 6, 11, 12, 14, 15] {
        put(4 * slot, base + 0x120 + 6 * slot as u32 + 1);
    }
    for (index, &handler) in irqs.iter().enumerate() {
        put(4 * (16 + index), base + handler + 1);
    }
    let mut code = |at: usize, halfwords: &[u16]| {
        for (index, half) in halfwords.iter().enumerate() {
            image[at + 2 * index..at + 2 * index + 2].copy_from_slice(&half.to_le_bytes());
        }
    };
    code(0x100, &[0xe7fe]);
    for slot in [2usize, 3, 4, 5, 6, 11, 12, 14, 15] {
        code(0x120 + 6 * slot, &[0x4770]);
    }
    code(0x180, &[0x2001, 0x4770]);
    code(0x190, &[0xe7fe]);
    code(0x1a0, &[0x2001, 0x4770]);
    let options = RawCodeOptions {
        profile: RawProfile::CortexM,
        base: u64::from(base),
        entry: None,
        seeds: vec![],
        vector_table: Some(u64::from(base)),
        pointer_tables: false,
        vector_table_search: false,
    };
    Project::new(Binary::from_raw_code(image, options).unwrap())
}

/// Review: two IRQs sharing a real handler among distinct stubs are no default handler; a shared `b .` is preferred
/// over a larger group of a real handler.
#[test]
fn the_default_handler_needs_a_meaningful_share_and_prefers_a_self_loop() {
    let report = synthetic_table(&[0x180, 0x180]).vector_table_report(0, 100).unwrap();
    assert!(report.default_handler.is_none(), "{report:#?}");
    assert_eq!(report.shared_handlers.len(), 1, "{report:#?}");
    assert_eq!((report.shared_handlers[0].handler, report.shared_handlers[0].slots), (0x0800_0180, 2));
    assert_eq!(report.shared_handlers[0].vectors, ["IRQ0", "IRQ1"]);
    assert_eq!(report.unique_handlers, 9);
    let report =
        synthetic_table(&[0x190, 0x190, 0x190, 0x1a0, 0x1a0, 0x1a0, 0x1a0, 0x1a0]).vector_table_report(0, 100).unwrap();
    let default = report.default_handler.as_ref().unwrap();
    assert_eq!((default.handler, default.slots, default.self_loop), (0x0800_0190, 3, true), "{report:#?}");
    assert_eq!((report.shared_handlers[0].handler, report.shared_handlers[0].slots), (0x0800_01a0, 5));
}

/// Fourteenth field run: the default handler's group listed 16 of its 24 slots and said nothing of the rest.
#[test]
fn handler_groups_list_every_slot() {
    let irqs: Vec<u32> = [0x190; 24].into_iter().chain([0x1a0; 20]).collect();
    let report = synthetic_table(&irqs).vector_table_report(0, 1).unwrap();
    let default = report.default_handler.as_ref().unwrap();
    assert_eq!((default.handler, default.slots, default.vectors.len()), (0x0800_0190, 24, 24), "{report:#?}");
    let shared = &report.shared_handlers[0];
    assert_eq!((shared.slots, shared.vectors.len(), shared.vectors[19].as_str()), (20, 20, "IRQ43"), "{report:#?}");
}

/// Fourteenth field run: boot-order rows were bare `sub_` names. A row carries the string its callee references that
/// the fewest functions reference; none when all it has is a string everything uses.
#[test]
fn peripheral_map_from_rows_carry_a_distinctive_string() {
    let base = 0x0800_0000u32;
    let mut image = vec![0u8; 0x400];
    let mut words = |at: usize, words: &[u32]| {
        for (index, word) in words.iter().enumerate() {
            image[at + 4 * index..at + 4 * index + 4].copy_from_slice(&word.to_le_bytes());
        }
    };
    words(0, &[0x2000_1000, base + 0x101]);
    let (shared, tag, message, name) = (base + 0x300, base + 0x320, base + 0x340, base + 0x360);
    // Eleven callees, each `ldr r0, [pc, #4]; ldr r1, [pc, #8]; bx lr; nop` and two literals.
    // The fourth loads a word that reads as "SPI1" and the zero after it: a literal, not a string it uses.
    let literals = [[tag, shared], [shared, shared], [message, name], [0x3149_5053, 0]];
    for callee in 0..11 {
        let [first, second] = literals.get(callee).copied().unwrap_or([shared, shared]);
        words(0x180 + 16 * callee, &[0x4902_4801, 0xbf00_4770, first, second]);
    }
    let mut halfwords = vec![0xb500u16];
    for callee in 0..11u32 {
        let offset = (0x180 + 16 * callee) - (0x102 + 4 * callee + 4);
        halfwords.extend([0xf000 | (offset >> 12) as u16, 0xf800 | ((offset >> 1) & 0x7ff) as u16]);
    }
    // A peripheral access: `ldr r2, [pc, #4]; str r2, [r2]; pop {pc}`, its literal at the next word.
    let at = 0x100 + 2 * halfwords.len();
    let literal = (at + 6).next_multiple_of(4);
    let load = 0x4a00 | ((literal - ((at + 4) & !3)) / 4) as u16;
    halfwords.extend([load, 0x6012, 0xbd00]);
    for (index, half) in halfwords.iter().enumerate() {
        image[0x100 + 2 * index..0x102 + 2 * index].copy_from_slice(&half.to_le_bytes());
    }
    image[literal..literal + 4].copy_from_slice(&0x4002_0000u32.to_le_bytes());
    for (address, text) in
        [(shared, "Init done"), (tag, "clock_tag"), (message, "no uart clock"), (name, "uart_driver")]
    {
        let at = (address - base) as usize;
        image[at..at + text.len()].copy_from_slice(text.as_bytes());
    }
    let options = RawCodeOptions {
        profile: RawProfile::CortexM,
        base: u64::from(base),
        entry: None,
        seeds: vec![],
        vector_table: Some(u64::from(base)),
        pointer_tables: false,
        vector_table_search: false,
    };
    let project = Project::new(Binary::from_raw_code(image, options).unwrap());
    let from = Some(u64::from(base) + 0x100);
    let report = map(&project, PeripheralMapQuery { from, limit: 100, ..Default::default() });
    let strings: Vec<Option<&str>> = report.calls.iter().map(|row| row.uses_string.as_deref()).collect();
    // One function each: a name comes before a message.
    assert_eq!(strings[..3], [Some("clock_tag"), None, Some("uart_driver")], "{report:#?}");
    assert!(strings.len() == 11 && strings[3..].iter().all(Option::is_none), "{report:#?}");
}

/// Review: `from` the reset handler enters main though main never returns (it ends in the scheduler start), and a
/// callee known by name never to return (`exit`) is left out with a note.
#[test]
fn peripheral_map_from_enters_main_and_notes_the_callees_it_leaves_out() {
    let project = Project::new(Binary::open(format!("{FIRMWARE}raw-cortex-m-records.elf")).unwrap());
    let truth = |symbol: &str| truth("raw-cortex-m-records", symbol);
    let report = map(&project, PeripheralMapQuery { from: Some(truth("reset_handler")), ..Default::default() });
    let main = report.calls.iter().find(|row| row.address == truth("main")).expect("a row for main");
    assert!(main.functions >= 2, "{report:#?}");
    assert!(main.blocks.iter().any(|block| block == "SCB w"), "{report:#?}");
    assert!(main.not_entered.is_empty() && !main.truncated, "{report:#?}");
    // The libraries image: an assert-like routine (it ends in a call followed by its literal pool, reached from
    // many functions) is inferred never to return; a walk that reaches it leaves it out, says so in the row and a
    // note, while the row whose callee it is still lists it.
    let project = Project::new(Binary::open(format!("{FIRMWARE}embedded-libs-m0.elf")).unwrap());
    let report = map(&project, PeripheralMapQuery { from: Some(0x800_81a0), ..Default::default() });
    let left_out: BTreeSet<&str> =
        report.calls.iter().flat_map(|row| row.not_entered.iter().map(String::as_str)).collect();
    assert_eq!(left_out, BTreeSet::from(["sub_800d27c"]), "{report:#?}");
    let note = report.notes.iter().find(|note| note.contains("not entered")).expect("a note");
    assert!(note.starts_with("1 callee not entered") && note.contains("functions): sub_800d27c;"), "{note}");
    let report = map(&project, PeripheralMapQuery { from: Some(0x800_c99c), ..Default::default() });
    let row = report.calls.iter().find(|row| row.address == 0x800_d27c).expect("the direct call is a row");
    assert!(row.functions >= 1 && row.not_entered.is_empty(), "{report:#?}");
}
