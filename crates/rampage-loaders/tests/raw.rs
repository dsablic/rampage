use rampage_loaders::raw_pointers::{EntryStatus, Evidence, TableRefusedReason, TableStatus};
use rampage_loaders::raw_vectors::{RefusedReason, StopReason, VectorStatus};
use rampage_loaders::{Binary, Format, MAX_RAW_BYTES, MAX_RAW_NATIVE_BYTES, MAX_RAW_SEEDS, RawCodeOptions, RawProfile};

fn options() -> RawCodeOptions {
    RawCodeOptions {
        profile: RawProfile::Msp430,
        base: 0x1000,
        entry: None,
        seeds: vec![],
        vector_table: None,
        pointer_tables: false,
        vector_table_search: false,
    }
}

fn identity(bytes: Vec<u8>, options: RawCodeOptions) -> String {
    Binary::from_raw_code(bytes, options).unwrap().raw_interpretation_identity().unwrap().unwrap().sha256
}

#[test]
fn exact_owned_bytes_have_no_native_or_capture_wrapper_and_no_inferred_starts() {
    let bytes = vec![0x30, 0x41, 0xff];
    let binary = Binary::from_raw_code(bytes.clone(), options()).unwrap();
    assert_eq!(binary.format, Format::Raw);
    assert_eq!(binary.file_bytes(), bytes);
    assert_eq!(binary.image_bytes(), bytes);
    assert_eq!(binary.read(0x1000, 3), Some(bytes.as_slice()));
    assert_eq!(binary.code_from(0x1000), Some(bytes.as_slice()));
    assert!(binary.read(0x1003, 1).is_none());
    assert!(binary.read(0x0fff, 1).is_none());
    assert!(binary.entry.is_none());
    assert!(binary.function_starts.is_empty());
    assert!(binary.symbols.is_empty());
    assert!(binary.snapshot_target.is_none());
    assert!(binary.snapshot_modules.is_empty());
    assert!(binary.provenance.is_none());
    assert!(binary.backing_path().is_none());
    assert!(!binary.validate_available_backing_source().unwrap());
    assert!(binary.validate_backing_source().is_err());
}

#[test]
fn every_interpretation_component_changes_the_domain_separated_identity() {
    let bytes = vec![0; 4];
    let baseline = identity(bytes.clone(), options());
    assert_ne!(baseline, identity(vec![1, 0, 0, 0], options()));
    let mut changed = options();
    changed.profile = RawProfile::Avr8;
    assert_ne!(baseline, identity(bytes.clone(), changed));
    let mut changed = options();
    changed.profile = RawProfile::Mos6502;
    assert_ne!(baseline, identity(bytes.clone(), changed));
    let mut changed = options();
    changed.base = 0x2000;
    assert_ne!(baseline, identity(bytes.clone(), changed));
    let mut changed = options();
    changed.entry = Some(0x1000);
    assert_ne!(baseline, identity(bytes.clone(), changed));
    let mut changed = options();
    changed.seeds = vec![0x1000];
    assert_ne!(baseline, identity(bytes.clone(), changed));
    assert_ne!(baseline, identity(vec![0; 3], options()));
    assert_eq!(baseline, identity(bytes, options()));
}

#[test]
fn seed_canonicalization_drives_both_discovery_input_and_identity_without_merging_entry() {
    let mut input = options();
    input.seeds = vec![0x1002, 0x1000, 0x1002];
    let binary = Binary::from_raw_code(vec![0; 4], input).unwrap();
    assert_eq!(binary.function_starts, [0x1000, 0x1002]);
    let mut canonical = options();
    canonical.seeds = vec![0x1000, 0x1002];
    assert_eq!(binary.raw_interpretation_identity().unwrap().unwrap().sha256, identity(vec![0; 4], canonical));
    let mut entry_only = options();
    entry_only.entry = Some(0x1000);
    let binary = Binary::from_raw_code(vec![0; 4], entry_only.clone()).unwrap();
    assert!(binary.function_starts.is_empty());
    let mut seed_only = options();
    seed_only.seeds = vec![0x1000];
    assert_ne!(identity(vec![0; 4], entry_only), identity(vec![0; 4], seed_only));
}

#[test]
fn admission_refuses_empty_oversize_overflow_misalignment_and_unbacked_starts() {
    assert!(Binary::from_raw_code(vec![], options()).is_err());
    assert!(Binary::from_raw_code(vec![0; MAX_RAW_BYTES + 1], options()).is_err());
    let mut input = options();
    input.seeds = vec![0x1000; MAX_RAW_SEEDS + 1];
    assert!(Binary::from_raw_code(vec![0; 4], input).is_err());
    for base in [0x1001, u64::MAX - 1, u64::MAX] {
        let mut input = options();
        input.base = base;
        assert!(Binary::from_raw_code(vec![0; 4], input).is_err());
    }
    for bad_start in [0x0ffe, 0x1001, 0x1004, u64::MAX] {
        let mut input = options();
        input.entry = Some(bad_start);
        assert!(Binary::from_raw_code(vec![0; 4], input).is_err());
        let mut input = options();
        input.seeds = vec![bad_start];
        assert!(Binary::from_raw_code(vec![0; 4], input).is_err());
    }
}

#[test]
fn profile_highest_bytes_are_byte_scaled_and_inclusive() {
    for (profile, base) in [(RawProfile::Msp430, 0xfffe), (RawProfile::Avr8, 0x1fffe), (RawProfile::Mos6502, 0xfffe)] {
        let input = RawCodeOptions {
            profile,
            base,
            entry: Some(base),
            seeds: vec![base],
            vector_table: None,
            pointer_tables: false,
            vector_table_search: false,
        };
        let binary = Binary::from_raw_code(vec![0; 2], input.clone()).unwrap();
        assert_eq!(binary.read(base + 1, 1), Some([0].as_slice()));
        assert!(Binary::from_raw_code(vec![0; 3], input).is_err());
    }
    let input = RawCodeOptions {
        profile: RawProfile::Mos6502,
        base: 0xffff,
        entry: Some(0xffff),
        seeds: vec![],
        vector_table: None,
        pointer_tables: false,
        vector_table_search: false,
    };
    assert!(Binary::from_raw_code(vec![0x60], input).is_ok());
}

#[test]
fn only_exact_roster_languages_are_admitted() {
    for profile in RawProfile::ALL {
        assert_eq!(RawProfile::from_language_id(profile.language_id()).unwrap(), profile);
    }
    for language in [
        "avr8:LE:16:extended",
        "TI_MSP430X:LE:32:default",
        "65C02:LE:16:default",
        "avr8:LE:16:default:gcc",
        "6502",
        "../../profile.sla",
        "SuperH:BE:32:SH-4",
        "8051:LE:16:default",
        "Hexagon:LE:32:default:default",
        "x86:LE:64:default",
        "AARCH64:BE:64:v8A",
    ] {
        assert!(RawProfile::from_language_id(language).is_err(), "{language}");
    }
    let profile = RawProfile::from_language_id("avr8:LE:16:default").unwrap();
    let input = RawCodeOptions {
        profile,
        base: 0x10000,
        entry: None,
        seeds: vec![],
        vector_table: None,
        pointer_tables: false,
        vector_table_search: false,
    };
    assert!(Binary::from_raw_code(vec![0x08, 0x95], input.clone()).is_ok());
    let mut unaligned = input;
    unaligned.base += 1;
    assert!(Binary::from_raw_code(vec![0x08, 0x95], unaligned).is_err());
    let full = RawCodeOptions {
        profile,
        base: 0,
        entry: None,
        seeds: vec![],
        vector_table: None,
        pointer_tables: false,
        vector_table_search: false,
    };
    assert!(Binary::from_raw_code(vec![0; MAX_RAW_BYTES], full).is_ok());
}

#[test]
fn every_profile_admits_its_inclusive_highest_byte_and_alignment() {
    for profile in RawProfile::ALL {
        let space = profile.code_space();
        let alignment = u64::from(space.instruction_alignment);
        let length = alignment.max(2);
        let base = space.highest_byte - (length - 1);
        let input = RawCodeOptions {
            profile,
            base,
            entry: Some(base),
            seeds: vec![base],
            vector_table: None,
            pointer_tables: false,
            vector_table_search: false,
        };
        if space.highest_byte == u64::MAX {
            // The exclusive end must still be representable, so the 64-bit top byte is never backed.
            assert!(Binary::from_raw_code(vec![0; length as usize], input).is_err(), "{profile:?}");
            let base = base - alignment;
            let input = RawCodeOptions {
                profile,
                base,
                entry: Some(base),
                seeds: vec![base],
                vector_table: None,
                pointer_tables: false,
                vector_table_search: false,
            };
            assert!(Binary::from_raw_code(vec![0; length as usize], input).is_ok(), "{profile:?}");
            continue;
        }
        let binary = Binary::from_raw_code(vec![0; length as usize], input.clone()).unwrap();
        assert_eq!(binary.arch, profile.arch());
        assert_eq!(binary.big_endian, profile.big_endian());
        assert!(Binary::from_raw_code(vec![0; length as usize + 1], input).is_err(), "{profile:?}");
        if alignment > 1 {
            let input = RawCodeOptions {
                profile,
                base: 0x1000 + 1,
                entry: None,
                seeds: vec![],
                vector_table: None,
                pointer_tables: false,
                vector_table_search: false,
            };
            assert!(Binary::from_raw_code(vec![0; 4], input).is_err(), "{profile:?}");
        }
    }
}

#[test]
fn identities_separate_every_profile_and_include_byte_order() {
    let identities: std::collections::BTreeSet<_> = RawProfile::ALL
        .into_iter()
        .map(|profile| {
            identity(
                vec![0; 4],
                RawCodeOptions {
                    profile,
                    base: 0x1000,
                    entry: None,
                    seeds: vec![],
                    vector_table: None,
                    pointer_tables: false,
                    vector_table_search: false,
                },
            )
        })
        .collect();
    assert_eq!(identities.len(), RawProfile::ALL.len());
    assert!(RawProfile::ALL.into_iter().any(RawProfile::big_endian));
    assert!(RawProfile::ALL.into_iter().any(|profile| !profile.big_endian()));
    for profile in RawProfile::ALL {
        let input = RawCodeOptions {
            profile,
            base: 0x1000,
            entry: None,
            seeds: vec![],
            vector_table: None,
            pointer_tables: false,
            vector_table_search: false,
        };
        let binary = Binary::from_raw_code(vec![0; 4], input.clone()).unwrap();
        assert_eq!(binary.big_endian, profile.big_endian());
        assert!(binary.raw_interpretation_identity().unwrap().is_some());
        let mut data = Binary::from_raw_code(vec![0; 4], input.clone()).unwrap();
        data.big_endian = !profile.big_endian();
        assert!(data.raw_interpretation_identity().is_err(), "{profile:?}");
        let mut code = Binary::from_raw_code(vec![0; 4], input).unwrap();
        code.arch = rampage_arch::Arch::X86;
        assert!(code.raw_interpretation_identity().is_err(), "{profile:?}");
    }
}

#[test]
fn changing_public_mapping_entry_or_seeds_cannot_return_a_stale_admission_identity() {
    let mut binary = Binary::from_raw_code(vec![0; 4], options()).unwrap();
    binary.entry = Some(0x1000);
    assert!(binary.raw_interpretation_identity().is_err());
    let mut binary = Binary::from_raw_code(vec![0; 4], options()).unwrap();
    binary.segments[0].address += 2;
    assert!(binary.raw_interpretation_identity().is_err());
    let mut binary = Binary::from_raw_code(vec![0; 4], options()).unwrap();
    binary.function_starts.push(0x1000);
    assert!(binary.raw_interpretation_identity().is_err());
    let mut binary = Binary::from_raw_code(vec![0; 4], options()).unwrap();
    binary.format = Format::Snapshot;
    assert!(binary.raw_interpretation_identity().is_err());
}

const CORTEX_M: &[u8] = include_bytes!("../../../tests/fixtures/firmware/raw-cortex-m.bin");
const CORTEX_M_ELF: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/firmware/raw-cortex-m.elf");

fn cortex(base: u64, vector_table: Option<u64>) -> RawCodeOptions {
    RawCodeOptions {
        profile: RawProfile::CortexM,
        base,
        entry: None,
        seeds: vec![],
        vector_table,
        pointer_tables: false,
        vector_table_search: false,
    }
}

/// `"vector_table": true` at `base`: the table there, or one searched for behind a boot header.
fn searching(base: u64) -> RawCodeOptions {
    RawCodeOptions { vector_table_search: true, ..cortex(base, Some(base)) }
}

#[test]
fn cortex_m_is_native_thumb_with_a_64_mib_cap() {
    let profile = RawProfile::from_language_id("ARM:LE:32:Cortex").unwrap();
    assert_eq!(profile, RawProfile::CortexM);
    assert!(profile.native_decoder() && !profile.big_endian());
    assert_eq!(profile.arch(), rampage_arch::Arch::Arm);
    assert_eq!(profile.max_bytes(), MAX_RAW_NATIVE_BYTES);
    let binary = Binary::from_raw_code(vec![0; MAX_RAW_NATIVE_BYTES], cortex(0x0800_0000, None)).unwrap();
    assert_eq!(binary.thumb.len(), 1);
    assert_eq!(binary.thumb[0], 0x0800_0000..0x0c00_0000);
    assert!(binary.target().is_thumb(0x0800_0000) && binary.target().is_thumb(0x0bff_fffe));
    assert!(binary.raw_interpretation_identity().unwrap().is_some());
    assert!(Binary::from_raw_code(vec![0; MAX_RAW_NATIVE_BYTES + 1], cortex(0, None)).is_err());
    // Sleigh-decoded profiles keep the 128 KiB cap.
    let msp430 = RawCodeOptions { profile: RawProfile::Msp430, ..options() };
    assert!(Binary::from_raw_code(vec![0; MAX_RAW_BYTES + 1], msp430).is_err());
    // Editing the Thumb ranges is interpretation drift.
    let mut edited = Binary::from_raw_code(vec![0; 8], cortex(0x1000, None)).unwrap();
    edited.thumb.clear();
    assert!(edited.raw_interpretation_identity().is_err());
}

#[test]
fn cortex_m_thumb_pointers_name_their_even_instruction() {
    let mut input = cortex(0x1000, None);
    input.entry = Some(0x1003);
    input.seeds = vec![0x1005, 0x1004];
    let binary = Binary::from_raw_code(vec![0; 8], input).unwrap();
    assert_eq!(binary.entry, Some(0x1002));
    assert_eq!(binary.function_starts, [0x1004]);
    let mut outside = cortex(0x1000, None);
    outside.seeds = vec![0x1009];
    assert!(Binary::from_raw_code(vec![0; 8], outside).is_err());
}

/// The fixture's vector table seeds the entry and every handler; the ELF's symbols are the truth.
#[test]
fn cortex_m_vector_table_seeds_entry_and_handlers_from_the_fixture() {
    let binary = Binary::from_raw_code(CORTEX_M.to_vec(), cortex(0x0800_0000, Some(0x0800_0000))).unwrap();
    let truth = Binary::open(std::path::Path::new(CORTEX_M_ELF)).unwrap();
    let symbol = |name: &str| truth.symbol_by_name(name).unwrap().address & !1;
    assert_eq!(binary.entry, Some(symbol("reset_handler")));
    let mut handlers: Vec<u64> =
        ["default_handler", "hardfault_handler", "systick_handler", "timer_irq_handler", "uart_irq_handler"]
            .into_iter()
            .map(symbol)
            .collect();
    handlers.sort_unstable();
    assert_eq!(binary.function_starts, handlers);
    let table = binary.raw_code_image().unwrap().vector_table().unwrap();
    assert_eq!(table.words_read, 24);
    assert_eq!(table.vectors[0].status, VectorStatus::StackPointer);
    assert_eq!(table.vectors[0].word, 0x2000_5000);
    assert_eq!(table.vectors[1].name, "Reset");
    let irq3 = table.vectors.iter().find(|vector| vector.name == "IRQ3").unwrap();
    assert_eq!(irq3.target, Some(symbol("uart_irq_handler")));
    assert_eq!(table.empty_external_vectors, 3);
    // uart_putc's first instructions follow the table: an even word that is not a handler ends it.
    assert_eq!(table.stop_reason, StopReason::NonHandlerWord);
    assert!(table.stop_detail.contains("0x466fb580 at slot 0x8000060"), "{}", table.stop_detail);
    assert!(table.base_address_suggestion.is_none());
    // An explicit entry wins; Reset becomes a seed.
    let mut explicit = cortex(0x0800_0000, Some(0x0800_0000));
    explicit.entry = Some(symbol("uart_puts"));
    let binary = Binary::from_raw_code(CORTEX_M.to_vec(), explicit).unwrap();
    assert_eq!(binary.entry, Some(symbol("uart_puts")));
    assert!(binary.function_starts.contains(&symbol("reset_handler")));
}

#[test]
fn cortex_m_vector_table_with_a_wrong_base_seeds_nothing_and_suggests_one() {
    let binary = Binary::from_raw_code(CORTEX_M.to_vec(), cortex(0, Some(0))).unwrap();
    assert_eq!(binary.entry, None);
    assert!(binary.function_starts.is_empty());
    let table = binary.raw_code_image().unwrap().vector_table().unwrap();
    let refused: Vec<_> = table.vectors.iter().filter(|vector| vector.status == VectorStatus::Refused).collect();
    assert_eq!(refused.len(), 10, "{table:?}");
    assert!(refused.iter().all(|vector| vector.refused_reason == Some(RefusedReason::OutsideImage)));
    let suggestion = table.base_address_suggestion.as_ref().unwrap();
    assert_eq!(suggestion.base_address, 0x0800_0000);
    assert!(suggestion.note.contains("not applied"));
    // The project keeps the asserted base.
    assert_eq!(binary.segments[0].address, 0);
}

#[test]
fn vector_tables_refuse_other_profiles_bad_places_and_change_the_identity() {
    let msp430 = RawCodeOptions { vector_table: Some(0x1000), ..options() };
    let error = Binary::from_raw_code(vec![0; 64], msp430).unwrap_err().to_string();
    assert!(error.contains("only for the ARM profiles"), "{error}");
    for address in [0x0800_0002, 0x07ff_fffc, 0x0800_0320, 0x0800_031c] {
        assert!(Binary::from_raw_code(CORTEX_M.to_vec(), cortex(0x0800_0000, Some(address))).is_err(), "{address:#x}");
    }
    let plain = identity(CORTEX_M.to_vec(), cortex(0x0800_0000, None));
    let seeded = identity(CORTEX_M.to_vec(), cortex(0x0800_0000, Some(0x0800_0000)));
    assert_ne!(plain, seeded);
    // The same entry and seeds supplied by hand are still a different interpretation from the table request.
    let table = Binary::from_raw_code(CORTEX_M.to_vec(), cortex(0x0800_0000, Some(0x0800_0000))).unwrap();
    let mut manual = cortex(0x0800_0000, None);
    manual.entry = table.entry;
    manual.seeds = table.function_starts.clone();
    assert_ne!(identity(CORTEX_M.to_vec(), manual), seeded);
}

const TABLES: &[u8] = include_bytes!("../../../tests/fixtures/firmware/raw-cortex-m-tables.bin");
const TABLES_ELF: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/firmware/raw-cortex-m-tables.elf");

fn tables(pointer_tables: bool) -> RawCodeOptions {
    RawCodeOptions { pointer_tables, ..cortex(0x0800_0000, Some(0x0800_0000)) }
}

/// The tables fixture's command, state and callback tables seed their handlers; the switch jump table, the string
/// pointers and the odd constants seed nothing. The ELF's symbols are the truth.
#[test]
fn cortex_m_pointer_tables_seed_handlers_and_refuse_decoys() {
    let truth = Binary::open(std::path::Path::new(TABLES_ELF)).unwrap();
    let symbol = |name: &str| truth.symbol_by_name(name).unwrap().address & !1;
    let binary = Binary::from_raw_code(TABLES.to_vec(), tables(true)).unwrap();
    let found = binary.raw_code_image().unwrap().pointer_tables().unwrap();
    let accepted: Vec<(u64, u8)> = found
        .tables
        .iter()
        .filter(|table| table.status == TableStatus::Accepted)
        .map(|table| (table.address, table.stride))
        .collect();
    // COMMANDS' handlers at stride 8; its last handler sits right before CALLBACKS and STATES, which are adjacent,
    // so those form one plain array of nine slots.
    let reboot = symbol("COMMANDS") + 28;
    assert_eq!(reboot + 4, symbol("CALLBACKS"));
    assert_eq!(accepted, [(symbol("COMMANDS") + 4, 8), (reboot, 4)], "{found:#?}");
    let handlers = [
        "cmd_help",
        "cmd_status",
        "cmd_version",
        "cmd_reboot",
        "on_tick",
        "on_rx",
        "on_tx",
        "state_idle",
        "state_run",
        "state_stop",
        "state_fault",
    ];
    for name in handlers {
        assert!(binary.function_starts.contains(&symbol(name)), "{name}");
    }
    assert_eq!(found.seeds, handlers.len());
    // The case-label table inside reset_handler is found and refused.
    let switch = found.tables.iter().find(|table| table.status == TableStatus::Refused).unwrap();
    assert_eq!(switch.refused_reason, Some(TableRefusedReason::NoStrongEvidence));
    assert!((symbol("reset_handler")..symbol("COMMANDS")).contains(&switch.address));
    // Every seed is a symbol: nothing from NAMES, MAGIC or the case labels.
    let starts: Vec<u64> = truth.symbols.iter().map(|symbol| symbol.address & !1).collect();
    for seed in &binary.function_starts {
        assert!(starts.contains(seed), "{seed:#x} is not a function");
    }
    // Case labels reach an exit but never open with a prologue; every accepted entry has a prologue here.
    assert!(switch.entries.iter().all(|entry| entry.evidence == [Evidence::ReachesExit]));
    let entries = || found.tables.iter().flat_map(|table| &table.entries);
    assert!(
        entries()
            .filter(|entry| entry.status == EntryStatus::Accepted)
            .all(|entry| entry.evidence.contains(&Evidence::PushLr))
    );
    // MAGIC's odd constants point inside run_command: refused for the same reason.
    let magic = found.tables.iter().find(|table| table.address == symbol("MAGIC")).unwrap();
    assert_eq!(magic.refused_reason, Some(TableRefusedReason::NoStrongEvidence));
    // Off by default, refused elsewhere, and part of the identity.
    let plain = Binary::from_raw_code(TABLES.to_vec(), tables(false)).unwrap();
    assert!(plain.raw_code_image().unwrap().pointer_tables().is_none());
    assert!(!plain.function_starts.contains(&symbol("cmd_help")));
    assert_ne!(identity(TABLES.to_vec(), tables(true)), identity(TABLES.to_vec(), tables(false)));
    let msp430 = RawCodeOptions { pointer_tables: true, ..options() };
    let error = Binary::from_raw_code(vec![0; 64], msp430).unwrap_err().to_string();
    assert!(error.contains("pointer-table seeding is defined only for the ARM profiles"), "{error}");
}

/// `count` functions (`push {r7, lr}; pop {r7, pc}`) from 0x100 and a table of `entries` pointers cycling over them.
fn function_table(count: usize, entries: usize) -> Vec<u8> {
    let table = 0x100 + 4 * count;
    let mut bytes = vec![0; table + 4 * entries];
    for function in 0..count {
        bytes[0x100 + 4 * function..0x104 + 4 * function].copy_from_slice(&[0x80, 0xb5, 0x80, 0xbd]);
    }
    for entry in 0..entries {
        let target = 0x100 + 4 * (entry % count) as u32 + 1;
        bytes[table + 4 * entry..table + 4 * entry + 4].copy_from_slice(&target.to_le_bytes());
    }
    bytes
}

/// Repeated targets are deduplicated before the 8192-seed cap; more distinct targets than that are refused.
#[test]
fn pointer_table_targets_meet_the_seed_cap_once_each() {
    let options = RawCodeOptions { pointer_tables: true, ..cortex(0, None) };
    let repeated = Binary::from_raw_code(function_table(3, 9000), options.clone()).unwrap();
    assert_eq!(repeated.function_starts, [0x100, 0x104, 0x108]);
    let found = repeated.raw_code_image().unwrap().pointer_tables().unwrap();
    assert_eq!(found.tables[0].entries.len(), 9000);
    let error = Binary::from_raw_code(function_table(MAX_RAW_SEEDS + 1, MAX_RAW_SEEDS + 1), options.clone())
        .unwrap_err()
        .to_string();
    assert!(error.contains("at most 8192 seeds"), "{error}");
    assert!(Binary::from_raw_code(function_table(MAX_RAW_SEEDS, MAX_RAW_SEEDS), options).is_ok());
}

/// Fifth Haiku run: the init-hook table of code copied to TCM was never scanned, because only the primary region
/// was. Every backed code region is now scanned, each table's targets in the region holding it.
#[test]
fn pointer_tables_are_found_in_further_code_regions() {
    let options = RawCodeOptions { pointer_tables: true, ..cortex(0x0800_0000, None) };
    let mut further = function_table(3, 3);
    // Rebase the table's words to the region's base.
    for entry in 0..3 {
        let at = 0x10c + 4 * entry;
        let word = u32::from_le_bytes(further[at..at + 4].try_into().unwrap()) + 0x1000_0000;
        further[at..at + 4].copy_from_slice(&word.to_le_bytes());
    }
    let image = rampage_loaders::RawImage {
        bytes: vec![0; 0x100],
        options,
        source: None,
        regions: vec![rampage_loaders::RawRegion {
            kind: rampage_loaders::RawRegionKind::Code,
            base: 0x1000_0000,
            size: further.len() as u64,
            bytes: Some(further),
            source: rampage_loaders::RawRegionSource::FileRange { offset: 0x100, length: 0x118 },
            writable: None,
        }],
        records: None,
        esp: None,
        scatter_load: None,
        writable: None,
    };
    let binary = Binary::from_raw_image(image).unwrap();
    let found = binary.raw_code_image().unwrap().pointer_tables().unwrap();
    assert_eq!(found.accepted_tables, 1, "{found:#?}");
    assert_eq!(found.tables[0].address, 0x1000_010c);
    assert_eq!(binary.function_starts, [0x1000_0100, 0x1000_0104, 0x1000_0108]);
}

fn image(
    base: u64,
    profile: RawProfile,
    writable: Option<bool>,
    regions: Vec<rampage_loaders::RawRegion>,
) -> rampage_loaders::RawImage {
    rampage_loaders::RawImage {
        bytes: vec![0; 0x100],
        options: RawCodeOptions { profile, ..cortex(base, None) },
        source: None,
        regions,
        records: None,
        esp: None,
        scatter_load: None,
        writable,
    }
}

fn admit(base: u64, profile: RawProfile, writable: Option<bool>, regions: Vec<rampage_loaders::RawRegion>) -> Binary {
    Binary::from_raw_image(image(base, profile, writable, regions)).unwrap()
}

fn refusal(image: rampage_loaders::RawImage) -> String {
    let Err(error) = Binary::from_raw_image(image) else { panic!("the image must be refused") };
    error.to_string()
}

fn region(kind: rampage_loaders::RawRegionKind, base: u64, writable: Option<bool>) -> rampage_loaders::RawRegion {
    rampage_loaders::RawRegion {
        kind,
        base,
        size: 0x10,
        bytes: Some(vec![0; 0x10]),
        source: rampage_loaders::RawRegionSource::FileRange { offset: 0, length: 0x10 },
        writable,
    }
}

/// A Cortex-M primary region in SRAM runs from RAM: writable for the decompiler, by its address. Flash stays
/// read-only, and a stated `writable` wins either way; other profiles refuse it. Segment permissions stay the
/// kind's, so native analysis keeps reading literal pools as constants.
#[test]
fn a_cortex_m_primary_region_in_sram_is_writable_unless_stated_otherwise() {
    use rampage_loaders::RawWritableReason;
    let primary = |binary: &Binary| {
        let region = binary.raw_code_image().unwrap().regions()[0].clone();
        (region.writable, region.writable_reason)
    };
    let sram = admit(0x2000_0000, RawProfile::CortexM, None, vec![]);
    assert_eq!(primary(&sram), (true, Some(RawWritableReason::RamAddress)));
    assert!(sram.raw_code_image().unwrap().regions()[0].writable_code());
    assert!(sram.segments[0].perms.execute && !sram.segments[0].perms.write);
    assert_eq!(
        primary(&admit(0x3fff_ff00, RawProfile::CortexM, None, vec![])),
        (true, Some(RawWritableReason::RamAddress))
    );
    for flash in [0x0800_0000, 0x0100_0000, 0x1fff_ff00, 0x4000_0000] {
        assert_eq!(primary(&admit(flash, RawProfile::CortexM, None, vec![])), (false, None), "{flash:#x}");
    }
    assert_eq!(primary(&admit(0x2000_0000, RawProfile::Mips32Le, None, vec![])), (false, None));
    assert_eq!(
        primary(&admit(0x2000_0000, RawProfile::CortexM, Some(false), vec![])),
        (false, Some(RawWritableReason::Stated))
    );
    assert_eq!(
        primary(&admit(0x0800_0000, RawProfile::CortexM, Some(true), vec![])),
        (true, Some(RawWritableReason::Stated))
    );
    // Only the Cortex-M decompiler keeps a writable region's pools read-only, so other profiles refuse the field.
    for (writable, regions) in [
        (Some(true), vec![]),
        (Some(false), vec![]),
        (None, vec![region(rampage_loaders::RawRegionKind::Code, 0x3000_0000, Some(true))]),
    ] {
        let message = refusal(image(0x2000_0000, RawProfile::Mips32Le, writable, regions));
        assert!(message.contains("writable is defined only for ARM:LE:32:Cortex"), "{message}");
    }
    // The verdict, and whether it was stated, are part of the interpretation: a decoded region's unstated verdict
    // is reached after admission, so `false` and unset must not share cached results.
    let identity = |binary: &Binary| binary.raw_interpretation_identity().unwrap().unwrap();
    let flash = identity(&admit(0x0800_0000, RawProfile::CortexM, None, vec![]));
    assert_eq!(flash.schema, "rampage-raw-interpretation-v7");
    assert_ne!(flash, identity(&admit(0x0800_0000, RawProfile::CortexM, Some(false), vec![])));
    assert_ne!(flash, identity(&admit(0x0800_0000, RawProfile::CortexM, Some(true), vec![])));
    let sram = identity(&admit(0x2000_0000, RawProfile::CortexM, None, vec![]));
    assert_ne!(sram, identity(&admit(0x2000_0000, RawProfile::CortexM, Some(true), vec![])));
}

/// Further regions take `writable` only where it describes the kind: code the program writes, or the kind's own
/// default; `true` on constant data and `false` on RAM are refused. Code mapped in SRAM is written by its address,
/// as the primary region is.
#[test]
fn further_regions_state_writable_code_and_refuse_contradicting_kinds() {
    use rampage_loaders::{RawRegionKind, RawWritableReason};
    let further = |kind, base, writable| {
        let binary = admit(0x0800_0000, RawProfile::CortexM, None, vec![region(kind, base, writable)]);
        let region = binary.raw_code_image().unwrap().regions()[1].clone();
        (region.writable, region.writable_reason, binary.segments[1].perms)
    };
    let flash = 0x0900_0000;
    let (writable, reason, perms) = further(RawRegionKind::Code, flash, Some(true));
    assert_eq!((writable, reason), (true, Some(RawWritableReason::Stated)));
    assert!(perms.execute && !perms.write);
    assert!(!further(RawRegionKind::Code, flash, None).0);
    let (writable, reason, perms) = further(RawRegionKind::Code, 0x2000_0000, None);
    assert_eq!((writable, reason), (true, Some(RawWritableReason::RamAddress)));
    assert!(perms.execute && !perms.write);
    let (writable, reason, _) = further(RawRegionKind::Code, 0x2000_0000, Some(false));
    assert_eq!((writable, reason), (false, Some(RawWritableReason::Stated)));
    // Data and RAM keep their kind's verdict wherever they are.
    assert!(!further(RawRegionKind::Data, 0x2000_0000, None).0);
    assert!(further(RawRegionKind::Ram, flash, None).0);
    assert!(further(RawRegionKind::Ram, flash, Some(true)).0);
    assert!(!further(RawRegionKind::Data, flash, Some(false)).0);
    for (kind, writable, expected) in [
        (RawRegionKind::Data, true, "map bytes the program writes as a ram region"),
        (RawRegionKind::Ram, false, "map constant bytes as a data region"),
    ] {
        let regions = vec![region(kind, flash, Some(writable))];
        let message = refusal(image(0x0800_0000, RawProfile::CortexM, None, regions));
        assert!(message.contains(expected), "{message}");
    }
}

fn put_words(bytes: &mut [u8], at: usize, words: &[u32]) {
    for (index, word) in words.iter().enumerate() {
        bytes[at + 4 * index..at + 4 * index + 4].copy_from_slice(&word.to_le_bytes());
    }
}

/// Fifth field run: an i.MX RT flash image (FlexSPI configuration block at the base, IVT at +0x1000, vector table
/// at +0x1460) read only the base's words. `vector_table: true` now follows the boot header to the table.
#[test]
fn vector_table_true_finds_the_table_behind_an_i_mx_rt_boot_header() {
    let base = 0x6000_0000u32;
    let mut image = vec![0xffu8; 0x3000];
    image[..4].copy_from_slice(b"FCFB");
    image[0x1000..0x1004].copy_from_slice(&[0xd1, 0x00, 0x20, 0x41]);
    let entry = base + 0x2001;
    put_words(&mut image, 0x1004, &[entry, 0, 0, base + 0x1020, base + 0x1000, 0, 0]);
    put_words(&mut image, 0x1020, &[base, 0x3000, 0]);
    // SP in SRAM, Reset at the entry, NMI and HardFault in ITCM (outside the image), then empty slots.
    put_words(&mut image, 0x1460, &[0x2005_0000, entry, 0x0000_1235, 0x0000_1235]);
    put_words(&mut image, 0x1470, &[0; 12]);
    image[0x2000..0x2002].copy_from_slice(&[0x70, 0x47]);
    let binary = Binary::from_raw_code(image.clone(), searching(u64::from(base))).unwrap();
    let raw = binary.raw_code_image().unwrap();
    let table = raw.vector_table().unwrap();
    assert_eq!(table.address, u64::from(base) + 0x1460);
    assert!(table.refused_reason.is_none(), "{table:#?}");
    assert_eq!(binary.entry, Some(u64::from(base) + 0x2000));
    let located = table.located.join("\n");
    assert!(located.contains("FCFB") && located.contains("its Reset equal to the IVT entry"), "{located}");
    assert!(binary.warnings.is_empty(), "{:?}", binary.warnings);

    // Without the table, the IVT's entry is still the entry.
    put_words(&mut image, 0x1460, &[0, 0]);
    let binary = Binary::from_raw_code(image, searching(u64::from(base))).unwrap();
    assert_eq!(binary.entry, Some(u64::from(base) + 0x2000));
    assert!(binary.raw_code_image().unwrap().vector_table().unwrap().refused_reason.is_some());

    // Without a boot header, a table further in must be 128-byte aligned with its reserved slots empty and more
    // than three handlers in the image.
    let mut image = vec![0u8; 0x800];
    put_words(&mut image, 0, &[0x1234_5679, 0x1234_5679]);
    put_words(&mut image, 0x200, &[0x2000_8000, 0x0800_0401, 0x0800_0403, 0x0800_0403, 0x0800_0403]);
    let binary = Binary::from_raw_code(image.clone(), searching(0x0800_0000)).unwrap();
    let table = binary.raw_code_image().unwrap().vector_table().unwrap();
    assert_eq!((table.address, binary.entry), (0x0800_0200, Some(0x0800_0400)));
    // An address given explicitly, even the base, is read there only.
    let binary = Binary::from_raw_code(image.clone(), cortex(0x0800_0000, Some(0x0800_0000))).unwrap();
    assert_eq!(binary.raw_code_image().unwrap().vector_table().unwrap().address, 0x0800_0000);
    assert_eq!(binary.entry, None);
    // Unaligned, or with a reserved slot used, it is a pointer struct.
    for (from, to) in [(0x200, 0x204), (0x200, 0x200)] {
        let mut moved = image.clone();
        let words: Vec<u8> = image[from..from + 20].to_vec();
        moved[from..from + 20].fill(0);
        moved[to..to + 20].copy_from_slice(&words);
        if from == to {
            put_words(&mut moved, 0x200 + 28, &[0x0800_0403]);
        }
        let binary = Binary::from_raw_code(moved, searching(0x0800_0000)).unwrap();
        assert!(binary.raw_code_image().unwrap().vector_table().unwrap().refused_reason.is_some());
    }
}

/// Review of the fifth run's search: code opened past its vector table (offsets 0x200, 0x400, 0x1000 of a Cortex-M0
/// image) must not take a driver-operations struct in its data for the reset table.
#[test]
fn vector_table_true_takes_no_pointer_struct_for_a_table() {
    let file =
        std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/firmware/embedded-libs-m0.bin"))
            .unwrap();
    for offset in [0x200, 0x400, 0x1000] {
        let options = searching(0x0800_0000);
        let binary = Binary::from_raw_code(file[offset..].to_vec(), options).unwrap();
        let table = binary.raw_code_image().unwrap().vector_table().unwrap();
        assert!(table.refused_reason.is_some(), "offset {offset:#x}: {table:#?}");
        assert_eq!(table.address, 0x0800_0000, "offset {offset:#x}");
    }
}

/// Fifth field run: Cortex-A Thumb-2 code read with the Cortex-M profile decoded without complaint. An `mrc p15`
/// on the reset path now warns.
#[test]
fn a_profile_instructions_on_the_reset_path_warn() {
    // mrc p15, 0, r0, c1, c0, 0; cpsid if, #0x13 would be A-only too; bx lr.
    let code = [0x11, 0xee, 0x10, 0x0f, 0x70, 0x47];
    let options = RawCodeOptions { entry: Some(0x1000), ..cortex(0x1000, None) };
    let binary = Binary::from_raw_code(code.to_vec(), options.clone()).unwrap();
    assert!(binary.warnings.iter().any(|warning| warning.contains("MRC at 0x1000") && warning.contains("Cortex-A/R")));
    assert!(binary.raw_interpretation_identity().unwrap().is_some());
    // M-profile code: no warning.
    let binary = Binary::from_raw_code(vec![0x00, 0xbf, 0x70, 0x47], options).unwrap();
    assert!(binary.warnings.is_empty(), "{:?}", binary.warnings);
}

/// A T32 `bl` (or `blx`, to A32) from `from` to `to`, as two little-endian halfwords.
fn t32_call(from: u32, to: u32, exchange: bool) -> [u8; 4] {
    let pc = if exchange { (from + 4) & !3 } else { from + 4 };
    let offset = to.wrapping_sub(pc);
    let sign = offset >> 31;
    let j1 = !((offset >> 23) & 1 ^ sign) & 1;
    let j2 = !((offset >> 22) & 1 ^ sign) & 1;
    let first = 0xf000 | sign << 10 | (offset >> 12) & 0x3ff;
    let second = if exchange { 0xc000 } else { 0xd000 } | j1 << 13 | j2 << 11 | (offset >> 1) & 0x7ff;
    let [a, b] = (first as u16).to_le_bytes();
    let [c, d] = (second as u16).to_le_bytes();
    [a, b, c, d]
}

/// A Cortex-A image at 0: A32 exception vectors (`ldr pc` to a Thumb Reset at 0x100 and an A32 IRQ handler at
/// 0x200, `b .` elsewhere); Thumb Reset (`mrc p15`, `cpsid i`, `bl` 0x180, `blx` 0x240, `wfi`, `b .`); a Thumb
/// function at 0x180 (`dsb`, `isb`, `mcr p15`); the A32 IRQ handler (`srsdb`, `bl` 0x240, `rfeia`); and an A32
/// function at 0x240 (`cps`, `wfi`, `mrc p15`, `bx lr`).
fn a_profile_image() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x300];
    let mut put = |at: usize, data: &[u8]| bytes[at..at + data.len()].copy_from_slice(data);
    let words = |words: &[u32]| words.iter().flat_map(|word| word.to_le_bytes()).collect::<Vec<u8>>();
    let halves = |halves: &[u16]| halves.iter().flat_map(|half| half.to_le_bytes()).collect::<Vec<u8>>();
    let stub = 0xeaff_fffe;
    put(0, &words(&[0xe59f_f018, stub, stub, stub, stub, 0, 0xe59f_f018, stub, 0x101, 0, 0, 0, 0, 0, 0x200, 0]));
    put(0x100, &halves(&[0xee11, 0x0f10, 0xb672]));
    put(0x106, &t32_call(0x106, 0x180, false));
    put(0x10a, &t32_call(0x10a, 0x240, true));
    put(0x10e, &halves(&[0xbf30, 0xe7fe]));
    put(0x180, &halves(&[0xb510, 0xf3bf, 0x8f4f, 0xf3bf, 0x8f6f, 0xee07, 0x0f15, 0xbd10]));
    put(0x200, &words(&[0xf96d_0512, 0xe92d_500f, 0xeb00_000c, 0xe8bd_500f, 0xf8bd_0a00]));
    put(0x240, &words(&[0xf102_0013, 0xe320_f003, 0xee11_0f10, 0xe12f_ff1e]));
    bytes
}

fn a_profile(profile: RawProfile, entry: Option<u64>, vector_table: Option<u64>) -> RawCodeOptions {
    RawCodeOptions { profile, base: 0, entry, vector_table, ..options() }
}

#[test]
fn a_profile_vectors_seed_handlers_in_their_instruction_set() {
    for profile in [RawProfile::ArmT32, RawProfile::ArmA32] {
        let binary = Binary::from_raw_code(a_profile_image(), a_profile(profile, None, Some(0))).unwrap();
        let raw = binary.raw_code_image().unwrap();
        let table = raw.exception_vectors().unwrap();
        assert_eq!(table.refused_reason, None, "{profile:?}");
        assert_eq!(table.reset(), Some((0x100, true)));
        assert_eq!(binary.entry, Some(0x100));
        assert_eq!(binary.function_starts, [0x200]);
        // The slots are A32, Reset Thumb up to the A32 IRQ handler, which runs to the end.
        assert_eq!(binary.thumb, vec![0x100..0x200], "{profile:?}");
        assert!(binary.warnings.is_empty(), "{:?}", binary.warnings);
        let summary = serde_json::to_value(table).unwrap();
        assert_eq!(summary["vectors"][0]["stub"], "load_pc");
        assert_eq!(summary["vectors"][0]["thumb"], true);
        assert_eq!(summary["vectors"][1]["status"], "unused");
        assert_eq!(summary["vectors"][6]["target"], "0x200");
    }
    // The table request is part of the interpretation.
    let plain = identity(a_profile_image(), a_profile(RawProfile::ArmT32, Some(0x101), None));
    let seeded = identity(a_profile_image(), a_profile(RawProfile::ArmT32, Some(0x101), Some(0)));
    assert_ne!(plain, seeded);
}

#[test]
fn a_thumb_profile_without_vectors_reads_every_byte_as_thumb_from_its_entry() {
    let binary = Binary::from_raw_code(a_profile_image(), a_profile(RawProfile::ArmT32, Some(0x101), None)).unwrap();
    assert_eq!(binary.entry, Some(0x100));
    assert_eq!(binary.thumb, vec![0..0x300]);
    assert!(!binary.m_profile());
    // Thumb code where the vectors would be: the table is refused, with what to do instead.
    let mut thumb = a_profile_image();
    thumb.copy_within(0x100..0x110, 0);
    let binary = Binary::from_raw_code(thumb, a_profile(RawProfile::ArmT32, Some(0x101), Some(0))).unwrap();
    let table = binary.raw_code_image().unwrap().exception_vectors().unwrap();
    assert!(table.refused_reason.as_deref().unwrap().contains("not an A-profile exception vector table"));
    assert_eq!(binary.thumb, vec![0..0x300]);
    assert!(
        binary.warnings.iter().any(|warning| warning.contains("the entry, 0x100, is used")),
        "{:?}",
        binary.warnings
    );
}

#[test]
fn the_a32_profile_refuses_a_thumb_entry_and_names_the_thumb_profile() {
    let error = Binary::from_raw_code(a_profile_image(), a_profile(RawProfile::ArmA32, Some(0x101), None))
        .unwrap_err()
        .to_string();
    assert!(error.contains("ARM:LE:32:v8T"), "{error}");
    // With no Thumb start the A32 profile reads every byte as A32, as before.
    let binary = Binary::from_raw_code(a_profile_image(), a_profile(RawProfile::ArmA32, Some(0x200), None)).unwrap();
    assert!(binary.thumb.is_empty());
}

#[test]
fn the_cortex_m_hint_names_the_a_profile_thumb_profile() {
    let mut bytes = a_profile_image();
    bytes.copy_within(0x100..0x110, 0);
    let options = RawCodeOptions { profile: RawProfile::CortexM, base: 0, entry: Some(1), ..options() };
    let binary = Binary::from_raw_code(bytes, options).unwrap();
    assert!(
        binary.warnings.iter().any(|warning| warning.contains("MRC") && warning.contains("ARM:LE:32:v8T")),
        "{:?}",
        binary.warnings
    );
}
