//! Checks RTTI class recovery against a committed, stripped Mach-O arm64 fixture built from
//! `tests/fixtures/src/classes.cpp`. The binary carries no vtable or typeinfo symbols, so recovery relies
//! entirely on the Itanium RTTI structures in its data.

use std::path::PathBuf;

use rampage_analysis::{classes, rtti};
use rampage_loaders::Binary;

fn fixture() -> Binary {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin/classes-arm64.macho");
    Binary::open(path).unwrap()
}

#[test]
fn recovers_class_names_and_base_edges_from_stripped_rtti() {
    let binary = fixture();
    // The fixture is stripped: no named vtable symbols feed the symbol-driven path.
    let recovery = classes::recover(&binary);
    let direct = rtti::recover(&binary).expect("native RTTI fixture must be admitted");
    // class_evidence's rows add each class's primary vtable to the scan's.
    let scanned: Vec<_> = recovery
        .rtti_classes
        .iter()
        .cloned()
        .map(|class| rtti::RttiClass {
            vtable: None,
            slots: Vec::new(),
            slot_count: 0,
            detail: rtti::ClassDetail { numbered_slots: Vec::new(), ..class.detail.clone() },
            ..class
        })
        .collect();
    assert_eq!(direct, scanned);
    // Bases by typeinfo address; the primary one is the non-virtual base at offset 0 (Square's first).
    let type_info = |name: &str| direct.iter().find(|class| class.name == name).unwrap().type_info;
    let square = direct.iter().find(|class| class.name == "Square").unwrap();
    assert_eq!(square.detail.base_type_infos, [type_info("Shape"), type_info("Printable")]);
    assert_eq!(square.detail.primary_base, Some(type_info("Shape")));
    let with_vtable: Vec<&str> =
        recovery.rtti_classes.iter().filter(|class| class.vtable.is_some()).map(|class| class.name.as_str()).collect();
    assert_eq!(with_vtable, ["Circle", "Square"], "abstract Shape and Printable have no primary vtable of their own");
    assert_eq!(recovery.rtti_vtables_total, 2, "the summary counts the vtables the RTTI rows carry");
    assert!(recovery.classes.is_empty(), "expected no symbol-derived classes, got {:?}", recovery.classes);

    let find = |name: &str| {
        recovery.rtti_classes.iter().find(|class| class.name == name).unwrap_or_else(|| {
            panic!("missing {name}; got {:?}", recovery.rtti_classes.iter().map(|c| &c.name).collect::<Vec<_>>())
        })
    };
    assert_eq!(recovery.rtti_classes.len(), 4, "{:?}", recovery.rtti_classes);
    assert!(find("Shape").bases.is_empty());
    assert!(find("Printable").bases.is_empty());
    assert_eq!(find("Circle").bases, ["Shape"]);
    let mut square_bases = find("Square").bases.clone();
    square_bases.sort();
    assert_eq!(square_bases, ["Printable", "Shape"]);
    assert!(recovery.rtti_classes.iter().all(|class| class.abi == "itanium"));
}

/// Benchmark v2: class_evidence found no classes in a stripped arm64 Mach-O built with the linker's default
/// chained fixups, where typeinfo records hold chain-encoded rebases and binds instead of addresses.
#[test]
fn recovers_the_same_classes_through_chained_fixups() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin/classes-chained-arm64.macho");
    let binary = Binary::open(path).unwrap();
    assert!(binary.has_chained_fixups());
    let chained = rtti::recover(&binary).unwrap();
    let names = |classes: &[rtti::RttiClass]| {
        let mut names: Vec<(String, Vec<String>)> = classes
            .iter()
            .map(|class| {
                let mut bases = class.bases.clone();
                bases.sort();
                (class.name.clone(), bases)
            })
            .collect();
        names.sort();
        names
    };
    assert_eq!(names(&chained), names(&rtti::recover(&fixture()).unwrap()));
    assert_eq!(chained.len(), 4, "{chained:?}");
}

#[test]
fn an_admitted_native_fixture_without_rtti_is_a_successful_empty_scan() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin/hello-x64.elf");
    let binary = Binary::open(path).unwrap();
    assert_eq!(binary.format, rampage_loaders::Format::Elf);
    assert!(rtti::recover(&binary).expect("native ELF must be admitted").is_empty());
}

#[test]
fn snapshot_refusal_is_typed_and_survives_in_the_class_report() {
    let binary =
        Binary::from_snapshot_bytes(include_bytes!("../../../tests/data/runtime-arm64.snapshot.json").to_vec())
            .unwrap();
    assert_eq!(binary.format, rampage_loaders::Format::Snapshot);
    assert_eq!(rtti::recover(&binary), Err(rtti::RttiLimitation::UnsupportedFormat(rampage_loaders::Format::Snapshot)),);
    let recovery = classes::recover(&binary);
    assert!(recovery.rtti_classes.is_empty());
    assert!(recovery.warnings.iter().any(|warning| {
        warning.starts_with("Symbol-independent RTTI not inspected:") && warning.contains("Snapshot")
    }));
}

/// Fourth field run: a stripped ARM shared library's Thumb virtual methods were never seeded. The loader knew no
/// Thumb code but the one export, its vtable slots carry the Thumb bit, and Shape's pure virtual `area` slot (zero
/// until relocated) used to end its slot list.
#[test]
fn a_stripped_thumb_library_seeds_its_virtual_methods_in_thumb() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin/thumb-classes-arm.so");
    let mut binary = Binary::open(path).unwrap();
    // The loader takes the code after the export for Thumb too. Here the slots alone have to say it.
    let thumb = |symbol: &&rampage_loaders::Symbol| binary.target().is_thumb(symbol.address) && symbol.size > 0;
    let exports: Vec<_> =
        binary.symbols.iter().filter(thumb).map(|symbol| symbol.address..symbol.address + symbol.size).collect();
    assert_eq!(exports.len(), 1, "{exports:?}");
    binary.thumb = exports;
    let recovery = classes::recover(&binary);
    let slots = |name: &str| {
        let class = recovery.rtti_classes.iter().find(|class| class.name == name).expect(name);
        (class.vtable.is_some(), class.slots.len())
    };
    // Two destructors, then area, sides, scaled.
    assert_eq!(slots("Square"), (true, 5));
    assert_eq!(slots("Triangle"), (true, 5));
    // Shape's slots stop at the pure virtual `area`; the table's later slots are read up to the next header.
    assert_eq!(slots("Shape"), (true, 2));
    let classes = rtti::recover(&binary).unwrap();
    let target = binary.target();
    let tables = rtti::itanium_vtables(&binary, &classes, &|raw| (raw & 1 == 1).then_some(raw & !1));
    let shape = tables.iter().find(|table| table.class == "Shape").unwrap();
    assert_eq!(shape.later_slots.len(), 2, "{shape:?}");

    let program = rampage_analysis::functions::analyze(&binary).unwrap();
    let methods: Vec<u64> =
        tables.iter().flat_map(|table| table.slots.iter().chain(&table.later_slots)).copied().collect();
    for method in &methods {
        let function = program.function_at(*method).unwrap_or_else(|| panic!("{method:#x} is not a function"));
        assert!(!function.blocks.is_empty(), "{method:#x}");
        assert!(!target.is_thumb(*method), "the loader knows {method:#x} as Thumb already");
        assert!(program.code_modes.contains(&(*method, true)), "{method:#x} not decoded as Thumb");
    }
}

/// Every function symbol of the unstripped `ctor-classes-arm.elf` (aliases once), as `build-ctor-classes.sh`'s
/// build lists them before stripping.
const CTOR_CLASSES_SYMBOLS: [u64; 49] = [
    0x20420, 0x20424, 0x20428, 0x2042c, 0x20430, 0x2045c, 0x20460, 0x20464, 0x20468, 0x2046c, 0x20470, 0x20474,
    0x20478, 0x2047c, 0x20480, 0x20484, 0x20488, 0x2048c, 0x20490, 0x20494, 0x20498, 0x2049c, 0x204a0, 0x204cc,
    0x204f4, 0x20520, 0x20548, 0x20570, 0x205d8, 0x205dc, 0x205e0, 0x205e8, 0x205ec, 0x205fc, 0x20604, 0x2060c,
    0x2061c, 0x20624, 0x20668, 0x20674, 0x20688, 0x20694, 0x206a4, 0x206b4, 0x206d8, 0x206f0, 0x20710, 0x2076c,
    0x20788,
];

/// Ninth field run: a stripped ARM C++ application's constructor sat in an undiscovered gap, reached only
/// indirectly, so its vtable's xrefs found the destructors alone. This fixture's six constructors are reached only
/// through a factory table and load their vtables from literal pools; the addresses are the ones
/// `build-ctor-classes.sh` prints. Every start found is a symbol's, and which symbols stay unfound is pinned.
#[test]
fn constructors_reached_only_indirectly_are_found_through_their_vtable_loads() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin/ctor-classes-arm.elf");
    let binary = Binary::open(path).unwrap();
    let program = rampage_analysis::functions::analyze(&binary).unwrap();
    let starts: Vec<u64> = program.functions.iter().map(|function| function.address).collect();
    for constructor in [0x206b4, 0x206d8, 0x206f0, 0x20710, 0x2076c, 0x20788] {
        assert!(starts.contains(&constructor), "{constructor:#x} not found in {starts:x?}");
    }
    let extra: Vec<u64> = starts.iter().copied().filter(|start| !CTOR_CLASSES_SYMBOLS.contains(start)).collect();
    assert_eq!(extra, [0u64; 0], "starts that are no symbol");
    let missing: Vec<u64> = CTOR_CLASSES_SYMBOLS.iter().copied().filter(|start| !starts.contains(start)).collect();
    // Abort, the operator new/delete stubs no class code calls, two destructor thunks, the factories (reached
    // through a table of code pointers in data) and one `this`-adjusting method thunk stay undiscovered.
    let undiscovered =
        [0x20420, 0x20428, 0x2042c, 0x20430, 0x20494, 0x2049c, 0x204a0, 0x204cc, 0x204f4, 0x20520, 0x20548, 0x206a4];
    assert_eq!(missing, undiscovered, "symbols not found");
}
