//! DWARF type lookup on owned C++ ELF files whose types sit in namespaces, in classes and in type units, and the
//! import of chosen types from them and from an owned C one.

use rampage_loaders::Binary;
use rampage_loaders::debug::{DwarfTypeDefinition, DwarfTypeIndex, DwarfTypeRequest, dwarf_type_index};
use rampage_loaders::debug_types::{DebugType, DebugTypeKind, DebugTypeReport};

const FILES: [&str; 3] = ["nested-dwarf5.elf", "nested-units4.elf", "nested-units5-zstd.elf"];

fn image(name: &str) -> (Binary, DwarfTypeIndex) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/dwarf-types").join(name);
    let binary = Binary::open(&path).unwrap();
    let index = dwarf_type_index(&binary).unwrap();
    (binary, index)
}

fn lookup((binary, index): &(Binary, DwarfTypeIndex), request: DwarfTypeRequest) -> DwarfTypeDefinition {
    let mut lookup = index.lookup(binary.image_bytes(), &request).unwrap();
    assert_eq!((lookup.definitions.len(), &lookup.warnings), (1, &Vec::new()), "{}", request.name);
    lookup.definitions.pop().unwrap()
}

fn named(name: &str) -> DwarfTypeRequest {
    DwarfTypeRequest { name: name.into(), limit: 64, ..DwarfTypeRequest::default() }
}

#[test]
fn types_nested_in_classes_are_found_by_their_full_name() {
    for file in FILES {
        let image = image(file);
        let node = lookup(&image, named("geo::Tree::Node"));
        assert_eq!((node.type_name.as_str(), node.byte_size), ("struct geo::Tree::Node", Some(32)), "{file}");
        let members: Vec<_> = node
            .members
            .iter()
            .map(|m| (m.name.as_deref().unwrap(), m.offset.unwrap(), m.type_name.as_str()))
            .collect();
        assert_eq!(
            members,
            [
                ("left", 0, "struct geo::Tree::Node *"),
                ("right", 8, "struct geo::Tree::Node *"),
                ("colour", 16, "enum geo::Tree::Node::Colour"),
                ("payload", 24, "union geo::Tree::Node::Payload"),
            ],
            "{file}"
        );
        // Another class's type of the same name stays apart.
        assert_eq!(lookup(&image, named("Outer::Node")).byte_size, Some(16), "{file}");
        let colour = lookup(&image, named("geo::Tree::Node::Colour"));
        assert_eq!(colour.enumerators.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(), ["red", "black"], "{file}");
        // A member typedef is not in the index; its class leads to it.
        let link = lookup(&image, named("geo::Tree::Link"));
        assert_eq!(link.via_typedef.as_deref(), Some("Link -> struct geo::Tree::Node *"), "{file}");
        assert_eq!(image.1.suggestions("Node")[..2], ["Outer::Node", "geo::Tree::Node"], "{file}");
    }
}

#[test]
fn members_are_followed_into_type_units() {
    for file in FILES {
        let image = image(file);
        let stats = image.1.stats();
        assert_eq!((stats.skipped_units, stats.truncated), (0, false), "{file}");
        assert_eq!(stats.units, if file.contains("units") { 8 } else { 1 }, "{file}");
        let request = DwarfTypeRequest { member: Some("inline_nodes[2].payload.real".into()), ..named("geo::Tree") };
        let selection = lookup(&image, request).selection.unwrap();
        assert_eq!((selection.offset, selection.type_name.as_str()), (8 + 2 * 32 + 24, "double"), "{file}");
        let tree = lookup(&image, DwarfTypeRequest { depth: 1, ..named("geo::Tree") });
        let origin = tree.members.iter().find(|member| member.name.as_deref() == Some("origin")).unwrap();
        assert_eq!((origin.byte_size, origin.members.len()), (Some(8), 2), "{file}");
        let section = if file.contains("units4") { ".debug_types+0x" } else { "0x" };
        assert!(tree.die_offset.starts_with(section), "{file}: {}", tree.die_offset);
    }
}

fn emitted<'a>(report: &'a DebugTypeReport, name: &str) -> &'a DebugType {
    report.types.iter().find(|ty| ty.emitted_name.as_deref() == Some(name)).unwrap_or_else(|| panic!("no {name}"))
}

fn members(ty: &DebugType) -> Vec<(&str, u64)> {
    let (DebugTypeKind::Struct { members } | DebugTypeKind::Union { members }) = &ty.kind else {
        panic!("{ty:?} has no members")
    };
    members.iter().map(|member| (member.name.as_deref().unwrap(), member.byte_offset)).collect()
}

#[test]
fn chosen_types_come_with_what_they_use_and_the_functions_that_take_them() {
    let (binary, index) = image("selected.elf");
    let report = index.select(&binary, &["Device".to_owned()]).unwrap();
    let device = emitted(&report, "Device");
    assert_eq!(device.byte_size, Some(64));
    assert_eq!(
        members(device),
        [
            ("operations", 0),
            ("secret", 8),
            ("state", 16),
            ("bits_0x14", 20),
            ("unnamed_0x18", 24),
            ("padding_0x1c", 28),
            ("key", 32),
            ("queue", 48),
            ("errors", 56),
        ]
    );
    // An unnamed struct takes its typedef's name, and a record never defined stays a name.
    assert_eq!(members(emitted(&report, "Operations")), [("open", 0), ("close", 8)]);
    assert_eq!(members(emitted(&report, "Queue")), [("owner", 0), ("next", 8), ("used", 16)]);
    assert_eq!(emitted(&report, "hidden").kind, DebugTypeKind::Opaque { union: false });
    let DebugTypeKind::Enum { values, .. } = &emitted(&report, "State").kind else { panic!("State is no enum") };
    let values: Vec<_> = values.iter().map(|value| (value.name.as_str(), value.value.as_str())).collect();
    assert_eq!(values, [("Idle", "0"), ("Running", "4"), ("Stopped", "5")]);
    // Those using a chosen record come first; the variadic one has no declaration here.
    let signatures: Vec<_> = report
        .signatures
        .iter()
        .map(|signature| (signature.name.as_deref().unwrap(), &signature.parameter_names))
        .collect();
    assert_eq!(
        signatures,
        [
            ("device_open", &vec!["device".to_owned(), "name".to_owned()]),
            ("_start", &vec!["device".to_owned(), "queue".to_owned()]),
            ("queue_total", &vec!["queue".to_owned()]),
        ]
    );
    assert!(!report.types.iter().any(|ty| ty.emitted_name.as_deref().is_some_and(|name| name.contains("filler"))));
    for note in ["name only, without members: hidden", "Queue.slots", "1 runs of bit-fields", "1 functions use"] {
        assert!(report.warnings.iter().any(|warning| warning.contains(note)), "{note}: {:?}", report.warnings);
    }
}

#[test]
fn a_selection_without_names_takes_records_while_they_fit_and_says_how_many() {
    let (binary, index) = image("selected.elf");
    assert!(rampage_loaders::debug::type_graph(&binary).unwrap().types.is_empty());
    let report = index.select(&binary, &[]).unwrap();
    assert!(report.types.len() > 100 && report.types.len() <= 256, "{}", report.types.len());
    assert!(report.signatures.len() > 20);
    let partial = report.warnings.iter().find(|warning| warning.starts_with("partial import")).unwrap();
    assert!(partial.contains("DWARF records") && partial.contains("not tried"), "{partial}");
}

#[test]
fn classes_are_chosen_by_their_full_name_in_every_kind_of_unit() {
    for file in FILES {
        let (binary, index) = image(file);
        let report = index.select(&binary, &["geo::Tree::Node".to_owned()]).unwrap();
        let node = emitted(&report, "geo_Tree_Node");
        assert_eq!(node.original_name.as_deref(), Some("geo::Tree::Node"), "{file}");
        assert_eq!((node.byte_size, &members(node)[..2]), (Some(32), &[("left", 0), ("right", 8)][..]), "{file}");
    }
}

#[test]
fn a_wrong_choice_is_an_error_that_names_the_type() {
    let (binary, index) = image("selected.elf");
    let missing = index.select(&binary, &["Devise".to_owned()]).unwrap_err();
    assert!(missing.contains("\"Devise\""), "{missing}");
    let declared = index.select(&binary, &["hidden".to_owned()]).unwrap_err();
    assert!(declared.contains("\"hidden\""), "{declared}");
}
