//! DWARF type lookup on owned C++ ELF files whose types sit in namespaces, in classes and in type units.

use rampage_loaders::Binary;
use rampage_loaders::debug::{DwarfTypeDefinition, DwarfTypeIndex, DwarfTypeRequest, dwarf_type_index};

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
