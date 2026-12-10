//! Flattened device trees: nodes listed as directories, properties as files with decoded notes, values extracted.

use rampage_unpack::{At, EntryKind, Format, Limits, extract, list};

use crate::support::Scratch;

/// A node: its name, its `(name, value)` properties and its children.
pub struct Node<'a>(pub &'a str, pub Vec<(&'a str, &'a [u8])>, pub Vec<Node<'a>>);

/// A version-17 device tree of `root`, as dtc lays one out.
pub fn fdt(root: &Node) -> Vec<u8> {
    fn word(out: &mut Vec<u8>, value: u32) {
        out.extend_from_slice(&value.to_be_bytes());
    }
    fn pad(out: &mut Vec<u8>) {
        out.resize(out.len().div_ceil(4) * 4, 0);
    }
    fn node(out: &mut Vec<u8>, strings: &mut Vec<u8>, Node(name, properties, children): &Node) {
        word(out, 1);
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        pad(out);
        for (name, value) in properties {
            let offset = strings.len() as u32;
            strings.extend_from_slice(name.as_bytes());
            strings.push(0);
            word(out, 3);
            word(out, value.len() as u32);
            word(out, offset);
            out.extend_from_slice(value);
            pad(out);
        }
        for child in children {
            node(out, strings, child);
        }
        word(out, 2);
    }
    let (mut structure, mut strings) = (Vec::new(), Vec::new());
    node(&mut structure, &mut strings, root);
    word(&mut structure, 9);
    let reserve = 40u32;
    let structure_at = reserve + 16;
    let strings_at = structure_at + structure.len() as u32;
    let total = strings_at + strings.len() as u32;
    let mut out = Vec::new();
    for value in [0xd00d_feed, total, structure_at, strings_at, reserve, 17, 16, 0, strings.len() as u32] {
        word(&mut out, value);
    }
    word(&mut out, structure.len() as u32);
    out.extend_from_slice(&[0; 16]);
    out.extend_from_slice(&structure);
    out.extend_from_slice(&strings);
    out
}

#[test]
fn a_device_tree_lists_nodes_and_properties_and_extracts_values() {
    let scratch = Scratch::new("fdt");
    let path = scratch.join("board.dtb");
    let tree = Node(
        "",
        vec![("model", b"Example Board\0"), ("compatible", b"vendor,board\0vendor,soc\0")],
        vec![
            Node("chosen", vec![("bootargs", b"console=ttyS0,115200 root=/dev/mmcblk0p2\0")], vec![]),
            Node("memory@80000000", vec![("reg", &[0x80, 0, 0, 0, 0x10, 0, 0, 0])], vec![]),
        ],
    );
    std::fs::write(&path, fdt(&tree)).unwrap();
    let listing = list(&path, At::default(), &[], Limits::default()).unwrap();
    assert_eq!(listing.layers[0].format, Format::DeviceTree);
    let notes = listing.layers[0].notes.join("\n");
    assert!(notes.contains("2 nodes and 4 properties"), "{notes}");
    assert!(notes.contains("chosen/bootargs = \"console=ttyS0,115200 root=/dev/mmcblk0p2\""), "{notes}");
    let rows: Vec<(&str, EntryKind, Option<&str>)> =
        listing.entries.iter().map(|entry| (entry.path.as_str(), entry.kind, entry.note.as_deref())).collect();
    assert_eq!(
        rows,
        [
            ("model", EntryKind::File, Some("\"Example Board\"")),
            ("compatible", EntryKind::File, Some("\"vendor,board\", \"vendor,soc\"")),
            ("chosen", EntryKind::Dir, None),
            ("chosen/bootargs", EntryKind::File, Some("\"console=ttyS0,115200 root=/dev/mmcblk0p2\"")),
            ("memory@80000000", EntryKind::Dir, None),
            ("memory@80000000/reg", EntryKind::File, Some("<0x80000000 0x10000000>")),
        ]
    );
    let out = scratch.join("out");
    extract(&path, At::default(), &[], &out, &[], Limits::default()).unwrap();
    assert_eq!(std::fs::read(out.join("memory@80000000/reg")).unwrap(), [0x80, 0, 0, 0, 0x10, 0, 0, 0]);

    // A tree cut short, or one claiming more bytes than the file holds, is refused rather than half read.
    let mut bytes = fdt(&tree);
    bytes.truncate(bytes.len() - 8);
    std::fs::write(&path, &bytes).unwrap();
    assert!(list(&path, At::default(), &[], Limits::default()).is_err());

    // Review: names were unbounded and copied into every path below them, so a small crafted tree could ask for
    // gigabytes of paths. A name over 255 bytes is refused.
    let long = "n".repeat(300);
    let properties: Vec<(&str, &[u8])> = vec![("p", b"\0"); 4];
    std::fs::write(&path, fdt(&Node("", vec![], vec![Node(&long, properties, vec![])]))).unwrap();
    let error = list(&path, At::default(), &[], Limits::default()).unwrap_err().to_string();
    assert!(error.contains("over 255 bytes"), "{error}");
}
