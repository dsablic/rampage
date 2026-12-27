//! Compressed images: `.tar.gz` and the like open as the image inside them.

use std::io::Write;

use rampage_unpack::{At, Budget, EntryKind, Format, Limits, detect_bytes, detect_entry, extract, list, sniff};

use crate::support::{Scratch, check_tree, fixture};

const PACKED: [(&str, Format); 4] =
    [("gz", Format::Gzip), ("xz", Format::Xz), ("bz2", Format::Bzip2), ("zst", Format::Zstd)];

fn formats(listing: &rampage_unpack::Listing) -> Vec<Format> {
    listing.layers.iter().map(|layer| layer.format).collect()
}

fn read(name: &str) -> Vec<u8> {
    std::fs::read(fixture(name)).unwrap()
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

/// A ustar archive holding one file.
fn tar(name: &str, content: &[u8]) -> Vec<u8> {
    let mut header = [0u8; 512];
    header[..name.len()].copy_from_slice(name.as_bytes());
    header[100..107].copy_from_slice(b"0000644");
    header[124..135].copy_from_slice(format!("{:011o}", content.len()).as_bytes());
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    header[148..156].copy_from_slice(b"        ");
    let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    header[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    let mut archive = header.to_vec();
    archive.extend(content);
    archive.resize(archive.len().div_ceil(512) * 512 + 1024, 0);
    archive
}

#[test]
fn a_compressed_tar_lists_and_extracts_as_the_tar_inside() {
    for (extension, format) in PACKED {
        // One stream, and two one after another.
        for (name, streams) in [("rootfs", 1), ("rootfs-parts", 2)] {
            let name = format!("{name}.tar.{extension}");
            let path = fixture(&name);
            assert_eq!(sniff(&path), Some(format), "{name}");
            let listing = list(&path, At::default(), &[], Limits::default()).unwrap();
            assert_eq!(formats(&listing), [format, Format::Tar], "{name}");
            assert_eq!(listing.layers[0].size, read("rootfs.tar").len() as u64);
            let mut notes = vec![format!("{} bytes compressed", read(&name).len())];
            if streams > 1 {
                notes.push(format!("{streams} compressed streams, one after another"));
            }
            assert_eq!(listing.layers[0].notes, notes, "{name}");
            let plain = list(&fixture("rootfs.tar"), At::default(), &[], Limits::default()).unwrap();
            assert_eq!(format!("{:?}", listing.entries), format!("{:?}", plain.entries), "{name}");
            let scratch = Scratch::new("packed");
            let out = scratch.join("out");
            let extraction = extract(&path, At::default(), &[], &out, &[], Limits::default()).unwrap();
            check_tree(&out, &extraction.report, false);
        }
    }
}

#[test]
fn any_image_may_be_compressed() {
    let listing = list(&fixture("rootfs.cpio.gz"), At::default(), &[], Limits::default()).unwrap();
    assert_eq!(formats(&listing), [Format::Gzip, Format::Cpio]);
    let scratch = Scratch::new("packed-any");
    let path = scratch.join("disk.img.gz");
    for (name, inside) in [
        ("ext4.img", &[Format::Ext][..]),
        ("squashfs-xz.img", &[Format::Squashfs]),
        ("ext4.simg", &[Format::AndroidSparse, Format::Ext]),
    ] {
        std::fs::write(&path, gzip(&read(name))).unwrap();
        let listing = list(&path, At::default(), &[], Limits::default()).unwrap();
        assert_eq!(formats(&listing), [&[Format::Gzip], inside].concat());
    }
}

#[test]
fn compressed_data_that_holds_no_image_is_not_claimed() {
    let scratch = Scratch::new("packed-none");
    let path = scratch.join("notes.gz");
    let text = "plain text, no image\n".repeat(200);
    // Two layers of compression are not unwrapped, and a device tree's bytes are read as data by other tools.
    let mut tree = vec![0; 64];
    tree[..4].copy_from_slice(&0xd00d_feedu32.to_be_bytes());
    tree[23] = 17;
    assert_eq!(detect_bytes(&tree), Some(Format::DeviceTree));
    for content in [text.into_bytes(), read("rootfs.tar.gz"), tree, Vec::new()] {
        std::fs::write(&path, gzip(&content)).unwrap();
        assert_eq!(sniff(&path), None);
        let error = list(&path, At::default(), &[], Limits::default()).unwrap_err().to_string();
        assert!(error.contains("gzip data starts here, but what it decompresses to is no image"), "{error}");
    }
}

#[test]
fn a_compressed_image_nested_in_an_archive_opens_through_inner() {
    let scratch = Scratch::new("packed-inner");
    let path = scratch.join("update.tar");
    for (extension, format) in PACKED {
        let name = format!("rootfs.tar.{extension}");
        std::fs::write(&path, tar(&name, &read(&name))).unwrap();
        let inner = [name.clone()];
        let listing = list(&path, At::default(), &inner, Limits::default()).unwrap();
        assert_eq!(formats(&listing), [Format::Tar, format, Format::Tar]);
        assert_eq!(listing.layers[1].entry.as_deref(), Some(name.as_str()));
        assert_eq!(listing.layers[2].entry, None);
        // Each compression is a layer against the depth limit.
        let shallow = Limits { max_depth: 2, ..Limits::default() };
        let refused = list(&path, At::default(), &inner, shallow).unwrap_err().to_string();
        assert!(refused.contains("nested deeper"), "{refused}");
        // An entry's head says what it is; where it is too short for the decoder, more of the entry is read.
        let mut budget = Budget::new(Limits::default());
        let source = rampage_unpack::file_source(&path, At::default()).unwrap();
        let outer = rampage_unpack::open_chain(source, &[], &mut budget).unwrap();
        let head = read(&name)[..1088].to_vec();
        assert_eq!(detect_bytes(&head).is_some(), format == Format::Gzip, "{name}");
        assert_eq!(detect_entry(&*outer.image, 0, &head, &mut budget), Some(format), "{name}");
    }
}

#[test]
fn what_follows_the_compressed_data_is_left_and_counted() {
    let scratch = Scratch::new("packed-trailer");
    let path = scratch.join("firmware.bin");
    for (extension, format) in PACKED {
        let mut bytes = b"vendor header!".to_vec();
        let offset = bytes.len() as u64;
        bytes.extend(read(&format!("rootfs-parts.tar.{extension}")));
        bytes.extend(b"signature ".repeat(20));
        std::fs::write(&path, bytes).unwrap();
        let listing = list(&path, At { offset, length: None }, &[], Limits::default()).unwrap();
        assert_eq!(formats(&listing), [format, Format::Tar]);
        assert_eq!(listing.entries.len(), 16, "{:?}", listing.entries);
        let trailer = "200 bytes after the compressed data are not read".to_owned();
        assert_eq!(listing.layers[0].notes.contains(&trailer), format != Format::Bzip2, "{:?}", listing.layers[0]);
    }
}

#[test]
fn damaged_and_truncated_streams_are_errors() {
    let scratch = Scratch::new("packed-damage");
    let path = scratch.join("damaged");
    for (extension, format) in PACKED {
        let original = read(&format!("rootfs.tar.{extension}"));
        let mut cases = vec![original[..original.len() / 2].to_vec(), original[..original.len() - 3].to_vec()];
        // The middle of the data, and (bzip2's reader checks blocks only) the checksum at the end.
        let mut damaged = original.clone();
        damaged[original.len() / 2] ^= 0x10;
        cases.push(damaged);
        if matches!(format, Format::Gzip | Format::Zstd) {
            let mut damaged = original.clone();
            // gzip ends with the CRC-32 and the size; zstd with the checksum.
            let at = original.len() - if format == Format::Gzip { 8 } else { 1 };
            damaged[at] ^= 1;
            cases.push(damaged);
        }
        for (case, bytes) in cases.into_iter().enumerate() {
            std::fs::write(&path, bytes).unwrap();
            let error = list(&path, At::default(), &[], Limits::default()).unwrap_err().to_string();
            // A damaged bzip2 block gives its scrambled bytes before its checksum: they start no image.
            let expected = if format == Format::Bzip2 && case == 2 { "bzip2 data starts here" } else { "corrupt " };
            assert!(error.contains(expected) && error.contains(format.name()), "{extension} {case}: {error}");
        }
    }
}

#[test]
fn a_compressed_image_is_held_to_the_limits() {
    let scratch = Scratch::new("packed-bomb");
    let path = scratch.join("bomb.tar.gz");
    std::fs::write(&path, gzip(&tar("zeros", &vec![0; 80 << 20]))).unwrap();
    let refusal = |limits| list(&path, At::default(), &[], limits).unwrap_err().to_string();
    let ratio = refusal(Limits { max_ratio: 100, ..Limits::default() });
    assert!(ratio.contains("decompression ratio above 100:1"), "{ratio}");
    let file = refusal(Limits { max_file_bytes: 1 << 20, ..Limits::default() });
    assert!(file.contains("decompresses to more than max_file_bytes (1048576)"), "{file}");
    let total = refusal(Limits { max_total_bytes: 1 << 20, ..Limits::default() });
    assert!(total.contains("max_bytes"), "{total}");
    let listing = list(&path, At::default(), &[], Limits { max_ratio: 2000, ..Limits::default() }).unwrap();
    assert_eq!((listing.entries.len(), listing.entries[0].kind), (1, EntryKind::File));
}
