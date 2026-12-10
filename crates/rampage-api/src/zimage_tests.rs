use std::io::Write;

use super::*;

const BANNER_LINE: &str = "Linux version 4.18.0-rt9 (builder@host) (gcc version 8.2.0) #1 SMP PREEMPT RT";

/// A fake kernel `Image`: firmware-like bytes with the version banner inside.
fn kernel() -> Vec<u8> {
    let mut kernel = rampage_decode::encode::synthetic_firmware(200_000, 12);
    kernel.extend(BANNER_LINE.as_bytes());
    kernel.push(b'\n');
    kernel.extend(rampage_decode::encode::synthetic_firmware(50_000, 13));
    kernel
}

/// A `zImage` around `payload`: a header, decompressor-like bytes holding a false gzip magic, the payload, the
/// appended size word, padding, then an appended device tree.
fn zimage(payload: &[u8], decoded_size: usize, append_size: bool) -> (Vec<u8>, usize) {
    let mut image = vec![0u8; 0x24];
    image.extend(0x016f_2818u32.to_le_bytes());
    image.extend(0u32.to_le_bytes());
    image.extend(0u32.to_le_bytes()); // end, patched below
    image.extend(0x0403_0201u32.to_le_bytes());
    image.extend(rampage_decode::encode::Random(5).bytes(3000));
    image.extend([0x1f, 0x8b, 0x08, 0x00, 0xff]);
    image.extend(rampage_decode::encode::Random(6).bytes(1000));
    let at = image.len();
    image.extend(payload);
    if append_size {
        image.extend((decoded_size as u32).to_le_bytes());
    }
    image.extend([0; 64]);
    let size = image.len() as u32;
    image[0x2c..0x30].copy_from_slice(&size.to_le_bytes());
    image.extend([0xd0, 0x0d, 0xfe, 0xed, 0, 0, 0, 0x40]);
    (image, at)
}

fn later() -> Instant {
    Instant::now() + DECODE_DEADLINE
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn xz(data: &[u8]) -> Vec<u8> {
    let mut writer = lzma_rust2::XzWriter::new(Vec::new(), lzma_rust2::XzOptions::with_preset(6)).unwrap();
    writer.write_all(data).unwrap();
    writer.finish().unwrap()
}

/// LZMA alone as the kernel build writes it: an unknown size and an end marker.
fn lzma(data: &[u8]) -> Vec<u8> {
    let options = lzma_rust2::LzmaOptions::with_preset(6);
    let mut writer = lzma_rust2::LzmaWriter::new_use_header(Vec::new(), &options, None).unwrap();
    writer.write_all(data).unwrap();
    writer.finish().unwrap()
}

#[test]
fn every_decodable_payload_is_found_decoded_and_offered() {
    let kernel = kernel();
    for (name, codec, stream, append) in [
        ("gzip", "gzip", gzip(&kernel), false),
        (
            "lzo",
            "lzop",
            rampage_decode::encode::lzop(&kernel, 256 * 1024, rampage_decode::encode::LZOP_ADLER32_D),
            true,
        ),
        ("lz4", "lz4-frame", rampage_decode::encode::lz4_legacy(&kernel), true),
        ("xz", "xz", xz(&kernel), true),
        ("lzma", "lzma", lzma(&kernel), true),
    ] {
        let (bytes, at) = zimage(&stream, kernel.len(), append);
        let image = parse_at(&bytes, 0, 0, later()).expect(name);
        assert_eq!(image.endianness, "little");
        assert_eq!(image.size, bytes.len() as u64 - 8);
        assert_eq!(image.appended_dtb, Some(image.size));
        let payload = image.payload.as_ref().expect(name);
        assert_eq!((payload.compression, payload.offset), (name, at as u64), "{name}");
        assert_eq!(payload.length, Some(stream.len() as u64), "{name}");
        assert_eq!(payload.decoded_size, Some(kernel.len() as u64));
        // gzip's trailer holds the size, which decoding checks: no appended word adds evidence.
        assert_eq!(payload.size_word_agrees, (name != "gzip").then_some(true), "{name}");
        assert_eq!(payload.kernel_version.as_deref(), Some(BANNER_LINE));
        let arguments = payload.decode_arguments.as_ref().unwrap();
        assert_eq!(arguments["codec"], codec);
        assert_eq!(arguments["length"], stream.len());
        assert!(evidence(&image).iter().any(|line| line.contains("decode_file_range")));
        assert!(guidance(&bytes).unwrap().contains(BANNER_LINE));
    }
}

#[test]
fn an_undecoded_compressor_is_named_and_scans_find_images_inside_a_file() {
    let mut zstd = vec![0x28, 0xb5, 0x2f, 0xfd];
    zstd.extend(rampage_decode::encode::Random(8).bytes(5000));
    let (image, at) = zimage(&zstd, 1, true);
    let parsed = parse_at(&image, 0, 0, later()).unwrap();
    let payload = parsed.payload.unwrap();
    assert_eq!((payload.compression, payload.offset, payload.length), ("zstd", at as u64, None));
    assert!(parsed.notes.iter().any(|note| note.contains("does not decode zstd")));

    let mut file = vec![0xff; 0x1000];
    file.extend(&image);
    let found = scan(&file, 0x10_0000, 4);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].offset, 0x10_1000);
    assert!(scan(&rampage_decode::encode::synthetic_firmware(100_000, 1), 0, 4).is_empty());
}

/// Review: a payload past the decode budget, or one that does not decode, was reported as "no payload found".
#[test]
fn a_payload_that_is_not_decoded_is_still_located() {
    let kernel = kernel();
    let stream = gzip(&kernel);
    let (bytes, at) = zimage(&stream, kernel.len(), false);
    let image = parse_at(&bytes, 0, 0, Instant::now()).unwrap();
    // Past the budget the first stream magic is located (here the decompressor's false one), not decoded.
    let payload = image.payload.as_ref().unwrap();
    assert_eq!((payload.compression, payload.length), ("gzip", None));
    assert!(payload.offset < at as u64);
    assert!(image.notes.iter().any(|note| note.contains("decode budget was spent")), "{:?}", image.notes);
    assert!(!image.notes.iter().any(|note| note.contains("no compressed payload")), "{:?}", image.notes);
    let mut damaged = stream.clone();
    let middle = damaged.len() / 2;
    damaged[middle..middle + 64].fill(0x55);
    let (bytes, at) = zimage(&damaged, kernel.len(), false);
    let image = parse_at(&bytes, 0, 0, later()).unwrap();
    // The false gzip magic in the decompressor comes first and does not decode either; the first is reported.
    let payload = image.payload.as_ref().unwrap();
    assert!(payload.offset < at as u64 && payload.length.is_none(), "{payload:?}");
    assert!(image.notes.iter().any(|note| note.contains("does not decode")), "{:?}", image.notes);
}
