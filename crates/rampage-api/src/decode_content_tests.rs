use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use super::*;

struct Fixture(PathBuf);

impl Fixture {
    fn new(bytes: &[u8]) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "rampage-decode-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let mut builder = std::fs::DirBuilder::new();
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700).create(&path).unwrap();
        std::fs::write(path.join("input.bin"), bytes).unwrap();
        Self(path)
    }

    fn input(&self) -> PathBuf {
        self.0.join("input.bin")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

fn request(length: usize, expected_output_size: usize) -> DecodeFileRequest {
    DecodeFileRequest {
        codec: ContentCodec::Lzss4k,
        lzss: None,
        sysex: None,
        offset: 0,
        length,
        expected_output_size,
        initial_write_offset: 4078,
        dictionary_fill: 0,
        timeout_ms: 3000,
        preview_offset: 0,
        preview_size: 256,
    }
}

#[test]
fn explicit_decode_preserves_ranges_hashes_and_transient_content_without_publication() {
    let fixture = Fixture::new(&[0xcc, 0xcc, 0xcc, 7, b'A', b'B', b'C', 0xdd]);
    let mut query = request(4, 3);
    query.offset = 3;
    query.preview_offset = 1;
    query.preview_size = 2;
    let decoded = decode_file_range(&fixture.input(), &query).unwrap();
    assert_eq!(decoded.bytes(), b"ABC");
    assert_eq!(decoded.receipt.source_offset, 3);
    assert_eq!(decoded.receipt.source_length, 4);
    assert_eq!(decoded.receipt.source_size, 8);
    assert_eq!(decoded.receipt.output_sha256, "b5d4045c3f466fa91fe2cc6abe79232a1a57cdf104f7a26e716e0a1e2789df78");
    assert_eq!(decoded.receipt.source_byte_sum32, 205);
    assert!(decoded.receipt.input_fully_consumed);
    assert_eq!(decoded.receipt.preview.coordinate_space, "decoded_byte_offset");
    assert_eq!(decoded.receipt.preview.ascii, "BC");
    assert_eq!(decoded.receipt.preview.hex, "4243");
    assert!(decoded.receipt.preview.next_offset.is_none());
    assert!(serde_json::to_vec(&decoded.receipt).unwrap().len() <= MAX_DECODE_RECEIPT_BYTES);
    assert_eq!(std::fs::read_dir(&fixture.0).unwrap().count(), 1);
    assert_eq!(std::fs::read(fixture.input()).unwrap(), [0xcc, 0xcc, 0xcc, 7, b'A', b'B', b'C', 0xdd]);
}

#[test]
fn expected_size_is_not_reported_as_a_stream_boundary_or_complete_input_consumption() {
    let fixture = Fixture::new(&[1, b'Z', 0xaa]);
    let mut query = request(3, 1);
    query.preview_size = 0;
    let decoded = decode_file_range(&fixture.input(), &query).unwrap();
    assert_eq!(decoded.receipt.completion, "expected_output_size_reached");
    assert_eq!(decoded.receipt.input_consumed, 2);
    assert_eq!(decoded.receipt.trailing_input_bytes, 1);
    assert!(!decoded.receipt.input_fully_consumed);
    assert_eq!(decoded.receipt.preview.size, 0);
    assert!(decoded.receipt.preview.next_offset.is_none());
}

#[test]
fn parameters_and_ranges_refuse_before_open_and_malformed_tokens_are_not_truncated() {
    let missing = Path::new("/nonexistent/rampage-decode-input");
    let mut queries = Vec::new();
    for (length, output) in [(0, 1), (MAX_DECODE_INPUT_BYTES + 1, 1), (1, MAX_DECODE_OUTPUT_BYTES + 1), (1, 129)] {
        queries.push(request(length, output));
    }
    let mut query = request(2, 1);
    query.offset = u64::MAX;
    queries.push(query);
    let mut query = request(2, 1);
    query.initial_write_offset = 4096;
    queries.push(query);
    let mut query = request(2, 1);
    query.preview_offset = 2;
    queries.push(query);
    let mut query = request(2, 1);
    query.timeout_ms = 0;
    queries.push(query);
    for query in queries {
        let error = decode_file_range(missing, &query).unwrap_err();
        assert!(matches!(error, ApiError::Invalid(_)), "{error}");
    }
    for (bytes, expected, message) in [(&[1][..], 1, "truncated"), (&[0, 0, 0][..], 2, "token exceeds")] {
        let fixture = Fixture::new(bytes);
        let error = decode_file_range(&fixture.input(), &request(bytes.len(), expected)).unwrap_err();
        assert!(error.to_string().contains(message), "{error}");
    }
}

#[test]
fn special_files_symlinks_and_out_of_file_ranges_are_refused_without_blocking() {
    let fixture = Fixture::new(&[1, b'Z']);
    assert!(decode_file_range(Path::new("/dev/zero"), &request(2, 1)).is_err());
    assert!(decode_file_range(&fixture.0, &request(2, 1)).is_err());
    assert!(decode_file_range(&fixture.input(), &request(3, 1)).is_err());
    let link = fixture.0.join("link.bin");
    std::os::unix::fs::symlink(fixture.input(), &link).unwrap();
    assert!(decode_file_range(&link, &request(2, 1)).is_err());
    let fifo = fixture.0.join("fifo");
    assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());
    assert!(decode_file_range(&fifo, &request(2, 1)).is_err());
}

#[test]
fn retained_source_refuses_mutation_and_same_byte_path_replacement() {
    let fixture = Fixture::new(&[1, b'Z']);
    let source = source::RangeSource::open(&fixture.input(), 0, 2).unwrap();
    std::fs::rename(fixture.input(), fixture.0.join("original.bin")).unwrap();
    std::fs::write(fixture.input(), [1, b'Z']).unwrap();
    assert!(source.revalidate().is_err());
    let source = source::RangeSource::open(&fixture.input(), 0, 2).unwrap();
    std::fs::write(fixture.input(), [1, b'X']).unwrap();
    assert!(source.revalidate().is_err());
}

/// The lzss-4k receipt is unchanged by the generic LZSS provider: every field and limitation as at 7d6ae85.
#[test]
fn lzss_4k_receipt_is_identical_to_the_original_provider() {
    let input = [7, b'A', b'B', b'C'];
    let fixture = Fixture::new(&input);
    let decoded = decode_file_range(&fixture.input(), &request(4, 3)).unwrap();
    let receipt = serde_json::to_value(&decoded.receipt).unwrap();
    let expected = serde_json::json!({
        "file_path": fixture.input(),
        "source_size": 4,
        "source_offset": 0,
        "source_length": 4,
        "source_range_sha256": rampage_arch::hex::bytes(&Sha256::digest(input)),
        "source_byte_sum32": 7 + 65 + 66 + 67,
        "source_observation": "revalidated_non_atomic_file_range",
        "codec": "lzss-4k",
        "dictionary_size": 4096,
        "initial_write_offset": 4078,
        "dictionary_fill": 0,
        "expected_output_size": 3,
        "output_size": 3,
        "output_sha256": "b5d4045c3f466fa91fe2cc6abe79232a1a57cdf104f7a26e716e0a1e2789df78",
        "input_consumed": 4,
        "trailing_input_bytes": 0,
        "input_fully_consumed": true,
        "completion": "expected_output_size_reached",
        "steps": 6,
        "max_output_bytes": MAX_DECODE_OUTPUT_BYTES,
        "max_expansion_ratio": MAX_DECODE_EXPANSION_RATIO,
        "max_steps": 64 * 1024 * 1024,
        "decode_timeout_ms": 3000,
        "preview": {"coordinate_space": "decoded_byte_offset", "offset": 0, "size": 3, "hex": "414243",
                    "ascii": "ABC", "next_offset": null},
        "limitations": [
            "Explicit lzss-4k variant: 4096-byte ring, LSB-first flags, 1=literal, 12-bit offset and length nibble+3.",
            "This codec has no end marker: expected output size is an analyst assertion, \
             not a discovered stream boundary.",
            "Hashes and the additive byte sum describe observed ranges, \
             not authenticity or validated container fields.",
            "Trailing input is reported, never silently certified as consumed. \
             A backreference cannot be cut to fit output.",
            "Expansion budgeting uses the entire selected input range, including any trailing bytes.",
            "Decoded offsets are not source-file offsets or load addresses. \
             No executable format or architecture is inferred.",
            "decode_file_range writes no file; write_decoded_range (CLI: binary decode --output) writes the whole \
             output to a new file on request. No extraction, recursion, native loading, annotations or execution.",
            "Decode deadline is cooperative; regular-file reads and hash computation are not forcibly interrupted.",
            "Descriptor/path metadata is revalidated; source reads are not atomic with concurrent file modification.",
        ],
    });
    assert_eq!(receipt, expected);
}

#[test]
fn lzss_literal_bit_outside_zero_or_one_is_refused_not_truncated() {
    let fixture = Fixture::new(&[7, b'A', b'B', b'C']);
    let mut lzss = LzssParameters {
        window_bits: 12,
        min_match: 3,
        flag_order: LzssFlagOrder::LsbFirst,
        literal_bit: 7,
        reference_layout: LzssReferenceLayout::SplitByte,
        offset_mode: LzssOffsetMode::Distance,
    };
    let mut query = request(4, 3);
    query.codec = ContentCodec::Lzss;
    query.initial_write_offset = 0;
    query.lzss = Some(lzss);
    let error = decode_file_range(&fixture.input(), &query).unwrap_err().to_string();
    assert!(error.contains("literal_bit"), "{error}");
    lzss.literal_bit = 1;
    query.lzss = Some(lzss);
    let decoded = decode_file_range(&fixture.input(), &query).unwrap();
    assert_eq!(decoded.bytes(), b"ABC");
    assert_eq!(serde_json::to_value(&decoded.receipt).unwrap()["lzss"]["literal_bit"], 1);
}

#[test]
fn self_terminating_codecs_stop_at_their_end_and_name_a_mismatched_size() {
    let data = rampage_decode::encode::synthetic_firmware(30_000, 4);
    let mut file = vec![0xee; 16];
    let stream = rampage_decode::encode::lzop(&data, 8_192, rampage_decode::encode::LZOP_ADLER32_D);
    file.extend(&stream);
    file.extend([0x00, 0x75, 0x00, 0x00]);
    let fixture = Fixture::new(&file);
    let mut query = request(stream.len() + 4, data.len());
    query.codec = ContentCodec::Lzop;
    query.offset = 16;
    query.initial_write_offset = 0;
    let decoded = decode_file_range(&fixture.input(), &query).unwrap();
    assert_eq!(decoded.bytes(), &data[..]);
    assert_eq!(decoded.receipt.codec, "lzop");
    assert_eq!(decoded.receipt.completion, "stream_end_reached");
    assert_eq!(decoded.receipt.trailing_input_bytes, 4);
    query.expected_output_size = 1000;
    let refused = decode_file_range(&fixture.input(), &query).unwrap_err().to_string();
    assert!(refused.contains("after 30000 decoded bytes"), "{refused}");
    query.initial_write_offset = 7;
    let refused = decode_file_range(&fixture.input(), &query).unwrap_err().to_string();
    assert!(refused.contains("lzop takes no initial_write_offset"), "{refused}");
    for (codec, stream) in [
        (ContentCodec::Lzo1x, rampage_decode::encode::lzo1x(&data)),
        (ContentCodec::Lz4Frame, rampage_decode::encode::lz4_frame(&data)),
        (ContentCodec::Lz4Frame, rampage_decode::encode::lz4_legacy(&data)),
    ] {
        let fixture = Fixture::new(&stream);
        let mut query = request(stream.len(), data.len());
        query.codec = codec;
        query.initial_write_offset = 0;
        assert_eq!(decode_file_range(&fixture.input(), &query).unwrap().bytes(), &data[..]);
    }
}

/// Field gaps: a zlib stream in a chunked update was refused as gzip, and a uImage's LZMA kernel needed a script.
#[test]
fn zlib_and_the_lzma_family_decode_with_their_receipts() {
    use std::io::Write;
    let data = rampage_decode::encode::synthetic_firmware(40_000, 9);
    let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    zlib.write_all(&data).unwrap();
    let mut lzma = lzma_rust2::LzmaWriter::new_use_header(
        Vec::new(),
        &lzma_rust2::LzmaOptions::with_preset(6),
        Some(data.len() as u64),
    )
    .unwrap();
    lzma.write_all(&data).unwrap();
    let mut xz = lzma_rust2::XzWriter::new(Vec::new(), lzma_rust2::XzOptions::with_preset(6)).unwrap();
    xz.write_all(&data).unwrap();
    let mut lzma2 = lzma_rust2::Lzma2Writer::new(Vec::new(), lzma_rust2::Lzma2Options::with_preset(6));
    lzma2.write_all(&data).unwrap();
    for (codec, stream, dictionary) in [
        (ContentCodec::Zlib, zlib.finish().unwrap(), 32768),
        (ContentCodec::Lzma, lzma.finish().unwrap(), 8 << 20),
        (ContentCodec::Xz, xz.finish().unwrap(), 0),
        // Raw LZMA2's dictionary is the decode's output limit, the same whatever expected size is given.
        (ContentCodec::Lzma2, lzma2.finish().unwrap(), usize::MAX),
    ] {
        let dictionary = if dictionary == usize::MAX { (16 << 20).min((stream.len() + 8) * 128) } else { dictionary };
        let mut file = vec![0x5a; 128];
        file.extend(&stream);
        file.extend([0xff; 8]);
        let fixture = Fixture::new(&file);
        let mut query = request(stream.len() + 8, data.len());
        query.codec = codec;
        query.offset = 128;
        query.initial_write_offset = 0;
        let decoded = decode_file_range(&fixture.input(), &query).unwrap();
        let name = crate::decode_codecs::name(codec);
        assert_eq!(decoded.bytes(), &data[..], "{name}");
        assert_eq!(decoded.receipt.codec, name);
        assert_eq!(decoded.receipt.completion, "stream_end_reached");
        assert_eq!(decoded.receipt.trailing_input_bytes, 8, "{name}");
        assert_eq!(decoded.receipt.dictionary_size, dictionary, "{name}");
        query.expected_output_size = 1000;
        let refused = decode_file_range(&fixture.input(), &query).unwrap_err().to_string();
        assert!(refused.contains("after 40000 decoded bytes"), "{name}: {refused}");
        // Read as gzip, the same range is refused by its header.
        query.codec = ContentCodec::Gzip;
        assert!(decode_file_range(&fixture.input(), &query).is_err());
    }
}

/// Fifth field run: an effects unit's update is SysEx messages whose payloads pack 32-bit words into 7-bit bytes.
/// file_layout's sysex_stream hint names the framing and gives decode_file_range arguments that unpack it.
#[test]
fn a_sysex_hint_gives_arguments_that_unpack_the_payload() {
    let words: Vec<u32> = (0..300u32).map(|index| index.wrapping_mul(0x9e37_79b9)).collect();
    // Each message ends with the XOR of its bytes (low 7 bits) and F7.
    let finish = |mut message: Vec<u8>| {
        message.push(message.iter().fold(0, |x, &b| x ^ b) & 0x7f);
        message.push(0xf7);
        message
    };
    let mut file = finish(vec![0xf0, 0x00, 0x01, 0x02, 0x03, 0x7d, 0x05, 0x00]);
    for (count, chunk) in words.chunks(64).enumerate() {
        let mut message = vec![0xf0, 0x00, 0x01, 0x02, 0x03, 0x7e, count as u8 & 0x7f, (count >> 7) as u8];
        for word in chunk {
            message.extend((0..5).map(|group| (word >> (7 * group)) as u8 & 0x7f));
        }
        file.extend(finish(message));
    }
    file.extend(finish(vec![0xf0, 0x00, 0x01, 0x02, 0x03, 0x7f, 0x11, 0x22, 0x33]));
    let report = crate::file_layout::layout(&file, 0, file.len() as u64, false, &{
        crate::file_layout::LayoutParameters::from_request(&crate::file_layout::FileLayoutRequest::default()).unwrap()
    });
    let hint = report.hints.iter().find(|hint| hint.kind == "sysex_stream").expect("a sysex_stream hint");
    let line = hint.evidence.iter().find(|line| line.contains("seven_bit_words")).expect("word arguments");
    let start = line.find('{').unwrap();
    let mut stream = serde_json::Deserializer::from_str(&line[start..]).into_iter::<serde_json::Value>();
    let arguments = stream.next().unwrap().unwrap();
    assert_eq!(arguments["sysex"]["header_length"], 8, "{line}");
    assert_eq!(arguments["sysex"]["trailer_length"], 2, "{line}");
    assert_eq!(arguments["sysex"]["message_prefix"], "f0000102037e", "{line}");
    assert_eq!(arguments["expected_output_size"], 1200, "{line}");

    let fixture = Fixture::new(&file);
    let mut query = request(file.len(), 1200);
    query.codec = ContentCodec::Sysex;
    query.initial_write_offset = 0;
    query.sysex = Some(serde_json::from_value(arguments["sysex"].clone()).unwrap());
    let decoded = decode_file_range(&fixture.input(), &query).unwrap();
    let expected: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    assert_eq!(decoded.bytes(), expected);
    assert_eq!(decoded.receipt.codec, "sysex");
    assert!(decoded.receipt.input_fully_consumed);
    // Without its parameters the codec is refused, naming them.
    query.sysex = None;
    let error = decode_file_range(&fixture.input(), &query).unwrap_err().to_string();
    assert!(error.contains("codec sysex needs `sysex`"), "{error}");
}

/// The first argument object of the hint line holding `needle`.
fn sysex_hint_arguments(file: &[u8], needle: &str) -> (serde_json::Value, String) {
    let report = crate::file_layout::layout(file, 0, file.len() as u64, false, &{
        crate::file_layout::LayoutParameters::from_request(&crate::file_layout::FileLayoutRequest::default()).unwrap()
    });
    let hint = report.hints.iter().find(|hint| hint.kind == "sysex_stream").expect("a sysex_stream hint");
    let line = hint.evidence.iter().find(|line| line.contains(needle)).expect("arguments").clone();
    let start = line.find('{').unwrap();
    let mut stream = serde_json::Deserializer::from_str(&line[start..]).into_iter::<serde_json::Value>();
    (stream.next().unwrap().unwrap(), line)
}

#[test]
fn a_uniform_command_before_a_counter_is_no_split_and_a_short_end_message_still_decodes() {
    // 300 messages `F0 00 01 02 7E <count lo> <count hi> <40 payload bytes> <xor> F7`: the command is part of the
    // common prefix, and the byte after it is the counter's low byte, not a command. Then a short end message.
    let finish = |mut message: Vec<u8>| {
        message.push(message.iter().fold(0, |x, &b| x ^ b) & 0x7f);
        message.push(0xf7);
        message
    };
    let words: Vec<u32> = (0..300u32 * 8).map(|index| index.wrapping_mul(0x9e37_79b9)).collect();
    let mut file = Vec::new();
    for (count, chunk) in words.chunks(8).enumerate() {
        let mut message = vec![0xf0, 0x00, 0x01, 0x02, 0x7e, count as u8 & 0x7f, (count >> 7) as u8];
        for word in chunk {
            message.extend((0..5).map(|group| (word >> (7 * group)) as u8 & 0x7f));
        }
        file.extend(finish(message));
    }
    file.extend(finish(vec![0xf0, 0x00, 0x01, 0x02, 0x7e]));
    let (arguments, line) = sysex_hint_arguments(&file, "seven_bit_words");
    assert!(line.starts_with("300 messages start f00001027e"), "{line}");
    assert!(line.contains("1 shorter than header and trailer"), "{line}");
    assert_eq!(arguments["sysex"]["header_length"], 7, "{line}");
    assert_eq!(arguments["expected_output_size"], 9600, "{line}");

    let fixture = Fixture::new(&file);
    let mut query = request(file.len(), 9600);
    query.codec = ContentCodec::Sysex;
    query.initial_write_offset = 0;
    query.sysex = Some(serde_json::from_value(arguments["sysex"].clone()).unwrap());
    let decoded = decode_file_range(&fixture.input(), &query).unwrap();
    let expected: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    assert_eq!(decoded.bytes(), expected);
}

#[test]
fn a_sysex_run_over_the_input_limit_is_given_in_parts() {
    // 70,000 messages of 130 bytes: about 9 MiB, over the 8 MiB decode input limit.
    let mut message = vec![0xf0, 0x00, 0x01, 0x02, 0x7e];
    message.extend([0x11; 120]);
    message.push(message.iter().fold(0, |x, &b| x ^ b) & 0x7f);
    message.push(0xf7);
    let file = message.repeat(70_000);
    let (arguments, line) = sysex_hint_arguments(&file, "parts");
    assert!(line.contains("decode it in 2 parts"), "{line}");
    assert_eq!(arguments["offset"], 0, "{line}");
    let length = arguments["length"].as_u64().unwrap() as usize;
    assert!(length <= MAX_DECODE_INPUT_BYTES && length.is_multiple_of(message.len()), "{line}");
}
