use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use rampage_decode::encode::{self, Random};
use rampage_decode::{FlagOrder, Lzss, OffsetMode, ReferenceLayout};

use rampage_loaders::raw_base::BaseMethod;

use super::*;
use crate::{DecodeFileRequest, decode_file_range};

struct Input(PathBuf);

impl Input {
    fn new(bytes: &[u8]) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "rampage-probe-{}-{}.bin",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, bytes).unwrap();
        Self(path)
    }
}

impl Drop for Input {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn request(offset: u64, length: usize, expected: Option<usize>) -> ProbeCompressionRequest {
    ProbeCompressionRequest {
        offset: FileOffset(offset),
        length: FileOffset(length as u64),
        expected_output_size: expected.map(|size| FileOffset(size as u64)),
        candidate_limit: None,
        timeout_ms: None,
        preview_size: None,
    }
}

/// Decodes a candidate's arguments through decode_file_range, as an agent would.
fn decode(path: &Path, arguments: &DecodeArguments) -> Vec<u8> {
    let request = DecodeFileRequest {
        codec: arguments.codec,
        lzss: arguments.lzss,
        sysex: None,
        offset: arguments.offset,
        length: arguments.length as usize,
        expected_output_size: arguments.expected_output_size,
        initial_write_offset: arguments.initial_write_offset.unwrap_or(0),
        dictionary_fill: arguments.dictionary_fill.unwrap_or(0),
        timeout_ms: 10_000,
        preview_offset: 0,
        preview_size: 0,
    };
    decode_file_range(path, &request).unwrap().bytes().to_vec()
}

#[test]
fn probe_returns_decode_arguments_that_reproduce_a_non_classic_variant_from_a_file_range() {
    let original = encode::synthetic_firmware(48 << 10, 21);
    let variant = Lzss {
        window_bits: 11,
        min_match: 2,
        flag_order: FlagOrder::MsbFirst,
        literal_flag: false,
        layout: ReferenceLayout::Le16LengthLow,
        offset_mode: OffsetMode::Distance,
        initial_write_offset: 0,
        dictionary_fill: 0,
    };
    let stream = encode::lzss(&variant, &original);
    let mut file = vec![0x5a; 32];
    file.extend(&stream);
    file.extend([0xff; 7]);
    let input = Input::new(&file);
    let report = probe_compression(&input.0, &request(32, stream.len() + 7, Some(original.len()))).unwrap();
    let best = &report.candidates[0];
    assert_eq!(best.verdict, "confident", "{:#?}", report.candidates);
    assert_eq!(best.decode_check, "reproduced");
    assert_eq!(best.input_consumed, stream.len());
    assert_eq!(best.trailing_input_bytes, 7);
    assert_eq!(decode(&input.0, &best.decode_arguments), original);
    let arguments = serde_json::to_value(&best.decode_arguments).unwrap();
    assert_eq!(arguments["codec"], "lzss");
    assert_eq!(arguments["lzss"]["reference_layout"], "le16_length_low");
    assert!(report.sweep.size_fits >= 1 && report.sweep.stopped_early.is_none());
    assert!(serde_json::to_vec(&report).unwrap().len() < MAX_PROBE_RESULT_BYTES);
}

#[test]
fn probe_without_size_ranks_but_never_claims_confidence_and_random_bytes_get_no_passing_candidate() {
    let original = encode::synthetic_firmware(32 << 10, 3);
    let stream = encode::lz4_block(&original);
    let input = Input::new(&stream);
    let report = probe_compression(&input.0, &request(0, stream.len(), None)).unwrap();
    assert!(report.candidates.iter().all(|candidate| candidate.verdict != "confident"));
    let lz4 = report.candidates.iter().find(|candidate| candidate.decode_arguments.codec == ContentCodec::Lz4Block);
    assert_eq!(decode(&input.0, &lz4.unwrap().decode_arguments), original);

    let noise = Input::new(&Random(11).bytes(64 << 10));
    for expected in [None, Some(200_000)] {
        let report = probe_compression(&noise.0, &request(0, 64 << 10, expected)).unwrap();
        assert!(report.candidates.iter().all(|candidate| candidate.verdict == "weak"), "{:#?}", report.candidates);
    }
}

#[test]
fn probe_refuses_bad_requests_before_reading() {
    let missing = Path::new("/nonexistent/rampage-probe");
    for bad in [
        request(0, 0, None),
        request(0, MAX_DECODE_INPUT_BYTES + 1, None),
        request(0, 16, Some(0)),
        ProbeCompressionRequest { candidate_limit: Some(17), ..request(0, 16, None) },
        ProbeCompressionRequest { timeout_ms: Some(0), ..request(0, 16, None) },
        ProbeCompressionRequest { preview_size: Some(129), ..request(0, 16, None) },
    ] {
        let error = probe_compression(missing, &bad).unwrap_err().to_string();
        assert!(error.contains("probe"), "{error}");
    }
}

/// The classic LZSS variant: a 4 KiB ring written from 0xfee, zero fill, minimum match 3.
fn classic_lzss() -> Lzss {
    Lzss {
        window_bits: 12,
        min_match: 3,
        flag_order: FlagOrder::LsbFirst,
        literal_flag: true,
        layout: ReferenceLayout::SplitByte,
        offset_mode: OffsetMode::RingPosition,
        initial_write_offset: 0xfee,
        dictionary_fill: 0,
    }
}

/// A Cortex-M image behind a six-word record: (address, offset, compressed length, byte sum, address, decoded
/// size), the stream right after it.
fn recorded_image(image: &[u8], base: u32) -> (Vec<u8>, u64, usize) {
    let stream = encode::lzss(&classic_lzss(), image);
    let sum = stream.iter().fold(0u32, |sum, &byte| sum.wrapping_add(u32::from(byte)));
    let mut file = vec![0x5a; 0x28];
    for word in [base, 0x40, stream.len() as u32, sum, base, image.len() as u32] {
        file.extend(word.to_le_bytes());
    }
    let offset = file.len() as u64;
    file.extend(&stream);
    (file, offset, stream.len())
}

fn embedded_libs() -> Vec<u8> {
    std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/firmware/embedded-libs-m0.bin")).unwrap()
}

#[test]
fn a_record_before_the_stream_gives_a_base_hint_with_its_fields() {
    let image = embedded_libs();
    let (file, offset, length) = recorded_image(&image, 0x0800_0000);
    let input = Input::new(&file);
    let report = probe_compression(&input.0, &request(offset, length, Some(image.len()))).unwrap();
    let best = &report.candidates[0];
    assert_eq!(best.decode_check, "reproduced");
    let record = best.container_record.as_ref().unwrap();
    assert_eq!(record.base_hints.len(), 1, "{record:#?}");
    assert_eq!(record.base_hints[0].base_address, 0x0800_0000);
    assert_eq!(record.base_hints[0].field_offsets, [0x28, 0x38]);
    let roles: Vec<_> = record.fields.iter().map(|field| (field.offset, field.role)).collect();
    assert_eq!(
        roles,
        [
            (0x20, "unknown"),
            (0x24, "unknown"),
            (0x28, "address"),
            (0x2c, "payload_offset"),
            (0x30, "compressed_length"),
            (0x34, "byte_sum32"),
            (0x38, "address"),
            (0x3c, "decoded_size"),
        ]
    );
    assert_eq!(record.checksum_over, Some([offset, offset + length as u64]));
    // The decoded image's base candidates validate the hint; agreeing with the pointer vote, `next` names it.
    let bases = best.base_candidates.as_ref().unwrap();
    assert_eq!(bases[0].base_address, 0x0800_0000);
    assert!(bases[0].methods.contains(&BaseMethod::Hint) && bases[0].methods.contains(&BaseMethod::PointerVote));
    assert_eq!(bases[0].evidence.hints, ["container record fields at 0x28, 0x38"]);
    let next = report.next.as_deref().unwrap();
    assert!(next.contains("\"base_address\": \"0x8000000\""), "{next}");

    // Without the record, nothing is reported.
    let bare = Input::new(&file[offset as usize..]);
    let report = probe_compression(&bare.0, &request(0, length, Some(image.len()))).unwrap();
    assert!(report.candidates[0].container_record.is_none());
}

/// Field gap: a chunked update's zlib payload was offered only LZSS and LZ4 candidates.
#[test]
fn a_framed_stream_at_the_start_is_decoded_and_the_sweep_skipped() {
    use std::io::Write;
    let data = encode::synthetic_firmware(60_000, 21);
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    encoder.write_all(&data).unwrap();
    let stream = encoder.finish().unwrap();
    let mut file = vec![0x11; 32];
    file.extend(&stream);
    file.extend([0; 16]);
    let input = Input::new(&file);
    let report = probe_compression(&input.0, &request(32, stream.len() + 16, None)).unwrap();
    let framed = report.framed_stream.as_ref().expect("a framed stream");
    assert_eq!((framed.codec, framed.verified, framed.decode_check.as_str()), (ContentCodec::Zlib, true, "verified"));
    assert_eq!(framed.decode_arguments.as_ref().unwrap().length, stream.len() as u64);
    assert_eq!((framed.output_size, framed.trailing_input_bytes), (Some(data.len()), Some(16)));
    assert!(report.candidates.is_empty());
    assert_eq!(report.sweep.stopped_early, Some("framed_stream_verified"));
    assert!(report.next.as_deref().unwrap().contains("zlib"));
    assert_eq!(decode(&input.0, framed.decode_arguments.as_ref().unwrap()), data);
    // A header whose stream does not decode is reported, and the sweep runs.
    let mut damaged = file.clone();
    damaged[32 + stream.len() / 2..32 + stream.len() / 2 + 40].fill(0x33);
    let input = Input::new(&damaged);
    let report = probe_compression(&input.0, &request(32, stream.len(), None)).unwrap();
    let framed = report.framed_stream.as_ref().unwrap();
    assert!(!framed.verified && framed.decode_check.contains("would refuse"), "{}", framed.decode_check);
    assert_ne!(report.sweep.stopped_early, Some("framed_stream_verified"));
}

/// Review: an LZMA header with a small stated size "verified" whatever bytes followed and skipped the sweep.
#[test]
fn an_lzma_header_with_a_stated_size_is_not_evidence_alone() {
    let mut file = vec![0x5d, 0, 0, 0x10, 0, 16, 0, 0, 0, 0, 0, 0, 0];
    file.extend(Random(44).bytes(4000));
    let input = Input::new(&file);
    let report = probe_compression(&input.0, &request(0, file.len(), None)).unwrap();
    let framed = report.framed_stream.as_ref().unwrap();
    assert_eq!(framed.codec, ContentCodec::Lzma);
    assert!(!framed.verified, "{framed:?}");
    assert_ne!(report.sweep.stopped_early, Some("framed_stream_verified"));
}
