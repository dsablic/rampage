use rampage_decode::encode::{self, Random};
use rampage_decode::{DecodeError, DecodeOptions, Decoder, Lz4Frame, Lzo1x, Lzop};

fn options(expected: usize) -> DecodeOptions {
    DecodeOptions {
        expected_output_size: expected,
        max_output_size: 1 << 22,
        max_expansion_ratio: 1024,
        max_steps: 1 << 26,
    }
}

fn decode(decoder: &dyn Decoder, input: &[u8], expected: usize) -> Result<Vec<u8>, DecodeError> {
    decoder.decode(input, &options(expected), &mut || false).map(|decoded| decoded.bytes)
}

/// Inputs that exercise every LZO1X instruction: short and long literal runs, near and far matches, long lengths.
fn samples() -> Vec<Vec<u8>> {
    let mut random = Random(7);
    let mut far = random.bytes(20_000);
    far.extend_from_within(..300);
    far.extend(random.bytes(30_000));
    far.extend_from_within(5_000..5_600);
    vec![
        Vec::new(),
        b"a".to_vec(),
        b"abcabcabcabcabcabcabc".to_vec(),
        vec![0; 5000],
        random.bytes(700),
        encode::synthetic_firmware(60_000, 3),
        far,
    ]
}

#[test]
fn lzo1x_matches_the_reference_decoder() {
    for data in samples() {
        let stream = encode::lzo1x(&data);
        let reference = lzo::decompress(&stream, data.len() + 64).expect("reference decodes");
        assert_eq!(reference, data);
        if data.is_empty() {
            continue;
        }
        assert_eq!(decode(&Lzo1x, &stream, data.len()).expect("decodes"), data);
        let decoded = Lzo1x.decode(&stream, &options(data.len()), &mut || false).expect("decodes");
        assert_eq!(decoded.consumed, stream.len());
    }
}

#[test]
fn lzo1x_agrees_with_the_reference_on_damaged_streams() {
    let data = encode::synthetic_firmware(8_000, 11);
    let stream = encode::lzo1x(&data);
    let mut random = Random(99);
    for _ in 0..400 {
        let mut damaged = stream.clone();
        for _ in 0..3 {
            let at = random.below(damaged.len());
            damaged[at] = random.next_u64() as u8;
        }
        let ours = Lzo1x.decode(&damaged, &options(data.len()), &mut || false);
        let reference = lzo::decompress(&damaged, 1 << 20);
        if let (Ok(ours), Ok(reference)) = (&ours, &reference) {
            assert_eq!(&ours.bytes, reference);
        }
        if ours.is_ok() {
            assert!(reference.is_ok(), "we accepted a stream the reference refuses");
        }
    }
}

#[test]
fn a_stream_with_its_own_end_names_its_size() {
    let data = encode::synthetic_firmware(4_000, 5);
    let stream = encode::lzo1x(&data);
    assert_eq!(decode(&Lzo1x, &stream, 3_000), Err(DecodeError::StreamSize(4_000)));
    assert_eq!(decode(&Lzo1x, &stream, 5_000), Err(DecodeError::StreamSize(4_000)));
    let mut with_trailer = stream.clone();
    with_trailer.extend([0xa5; 9]);
    let decoded = Lzo1x.decode(&with_trailer, &options(4_000), &mut || false).expect("decodes");
    assert_eq!(decoded.consumed, stream.len());
    assert_eq!(decode(&Lzo1x, &stream[..stream.len() - 1], 4_000), Err(DecodeError::TruncatedInput));
    let mut rle = vec![17, 1, 1];
    rle.extend(&stream);
    assert_eq!(decode(&Lzo1x, &rle, 4_000), Err(DecodeError::InvalidHeader));
}

#[test]
fn lzop_decodes_every_checksum_flag() {
    let data = encode::synthetic_firmware(150_000, 9);
    for flags in [
        0,
        encode::LZOP_ADLER32_D,
        encode::LZOP_ADLER32_D | encode::LZOP_ADLER32_C,
        encode::LZOP_CRC32_D | encode::LZOP_CRC32_C | encode::LZOP_H_CRC32,
    ] {
        let file = encode::lzop(&data, 65_536, flags);
        let decoded = Lzop.decode(&file, &options(data.len()), &mut || false).expect("decodes");
        assert_eq!(decoded.bytes, data);
        assert_eq!(decoded.consumed, file.len());
    }
    // A stored (incompressible) block.
    let noise = Random(4).bytes(3_000);
    assert_eq!(decode(&Lzop, &encode::lzop(&noise, 65_536, encode::LZOP_ADLER32_D), 3_000).unwrap(), noise);
}

#[test]
fn lzop_refuses_damage() {
    let data = encode::synthetic_firmware(20_000, 2);
    let file = encode::lzop(&data, 8_192, encode::LZOP_ADLER32_D | encode::LZOP_ADLER32_C);
    let mut header = file.clone();
    header[30] ^= 1;
    assert!(matches!(decode(&Lzop, &header, data.len()), Err(DecodeError::ChecksumMismatch)));
    let mut body = file.clone();
    let last_block = file.len() - 40;
    body[last_block] ^= 0x10;
    assert!(decode(&Lzop, &body, data.len()).is_err());
    assert_eq!(decode(&Lzop, b"not lzop at all", 10), Err(DecodeError::InvalidHeader));
    assert_eq!(decode(&Lzop, &file[..file.len() - 4], data.len()), Err(DecodeError::TruncatedInput));
}

/// The input the fixtures under `tests/data` compress: built here so the fixtures stay small.
fn lines() -> Vec<u8> {
    (0..12_000).flat_map(|line| format!("line {}: value {}\n", line % 97, (line % 97) * 31).into_bytes()).collect()
}

#[test]
fn lz4_frames_from_the_reference_tool_decode() {
    let data = lines();
    // `lz4 -BD -B4 --content-size`: linked 64 KiB blocks, so later blocks reach into earlier ones.
    let linked = include_bytes!("data/lines-linked.lz4");
    assert_eq!(decode(&Lz4Frame, linked, data.len()).expect("linked frame decodes"), data);
    // `lz4 -l`: the legacy format kernels use.
    let legacy = include_bytes!("data/lines-legacy.lz4");
    assert_eq!(decode(&Lz4Frame, legacy, data.len()).expect("legacy decodes"), data);
    // A kernel build appends the decoded size; the legacy stream stops before it.
    let mut appended = legacy.to_vec();
    appended.extend((data.len() as u32).to_le_bytes());
    let decoded = Lz4Frame.decode(&appended, &options(data.len()), &mut || false).expect("decodes");
    assert_eq!(decoded.consumed, legacy.len());
}

#[test]
fn lz4_frames_check_their_checksums() {
    let data = encode::synthetic_firmware(200_000, 8);
    let frame = encode::lz4_frame(&data);
    assert_eq!(decode(&Lz4Frame, &frame, data.len()).unwrap(), data);
    assert_eq!(decode(&Lz4Frame, &encode::lz4_legacy(&data), data.len()).unwrap(), data);
    let mut header = frame.clone();
    header[6] ^= 1;
    assert_eq!(decode(&Lz4Frame, &header, data.len()), Err(DecodeError::ChecksumMismatch));
    let mut content = frame.clone();
    let last = content.len() - 1;
    content[last] ^= 1;
    assert_eq!(decode(&Lz4Frame, &content, data.len()), Err(DecodeError::ChecksumMismatch));
    let mut block = frame.clone();
    block[40] ^= 1;
    assert!(decode(&Lz4Frame, &block, data.len()).is_err());
}

#[test]
fn container_budgets_hold() {
    let data = vec![7; 1 << 20];
    let file = encode::lzop(&data, 1 << 20, 0);
    let tight = DecodeOptions { max_output_size: 1 << 19, ..options(1 << 18) };
    assert_eq!(Lzop.decode(&file, &tight, &mut || false).map(|_| ()), Err(DecodeError::OutputLimitExceeded));
    let few = DecodeOptions { max_steps: 1 << 20, ..options(1 << 20) };
    assert!(matches!(Lzop.decode(&file, &few, &mut || false), Err(DecodeError::WorkLimitExceeded)));
    assert_eq!(Lzop.decode(&file, &options(1 << 20), &mut || true).map(|_| ()), Err(DecodeError::Cancelled));
}
