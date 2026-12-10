//! The deflate-based decoders `decode_file_range` names: `gzip` (one member: the header is parsed, its optional
//! header CRC skipped, not checked, then the deflate stream, then the CRC-32 and size trailer are verified) and
//! `zlib` (RFC 1950: the CMF/FLG header check, deflate, no preset dictionary, then the Adler-32 trailer). Decoding is
//! bounded like the other providers' and checks the limit, the steps and the deadline per 64 KiB chunk.

use flate2::{Decompress, FlushDecompress, Status};
use rampage_decode::{DecodeError, DecodeOptions, Decoded, Decoder};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Gzip;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Zlib;

const FHCRC: u8 = 0x02;
const FEXTRA: u8 = 0x04;
const FNAME: u8 = 0x08;
const FCOMMENT: u8 = 0x10;
const CHUNK: usize = 64 * 1024;

/// The header's length, or why it is not a gzip deflate member header.
fn header_length(input: &[u8]) -> Result<usize, DecodeError> {
    if input.len() < 10 {
        return Err(DecodeError::TruncatedInput);
    }
    if input[..3] != [0x1f, 0x8b, 8] || input[3] & 0xe0 != 0 {
        return Err(DecodeError::InvalidHeader);
    }
    let flags = input[3];
    let mut at = 10;
    if flags & FEXTRA != 0 {
        let length = input.get(at..at + 2).ok_or(DecodeError::TruncatedInput)?;
        at += 2 + usize::from(u16::from_le_bytes([length[0], length[1]]));
    }
    for flag in [FNAME, FCOMMENT] {
        if flags & flag != 0 {
            let end = input.get(at..).and_then(|rest| rest.iter().position(|&byte| byte == 0));
            at += end.ok_or(DecodeError::TruncatedInput)? + 1;
        }
    }
    if flags & FHCRC != 0 {
        at += 2;
    }
    if at > input.len() {
        return Err(DecodeError::TruncatedInput);
    }
    Ok(at)
}

/// Whether `input` starts with a zlib header `decode_file_range` decodes: deflate (CM 8) with a window of at most
/// 32 KiB, the header check `(CMF * 256 + FLG) % 31 == 0`, and no preset dictionary.
pub(crate) fn zlib_header(input: &[u8]) -> bool {
    matches!(input, [cmf, flg, ..] if cmf & 0x0f == 8 && cmf >> 4 <= 7 && flg & 0x20 == 0
        && (u16::from(*cmf) << 8 | u16::from(*flg)).is_multiple_of(31))
}

/// Compressed bytes [`zlib_stream`] trial-inflates at most, and the output it stops at.
const ZLIB_TRIAL_INPUT: usize = 4096;
const ZLIB_TRIAL_OUTPUT: usize = 256 << 10;

/// Whether `input` starts with a zlib stream: its header ([`zlib_header`], two bytes that match by chance too often
/// alone) and a trial inflate of its first 4 KiB (or up to 256 KiB of output) without error. A stream that ends
/// inside them counts only with its Adler-32 trailer matching.
pub(crate) fn zlib_stream(input: &[u8]) -> bool {
    if !zlib_header(input) {
        return false;
    }
    let window = &input[..input.len().min(2 + ZLIB_TRIAL_INPUT)];
    let mut inflater = flate2::Decompress::new(true);
    let mut output = vec![0u8; ZLIB_TRIAL_OUTPUT];
    match inflater.decompress(window, &mut output, flate2::FlushDecompress::None) {
        // zlib checks the Adler-32 trailer itself when the stream ends.
        Ok(flate2::Status::StreamEnd) => true,
        // The stream goes on past the trial: it filled the output, or read the whole window of a longer input.
        Ok(_) => {
            inflater.total_out() as usize == ZLIB_TRIAL_OUTPUT
                || (input.len() > window.len() && inflater.total_in() as usize == window.len())
        }
        Err(_) => false,
    }
}

/// Inflates the raw deflate stream from `input[start..]` within the budgets: the output and where the stream ends.
fn inflate(
    input: &[u8],
    start: usize,
    options: &DecodeOptions,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(Vec<u8>, usize, u64), DecodeError> {
    if options.max_expansion_ratio == 0 {
        return Err(DecodeError::InvalidBudget);
    }
    if options.expected_output_size > options.max_output_size {
        return Err(DecodeError::OutputLimitExceeded);
    }
    let limit = rampage_decode::stream_limit(input, options);
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(options.expected_output_size).map_err(|_| DecodeError::AllocationFailure)?;
    let mut inflater = Decompress::new(false);
    let mut chunk = vec![0u8; CHUNK];
    let mut steps = 0u64;
    loop {
        if cancelled() {
            return Err(DecodeError::Cancelled);
        }
        let consumed = start + inflater.total_in() as usize;
        let before = (inflater.total_in(), inflater.total_out());
        // One byte past the limit shows a stream that goes on.
        let room = (limit - bytes.len()).saturating_add(1).min(CHUNK);
        let status = inflater
            .decompress(&input[consumed..], &mut chunk[..room], FlushDecompress::None)
            .map_err(|_| DecodeError::InvalidReference)?;
        let produced = (inflater.total_out() - before.1) as usize;
        if bytes.len() + produced > limit {
            return Err(DecodeError::OutputLimitExceeded);
        }
        bytes.try_reserve(produced).map_err(|_| DecodeError::AllocationFailure)?;
        bytes.extend_from_slice(&chunk[..produced]);
        steps += 1 + produced as u64;
        if steps > options.max_steps {
            return Err(DecodeError::WorkLimitExceeded);
        }
        match status {
            Status::StreamEnd => break,
            _ if (inflater.total_in(), inflater.total_out()) == before => return Err(DecodeError::TruncatedInput),
            _ => {}
        }
    }
    Ok((bytes, start + inflater.total_in() as usize, steps))
}

impl Decoder for Gzip {
    fn id(&self) -> &'static str {
        "gzip"
    }

    fn decode(
        &self,
        input: &[u8],
        options: &DecodeOptions,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Decoded, DecodeError> {
        let start = header_length(input)?;
        let (bytes, end, steps) = inflate(input, start, options, cancelled)?;
        let trailer = input.get(end..end + 8).ok_or(DecodeError::TruncatedInput)?;
        let mut crc = flate2::Crc::new();
        crc.update(&bytes);
        let size = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
        if u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]) != crc.sum()
            || size != bytes.len() as u32
        {
            return Err(DecodeError::ChecksumMismatch);
        }
        rampage_decode::check_stream_size(bytes.len(), options)?;
        Ok(Decoded { bytes, consumed: end + 8, steps })
    }
}

impl Decoder for Zlib {
    fn id(&self) -> &'static str {
        "zlib"
    }

    fn decode(
        &self,
        input: &[u8],
        options: &DecodeOptions,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Decoded, DecodeError> {
        if input.len() < 2 {
            return Err(DecodeError::TruncatedInput);
        }
        if !zlib_header(input) {
            return Err(DecodeError::InvalidHeader);
        }
        let (bytes, end, steps) = inflate(input, 2, options, cancelled)?;
        let trailer = input.get(end..end + 4).ok_or(DecodeError::TruncatedInput)?;
        if u32::from_be_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]) != rampage_decode::adler32(&bytes) {
            return Err(DecodeError::ChecksumMismatch);
        }
        rampage_decode::check_stream_size(bytes.len(), options)?;
        Ok(Decoded { bytes, consumed: end + 4, steps })
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    fn options(expected: usize) -> DecodeOptions {
        DecodeOptions {
            expected_output_size: expected,
            max_output_size: 1 << 22,
            max_expansion_ratio: 1024,
            max_steps: 1 << 26,
        }
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::GzBuilder::new()
            .filename("vmlinux.bin")
            .comment("c")
            .write(Vec::new(), flate2::Compression::best());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn decodes_a_member_and_checks_its_trailer() {
        let data = rampage_decode::encode::synthetic_firmware(300_000, 6);
        let mut stream = gzip(&data);
        let length = stream.len();
        stream.extend([1, 2, 3, 4]);
        let decoded = Gzip.decode(&stream, &options(data.len()), &mut || false).unwrap();
        assert_eq!(decoded.bytes, data);
        assert_eq!(decoded.consumed, length);
        assert_eq!(Gzip.decode(&stream, &options(0), &mut || false).unwrap().bytes.len(), data.len());
        assert_eq!(Gzip.decode(&stream, &options(5), &mut || false).map(|_| ()), Err(DecodeError::StreamSize(300_000)));
        let mut damaged = stream.clone();
        damaged[length - 6] ^= 1;
        assert_eq!(Gzip.decode(&damaged, &options(0), &mut || false).map(|_| ()), Err(DecodeError::ChecksumMismatch));
        assert_eq!(
            Gzip.decode(&stream[..length / 2], &options(0), &mut || false).map(|_| ()),
            Err(DecodeError::TruncatedInput)
        );
        assert_eq!(
            Gzip.decode(b"not gzip!!!", &options(0), &mut || false).map(|_| ()),
            Err(DecodeError::InvalidHeader)
        );
        let tight = DecodeOptions { max_output_size: 1000, ..options(0) };
        assert_eq!(Gzip.decode(&stream, &tight, &mut || false).map(|_| ()), Err(DecodeError::OutputLimitExceeded));
        assert_eq!(Gzip.decode(&stream, &options(0), &mut || true).map(|_| ()), Err(DecodeError::Cancelled));
    }

    #[test]
    fn decodes_a_zlib_stream_and_checks_its_adler32() {
        let data = rampage_decode::encode::synthetic_firmware(200_000, 3);
        let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
        encoder.write_all(&data).unwrap();
        let mut stream = encoder.finish().unwrap();
        assert_eq!(&stream[..2], [0x78, 0xda]);
        assert_eq!(rampage_decode::adler32(b"Wikipedia"), 0x11e6_0398);
        // Review: two header bytes alone named a zlib payload; a trial inflate must read them too.
        assert!(zlib_stream(&stream));
        let mut chance = vec![0x78, 0x9c];
        chance.extend((0..8000u32).map(|index| (index.wrapping_mul(2_654_435_761) >> 13) as u8));
        assert!(!zlib_stream(&chance));
        let length = stream.len();
        stream.extend([9, 9, 9]);
        let decoded = Zlib.decode(&stream, &options(data.len()), &mut || false).unwrap();
        assert_eq!((decoded.bytes == data, decoded.consumed), (true, length));
        let mut damaged = stream.clone();
        damaged[length - 1] ^= 1;
        assert_eq!(Zlib.decode(&damaged, &options(0), &mut || false).map(|_| ()), Err(DecodeError::ChecksumMismatch));
        let mut dictionary = stream.clone();
        dictionary[1] = 0xbb; // FDICT set, header check still valid: 0x78bb % 31 == 0
        assert_eq!(0x78bbu16 % 31, 0);
        assert_eq!(Zlib.decode(&dictionary, &options(0), &mut || false).map(|_| ()), Err(DecodeError::InvalidHeader));
        assert_eq!(
            Zlib.decode(&[0x78, 0xdb, 0], &options(0), &mut || false).map(|_| ()),
            Err(DecodeError::InvalidHeader)
        );
        assert_eq!(
            Zlib.decode(&stream[..length / 2], &options(0), &mut || false).map(|_| ()),
            Err(DecodeError::TruncatedInput)
        );
        assert_eq!(Zlib.decode(&stream, &options(7), &mut || false).map(|_| ()), Err(DecodeError::StreamSize(200_000)));
    }
}
