//! The LZMA-family decoders `decode_file_range` names, through `lzma-rust2`'s sans-I/O streams: `lzma` (the
//! "alone" format: a 13-byte header of properties, dictionary size and a 64-bit decoded size, unknown when all ones,
//! when the stream must end with its end marker), `lzma2` (a raw LZMA2 chunk stream with no header) and `xz` (one
//! stream: header, blocks with their integrity checks, index and footer verified). Decoding is bounded like the
//! other providers' and checks the limit, the steps and the deadline per 64 KiB chunk of output.

use lzma_rust2::{Action, Lzma2Stream, LzmaStream, Status, XzStream};
use rampage_decode::{DecodeError, DecodeOptions, Decoded, Decoder};

const CHUNK: usize = 64 * 1024;
/// Memory a stream may declare, in KiB. The window grows with the decoded output rather than with the declared
/// dictionary, and the output is bounded, so a large declared dictionary costs nothing up front.
const MEMORY_LIMIT_KIB: u32 = u32::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lzma {
    Alone,
    /// Raw LZMA2: no header names a dictionary, so it is sized to the most output the budgets allow (not the expected
    /// output, so that a wrong expected size is refused with the decoded size), which every back-reference of a
    /// valid stream fits in. The window grows with the output, so the size costs nothing up front.
    Lzma2,
    Xz,
}

enum Stream {
    Alone(Box<LzmaStream>),
    Lzma2(Box<Lzma2Stream>),
    Xz(Box<XzStream>),
}

impl Stream {
    fn process(&mut self, input: &[u8], output: &mut [u8]) -> lzma_rust2::Result<lzma_rust2::StreamResult> {
        match self {
            Self::Alone(stream) => stream.process(input, output, Action::Finish),
            Self::Lzma2(stream) => stream.process(input, output, Action::Finish),
            Self::Xz(stream) => stream.process(input, output, Action::Finish),
        }
    }

    /// Bytes taken from the input that turned out to follow the stream's end.
    fn unused(&self) -> usize {
        match self {
            Self::Alone(stream) => stream.unused_input().len(),
            Self::Lzma2(_) | Self::Xz(_) => 0,
        }
    }
}

/// The dictionary size an LZMA-alone header names, for the receipt.
pub(crate) fn alone_dictionary(input: &[u8]) -> Option<usize> {
    Some(u32::from_le_bytes(input.get(1..5)?.try_into().ok()?) as usize)
}

/// The dictionary a raw LZMA2 stream is decoded with, given the most output the budgets allow: that, at least 4 KiB.
pub(crate) fn lzma2_dictionary(limit: usize) -> usize {
    limit.max(4096)
}

/// The decoded size an LZMA-alone header states: `None` when it is unknown (all ones), so that the stream must end
/// with its end marker.
pub(crate) fn alone_size(input: &[u8]) -> Option<u64> {
    let size = u64::from_le_bytes(input.get(5..13)?.try_into().ok()?);
    (size != u64::MAX).then_some(size)
}

/// Whether `input` starts with a plausible LZMA-alone header: a valid properties byte (lc + lp <= 4 as the
/// encoders write, pb <= 4), a dictionary of at least 4 KiB, and a decoded size that is unknown or 1 byte to 4 GiB.
pub(crate) fn alone_header(input: &[u8]) -> bool {
    let Some(header) = input.get(..13) else { return false };
    let properties = header[0];
    let (lc, lp, pb) = (properties % 9, properties / 9 % 5, properties / 45);
    let dictionary = u32::from_le_bytes([header[1], header[2], header[3], header[4]]);
    lc + lp <= 4 && pb <= 4 && dictionary >= 4096 && alone_size(header).is_none_or(|size| (1..=1 << 32).contains(&size))
}

/// Whether a decoded LZMA-alone stream is evidence of itself: LZMA carries no checksum, so only one that ended on
/// its end marker (an unknown size), or reached a size the caller expected, with some output.
pub(crate) fn alone_confirmed(input: &[u8], output_size: usize, expected: Option<usize>) -> bool {
    output_size > 0 && (alone_size(input).is_none() || expected == Some(output_size))
}

/// lzma-rust2's errors, by kind and then by their exact messages.
fn error(error: &std::io::Error) -> DecodeError {
    use std::io::ErrorKind;
    const CHECKSUMS: [&str; 9] = [
        "block checksum mismatch",
        "invalid block checksum",
        "block header CRC32 mismatch",
        "XZ block header CRC32 mismatch",
        "XZ stream header CRC32 mismatch",
        "stream footer CRC32 mismatch",
        "index CRC32 mismatch",
        "index uncompressed size mismatch",
        "index unpadded size mismatch",
    ];
    const HEADERS: [&str; 22] = [
        "invalid props byte",
        "invalid lc or lp or pb",
        "invalid lc or lp",
        "invalid dictionary size",
        "dictionary size too large",
        "dict size too large",
        "range decoder first byte is not zero",
        "first byte is 0",
        "invalid XZ magic bytes",
        "incomplete XZ magic bytes",
        "invalid XZ footer magic bytes",
        "invalid XZ footer magic",
        "stream footer flags don't match header",
        "Invalid block header size",
        "invalid XZ block header size",
        "invalid XZ block header padding",
        "invalid LZMA2 dictionary size",
        "Invalid LZMA2 dictionary size",
        "Unsupported filter type",
        "unsupported filter type found",
        "no LZMA2 filter in block",
        "LZMA2 must be the last XZ block filter",
    ];
    let text = error.to_string();
    match error.kind() {
        ErrorKind::UnexpectedEof => DecodeError::TruncatedInput,
        ErrorKind::OutOfMemory => DecodeError::AllocationFailure,
        // Unsupported check types, filter chains and stream flags.
        ErrorKind::Unsupported => DecodeError::InvalidHeader,
        _ if CHECKSUMS.contains(&text.as_str()) => DecodeError::ChecksumMismatch,
        _ if HEADERS.contains(&text.as_str()) => DecodeError::InvalidHeader,
        _ => DecodeError::InvalidReference,
    }
}

impl Decoder for Lzma {
    fn id(&self) -> &'static str {
        match self {
            Self::Alone => "lzma",
            Self::Lzma2 => "lzma2",
            Self::Xz => "xz",
        }
    }

    fn decode(
        &self,
        input: &[u8],
        options: &DecodeOptions,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Decoded, DecodeError> {
        if options.max_expansion_ratio == 0 {
            return Err(DecodeError::InvalidBudget);
        }
        if options.expected_output_size > options.max_output_size {
            return Err(DecodeError::OutputLimitExceeded);
        }
        let limit = rampage_decode::stream_limit(input, options);
        let mut stream = match self {
            Self::Alone => {
                if input.len() < 13 {
                    return Err(DecodeError::TruncatedInput);
                }
                if !alone_header(input) {
                    return Err(DecodeError::InvalidHeader);
                }
                Stream::Alone(Box::new(LzmaStream::new_mem_limit(MEMORY_LIMIT_KIB, None)))
            }
            Self::Lzma2 => {
                let dictionary = u32::try_from(lzma2_dictionary(limit)).unwrap_or(u32::MAX);
                Stream::Lzma2(Box::new(Lzma2Stream::new_mem_limit(dictionary, MEMORY_LIMIT_KIB)))
            }
            Self::Xz => Stream::Xz(Box::new(XzStream::new_mem_limit(false, MEMORY_LIMIT_KIB))),
        };
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(options.expected_output_size).map_err(|_| DecodeError::AllocationFailure)?;
        let mut chunk = vec![0u8; CHUNK];
        let mut consumed = 0usize;
        let mut steps = 0u64;
        loop {
            if cancelled() {
                return Err(DecodeError::Cancelled);
            }
            // One byte past the limit shows a stream that goes on.
            let room = (limit - bytes.len()).saturating_add(1).min(CHUNK);
            let result = stream.process(&input[consumed..], &mut chunk[..room]).map_err(|e| error(&e))?;
            consumed += result.bytes_consumed;
            let produced = result.bytes_produced;
            if bytes.len() + produced > limit {
                return Err(DecodeError::OutputLimitExceeded);
            }
            bytes.try_reserve(produced).map_err(|_| DecodeError::AllocationFailure)?;
            bytes.extend_from_slice(&chunk[..produced]);
            steps += 1 + produced as u64;
            if steps > options.max_steps {
                return Err(DecodeError::WorkLimitExceeded);
            }
            match result.status {
                Status::StreamEnd => break,
                _ if result.bytes_consumed == 0 && produced == 0 => return Err(DecodeError::TruncatedInput),
                _ => {}
            }
        }
        let consumed = consumed.saturating_sub(stream.unused());
        rampage_decode::check_stream_size(bytes.len(), options)?;
        Ok(Decoded { bytes, consumed, steps })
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

    fn alone(data: &[u8], known_size: bool) -> Vec<u8> {
        let options = lzma_rust2::LzmaOptions::with_preset(6);
        let size = known_size.then_some(data.len() as u64);
        let mut writer = lzma_rust2::LzmaWriter::new_use_header(Vec::new(), &options, size).unwrap();
        writer.write_all(data).unwrap();
        writer.finish().unwrap()
    }

    fn xz(data: &[u8]) -> Vec<u8> {
        let mut writer = lzma_rust2::XzWriter::new(Vec::new(), lzma_rust2::XzOptions::with_preset(6)).unwrap();
        writer.write_all(data).unwrap();
        writer.finish().unwrap()
    }

    fn lzma2(data: &[u8]) -> Vec<u8> {
        let options = lzma_rust2::Lzma2Options::with_preset(6);
        let mut writer = lzma_rust2::Lzma2Writer::new(Vec::new(), options);
        writer.write_all(data).unwrap();
        writer.finish().unwrap()
    }

    #[test]
    fn decodes_each_format_and_reports_where_it_ends() {
        let data = rampage_decode::encode::synthetic_firmware(300_000, 6);
        for (codec, stream) in [
            (Lzma::Alone, alone(&data, true)),
            (Lzma::Alone, alone(&data, false)),
            (Lzma::Xz, xz(&data)),
            (Lzma::Lzma2, lzma2(&data)),
        ] {
            let length = stream.len();
            let mut padded = stream.clone();
            padded.extend([0x11; 64]);
            let decoded = codec.decode(&padded, &options(data.len()), &mut || false).unwrap();
            assert!(decoded.bytes == data, "{codec:?}");
            assert_eq!(decoded.consumed, length, "{codec:?}");
            assert_eq!(
                codec.decode(&padded, &options(5), &mut || false).map(|_| ()),
                Err(DecodeError::StreamSize(300_000)),
                "{codec:?}"
            );
            assert_eq!(
                codec.decode(&stream[..length / 2], &options(0), &mut || false).map(|_| ()),
                Err(DecodeError::TruncatedInput),
                "{codec:?}"
            );
            let tight = DecodeOptions { max_output_size: 1000, ..options(0) };
            assert_eq!(
                codec.decode(&padded, &tight, &mut || false).map(|_| ()),
                Err(DecodeError::OutputLimitExceeded),
                "{codec:?}"
            );
            assert_eq!(codec.decode(&padded, &options(0), &mut || true).map(|_| ()), Err(DecodeError::Cancelled));
        }
    }

    #[test]
    fn checks_headers_and_integrity() {
        let data = rampage_decode::encode::synthetic_firmware(50_000, 2);
        assert_eq!(
            Lzma::Alone.decode(b"not an lzma header", &options(0), &mut || false).map(|_| ()),
            Err(DecodeError::InvalidHeader)
        );
        assert!(Lzma::Xz.decode(b"not an xz stream..", &options(0), &mut || false).is_err());
        let mut damaged = xz(&data);
        // The block's CRC64 check sits before the 12-byte footer and the index.
        let at = damaged.len() - 12 - 12 - 1;
        damaged[at] ^= 0x40;
        assert!(Lzma::Xz.decode(&damaged, &options(0), &mut || false).is_err());
        assert!(alone_header(&alone(&data, false)));
        assert!(!alone_header(&[0xff; 13]));
        // A stated size of zero is no stream; a small stated size decodes garbage, so it is not evidence alone.
        let mut empty = alone(&data, true);
        empty[5..13].fill(0);
        assert!(!alone_header(&empty));
        let known = alone(&data, true);
        assert!(alone_confirmed(&known, data.len(), Some(data.len())));
        assert!(!alone_confirmed(&known, data.len(), None));
        assert!(alone_confirmed(&alone(&data, false), data.len(), None));
        let mut props = alone(&data, false);
        props[0] = 0xe1;
        assert_eq!(Lzma::Alone.decode(&props, &options(0), &mut || false).map(|_| ()), Err(DecodeError::InvalidHeader));
    }

    /// Review: message-text matching took "unsupported XZ check type" for a checksum mismatch and header faults
    /// for bad references. Each message lzma-rust2 0.25 gives is pinned to the variant it reports.
    #[test]
    fn library_errors_map_to_their_variants() {
        use std::io::{Error, ErrorKind};
        for (kind, message, expected) in [
            (ErrorKind::Unsupported, "unsupported XZ check type", DecodeError::InvalidHeader),
            (ErrorKind::Unsupported, "only one filter is supported", DecodeError::InvalidHeader),
            (ErrorKind::Unsupported, "invalid XZ stream flags", DecodeError::InvalidHeader),
            (ErrorKind::InvalidInput, "invalid props byte", DecodeError::InvalidHeader),
            (ErrorKind::InvalidInput, "invalid lc or lp or pb", DecodeError::InvalidHeader),
            (ErrorKind::InvalidInput, "invalid dictionary size", DecodeError::InvalidHeader),
            (ErrorKind::InvalidData, "stream footer flags don't match header", DecodeError::InvalidHeader),
            (ErrorKind::InvalidData, "invalid XZ magic bytes", DecodeError::InvalidHeader),
            (ErrorKind::InvalidData, "block checksum mismatch", DecodeError::ChecksumMismatch),
            (ErrorKind::InvalidData, "index CRC32 mismatch", DecodeError::ChecksumMismatch),
            (ErrorKind::InvalidData, "XZ stream header CRC32 mismatch", DecodeError::ChecksumMismatch),
            (ErrorKind::InvalidInput, "corrupted input data (LZMA2:3)", DecodeError::InvalidReference),
            (ErrorKind::Other, "dist overflow", DecodeError::InvalidReference),
            (ErrorKind::UnexpectedEof, "unexpected end of XZ stream", DecodeError::TruncatedInput),
        ] {
            assert_eq!(error(&Error::new(kind, message)), expected, "{message}");
        }
    }
}
