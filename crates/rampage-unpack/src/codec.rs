//! Bounded decompression with pure-Rust codecs. Every call stops at an output limit and feeds the ratio meter.

use std::io::Read;

use crate::error::{Result, UnpackError};
use crate::limits::account;

/// Memory an LZMA or XZ dictionary may take: hostile headers can declare gigabytes.
const LZMA_MEMORY_KIB: u32 = 128 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    /// zlib (SquashFS calls it gzip).
    Zlib,
    /// Raw deflate without a zlib header, as ZIP members store it.
    Deflate,
    Xz,
    /// The legacy `.lzma` ("LZMA alone") format with its 13-byte header.
    LzmaAlone,
    /// An LZ4 block without frame.
    Lz4Block,
    Zstd,
    /// LZO1X.
    Lzo,
    Bzip2,
}

impl Codec {
    pub fn name(self) -> &'static str {
        match self {
            Codec::Zlib => "zlib",
            Codec::Deflate => "deflate",
            Codec::Xz => "xz",
            Codec::LzmaAlone => "lzma",
            Codec::Lz4Block => "lz4",
            Codec::Zstd => "zstd",
            Codec::Lzo => "lzo",
            Codec::Bzip2 => "bzip2",
        }
    }
}

fn corrupt(codec: Codec, error: impl std::fmt::Display) -> UnpackError {
    UnpackError::Invalid(format!("corrupt {} data: {error}", codec.name()))
}

/// A streaming decoder for `codec` over `input`; block-only codecs have none.
pub(crate) fn stream<'a>(codec: Codec, input: Box<dyn Read + 'a>) -> Result<Box<dyn Read + 'a>> {
    Ok(match codec {
        Codec::Zlib => Box::new(flate2::read::ZlibDecoder::new(input)),
        Codec::Deflate => Box::new(flate2::read::DeflateDecoder::new(input)),
        Codec::Xz => Box::new(lzma_rust2::XzReader::new_mem_limit(input, true, LZMA_MEMORY_KIB)),
        Codec::LzmaAlone => Box::new(
            lzma_rust2::LzmaReader::new_mem_limit(input, LZMA_MEMORY_KIB, None).map_err(|e| corrupt(codec, e))?,
        ),
        Codec::Zstd => Box::new(ruzstd::decoding::StreamingDecoder::new(input).map_err(|e| corrupt(codec, e))?),
        Codec::Bzip2 => Box::new(bzip2_rs::DecoderReader::new(input)),
        Codec::Lz4Block | Codec::Lzo => {
            return Err(UnpackError::Unsupported(format!("{} has no stream form", codec.name())));
        }
    })
}

/// The one xz stream at the start of `input`, which is left at the stream's end.
pub(crate) fn xz_stream<'a>(input: impl Read + 'a) -> impl Read + 'a {
    lzma_rust2::XzReader::new_mem_limit(input, false, LZMA_MEMORY_KIB)
}

/// A raw LZMA stream (no `.lzma` header) after its five property bytes (`lc`/`lp`/`pb` and the dictionary size),
/// of unknown length: it ends at its end marker or where the caller stops reading.
pub(crate) fn raw_lzma<'a>(mut input: impl Read + 'a) -> Result<Box<dyn Read + 'a>> {
    let mut properties = [0u8; 5];
    input.read_exact(&mut properties).map_err(|error| corrupt(Codec::LzmaAlone, error))?;
    let dict_size = u32::from_le_bytes(properties[1..].try_into().expect("4 bytes"));
    let needed = lzma_rust2::lzma_get_memory_usage_by_props(dict_size, properties[0])
        .map_err(|error| corrupt(Codec::LzmaAlone, error))?;
    if needed > LZMA_MEMORY_KIB {
        return Err(UnpackError::Limit(format!("an LZMA dictionary needing {needed} KiB of memory")));
    }
    let reader = lzma_rust2::LzmaReader::new_with_props(input, u64::MAX, properties[0], dict_size, None)
        .map_err(|error| corrupt(Codec::LzmaAlone, error))?;
    Ok(Box::new(reader))
}

/// A raw LZMA2 stream after its one dictionary-size property byte.
pub(crate) fn raw_lzma2<'a>(mut input: impl Read + 'a) -> Result<Box<dyn Read + 'a>> {
    let mut property = [0u8; 1];
    let corrupt = |error: &dyn std::fmt::Display| UnpackError::Invalid(format!("corrupt lzma2 data: {error}"));
    input.read_exact(&mut property).map_err(|error| corrupt(&error))?;
    let bits = u32::from(property[0]);
    let dict_size = match bits {
        0..40 => (2 | (bits & 1)) << (bits / 2 + 11),
        40 => u32::MAX,
        _ => return Err(corrupt(&format!("dictionary property {bits}"))),
    };
    let needed = lzma_rust2::lzma2_get_memory_usage(dict_size);
    if needed > LZMA_MEMORY_KIB {
        return Err(UnpackError::Limit(format!("an LZMA2 dictionary needing {needed} KiB of memory")));
    }
    Ok(Box::new(lzma_rust2::Lzma2Reader::new(input, dict_size, None)))
}

/// Decompresses `input` whole, refusing more than `limit` bytes of output.
pub fn decompress(codec: Codec, input: &[u8], limit: usize) -> Result<Vec<u8>> {
    let out = match codec {
        Codec::Lz4Block => {
            let mut out = vec![0; limit];
            let len = lz4_flex::block::decompress_into(input, &mut out).map_err(|e| corrupt(codec, e))?;
            out.truncate(len);
            out
        }
        Codec::Lzo => lzo::decompress(input, limit).map_err(|e| corrupt(codec, format!("{e:?}")))?,
        _ => {
            let mut out = Vec::new();
            decompress_stream(codec, input, input.len() as u64, limit as u64, &mut |chunk| {
                out.extend_from_slice(chunk);
                Ok(())
            })?;
            return Ok(out);
        }
    };
    account(input.len() as u64, out.len() as u64)?;
    Ok(out)
}

/// Decompresses `input_len` bytes read from `input`, passing the output to `sink` in chunks and refusing more than
/// `limit` bytes of it.
pub fn decompress_stream(
    codec: Codec,
    input: impl Read,
    input_len: u64,
    limit: u64,
    sink: &mut dyn FnMut(&[u8]) -> Result<()>,
) -> Result<u64> {
    account(input_len, 0)?;
    let mut reader = stream(codec, Box::new(input))?;
    let mut buffer = vec![0; 64 * 1024];
    let mut total = 0u64;
    loop {
        let read = match reader.read(&mut buffer) {
            Ok(0) => return Ok(total),
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(corrupt(codec, error)),
        };
        total = total.saturating_add(read as u64);
        if total > limit {
            return Err(UnpackError::Invalid(format!(
                "{} data decompresses past its expected size of {limit} bytes",
                codec.name()
            )));
        }
        account(0, read as u64)?;
        sink(&buffer[..read])?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn garbage_is_an_error_for_every_codec() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for codec in [
            Codec::Zlib,
            Codec::Deflate,
            Codec::Xz,
            Codec::LzmaAlone,
            Codec::Lz4Block,
            Codec::Zstd,
            Codec::Lzo,
            Codec::Bzip2,
        ] {
            for len in [0usize, 1, 13, 64, 4096] {
                let input: Vec<u8> = (0..len)
                    .map(|_| {
                        state ^= state << 13;
                        state ^= state >> 7;
                        state ^= state << 17;
                        state as u8
                    })
                    .collect();
                // Any outcome but a panic or an oversized result is acceptable.
                if let Ok(out) = decompress(codec, &input, 8192) {
                    assert!(out.len() <= 8192);
                }
            }
        }
    }

    #[test]
    fn output_past_the_limit_is_refused() {
        let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
        std::io::Write::write_all(&mut encoder, &[0u8; 100_000]).unwrap();
        let packed = encoder.finish().unwrap();
        assert_eq!(decompress(Codec::Zlib, &packed, 100_000).unwrap().len(), 100_000);
        assert!(decompress(Codec::Zlib, &packed, 99_999).is_err());
    }
}
