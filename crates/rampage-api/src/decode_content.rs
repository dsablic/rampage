use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rampage_decode::DecodeOptions;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::ApiError;
pub use crate::decode_codecs::{
    ContentCodec, LzssFlagOrder, LzssOffsetMode, LzssParameters, LzssReferenceLayout, default_initial_write_offset,
};
use crate::decode_codecs::{dictionary_size, end_limitation, provider, variant_limitation};
pub use crate::decode_sysex::{SysexParameters, SysexUnpack};
use crate::range_source as source;

pub const MAX_DECODE_INPUT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_DECODE_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_DECODE_PREVIEW_BYTES: usize = 1024;
pub const MAX_DECODE_RECEIPT_BYTES: usize = 16_384;
pub const MAX_DECODE_EXPANSION_RATIO: usize = 128;
pub(crate) const MAX_DECODE_STEPS: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct DecodeFileRequest {
    pub codec: ContentCodec,
    /// Required for, and only for, codec `lzss`.
    pub lzss: Option<LzssParameters>,
    /// Required for, and only for, codec `sysex`.
    pub sysex: Option<SysexParameters>,
    pub offset: u64,
    pub length: usize,
    pub expected_output_size: usize,
    pub initial_write_offset: u16,
    pub dictionary_fill: u8,
    pub timeout_ms: u64,
    pub preview_offset: usize,
    pub preview_size: usize,
}

#[derive(Debug)]
pub struct DecodedContent {
    pub receipt: DecodeReceipt,
    bytes: Vec<u8>,
}

impl DecodedContent {
    /// Transient bytes for explicit downstream analysis; no loader or execution is invoked automatically.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

#[derive(Debug, Serialize)]
pub struct DecodeReceipt {
    pub file_path: PathBuf,
    pub source_size: u64,
    pub source_offset: u64,
    pub source_length: usize,
    pub source_range_sha256: String,
    pub source_byte_sum32: u32,
    pub source_observation: &'static str,
    pub codec: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lzss: Option<LzssParameters>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sysex: Option<SysexParameters>,
    pub dictionary_size: usize,
    pub initial_write_offset: u16,
    pub dictionary_fill: u8,
    pub expected_output_size: usize,
    pub output_size: usize,
    pub output_sha256: String,
    pub input_consumed: usize,
    pub trailing_input_bytes: usize,
    pub input_fully_consumed: bool,
    pub completion: &'static str,
    pub steps: u64,
    pub max_output_bytes: usize,
    pub max_expansion_ratio: usize,
    pub max_steps: u64,
    pub decode_timeout_ms: u64,
    pub preview: DecodePreview,
    pub limitations: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct DecodePreview {
    pub coordinate_space: &'static str,
    pub offset: usize,
    pub size: usize,
    pub hex: String,
    pub ascii: String,
    pub next_offset: Option<usize>,
}

fn invalid(message: &str) -> ApiError {
    ApiError::Invalid(message.to_owned())
}

fn validate(request: &DecodeFileRequest) -> Result<(), ApiError> {
    if !(1..=MAX_DECODE_INPUT_BYTES).contains(&request.length) {
        return Err(invalid("decode length must be 1..=8388608 bytes"));
    }
    if !(1..=MAX_DECODE_OUTPUT_BYTES).contains(&request.expected_output_size) {
        return Err(invalid("decode expected_output_size must be 1..=16777216 bytes"));
    }
    if request.expected_output_size > request.length.saturating_mul(MAX_DECODE_EXPANSION_RATIO) {
        return Err(invalid("decode expected output exceeds the 128:1 expansion budget"));
    }
    if !(1..=10_000).contains(&request.timeout_ms) {
        return Err(invalid("decode timeout_ms must be 1..=10000"));
    }
    if request.preview_size > MAX_DECODE_PREVIEW_BYTES || request.preview_offset > request.expected_output_size {
        return Err(invalid("decoded preview exceeds its offset or 1024-byte size limit"));
    }
    request.offset.checked_add(request.length as u64).ok_or_else(|| invalid("decode source range overflows"))?;
    Ok(())
}

/// Decoded bytes as preview text: printable ASCII as itself, every other byte as `.`.
pub(crate) fn preview_ascii(bytes: &[u8]) -> String {
    bytes.iter().map(|&byte| if (0x20..=0x7e).contains(&byte) { char::from(byte) } else { '.' }).collect()
}

/// Explicit bounded file-range decoding. The returned content is memory-owned; this function writes no file.
pub fn decode_file_range(path: &Path, request: &DecodeFileRequest) -> Result<DecodedContent, ApiError> {
    validate(request)?;
    let decoder: Box<dyn rampage_decode::Decoder> = match (request.codec, &request.sysex) {
        (ContentCodec::Sysex, Some(parameters)) => {
            if request.lzss.is_some() || request.initial_write_offset != 0 || request.dictionary_fill != 0 {
                return Err(invalid("codec sysex takes only its sysex parameters"));
            }
            Box::new(crate::decode_sysex::Sysex::new(parameters.clone()).map_err(ApiError::Invalid)?)
        }
        (ContentCodec::Sysex, None) => {
            return Err(invalid(
                "codec sysex needs `sysex`: {\"header_length\", \"trailer_length\", \"unpack\", \"message_prefix\"} \
                 (file_layout's sysex_stream hint gives them)",
            ));
        }
        (_, Some(_)) => return Err(invalid("sysex parameters apply only to codec sysex")),
        (codec, None) => provider(codec, request.lzss, request.initial_write_offset, request.dictionary_fill)?,
    };
    if serde_json::to_vec(path).map_err(|_| invalid("decode source path is not JSON-serializable"))?.len() > 4096 {
        return Err(invalid("decode source path exceeds the receipt budget"));
    }
    let source = source::RangeSource::open(path, request.offset, request.length)?;
    let input = source.read()?;
    source.revalidate()?;
    let started = Instant::now();
    let timeout = Duration::from_millis(request.timeout_ms);
    let options = DecodeOptions {
        expected_output_size: request.expected_output_size,
        max_output_size: MAX_DECODE_OUTPUT_BYTES,
        max_expansion_ratio: MAX_DECODE_EXPANSION_RATIO,
        max_steps: MAX_DECODE_STEPS,
    };
    let decoded = decoder
        .decode(&input, &options, &mut || started.elapsed() >= timeout)
        .map_err(|error| ApiError::Invalid(format!("{} decode refused: {error}", decoder.id())))?;
    if started.elapsed() >= timeout {
        return Err(invalid("decode deadline exceeded"));
    }
    if decoded.bytes.len() != request.expected_output_size
        || decoded.consumed > input.len()
        || decoded.steps > MAX_DECODE_STEPS
    {
        return Err(invalid("decoder returned an inconsistent completion"));
    }
    source.revalidate()?;
    let end = request.preview_offset.saturating_add(request.preview_size).min(decoded.bytes.len());
    let preview = &decoded.bytes[request.preview_offset..end];
    let receipt = DecodeReceipt {
        file_path: path.to_owned(),
        source_size: source.size(),
        source_offset: request.offset,
        source_length: request.length,
        source_range_sha256: rampage_arch::hex::bytes(&Sha256::digest(&input)),
        source_byte_sum32: input.iter().fold(0u32, |sum, &byte| sum.wrapping_add(u32::from(byte))),
        source_observation: "revalidated_non_atomic_file_range",
        codec: decoder.id(),
        lzss: request.lzss,
        sysex: request.sysex.clone(),
        dictionary_size: dictionary_size(request.codec, request.lzss, &input, &options),
        initial_write_offset: request.initial_write_offset,
        dictionary_fill: request.dictionary_fill,
        expected_output_size: request.expected_output_size,
        output_size: decoded.bytes.len(),
        output_sha256: rampage_arch::hex::bytes(&Sha256::digest(&decoded.bytes)),
        input_consumed: decoded.consumed,
        trailing_input_bytes: input.len() - decoded.consumed,
        input_fully_consumed: decoded.consumed == input.len(),
        completion: if request.codec.self_terminating() {
            "stream_end_reached"
        } else {
            "expected_output_size_reached"
        },
        steps: decoded.steps,
        max_output_bytes: MAX_DECODE_OUTPUT_BYTES,
        max_expansion_ratio: MAX_DECODE_EXPANSION_RATIO,
        max_steps: MAX_DECODE_STEPS,
        decode_timeout_ms: request.timeout_ms,
        preview: DecodePreview {
            coordinate_space: "decoded_byte_offset",
            offset: request.preview_offset,
            size: preview.len(),
            hex: rampage_arch::hex::bytes(preview),
            ascii: preview_ascii(preview),
            next_offset: (!preview.is_empty() && end < decoded.bytes.len()).then_some(end),
        },
        limitations: vec![
            variant_limitation(request.codec),
            end_limitation(request.codec),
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
    };
    if serde_json::to_vec(&receipt).map_err(|_| invalid("decode receipt serialization failed"))?.len()
        > MAX_DECODE_RECEIPT_BYTES
    {
        return Err(invalid("decode receipt exceeds the JSON byte budget"));
    }
    Ok(DecodedContent { receipt, bytes: decoded.bytes })
}

/// A decode written to a new file: the decoded content (receipt and bytes) and the canonical path written.
#[derive(Debug)]
pub struct WrittenDecode {
    pub decoded: DecodedContent,
    pub path: PathBuf,
}

/// Decodes as [`decode_file_range`] does and writes the whole output to a new file at the absolute `output` (called
/// `what` in refusals). The path is checked before decoding, so a refused path costs no decode: its directory must
/// exist and be named by its canonical path (no symlink or `..` in it), and nothing of that name may exist. The file
/// is created exclusively, never through a symlink, with mode 0644 (never executable); an existing file is never
/// replaced.
pub fn write_decoded_range(
    path: &Path,
    request: &DecodeFileRequest,
    output: &Path,
    what: &str,
) -> Result<WrittenDecode, ApiError> {
    let target = crate::output_file::check_new_output(what, output).map_err(ApiError::Invalid)?;
    let decoded = decode_file_range(path, request)?;
    crate::output_file::write_new(&target, decoded.bytes()).map_err(ApiError::Invalid)?;
    Ok(WrittenDecode { decoded, path: target.path() })
}

#[cfg(all(test, unix))]
#[path = "decode_content_tests.rs"]
mod tests;
