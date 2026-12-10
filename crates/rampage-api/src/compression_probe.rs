//! `probe_compression`: a bounded sweep of the built-in decoder families over an explicit file range, returning
//! ranked parameter sets that `decode_file_range` accepts as they are. Nothing is applied, published or executed.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rampage_decode::probe::{self, Codec, ProbeOptions, Verdict};
use rampage_decode::{DecodeError, DecodeOptions, Decoder, Lz4Block, ScanEnd};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::decode_codecs::{ContentCodec, LzssParameters};
use crate::decode_content::{
    MAX_DECODE_EXPANSION_RATIO, MAX_DECODE_INPUT_BYTES, MAX_DECODE_OUTPUT_BYTES, MAX_DECODE_STEPS,
};
use crate::range_source::RangeSource;
use crate::{ApiError, FileOffset};

/// Work steps for one whole sweep, counted as the decoders count them (a token or an output byte each).
pub const MAX_PROBE_STEPS: u64 = 768 * 1024 * 1024;
pub const MAX_PROBE_CANDIDATES: usize = 16;
pub const MAX_PROBE_PREVIEW_BYTES: usize = 128;
const MAX_PROBE_RESULT_BYTES: usize = 60_000;
/// The deadline shared by all of one call's candidate reproductions.
const REPRODUCE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProbeCompressionRequest {
    /// Original-file offset where the encoded stream is thought to start.
    pub offset: FileOffset,
    /// Encoded bytes, 1..=8388608. Trailing bytes after the stream are reported, not required to decode.
    pub length: FileOffset,
    /// The decoded size when known (a header's decoded-size word, say), 1..=16777216. With it a candidate must
    /// reach exactly this size; without it only an entropy drop and parse statistics rank candidates, and none
    /// is confident.
    pub expected_output_size: Option<FileOffset>,
    /// Candidates returned, 1..=16; default 5.
    #[schemars(range(min = 1, max = 16))]
    pub candidate_limit: Option<usize>,
    /// Cooperative sweep deadline, 1..=30000 ms; default 15000. File reads and hashes are not interrupted.
    #[schemars(range(min = 1, max = 30000))]
    pub timeout_ms: Option<u64>,
    /// Decoded preview bytes per candidate, 0..=128; default 48.
    #[schemars(range(min = 0, max = 128))]
    pub preview_size: Option<usize>,
}

/// Arguments for `decode_file_range` that reproduce a candidate exactly.
#[derive(Debug, Clone, Serialize)]
pub struct DecodeArguments {
    pub codec: ContentCodec,
    pub offset: u64,
    pub length: u64,
    pub expected_output_size: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initial_write_offset: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dictionary_fill: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lzss: Option<LzssParameters>,
    /// A decode deadline other than the default 3000 ms, repeated in a Raw selector.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbeCheck {
    pub name: &'static str,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbeMetrics {
    /// Shannon entropy of the consumed input and of the output, bits per byte.
    pub input_entropy: f64,
    pub output_entropy: f64,
    /// How far reference length fields are from uniform: 0 uniform (typical of a wrong parse), 1 one value.
    pub length_field_skew: f64,
    /// The share of references whose source is close behind the output end.
    pub near_reference_fraction: f64,
    /// Ring offsets only: the share of the first window's output read from never-written ring positions.
    pub unwritten_dictionary_fraction: f64,
    /// The share of output bytes in printable runs of at least five characters.
    pub printable_fraction: f64,
    /// LZSS: short references whose next output byte equals the byte after their source, so the encoder could
    /// have made them longer. Near zero for the right parameters of a greedy or lazy encoder; it ranks
    /// parse-equivalent alternatives (ring start, distance bias, fill).
    pub extendable_matches: u64,
    pub extendable_match_fraction: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbeCandidate {
    pub rank: usize,
    /// `confident` (only the first, only with expected_output_size), `plausible` or `weak`.
    pub verdict: &'static str,
    pub score: f64,
    pub decode_arguments: DecodeArguments,
    /// A `raw` selector mapping this candidate's decoded bytes as a Raw project's code (see the report's `next`);
    /// present when decode_check reproduced the candidate and its size fits a Raw project.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub open_as_raw: Option<serde_json::Value>,
    /// Little-endian words within 64 bytes before the stream that hold its compressed length and this candidate's
    /// decoded size: their roles (checksum, address-like `base_hints` for the decoded image, ...) inferred by value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_record: Option<crate::container_record::ContainerRecord>,
    /// With open_as_raw (first three candidates): load-address candidates for the decoded bytes as Cortex-M code,
    /// best first, with the record's base_hints validated among them. Suggestions; the report's `next` names one
    /// only when it is clearly strongest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_candidates: Option<Vec<rampage_loaders::raw_base::BaseCandidate>>,
    /// Record base_hints that are not base candidates, and why.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rejected_base_hints: Vec<rampage_loaders::raw_base::RejectedHint>,
    pub output_size: usize,
    pub output_sha256: String,
    pub input_consumed: usize,
    pub trailing_input_bytes: usize,
    /// Why decoding stopped: `input_exhausted`, `partial_token`, `output_limit` or `invalid_token`.
    pub stream_end: &'static str,
    pub literals: u64,
    pub references: u64,
    pub metrics: ProbeMetrics,
    pub checks: Vec<ProbeCheck>,
    /// Other passing candidates that split the input into the same tokens but decode different bytes.
    pub parse_equivalents: usize,
    /// Variants folded into this one because they decoded identical bytes from identical input.
    pub same_output_variants: usize,
    /// Ring offsets only: initial write offsets that explain the first references equally well.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub write_offset_alternatives: Option<usize>,
    /// Ring offsets only: whether output came from the initial fill, so `dictionary_fill` matters.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dictionary_fill_exercised: Option<bool>,
    /// `reproduced` when decode_file_range's provider, with its budgets, gave the same bytes; otherwise why not.
    pub decode_check: String,
    pub preview_hex: String,
    pub preview_ascii: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbeSweep {
    pub families: Vec<&'static str>,
    pub lzss_space: Vec<&'static str>,
    pub lzss_variants_sampled: usize,
    pub size_walks: usize,
    pub size_fits: usize,
    pub sample_input_bytes: usize,
    pub sample_decodes: usize,
    pub full_decodes: usize,
    pub size_mismatches: usize,
    pub steps: u64,
    pub max_steps: u64,
    /// `work_budget`, `cancelled` (the deadline), `framed_stream_verified` (no sweep: see framed_stream) or absent
    /// when everything in the space was tried.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped_early: Option<&'static str>,
    /// Base-candidate scans of decoded bytes and the time they took. They run after reproduction, within its
    /// 10-second deadline: candidates reached after it get none (`base_candidate_scans_skipped`).
    pub base_candidate_scans: usize,
    pub base_candidate_ms: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub base_candidate_scans_skipped: usize,
}

/// A stream whose own header names its codec (gzip, xz, zlib, LZMA alone) at the range start, decoded whole through
/// `decode_file_range`'s provider and budgets. When it decodes with its checks the LZSS/LZ4 sweep is skipped.
#[derive(Debug, Clone, Serialize)]
pub struct FramedStream {
    pub codec: ContentCodec,
    /// Whether it decoded through its own end with its checks (an LZMA stream, which has none, only when it ended
    /// on its end marker or at the supplied expected_output_size). Only then is the sweep skipped.
    pub verified: bool,
    /// `verified`, or why it is not.
    pub decode_check: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decode_arguments: Option<DecodeArguments>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub open_as_raw: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_size: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_consumed: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trailing_input_bytes: Option<usize>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub preview_hex: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub preview_ascii: String,
}

/// The codec whose header starts `input`, if any: gzip, xz, zlib (its header and a trial inflate of its first 4 KiB)
/// or LZMA alone.
pub(crate) fn framed_codec(input: &[u8]) -> Option<ContentCodec> {
    if input.starts_with(&[0x1f, 0x8b, 0x08]) {
        Some(ContentCodec::Gzip)
    } else if input.starts_with(b"\xfd7zXZ\0") {
        Some(ContentCodec::Xz)
    } else if crate::decode_gzip::zlib_stream(input) {
        Some(ContentCodec::Zlib)
    } else if crate::decode_lzma::alone_header(input) {
        Some(ContentCodec::Lzma)
    } else {
        None
    }
}

/// Decodes the framed stream at the start of `input`, if one starts there.
fn framed_stream(
    input: &[u8],
    offset: u64,
    expected: Option<usize>,
    preview_size: usize,
    cancelled: &mut dyn FnMut() -> bool,
) -> Option<FramedStream> {
    let codec = framed_codec(input)?;
    let mut framed = FramedStream {
        codec,
        verified: false,
        decode_check: String::new(),
        decode_arguments: None,
        open_as_raw: None,
        output_size: None,
        output_sha256: None,
        input_consumed: None,
        trailing_input_bytes: None,
        preview_hex: String::new(),
        preview_ascii: String::new(),
    };
    let options = DecodeOptions {
        expected_output_size: expected.unwrap_or(0),
        max_output_size: MAX_DECODE_OUTPUT_BYTES,
        max_expansion_ratio: MAX_DECODE_EXPANSION_RATIO,
        max_steps: MAX_DECODE_STEPS,
    };
    let decoder = crate::decode_codecs::provider(codec, None, 0, 0).ok()?;
    match decoder.decode(input, &options, cancelled) {
        Ok(decoded) => {
            let arguments = DecodeArguments {
                codec,
                offset,
                length: decoded.consumed as u64,
                expected_output_size: decoded.bytes.len(),
                initial_write_offset: None,
                dictionary_fill: None,
                lzss: None,
                timeout_ms: None,
            };
            let preview = &decoded.bytes[..decoded.bytes.len().min(preview_size)];
            framed.verified = codec != ContentCodec::Lzma
                || crate::decode_lzma::alone_confirmed(input, decoded.bytes.len(), expected);
            framed.decode_check = if framed.verified {
                "verified".to_owned()
            } else {
                "decoded to the size its header states, but LZMA has no checksum: without its end marker or a \
                 supplied expected_output_size that it matches, this is no evidence of an LZMA stream"
                    .to_owned()
            };
            framed.open_as_raw = open_as_raw(&arguments);
            framed.decode_arguments = Some(arguments);
            framed.output_size = Some(decoded.bytes.len());
            framed.output_sha256 = Some(rampage_arch::hex::bytes(&Sha256::digest(&decoded.bytes)));
            framed.input_consumed = Some(decoded.consumed);
            framed.trailing_input_bytes = Some(input.len() - decoded.consumed);
            framed.preview_hex = rampage_arch::hex::bytes(preview);
            framed.preview_ascii = crate::decode_content::preview_ascii(preview);
        }
        Err(DecodeError::Cancelled) => {
            framed.decode_check = format!(
                "the {} header matched, but the probe's deadline passed while decoding it",
                crate::decode_codecs::name(codec)
            )
        }
        Err(error) => {
            framed.decode_check = format!(
                "the {} header matched, but decode_file_range would refuse: {error}",
                crate::decode_codecs::name(codec)
            )
        }
    }
    Some(framed)
}

#[derive(Debug, Serialize)]
pub struct ProbeCompressionReport {
    pub file_path: PathBuf,
    pub source_size: u64,
    pub source_offset: u64,
    pub source_length: usize,
    pub source_range_sha256: String,
    pub source_observation: &'static str,
    pub input_entropy_bits_per_byte: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_output_size: Option<usize>,
    pub interpretation: &'static str,
    /// The range starts with a gzip, xz, zlib or LZMA-alone header: that stream, decoded. When `verified`, the sweep
    /// is skipped and `candidates` is empty.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub framed_stream: Option<FramedStream>,
    pub candidates: Vec<ProbeCandidate>,
    /// Candidates found before `candidate_limit` cut the list.
    pub candidates_found: usize,
    /// How to analyse a candidate's decoded bytes, when one has an `open_as_raw` selector, and the base to open it
    /// at when one base candidate is clearly strongest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
    pub sweep: ProbeSweep,
    pub not_tried: Vec<&'static str>,
    pub limitations: Vec<&'static str>,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

fn invalid(message: &str) -> ApiError {
    ApiError::Invalid(message.to_owned())
}

fn round(value: f64) -> f64 {
    (value * 1000.0).round() / 1000.0
}

fn end_name(end: ScanEnd) -> &'static str {
    match end {
        ScanEnd::InputExhausted => "input_exhausted",
        ScanEnd::PartialToken => "partial_token",
        ScanEnd::OutputLimit => "output_limit",
        ScanEnd::InvalidToken => "invalid_token",
    }
}

fn arguments(codec: &Codec, offset: u64, length: usize, output_size: usize) -> DecodeArguments {
    match codec {
        Codec::Lzss(lzss) => DecodeArguments {
            codec: ContentCodec::Lzss,
            offset,
            length: length as u64,
            expected_output_size: output_size,
            initial_write_offset: Some(lzss.initial_write_offset),
            dictionary_fill: Some(lzss.dictionary_fill),
            lzss: Some(LzssParameters::from_provider(lzss)),
            timeout_ms: None,
        },
        Codec::Lz4Block => DecodeArguments {
            codec: ContentCodec::Lz4Block,
            offset,
            length: length as u64,
            expected_output_size: output_size,
            initial_write_offset: None,
            dictionary_fill: None,
            lzss: None,
            timeout_ms: None,
        },
    }
}

/// What a result with an `open_as_raw` selector says to do with it.
pub const OPEN_AS_RAW_NEXT: &str = "To analyse the decoded bytes as code, add profile (e.g. cortex-m) and \
    base_address (the load address) to open_as_raw and pass it as `raw`, with the same path, to binary_info, \
    list_functions, list_strings or decompile; for Cortex-M also vector_table. write_decoded_range (carve) writes \
    them to a new file.";

/// Probe candidates whose decoded bytes get base candidates.
const MAX_BASE_PROBED: usize = 3;

/// The line naming a base to open decoded bytes at, when the first base candidate is clearly strongest: `strong`,
/// or `plausible` with a container record's hint agreeing with a pointer vote of at least 3 hits, more than any
/// other candidate's. (A candidate whose span crosses 0x20000000 is never more than `weak`.)
pub fn base_next(candidates: &[rampage_loaders::raw_base::BaseCandidate]) -> Option<String> {
    use rampage_loaders::raw_base::{BaseConfidence, BaseMethod};
    let first = candidates.first()?;
    let hits = first.evidence.hits();
    let runner_up = candidates.iter().skip(1).map(|candidate| candidate.evidence.hits()).max().unwrap_or(0);
    let agreed = first.methods.contains(&BaseMethod::Hint)
        && first.methods.contains(&BaseMethod::PointerVote)
        && hits >= 3
        && hits > runner_up;
    let clear = first.confidence == BaseConfidence::Strong || (agreed && first.confidence == BaseConfidence::Plausible);
    if !clear {
        return None;
    }
    let evidence = &first.evidence;
    let mut because = vec![format!(
        "{} function pointers and {} string pointers land on starts in the image",
        evidence.function_pointers, evidence.string_pointers
    )];
    if evidence.vector_table {
        because.push("the vector table at offset 0 fits".to_owned());
    }
    because.extend(evidence.hints.iter().map(|hint| format!("{hint} name it")));
    Some(format!(
        "Base candidate {:#x} is clearly strongest ({}): add \"profile\": \"cortex-m\" and \
         \"base_address\": \"{:#x}\" to open_as_raw.",
        first.base_address,
        because.join("; "),
        first.base_address
    ))
}

/// A Raw project selector that maps `arguments`' decoded output as the primary code region, without the profile
/// and base address no decoder knows; `None` when the decoded size exceeds every Raw profile's cap.
pub fn open_as_raw(arguments: &DecodeArguments) -> Option<serde_json::Value> {
    // A Raw `decode` takes no sysex parameters: write_decoded_range writes the bytes to open instead.
    if arguments.expected_output_size > rampage_loaders::MAX_RAW_NATIVE_BYTES || arguments.codec == ContentCodec::Sysex
    {
        return None;
    }
    let mut decode = serde_json::json!({
        "codec": arguments.codec,
        "expected_output_size": arguments.expected_output_size,
    });
    if let Some(lzss) = &arguments.lzss {
        decode["lzss"] = serde_json::to_value(lzss).ok()?;
    }
    if let Some(offset) = arguments.initial_write_offset {
        decode["initial_write_offset"] = offset.into();
    }
    if let Some(fill) = arguments.dictionary_fill {
        decode["dictionary_fill"] = fill.into();
    }
    if let Some(timeout) = arguments.timeout_ms {
        decode["timeout_ms"] = timeout.into();
    }
    Some(serde_json::json!({
        "offset": format!("{:#x}", arguments.offset),
        "length": arguments.length,
        "decode": decode,
    }))
}

/// Probes an explicit file range for the built-in compressed-stream families.
pub fn probe_compression(path: &Path, request: &ProbeCompressionRequest) -> Result<ProbeCompressionReport, ApiError> {
    let length = usize::try_from(request.length.0).map_err(|_| invalid("probe length exceeds host width"))?;
    if !(1..=MAX_DECODE_INPUT_BYTES).contains(&length) {
        return Err(invalid("probe length must be 1..=8388608 bytes"));
    }
    let expected = match request.expected_output_size {
        Some(size) => {
            let size = usize::try_from(size.0).map_err(|_| invalid("probe expected size exceeds host width"))?;
            if !(1..=MAX_DECODE_OUTPUT_BYTES).contains(&size) {
                return Err(invalid("probe expected_output_size must be 1..=16777216 bytes"));
            }
            Some(size)
        }
        None => None,
    };
    let limit = request.candidate_limit.unwrap_or(5);
    if !(1..=MAX_PROBE_CANDIDATES).contains(&limit) {
        return Err(invalid("probe candidate_limit must be 1..=16"));
    }
    let timeout_ms = request.timeout_ms.unwrap_or(15_000);
    if !(1..=30_000).contains(&timeout_ms) {
        return Err(invalid("probe timeout_ms must be 1..=30000"));
    }
    let preview_size = request.preview_size.unwrap_or(48);
    if preview_size > MAX_PROBE_PREVIEW_BYTES {
        return Err(invalid("probe preview_size must be 0..=128"));
    }
    request.offset.0.checked_add(length as u64).ok_or_else(|| invalid("probe source range overflows"))?;
    if serde_json::to_vec(path).map_err(|_| invalid("probe path is not JSON-serializable"))?.len() > 4096 {
        return Err(invalid("probe path exceeds receipt budget"));
    }

    let source = RangeSource::open(path, request.offset.0, length)?;
    let input = source.read()?;
    source.revalidate()?;
    let started = Instant::now();
    let deadline = Duration::from_millis(timeout_ms);
    let max_output = expected.unwrap_or(MAX_DECODE_OUTPUT_BYTES.min(length.saturating_mul(MAX_DECODE_EXPANSION_RATIO)));
    let options =
        ProbeOptions { expected_output_size: expected, max_output_size: max_output, max_steps: MAX_PROBE_STEPS };
    let framed = framed_stream(&input, request.offset.0, expected, preview_size, &mut || started.elapsed() >= deadline);
    let skip_sweep = framed.as_ref().is_some_and(|framed| framed.verified);
    let report = if skip_sweep {
        probe::Report {
            candidates: Vec::new(),
            input_entropy: probe::entropy(&input),
            lzss_variants: 0,
            size_walks: 0,
            size_fits: 0,
            sample_decodes: 0,
            full_decodes: 0,
            size_mismatches: 0,
            steps: 0,
            stopped_early: Some("framed_stream_verified"),
        }
    } else {
        probe::probe(&input, &options, &mut || started.elapsed() >= deadline)
    };
    source.revalidate()?;

    let found = report.candidates.len();
    let window = crate::container_record::read_window(path, request.offset.0);
    // Reproductions share their own deadline, so a probe that used its whole deadline still checks candidates.
    let reproducing = Instant::now();
    let (mut base_scans, mut base_scans_skipped, mut base_scan_time) = (0, 0, Duration::ZERO);
    let mut reproduce_cancelled = || reproducing.elapsed() >= REPRODUCE_TIMEOUT;
    let candidates = report
        .candidates
        .iter()
        .take(limit)
        .enumerate()
        .map(|(index, candidate)| {
            let (decode_check, sha, decoded) = reproduce(&input, candidate, &mut reproduce_cancelled);
            let preview = &decoded[..decoded.len().min(preview_size)];
            let ring = matches!(candidate.codec, Codec::Lzss(lzss) if lzss.offset_mode == rampage_decode::OffsetMode::RingPosition);
            let decode_arguments = arguments(&candidate.codec, request.offset.0, length, candidate.output_size);
            let container_record = window.as_ref().and_then(|(start, window)| {
                crate::container_record::find(
                    *start,
                    window,
                    request.offset.0,
                    &input,
                    candidate.consumed,
                    candidate.output_size,
                )
            });
            let opens = decode_check == "reproduced" && open_as_raw(&decode_arguments).is_some();
            let mut rejected_base_hints = Vec::new();
            let mut base_candidates = None;
            if opens && index < MAX_BASE_PROBED {
                if reproducing.elapsed() >= REPRODUCE_TIMEOUT {
                    base_scans_skipped += 1;
                } else {
                    let scanning = Instant::now();
                    let hints = container_record.as_ref().map_or_else(Vec::new, |record| record.hints());
                    let found = rampage_loaders::raw_base::base_candidates(&decoded, None, &hints);
                    base_scan_time += scanning.elapsed();
                    base_scans += 1;
                    rejected_base_hints = found.rejected_hints;
                    base_candidates = Some(found.candidates);
                }
            }
            ProbeCandidate {
                rank: index + 1,
                verdict: match candidate.verdict {
                    Verdict::Confident => "confident",
                    Verdict::Plausible => "plausible",
                    Verdict::Weak => "weak",
                },
                score: candidate.score,
                open_as_raw: (decode_check == "reproduced")
                    .then(|| open_as_raw(&decode_arguments))
                    .flatten(),
                decode_arguments,
                container_record,
                base_candidates,
                rejected_base_hints,
                output_size: candidate.output_size,
                output_sha256: sha,
                input_consumed: candidate.consumed,
                trailing_input_bytes: candidate.trailing,
                stream_end: end_name(candidate.end),
                literals: candidate.literals,
                references: candidate.references,
                metrics: ProbeMetrics {
                    input_entropy: round(candidate.input_entropy),
                    output_entropy: round(candidate.output_entropy),
                    length_field_skew: round(candidate.length_skew),
                    near_reference_fraction: round(candidate.near_fraction),
                    unwritten_dictionary_fraction: round(candidate.unwritten_fraction),
                    printable_fraction: round(candidate.printable_fraction),
                    extendable_matches: candidate.extendable_matches,
                    extendable_match_fraction: round(candidate.extendable_fraction),
                },
                checks: candidate.checks.iter().map(|check| ProbeCheck { name: check.name, passed: check.passed }).collect(),
                parse_equivalents: candidate.parse_equivalents,
                same_output_variants: candidate.same_output_variants,
                write_offset_alternatives: ring.then_some(candidate.write_offset_alternatives),
                dictionary_fill_exercised: ring.then_some(candidate.fill_exercised),
                decode_check,
                preview_hex: rampage_arch::hex::bytes(preview),
                preview_ascii: crate::decode_content::preview_ascii(preview),
            }
        })
        .collect::<Vec<ProbeCandidate>>();
    let next = candidates.iter().find(|candidate| candidate.open_as_raw.is_some()).map(|candidate| {
        let base = candidate.base_candidates.as_deref().and_then(base_next);
        base.map_or_else(|| OPEN_AS_RAW_NEXT.to_owned(), |base| format!("{OPEN_AS_RAW_NEXT} {base}"))
    });
    let next = next.or_else(|| {
        let arguments = framed.as_ref().filter(|framed| framed.verified)?.decode_arguments.as_ref()?;
        Some(format!(
            "The range is one {} stream: decode_file_range or write_decoded_range with framed_stream.decode_arguments \
             decodes it.",
            crate::decode_codecs::name(arguments.codec)
        ))
    });

    let result = ProbeCompressionReport {
        file_path: path.to_owned(),
        source_size: source.size(),
        source_offset: request.offset.0,
        source_length: length,
        source_range_sha256: rampage_arch::hex::bytes(&Sha256::digest(&input)),
        source_observation: "revalidated_non_atomic_file_range",
        input_entropy_bits_per_byte: round(report.input_entropy),
        expected_output_size: expected,
        interpretation: "ranked_candidates_not_identifications",
        framed_stream: framed,
        candidates,
        candidates_found: found,
        next,
        sweep: ProbeSweep {
            families: if skip_sweep { Vec::new() } else { vec!["lzss", "lz4-block"] },
            lzss_space: vec![
                "window_bits 12, 11, 13, 10; min_match 3, 2",
                "flag_order lsb_first, msb_first; literal_bit 1, 0",
                "reference_layout split_byte, le16_offset_low, le16_length_low, be16_offset_low, be16_length_low",
                "offset_mode distance, distance_minus_one, ring_position",
                "ring_position: initial_write_offset window-max_match and 0, plus the offsets that best explain the \
                 first references; dictionary_fill 0x00, 0x20, 0xff only when output reads the fill",
            ],
            lzss_variants_sampled: report.lzss_variants,
            size_walks: report.size_walks,
            size_fits: report.size_fits,
            sample_input_bytes: input.len().min(probe::SAMPLE_INPUT_BYTES),
            sample_decodes: report.sample_decodes,
            full_decodes: report.full_decodes,
            size_mismatches: report.size_mismatches,
            steps: report.steps,
            max_steps: MAX_PROBE_STEPS,
            stopped_early: report.stopped_early,
            base_candidate_scans: base_scans,
            base_candidate_ms: base_scan_time.as_millis() as u64,
            base_candidate_scans_skipped: base_scans_skipped,
        },
        not_tried: vec![
            "LZSS with references other than two bytes, literals other than one byte, flags other than 8-bit bytes, \
             or in-band end markers",
            "LZ77 variants with variable-length (Elias-gamma or Huffman) codes, LZO, zstd, Brotli and LZ4 frames; \
             gzip, xz, zlib and LZMA only as framed_stream, when the range starts with their header",
            "Streams that do not start at offset, interleaved or chunked streams, XOR or other obfuscation",
            "Architecture-aware plausibility (such as a valid Thumb decode ratio); output is judged by entropy, \
             printable runs and parse statistics only",
        ],
        limitations: vec![
            "Candidates are ranked by parse statistics, input consumption, a supplied size and an entropy drop: \
             evidence, not identification. Read checks and metrics before decoding.",
            "Without expected_output_size no candidate is confident; parameters such as min_match, a distance \
             bias, a ring start or the ring fill can decode the same tokens to different bytes (see \
             parse_equivalents). Alternatives are ordered by extendable matches, then output entropy; when they \
             tie, as an exercised ring fill often does, the first is only plausible.",
            "decode_arguments reproduce a candidate in decode_file_range; decode_check says whether its budgets \
             (128:1 expansion, 64 Mi steps) allowed that.",
            "Each LZSS variant first decodes at most 16 KiB of input; only the best then decode the whole range.",
            "Decoded bytes are transient: no extraction, file publication, recursion, loading or execution.",
            "The deadline is cooperative; file reads and hashes are not interrupted. Reads are not atomic.",
        ],
    };
    if serde_json::to_vec(&result).map_err(|_| invalid("probe serialization failed"))?.len() > MAX_PROBE_RESULT_BYTES {
        return Err(invalid("probe result exceeds 60000 JSON bytes; lower candidate_limit or preview_size"));
    }
    Ok(result)
}

/// Decodes a candidate again through the provider `decode_file_range` uses, with its budgets; the decoded bytes
/// when it reproduced.
fn reproduce(
    input: &[u8],
    candidate: &probe::Candidate,
    cancelled: &mut dyn FnMut() -> bool,
) -> (String, String, Vec<u8>) {
    let options = DecodeOptions {
        expected_output_size: candidate.output_size,
        max_output_size: MAX_DECODE_OUTPUT_BYTES,
        max_expansion_ratio: MAX_DECODE_EXPANSION_RATIO,
        max_steps: MAX_DECODE_STEPS,
    };
    let result = match candidate.codec {
        Codec::Lzss(lzss) => lzss.decode(input, &options, cancelled),
        Codec::Lz4Block => Lz4Block.decode(input, &options, cancelled),
    };
    match result {
        Ok(decoded) if decoded.consumed == candidate.consumed => {
            ("reproduced".to_owned(), rampage_arch::hex::bytes(&Sha256::digest(&decoded.bytes)), decoded.bytes)
        }
        Ok(_) => ("consumed a different input length when decoded".to_owned(), String::new(), Vec::new()),
        Err(DecodeError::Cancelled) => {
            ("not reproduced: the reproduction deadline passed".to_owned(), String::new(), Vec::new())
        }
        Err(error) => (format!("decode_file_range would refuse: {error}"), String::new(), Vec::new()),
    }
}

#[cfg(all(test, unix))]
#[path = "compression_probe_tests.rs"]
mod tests;
