//! Header-checked compressed-component candidates for `file_layout`: a small header whose words are
//! self-consistent with the bytes after it. Generic structure only; no container format is recognised by name.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use rampage_analysis::triage::entropy;
use rampage_decode::DecodeOptions;
use serde::Serialize;

use super::file_layout::LayoutHint;
use crate::decode_codecs::ContentCodec;
use crate::decode_content::{MAX_DECODE_EXPANSION_RATIO, MAX_DECODE_INPUT_BYTES, MAX_DECODE_OUTPUT_BYTES};
use crate::{DecodeArguments, default_initial_write_offset};

/// The furthest a payload starts after a seed, in bytes.
const SEED_REACH: usize = 128;
/// The longest header, in bytes, that fields are looked for in.
const HEADER_WINDOW: usize = 64;
/// The smallest payload considered.
const MIN_PAYLOAD: u32 = 64;
/// Payload entropy, bits per byte, at or above which a payload reads as packed.
pub const PACKED_ENTROPY: f64 = 6.5;
/// The largest decoded-to-payload size ratio a decoded-size word may have.
const MAX_RATIO: u64 = 128;
/// Seeds examined in one call: region starts, the range start and the ends of payloads found.
const MAX_SEEDS: usize = 4096;
const SUM_BLOCK: usize = 32;
/// Payload bytes, from its start, whose entropy is measured.
const ENTROPY_SAMPLE: usize = 64 << 10;
/// Payload bytes CRC-32 is computed over in one call; past this, only byte sums are checked.
const MAX_CRC_BYTES: usize = 64 << 20;
/// Payload bytes one call may sample for entropy. A filesystem image is full of small words that fit as sizes next
/// to fill runs, so without a budget the samples alone took 27 s over 64 MiB.
const MAX_ENTROPY_BYTES: usize = 256 << 20;

/// One header word, with its file offset and value.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct HeaderWord {
    pub offset: u64,
    pub value: u32,
}

/// Two adjacent header words and their sum.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct SizeSum {
    /// The first word's offset; the second follows it.
    pub offset: u64,
    pub words: [u32; 2],
    pub value: u64,
}

/// A header word that equals a checksum of the payload.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct ChecksumField {
    pub offset: u64,
    /// `byte_sum32` (32-bit wrapping sum of the payload bytes), `byte_sum16` (its low 16 bits, in a 16-bit
    /// field) or `crc32` (IEEE, as zlib computes it).
    pub kind: &'static str,
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub value: u64,
}

/// A header-checked compressed-component candidate. Field roles are inferred from consistency, never asserted.
#[derive(Debug, Clone, Serialize)]
pub struct ContainerCandidate {
    /// The first header field matched; the header may start earlier.
    pub header_offset: u64,
    pub payload_offset: u64,
    pub payload_length: u64,
    /// Of the payload's first 64 KiB.
    pub payload_entropy_bits_per_byte: f64,
    /// `little` or `big`: the byte order of the matched words.
    pub byte_order: &'static str,
    /// The word that equals `payload_length`.
    pub size_field: HeaderWord,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checksum_field: Option<ChecksumField>,
    /// What the payload end coincides with: `range_end`, `fill_run`, `next_candidate` or `none`.
    pub payload_end: &'static str,
    /// The codec whose stream header starts the payload (gzip, xz, zlib after a trial inflate of its first 4 KiB, or
    /// lzma), as decode_file_range names it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_codec: Option<&'static str>,
    /// Header words larger than the payload by at most 128:1: candidate decoded sizes for a decode or probe. Words
    /// whose low 16 bits are zero (a version or flags word as often as a size) come last.
    pub decoded_size_candidates: Vec<HeaderWord>,
    /// Sums of two adjacent header words (an offset and a length: the last part of parts laid end to end), offered
    /// after the single words: the first word is a decoded-size candidate that also stands earlier in the header
    /// (the earlier part's size), and the second is smaller.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub decoded_size_sums: Vec<SizeSum>,
    /// The `decode_file_range` arguments that were tried and turn exactly this payload into exactly one of those
    /// sizes: the classic 4 KiB-ring LZSS, an LZ4 block, or the codec whose stream header starts the payload.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decode: Option<DecodeArguments>,
    /// The LZSS stream copies from the ring before it writes there, so `dictionary_fill` changes the decoded bytes and
    /// the sizes cannot tell which fill is right.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub dictionary_fill_unproven: bool,
    /// The header window's other words, uninterpreted (a load address or flags may be among them).
    pub other_header_words: Vec<HeaderWord>,
    /// The names of the checks that passed.
    pub checks_passed: Vec<&'static str>,
}

/// Wrapping byte sums in blocks of [`SUM_BLOCK`] bytes, for the sum of any range in at most two partial blocks.
/// CRC-32 is computed per candidate payload, so its total input is capped per call.
struct Sums<'a> {
    bytes: &'a [u8],
    prefix: Vec<u32>,
    crc_budget: std::cell::Cell<usize>,
    crc_bytes: std::cell::Cell<u64>,
    crc_exhausted: std::cell::Cell<bool>,
    /// Entropy samples taken, by payload start and sample end.
    entropy: std::cell::RefCell<std::collections::HashMap<(usize, usize), f64>>,
    entropy_budget: std::cell::Cell<usize>,
    entropy_exhausted: std::cell::Cell<bool>,
}

impl<'a> Sums<'a> {
    fn new(bytes: &'a [u8], max_crc_bytes: usize, max_entropy_bytes: usize) -> Self {
        let mut prefix = Vec::with_capacity(bytes.len() / SUM_BLOCK + 1);
        let mut total = 0u32;
        prefix.push(0);
        for block in bytes.as_chunks::<SUM_BLOCK>().0 {
            total = block.iter().fold(total, |sum, &byte| sum.wrapping_add(u32::from(byte)));
            prefix.push(total);
        }
        Self {
            bytes,
            prefix,
            crc_budget: std::cell::Cell::new(max_crc_bytes),
            crc_bytes: std::cell::Cell::new(0),
            crc_exhausted: std::cell::Cell::new(false),
            entropy: std::cell::RefCell::default(),
            entropy_budget: std::cell::Cell::new(max_entropy_bytes),
            entropy_exhausted: std::cell::Cell::new(false),
        }
    }

    /// Entropy of the payload's first [`ENTROPY_SAMPLE`] bytes, each sample taken once; 0 (not packed) once the
    /// call's sampling budget cannot cover it.
    fn payload_entropy(&self, payload: usize, end: usize) -> f64 {
        let end = end.min(payload + ENTROPY_SAMPLE);
        if let Some(&found) = self.entropy.borrow().get(&(payload, end)) {
            return found;
        }
        let Some(left) = self.entropy_budget.get().checked_sub(end - payload) else {
            self.entropy_exhausted.set(true);
            return 0.0;
        };
        self.entropy_budget.set(left);
        let found = entropy(&self.bytes[payload..end]);
        self.entropy.borrow_mut().insert((payload, end), found);
        found
    }

    /// The CRC-32 of `start..end`, or `None` when the call's CRC budget cannot cover it.
    fn crc32(&self, start: usize, end: usize) -> Option<u32> {
        let Some(left) = self.crc_budget.get().checked_sub(end - start) else {
            self.crc_exhausted.set(true);
            return None;
        };
        self.crc_budget.set(left);
        self.crc_bytes.set(self.crc_bytes.get() + (end - start) as u64);
        let mut crc = flate2::Crc::new();
        crc.update(&self.bytes[start..end]);
        Some(crc.sum())
    }

    fn up_to(&self, end: usize) -> u32 {
        let block = end / SUM_BLOCK;
        self.bytes[block * SUM_BLOCK..end]
            .iter()
            .fold(self.prefix[block], |sum, &byte| sum.wrapping_add(u32::from(byte)))
    }

    fn range(&self, start: usize, end: usize) -> u32 {
        self.up_to(end).wrapping_sub(self.up_to(start))
    }
}

fn read(bytes: &[u8], at: usize, big: bool) -> Option<u32> {
    let word: [u8; 4] = bytes.get(at..at + 4)?.try_into().ok()?;
    Some(if big { u32::from_be_bytes(word) } else { u32::from_le_bytes(word) })
}

fn read16(bytes: &[u8], at: usize, big: bool) -> Option<u16> {
    let half: [u8; 2] = bytes.get(at..at + 2)?.try_into().ok()?;
    Some(if big { u16::from_be_bytes(half) } else { u16::from_le_bytes(half) })
}

/// Candidates in `bytes` (read from file `offset`). `seeds` are range-relative offsets where a header may start
/// (region starts); `fill_starts` are the range-relative starts of fill runs.
pub(crate) fn candidates(
    bytes: &[u8],
    offset: u64,
    seeds: &[usize],
    fill_starts: &BTreeSet<usize>,
    limits: SearchLimits,
) -> (Vec<ContainerCandidate>, ContainerSearch) {
    let sums = Sums::new(bytes, limits.max_crc_bytes, limits.max_entropy_bytes);
    // A header may start exactly at a region start or at the aligned word holding it. The range start goes last,
    // so it is examined first.
    let mut queue: Vec<usize> = seeds.iter().rev().flat_map(|&seed| [seed, seed & !3]).collect();
    queue.push(0);
    let mut seen = BTreeSet::new();
    let mut found: Vec<ContainerCandidate> = Vec::new();
    let mut covered = 0usize;
    let mut seed_limit_reached = false;
    while let Some(seed) = queue.pop() {
        if seen.len() >= limits.max_seeds {
            seed_limit_reached = !seen.contains(&seed) || queue.iter().any(|seed| !seen.contains(seed));
            break;
        }
        if !seen.insert(seed) || seed < covered && found.iter().any(|c| inside(c, offset, seed)) {
            continue;
        }
        if let Some(candidate) = at_seed(bytes, offset, seed, &sums, fill_starts) {
            let end = (candidate.payload_offset + candidate.payload_length - offset) as usize;
            covered = covered.max(end);
            // A following component may start at the payload end or the next aligned offset.
            queue.extend([end, (end + 3) & !3, (end + 15) & !15]);
            found.push(candidate);
        }
    }
    found.sort_by_key(|candidate| candidate.header_offset);
    found.dedup_by_key(|candidate| candidate.payload_offset);
    // A payload that ends where the next candidate's header starts is chained to it.
    let starts: BTreeSet<u64> = found.iter().map(|candidate| candidate.header_offset).collect();
    for candidate in &mut found {
        let end = candidate.payload_offset + candidate.payload_length;
        if candidate.payload_end == "none" && starts.range(end..end.saturating_add(16)).next().is_some() {
            candidate.payload_end = "next_candidate";
            candidate.checks_passed.push("payload_end_at_next_candidate");
        }
    }
    let search = ContainerSearch {
        seeds_examined: seen.len(),
        seed_limit_reached,
        crc_bytes: sums.crc_bytes.get(),
        crc_budget_exhausted: sums.crc_exhausted.get(),
        entropy_budget_exhausted: sums.entropy_exhausted.get(),
    };
    (found, search)
}

/// Work limits of one container search.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SearchLimits {
    pub max_seeds: usize,
    pub max_crc_bytes: usize,
    pub max_entropy_bytes: usize,
}

impl Default for SearchLimits {
    fn default() -> Self {
        Self { max_seeds: MAX_SEEDS, max_crc_bytes: MAX_CRC_BYTES, max_entropy_bytes: MAX_ENTROPY_BYTES }
    }
}

/// How far the compressed-component search went. A reached limit means candidates may be missing.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct ContainerSearch {
    /// Offsets a header was looked for at: region starts, their aligned words, the range start, payload ends.
    pub seeds_examined: usize,
    /// Seeds were left unexamined (at most 4096 per call; occupied regions past the 4096th are not seeds).
    pub seed_limit_reached: bool,
    /// Payload bytes CRC-32 was computed over.
    pub crc_bytes: u64,
    /// A CRC-32 was skipped because the 64 MiB per-call budget could not cover it; byte sums were still checked.
    pub crc_budget_exhausted: bool,
    /// A payload was taken as not packed unsampled because the 256 MiB per-call entropy-sampling budget was spent.
    pub entropy_budget_exhausted: bool,
}

fn inside(candidate: &ContainerCandidate, offset: u64, at: usize) -> bool {
    let at = offset + at as u64;
    at > candidate.header_offset && at < candidate.payload_offset + candidate.payload_length
}

/// The best candidate whose payload starts within [`SEED_REACH`] bytes after `seed`: one with a verified
/// checksum, else one whose packed payload ends at a boundary and whose header has a decoded-size word.
fn at_seed(
    bytes: &[u8],
    offset: u64,
    seed: usize,
    sums: &Sums,
    fill_starts: &BTreeSet<usize>,
) -> Option<ContainerCandidate> {
    let mut best: Option<(u8, ContainerCandidate)> = None;
    for big in [false, true] {
        for payload in (seed + 8..=seed + SEED_REACH).step_by(4) {
            if payload >= bytes.len() {
                break;
            }
            let window = payload.saturating_sub(HEADER_WINDOW).max(seed);
            for size_at in (window..payload).step_by(4) {
                let Some(size) = read(bytes, size_at, big) else { continue };
                if size < MIN_PAYLOAD || size as usize > bytes.len() - payload {
                    continue;
                }
                let end = payload + size as usize;
                let boundary = if end == bytes.len() {
                    "range_end"
                } else if fill_starts.range(end..end + 16).next().is_some() {
                    "fill_run"
                } else {
                    "none"
                };
                // Byte sums are cheap and always checked. CRC-32 costs a pass over the payload, so it is tried only
                // when other evidence already supports this size word: a boundary or a decoded-size word, and a
                // packed payload. Code is full of small words that fit as sizes, so these filters come first.
                let has_decoded = (window..payload).step_by(4).filter(|&at| at != size_at).any(|at| {
                    read(bytes, at, big).is_some_and(|value| {
                        u64::from(value) > u64::from(size) && u64::from(value) <= u64::from(size) * MAX_RATIO
                    })
                });
                let mut packed = None;
                let mut packed_entropy = || *packed.get_or_insert_with(|| sums.payload_entropy(payload, end));
                let try_crc = (boundary != "none" || has_decoded) && packed_entropy() >= PACKED_ENTROPY;
                let checksum = checksum(bytes, offset, window, payload, size_at, end, sums, big, try_crc);
                if checksum.is_none() && boundary == "none" {
                    continue;
                }
                let mut decoded = Vec::new();
                let mut others = Vec::new();
                for at in (window..payload).step_by(4).filter(|&at| at != size_at) {
                    let Some(value) = read(bytes, at, big) else { continue };
                    if checksum.is_some_and(|field| field.offset == offset + at as u64) {
                        continue;
                    }
                    let word = HeaderWord { offset: offset + at as u64, value };
                    if u64::from(value) > u64::from(size) && u64::from(value) <= u64::from(size) * MAX_RATIO {
                        decoded.push(word);
                    } else {
                        others.push(word);
                    }
                }
                // Without a checksum, a boundary alone is too common: a decoded-size word comes first, as it is cheap.
                if checksum.is_none() && decoded.is_empty() {
                    continue;
                }
                let packed = packed_entropy();
                let packed_ok = packed >= PACKED_ENTROPY;
                // A 16-bit sum matches by chance too often to stand alone.
                if checksum.is_some_and(|field| field.kind == "byte_sum16") && boundary == "none" && !packed_ok {
                    continue;
                }
                // Without a checksum, a boundary alone is too common: also need packed bytes and a decoded size.
                if checksum.is_none() && !(packed_ok && !decoded.is_empty()) {
                    continue;
                }
                let mut checks = vec!["size_field_within_range"];
                if checksum.is_some() {
                    checks.push("checksum_verified_over_payload");
                }
                if boundary != "none" {
                    checks.push(if boundary == "range_end" {
                        "payload_end_at_range_end"
                    } else {
                        "payload_end_at_fill_run"
                    });
                }
                if packed_ok {
                    checks.push("payload_entropy_packed");
                }
                if !decoded.is_empty() {
                    checks.push("decoded_size_word_present");
                }
                // Parts laid end to end: an (offset, length) pair whose offset is also an earlier part's size ends at
                // the total, which a single word may not state.
                let sums: Vec<SizeSum> = decoded
                    .iter()
                    .filter_map(|first| {
                        let at = usize::try_from(first.offset - offset).ok()?;
                        let second = read(bytes, at + 4, big).filter(|_| at + 8 <= payload && at + 4 != size_at)?;
                        let value = u64::from(first.value) + u64::from(second);
                        let repeated =
                            decoded.iter().any(|other| other.offset < first.offset && other.value == first.value);
                        // A round first word is a version or flags word as often as a size.
                        (repeated
                            && first.value & 0xffff != 0
                            && second > 0
                            && second < first.value
                            && value <= u64::from(size) * MAX_RATIO)
                            .then_some(SizeSum { offset: first.offset, words: [first.value, second], value })
                    })
                    .collect();
                // A round word (low half zero) is a version or flags word as often as a size.
                decoded.sort_by_key(|word| word.value & 0xffff == 0);
                let rank = u8::from(checksum.is_some()) * 4 + u8::from(boundary != "none") * 2 + u8::from(packed_ok);
                let header =
                    checksum.map_or(size_at as u64 + offset, |field| field.offset.min(offset + size_at as u64));
                let candidate = ContainerCandidate {
                    header_offset: header,
                    payload_offset: offset + payload as u64,
                    payload_length: u64::from(size),
                    payload_entropy_bits_per_byte: (packed * 100.0).round() / 100.0,
                    byte_order: if big { "big" } else { "little" },
                    size_field: HeaderWord { offset: offset + size_at as u64, value: size },
                    checksum_field: checksum,
                    payload_end: boundary,
                    payload_codec: crate::compression_probe::framed_codec(&bytes[payload..])
                        .map(crate::decode_codecs::name),
                    decoded_size_candidates: decoded,
                    decoded_size_sums: sums,
                    decode: None,
                    dictionary_fill_unproven: false,
                    other_header_words: others,
                    checks_passed: checks,
                };
                if best.as_ref().is_none_or(|(kept, _)| rank > *kept) {
                    best = Some((rank, candidate));
                }
            }
        }
    }
    best.map(|(_, candidate)| candidate)
}

/// A header word in `window..payload`, other than the size word, equal to a checksum of `payload..end`.
/// Words are read at the size word's alignment; 16-bit sums at every even offset from it. A 32-bit sum is
/// preferred to a CRC-32 and both to a 16-bit sum, which is weaker evidence.
#[allow(clippy::too_many_arguments)]
fn checksum(
    bytes: &[u8],
    offset: u64,
    window: usize,
    payload: usize,
    size_at: usize,
    end: usize,
    sums: &Sums,
    big: bool,
    try_crc: bool,
) -> Option<ChecksumField> {
    let sum = sums.range(payload, end);
    let fields = || (window..payload).step_by(2).filter(|&at| at + 4 <= size_at || at >= size_at + 4);
    let field = |at: usize, kind, value: u32| ChecksumField { offset: offset + at as u64, kind, value: value.into() };
    let word_equal = |value: u32| {
        fields().filter(|&at| (at - window).is_multiple_of(4)).find(|&at| read(bytes, at, big) == Some(value))
    };
    if sum > 0xffff
        && let Some(at) = word_equal(sum)
    {
        return Some(field(at, "byte_sum32", sum));
    }
    if try_crc
        && let Some(crc) = sums.crc32(payload, end)
        && let Some(at) = word_equal(crc)
    {
        return Some(field(at, "crc32", crc));
    }
    fields()
        .find(|&at| at + 2 <= payload && read16(bytes, at, big) == Some(sum as u16) && sum as u16 > 0xff)
        .map(|at| field(at, "byte_sum16", u32::from(sum as u16)))
}

/// Decodes one search may try, and the time they share.
const MAX_DECODES: usize = 32;
const DECODE_DEADLINE: Duration = Duration::from_secs(1);
/// Decoded sizes tried per payload.
const MAX_SIZES: usize = 4;

/// Fills in [`ContainerCandidate::decode`] for the payloads of `bytes`, which start at `offset` of the file: those a
/// checksum verifies first, within a budget.
pub(crate) fn decode(bytes: &[u8], offset: u64, candidates: &mut [ContainerCandidate]) {
    let deadline = Instant::now() + DECODE_DEADLINE;
    let mut left = MAX_DECODES;
    let mut try_decode = |input: &[u8], codec: ContentCodec, size: usize, fill: u8| {
        left = left.checked_sub(1)?;
        let options = DecodeOptions {
            expected_output_size: size,
            max_output_size: MAX_DECODE_OUTPUT_BYTES,
            max_expansion_ratio: MAX_DECODE_EXPANSION_RATIO,
            max_steps: crate::decode_content::MAX_DECODE_STEPS,
        };
        let decoder = crate::decode_codecs::provider(codec, None, default_initial_write_offset(codec), fill).ok()?;
        let decoded = decoder.decode(input, &options, &mut || Instant::now() >= deadline).ok()?;
        (decoded.consumed == input.len() && decoded.bytes.len() == size).then_some(decoded.bytes)
    };
    let mut order: Vec<&mut ContainerCandidate> = candidates.iter_mut().collect();
    order.sort_by_key(|candidate| candidate.checksum_field.is_none());
    for candidate in order {
        if candidate.payload_length > MAX_DECODE_INPUT_BYTES as u64 {
            continue;
        }
        let start = (candidate.payload_offset - offset) as usize;
        let input = &bytes[start..start + candidate.payload_length as usize];
        let words = candidate.decoded_size_candidates.iter().map(|word| u64::from(word.value));
        let sizes: Vec<usize> = words
            .take(MAX_SIZES)
            .chain(candidate.decoded_size_sums.iter().map(|sum| sum.value).take(1))
            .filter(|&size| size <= MAX_DECODE_OUTPUT_BYTES as u64)
            .map(|size| size as usize)
            .collect();
        let framed = crate::compression_probe::framed_codec(input);
        let codecs = framed.map_or(vec![ContentCodec::Lz4Block, ContentCodec::Lzss4k], |codec| vec![codec]);
        let tries = codecs.iter().flat_map(|&codec| sizes.iter().map(move |&size| (codec, size)));
        for (codec, size) in tries {
            let Some(output) = try_decode(input, codec, size, 0) else { continue };
            let ring = codec == ContentCodec::Lzss4k;
            // Read from the ring's initial content, a fill of spaces (the other common one) gives other bytes.
            candidate.dictionary_fill_unproven =
                ring && try_decode(input, codec, size, b' ').is_none_or(|other| other != output);
            candidate.decode = Some(DecodeArguments {
                codec,
                offset: candidate.payload_offset,
                length: candidate.payload_length,
                expected_output_size: size,
                initial_write_offset: ring.then(|| default_initial_write_offset(codec)),
                dictionary_fill: ring.then_some(0),
                lzss: None,
                timeout_ms: None,
            });
            break;
        }
    }
}

impl ContainerCandidate {
    /// What the header's words are and what to do with the payload, a statement each.
    pub fn evidence(&self) -> Vec<String> {
        let mut evidence = vec![
            "header-checked compressed-component candidate: header words are consistent with the bytes after them"
                .to_owned(),
            format!(
                "{}-endian word at {:#x} equals the {}-byte payload length from {:#x}",
                self.byte_order, self.size_field.offset, self.payload_length, self.payload_offset
            ),
        ];
        if let Some(field) = &self.checksum_field {
            evidence
                .push(format!("word at {:#x} equals the payload's {} {:#x}", field.offset, field.kind, field.value));
        }
        match self.payload_end {
            "none" => {}
            end => evidence.push(format!("the payload ends at a boundary ({end})")),
        }
        evidence.push(format!("payload entropy {:.2} bits/byte", self.payload_entropy_bits_per_byte));
        if let Some(arguments) = &self.decode {
            evidence.push(format!(
                "the payload decodes to exactly {} bytes: decode_file_range or write_decoded_range with {}{}; \
             probe_compression over the same range also ranks load addresses for the decoded bytes",
                arguments.expected_output_size,
                serde_json::to_string(arguments).unwrap_or_default(),
                if self.dictionary_fill_unproven {
                    "; its first copies read the ring's fill, so another dictionary_fill gives other bytes: \
                 probe_compression lists the alternatives"
                } else {
                    ""
                }
            ));
        } else if let Some(codec) = self.payload_codec {
            evidence.push(format!(
                "the payload starts with a {codec} stream header: decode_file_range with codec {codec}, offset {:#x}, \
             length {} (a wrong expected_output_size is refused with the decoded size)",
                self.payload_offset, self.payload_length
            ));
        }
        if self.decode.is_none()
            && let Some(word) = self.decoded_size_candidates.first()
        {
            evidence.push(format!(
                "word at {:#x} ({}) is a candidate decoded size for probe_compression or decode_file_range; a declared \
             size can leave out data the stream also holds (bytes after an Intel HEX end record, say), so a decode \
             refused for its size names the real one to retry with",
                word.offset, word.value
            ));
        }
        if self.decode.is_none()
            && let Some(sum) = self.decoded_size_sums.first()
        {
            evidence.push(format!(
                "the adjacent words at {:#x} ({} and {}) sum to {}: an offset and a length, the first also an earlier \
             part's size, so the parts may end at the sum; try it after the single words",
                sum.offset, sum.words[0], sum.words[1], sum.value
            ));
        }
        evidence
    }
}

/// The layout hint for a candidate.
pub(crate) fn hint(candidate: ContainerCandidate) -> LayoutHint {
    let evidence = candidate.evidence();
    LayoutHint {
        kind: "compressed_component_candidate",
        offset: candidate.header_offset,
        evidence,
        cortex_m: None,
        container: Some(candidate),
        structure: None,
    }
}

#[cfg(test)]
#[path = "layout_containers_tests.rs"]
mod tests;
