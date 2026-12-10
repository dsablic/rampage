//! Update containers `file_layout` recognises at the start of its range, each with what opens or decodes its
//! contents: a DfuSe file (a `raw` selector per element at its load address), a plain DFU suffix, an IFF-style
//! chunked container (its chunks, and the codec a chunk's payload starts with) and a run of MIDI SysEx messages
//! (their framing, and `decode_file_range` arguments for the `sysex` codec), and load-record streams (a `raw`
//! selector per stream).

use rampage_loaders::dfu::{DfuSeElement, DfuSeImage};
use rampage_loaders::iff::IffContainer;
use rampage_loaders::sysex::SysexStream;
use serde::Serialize;
use serde_json::{Value, json};

use crate::decode_content::MAX_DECODE_INPUT_BYTES;
use crate::file_layout::LayoutHint;

/// A recognised container's parsed structure, on its hint.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum LayoutStructure {
    Dfuse(DfuSeImage),
    Iff(IffContainer),
    Sysex(SysexStream),
}

/// The shortest chunk payload whose stream header is named.
const MIN_STREAM_PAYLOAD: usize = 64;

fn hint(kind: &'static str, offset: u64, evidence: Vec<String>, structure: LayoutStructure) -> LayoutHint {
    LayoutHint { kind, offset, evidence, cortex_m: None, container: None, structure: Some(structure) }
}

/// Whether `data`, loaded at `address`, starts with a Cortex-M vector table: an initial SP word-aligned in SRAM
/// (or CCM) and an odd reset handler inside the data, with most of the next 14 words zero or odd addresses in it.
pub(crate) fn cortex_m_table_at_start(data: &[u8], address: u64) -> bool {
    let end = address + data.len() as u64;
    let inside = |value: u32| value & 1 == 1 && (address..end).contains(&u64::from(value & !1));
    crate::file_layout::cortex_m_table(data, 0, inside).is_some()
}

/// The `raw` selector that opens a DfuSe element at its load address: Cortex-M with its vector table when the
/// element starts with one, else without a profile (the caller names the processor). `data` is the element's bytes.
pub(crate) fn element_selector(element: &DfuSeElement, data: &[u8]) -> Value {
    let length = u64::from(element.size).min(rampage_loaders::MAX_RAW_NATIVE_BYTES as u64);
    let mut selector = json!({
        "offset": format!("{:#x}", element.data_offset),
        "length": length,
        "base_address": format!("{:#x}", element.address),
    });
    if cortex_m_table_at_start(data, u64::from(element.address)) {
        selector["profile"] = json!("cortex-m");
        selector["vector_table"] = json!(true);
    }
    selector
}

/// One line per element: where it loads and the selector that opens it. `bytes` start at file offset `offset`.
pub(crate) fn dfuse_evidence(image: &DfuSeImage, bytes: &[u8], offset: u64) -> Vec<String> {
    let mut lines = vec![format!(
        "DfuSe v{} image of {} target{}, {} bytes before the suffix",
        image.version,
        image.targets.len(),
        if image.targets.len() == 1 { "" } else { "s" },
        image.image_size
    )];
    for (target, element) in image.elements() {
        let start = usize::try_from(element.data_offset - offset).unwrap_or(usize::MAX);
        let data = bytes.get(start..start.saturating_add(element.size as usize).min(bytes.len())).unwrap_or_default();
        let selector = element_selector(element, data);
        lines.push(format!(
            "target alt {}{}: {:#x} bytes at file offset {:#x} load at {:#x}; open with \"raw\":{}{}",
            target.alternate_setting,
            target.name.as_ref().map_or_else(String::new, |name| format!(" ({name:?})")),
            element.size,
            element.data_offset,
            element.address,
            if selector.get("profile").is_some() {
                selector.to_string()
            } else {
                let mut shown = selector.clone();
                shown["profile"] = json!("<processor>");
                format!("{shown} (no Cortex-M vector table at its start: name the processor)")
            },
            if u64::from(element.size) > rampage_loaders::MAX_RAW_NATIVE_BYTES as u64 {
                " (length capped)"
            } else {
                ""
            }
        ));
    }
    if let Some(suffix) = &image.suffix {
        lines.push(suffix.note());
    }
    lines.extend(image.notes.iter().cloned());
    lines
}

/// The hints for the containers that start `bytes` (read from file `offset` of a `source_size`-byte file).
pub(crate) fn hints(bytes: &[u8], offset: u64, source_size: u64) -> Vec<LayoutHint> {
    let mut hints = Vec::new();
    if let Some(image) = rampage_loaders::dfu::parse_dfuse(bytes, offset) {
        hints.push(hint("dfuse_image", offset, dfuse_evidence(&image, bytes, offset), LayoutStructure::Dfuse(image)));
    } else if offset + bytes.len() as u64 == source_size
        && offset == 0
        && let Some(suffix) = rampage_loaders::dfu::suffix_at(bytes, bytes.len(), 0).filter(|suffix| suffix.crc_valid)
    {
        hints.push(LayoutHint {
            kind: "dfu_suffix",
            offset: suffix.offset,
            evidence: vec![format!(
                "DFU suffix (VID {:#06x}, PID {:#06x}, DFU {:#06x}) whose CRC-32 covers the file: the firmware is the \
                 {:#x} bytes before it, with no load address recorded",
                suffix.vendor_id, suffix.product_id, suffix.bcd_dfu, suffix.offset
            )],
            cortex_m: None,
            container: None,
            structure: None,
        });
    }
    if let Some(mut container) = rampage_loaders::iff::parse(bytes, offset) {
        let mut evidence = vec![format!(
            "{} container, {}-endian, form type {:?}, {} bytes, {} chunk{}",
            container.magic,
            container.byte_order,
            container.form_type,
            container.extent,
            container.chunk_count,
            if container.chunk_count == 1 { "" } else { "s" }
        )];
        for chunk in &mut container.chunks {
            let start = (chunk.payload_offset - offset) as usize;
            let payload = bytes.get(start..start.saturating_add(chunk.length as usize).min(bytes.len()));
            // A stream header alone is no stream: a short chunk of small words can pass for an LZMA header.
            chunk.payload_codec = payload
                .filter(|payload| payload.len() >= MIN_STREAM_PAYLOAD)
                .and_then(crate::compression_probe::framed_codec)
                .map(crate::decode_codecs::name);
            if let Some(codec) = chunk.payload_codec {
                evidence.push(format!(
                    "chunk {} payload ({:#x} bytes at {:#x}) starts with a {codec} stream: decode_file_range with codec \
                     {codec}, offset {:#x}, length {} (a wrong expected_output_size is refused with the decoded size)",
                    chunk.tag, chunk.length, chunk.payload_offset, chunk.payload_offset, chunk.length
                ));
            }
        }
        evidence.extend(container.notes.iter().cloned());
        hints.push(hint("iff_container", offset, evidence, LayoutStructure::Iff(container)));
    }
    if let Some(stream) = rampage_loaders::sysex::scan(bytes, offset) {
        let evidence = sysex_evidence(&stream, bytes);
        hints.push(hint("sysex_stream", offset, evidence, LayoutStructure::Sysex(stream)));
    }
    if let Some(evidence) = load_stream_evidence(bytes, offset) {
        hints.push(LayoutHint {
            kind: "load_record_stream",
            offset,
            evidence,
            cortex_m: None,
            container: None,
            structure: None,
        });
    }
    hints
}

/// Streams a load-record hint lists.
const MAX_LISTED_STREAMS: usize = 8;

/// One line per load stream starting `bytes` (one after another, each checked as `load_stream_blocks` does): its
/// entry, blocks, the address runs it loads, and the `raw` selector that maps it.
fn load_stream_evidence(bytes: &[u8], offset: u64) -> Option<Vec<String>> {
    let mut lines = Vec::new();
    let mut at = 0;
    while at < bytes.len() && lines.len() < MAX_LISTED_STREAMS {
        let Ok((blocks, length)) = rampage_loaders::raw_records::load_stream_blocks(&bytes[at..]) else { break };
        // The runs as `format: load_records` maps them, from the headers alone: a fill block's count is never
        // materialised here.
        let Some(runs) = rampage_loaders::raw_records::load_stream_extents(
            &blocks,
            rampage_loaders::raw_records::LOAD_STREAM_ALIGNMENT_GAP,
        )
        .filter(|runs| !runs.is_empty()) else {
            break;
        };
        let fills =
            blocks[1..].iter().filter(|block| block.flags & rampage_loaders::raw_records::BLOCK_FILL != 0).count();
        let shown: Vec<String> = runs.iter().take(6).map(|run| format!("{:#x}..{:#x}", run.start, run.end)).collect();
        let selector = json!({
            "profile": "<processor>",
            "format": "load_records",
            "offset": format!("{:#x}", offset + at as u64),
        });
        // A stream whose entry lies in none of its runs may be for another core (a DSP beside the ARM one).
        let entry = blocks[0].address;
        // An entry of 0 states none (the loader takes it as empty).
        let outside = if entry == 0 || runs.iter().any(|run| run.contains(&(entry & !1))) {
            ""
        } else {
            " (in none of its runs: the stream may be for another processor, such as a DSP core)"
        };
        lines.push(format!(
            "load-record stream at file offset {:#x}, {length} bytes: {} blocks ({fills} fill), entry \
             {entry:#x}{outside}, {} address run{} ({}{}); every 16-byte header's bytes XOR to zero and the blocks \
             end exactly at the stated length. Open with \"raw\":{selector}, the profile of the processor the \
             stream is for (on ARM an odd entry is Thumb; runs beyond the region cap are merged across their \
             smallest gaps)",
            offset + at as u64,
            blocks.len() - 1,
            runs.len(),
            if runs.len() == 1 { "" } else { "s" },
            shown.join(", "),
            if runs.len() > shown.len() { ", ..." } else { "" }
        ));
        at += length;
    }
    if lines.is_empty() {
        return None;
    }
    if at < bytes.len() && lines.len() < MAX_LISTED_STREAMS {
        lines.push(format!("{} bytes after the last stream are no load stream", bytes.len() - at));
    }
    Some(lines)
}

/// The framing facts, and decode_file_range arguments for each unpacking that fits the main command's messages.
/// Parts of a SysEx run listed in a hint whose run is over the decode input limit.
const MAX_LISTED_PARTS: usize = 4;

/// Whole messages of a SysEx run that one decode takes, and what they unpack to.
struct SysexPart {
    /// Relative to the run's start.
    offset: usize,
    length: usize,
    /// Messages that start with the prefix and hold a payload.
    messages: usize,
    /// Such messages too short for the header and trailer.
    short: usize,
    /// The `seven_bit_words` size, when every payload is a whole number of 5-byte groups.
    words: Option<usize>,
    eight: usize,
}

/// The run's messages in parts of at most [`MAX_DECODE_INPUT_BYTES`], walked again (the scan keeps no spans).
fn sysex_parts(stream: &SysexStream, bytes: &[u8], prefix: &[u8], framing: usize) -> Vec<SysexPart> {
    let run = &bytes[..(stream.length as usize).min(bytes.len())];
    let mut parts: Vec<SysexPart> = Vec::new();
    for (start, end) in rampage_loaders::sysex::messages(run) {
        let fits = parts.last().is_some_and(|part| end - part.offset <= MAX_DECODE_INPUT_BYTES);
        if !fits {
            parts.push(SysexPart { offset: start, length: 0, messages: 0, short: 0, words: Some(0), eight: 0 });
        }
        let part = parts.last_mut().expect("a part was pushed");
        part.length = end - part.offset;
        let message = &run[start..end];
        if !message.starts_with(prefix) {
            continue;
        }
        let Some(payload) = message.len().checked_sub(framing) else {
            part.short += 1;
            continue;
        };
        part.messages += 1;
        part.words = part.words.filter(|_| payload % 5 == 0).map(|size| size + payload / 5 * 4);
        part.eight += payload - payload.div_ceil(8);
    }
    parts
}

fn sysex_evidence(stream: &SysexStream, bytes: &[u8]) -> Vec<String> {
    let mut lines = vec![format!(
        "{} SysEx messages, {} bytes; every message starts {}; lengths {}..={} ({} distinct, most often {} bytes, {} times); \
         every payload byte is below 0x80 (7-bit packed)",
        stream.messages,
        stream.length,
        rampage_arch::hex::bytes(&stream.common_prefix),
        stream.min_length,
        stream.max_length,
        stream.distinct_lengths,
        stream.lengths[0].value,
        stream.lengths[0].messages
    )];
    if let Some(checksum) = stream.checksum {
        lines.push(format!(
            "the byte before each F7 is a {} checksum of the bytes from offset {} of the message",
            checksum.kind, checksum.from
        ));
    }
    // The payload starts after the command and a counter; the trailer is the checksum (when found) and F7.
    let prefix = stream.common_prefix.len();
    let command = usize::from(stream.main_command.is_some());
    let header = [stream.counter.map(|c| c.offset + c.width), stream.length_field.map(|f| f.offset + f.width)]
        .into_iter()
        .flatten()
        .fold(prefix + command, usize::max);
    if let Some(field) = stream.length_field {
        lines.push(format!(
            "bytes {}..{} of each message give its payload length ({} 7-bit order) in {}{}",
            field.offset,
            field.offset + field.width,
            field.order,
            field.unit.replace('_', " "),
            match field.unit {
                "groups_of_5" => ": 5-byte groups, so seven_bit_words fits",
                "eight_to_seven_bytes" => ": the unpacked size, so eight_to_seven fits",
                _ => "",
            }
        ));
    }
    if let Some(counter) = stream.counter {
        lines.push(format!(
            "bytes {}..{} of each message count messages ({} 7-bit order): the payload follows them",
            counter.offset,
            counter.offset + counter.width,
            counter.order
        ));
    }
    let trailer = if stream.checksum.is_some() { 2 } else { 1 };
    let mut message_prefix = stream.common_prefix.clone();
    message_prefix.extend(stream.main_command);
    let parts = sysex_parts(stream, bytes, &message_prefix, header + trailer);
    let messages: usize = parts.iter().map(|part| part.messages).sum();
    let arguments = |part: &SysexPart, unpack: &str, size: usize| {
        json!({
            "codec": "sysex",
            "offset": stream.offset + part.offset as u64,
            "length": part.length,
            "expected_output_size": size,
            "sysex": {
                "header_length": header,
                "trailer_length": trailer,
                "unpack": unpack,
                "message_prefix": rampage_arch::hex::bytes(&message_prefix),
            },
        })
    };
    let words = parts.iter().all(|part| part.words.is_some());
    let skipped: usize = parts.iter().map(|part| part.short).sum();
    let skipped = match skipped {
        0 => String::new(),
        n => format!("; {n} shorter than header and trailer carry no payload and are skipped"),
    };
    if messages == 0 {
        lines.push(format!(
            "no message starting {} holds a payload past a {header}-byte header and {trailer}-byte trailer{skipped}",
            rampage_arch::hex::bytes(&message_prefix)
        ));
    } else if let [part] = parts.as_slice() {
        lines.push(format!(
            "{messages} messages start {} (header {header} bytes, trailer {trailer}{skipped}): decode_file_range \
             with {}{}; or eight_to_seven_lsb, or none for the payloads as they are. Which unpacking applies is the \
             device's: check the output (a checksum or size in the last message, strings, a vector table)",
            rampage_arch::hex::bytes(&message_prefix),
            part.words.map_or_else(String::new, |size| format!(
                "{} (5 bytes to one 32-bit word) or ",
                arguments(part, "seven_bit_words", size)
            )),
            arguments(part, "eight_to_seven", part.eight)
        ));
    } else {
        let unpack = if words { "seven_bit_words" } else { "eight_to_seven" };
        let listed: Vec<String> = parts
            .iter()
            .take(MAX_LISTED_PARTS)
            .map(|part| arguments(part, unpack, part.words.filter(|_| words).unwrap_or(part.eight)).to_string())
            .collect();
        lines.push(format!(
            "{messages} messages start {} (header {header} bytes, trailer {trailer}{skipped}); the run is over \
             decode_file_range's and write_decoded_range's {} MiB input limit, so decode it in {} parts that end at \
             message boundaries, each with {unpack} (or eight_to_seven_lsb, or none), and join the outputs: {}{}",
            rampage_arch::hex::bytes(&message_prefix),
            MAX_DECODE_INPUT_BYTES >> 20,
            parts.len(),
            listed.join(", "),
            match parts.get(MAX_LISTED_PARTS) {
                Some(next) => format!(
                    ", and {} more from offset {:#x}",
                    parts.len() - MAX_LISTED_PARTS,
                    stream.offset + next.offset as u64
                ),
                None => String::new(),
            }
        ));
    }
    lines
}
