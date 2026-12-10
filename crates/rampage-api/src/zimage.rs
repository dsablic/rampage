//! The ARM Linux `zImage`: a self-decompressing wrapper whose header (magic 0x016f2818 at 0x24) gives the image's
//! extent, around a compressed kernel `Image` (the "piggy" payload). The payload is found by its stream magic,
//! decoded within a budget to learn its end, its decoded size and the kernel's version banner, and offered as
//! `decode_file_range` arguments.

use std::time::{Duration, Instant};

use rampage_decode::DecodeOptions;
use serde::Serialize;

use crate::ContentCodec;

pub(crate) const ZIMAGE_MAGIC_AT: usize = 0x24;
pub(crate) const ZIMAGE_MAGIC: u32 = 0x016f_2818;
/// A larger header extent is not a kernel's: zImages are a few MiB to a few tens of MiB.
const MAX_ZIMAGE_BYTES: u64 = 64 << 20;
const LITTLE_ENDIAN_FLAG: u32 = 0x0403_0201;
const BIG_ENDIAN_FLAG: u32 = 0x0102_0304;
/// A kernel decoded only to read its banner and size may be this large.
const MAX_KERNEL_BYTES: usize = 96 << 20;
/// The time one `scan` or guidance call spends decoding payloads, across every image it finds.
const DECODE_DEADLINE: Duration = Duration::from_secs(5);
const BANNER: &[u8] = b"Linux version ";

/// A payload's stream magic and what it is called; `codec` is set when `decode_file_range` decodes it.
struct Magic {
    bytes: &'static [u8],
    name: &'static str,
    codec: Option<ContentCodec>,
}

const MAGICS: [Magic; 6] = [
    Magic { bytes: &[0x1f, 0x8b, 0x08], name: "gzip", codec: Some(ContentCodec::Gzip) },
    Magic { bytes: &[0x89, b'L', b'Z', b'O', 0, 0x0d, 0x0a, 0x1a, 0x0a], name: "lzo", codec: Some(ContentCodec::Lzop) },
    Magic { bytes: &[0x02, 0x21, 0x4c, 0x18], name: "lz4", codec: Some(ContentCodec::Lz4Frame) },
    Magic { bytes: &[0xfd, b'7', b'z', b'X', b'Z', 0], name: "xz", codec: Some(ContentCodec::Xz) },
    Magic { bytes: &[0x28, 0xb5, 0x2f, 0xfd], name: "zstd", codec: None },
    // LZMA "alone" headers as the kernel writes them: properties 0x5d, a 2^n dictionary, unknown size.
    Magic { bytes: &[0x5d, 0, 0], name: "lzma", codec: Some(ContentCodec::Lzma) },
];

#[derive(Debug, Clone, Serialize)]
pub struct ZImage {
    /// File offset of the zImage header's start (the `zImage` begins here; its magic is 0x24 further).
    pub offset: u64,
    pub endianness: &'static str,
    /// The header's start and end words: the load address it was linked for (often zero: position independent)
    /// and the end of the image.
    pub start_address: u32,
    pub end_address: u32,
    /// `end_address - start_address`: the image's size, payload and decompressor included.
    pub size: u64,
    /// File offset of a device tree appended after the image, as `CONFIG_ARM_APPENDED_DTB` kernels boot with.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub appended_dtb: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<Payload>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Payload {
    /// The decompressor the kernel was built with: gzip, lzo, lz4, xz, zstd or lzma.
    pub compression: &'static str,
    /// File offset of the compressed stream.
    pub offset: u64,
    /// Compressed bytes through the stream's end, when it was decoded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub length: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decoded_size: Option<u64>,
    /// Whether the 32-bit little-endian size the kernel build appends after the stream agrees with the decode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_word_agrees: Option<bool>,
    /// The `Linux version ...` banner from the decoded kernel.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kernel_version: Option<String>,
    /// Ready `decode_file_range`/`write_decoded_range` arguments, when the stream decodes within their limits.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decode_arguments: Option<serde_json::Value>,
}

fn le32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// The `zImage` whose header starts at `offset` of `bytes`, where the magic word is. Payloads are decoded until
/// `deadline`, and only located after it.
pub(crate) fn parse_at(bytes: &[u8], offset: usize, file_offset: u64, deadline: Instant) -> Option<ZImage> {
    let header = bytes.get(offset..)?;
    if le32(header, ZIMAGE_MAGIC_AT)? != ZIMAGE_MAGIC {
        return None;
    }
    let start_address = le32(header, 0x28)?;
    let end_address = le32(header, 0x2c)?;
    let size = u64::from(end_address.checked_sub(start_address)?);
    if size <= 0x30 || size > MAX_ZIMAGE_BYTES {
        return None;
    }
    let mut notes = Vec::new();
    let endianness = match le32(header, 0x30) {
        Some(LITTLE_ENDIAN_FLAG) => "little",
        Some(BIG_ENDIAN_FLAG) => "big",
        // Kernels before 3.x have no endianness word.
        _ => "little (no endianness word)",
    };
    let available = header.len() as u64;
    if size > available {
        notes.push(format!("the header gives {size:#x} bytes but only {available:#x} follow it: truncated"));
    }
    let image = &header[..usize::try_from(size.min(available)).ok()?];
    let appended_dtb = header
        .get(image.len()..image.len() + 4)
        .filter(|magic| *magic == [0xd0, 0x0d, 0xfe, 0xed])
        .map(|_| file_offset + size);
    let payload = find_payload(image, file_offset, deadline, &mut notes);
    if payload.is_none() {
        notes.push("no compressed payload with a known stream magic was found inside the image".to_owned());
    }
    Some(ZImage { offset: file_offset, endianness, start_address, end_address, size, appended_dtb, payload, notes })
}

/// Every `zImage` header in `bytes`, at most `limit`; offsets are reported from `base`.
pub(crate) fn scan(bytes: &[u8], base: u64, limit: usize) -> Vec<ZImage> {
    let pattern = ZIMAGE_MAGIC.to_le_bytes();
    let deadline = Instant::now() + DECODE_DEADLINE;
    let mut found = Vec::new();
    let mut at = 0;
    while found.len() < limit {
        let Some(hit) = bytes.get(at..).and_then(|rest| rest.windows(4).position(|window| window == pattern)) else {
            break;
        };
        let magic = at + hit;
        at = magic + 1;
        if let Some(start) = magic.checked_sub(ZIMAGE_MAGIC_AT)
            && let Some(image) = parse_at(bytes, start, base + start as u64, deadline)
        {
            at = start + usize::try_from(image.size).unwrap_or(usize::MAX).max(1);
            found.push(image);
        }
    }
    found
}

/// The first stream inside `image` (past its header) that decodes or, for a compressor `decode_file_range` does not
/// decode (zstd), the first with its magic. A stream with a decodable magic that did not decode (or was not tried,
/// past `deadline`) is reported as located when nothing decodes. A three-byte LZMA header is weak evidence: it is
/// decoded only with an unknown size (it must then end on its end marker), and one that does not decode is kept only
/// when nothing else is found.
fn find_payload(image: &[u8], file_offset: u64, deadline: Instant, notes: &mut Vec<String>) -> Option<Payload> {
    let mut lzma: Option<(Payload, String)> = None;
    let mut located: Option<(Payload, String)> = None;
    for at in 0x30..image.len() {
        for magic in &MAGICS {
            if !image[at..].starts_with(magic.bytes) {
                continue;
            }
            let payload = Payload {
                compression: magic.name,
                offset: file_offset + at as u64,
                length: None,
                decoded_size: None,
                size_word_agrees: None,
                kernel_version: None,
                decode_arguments: None,
            };
            let weak = magic.name == "lzma";
            // Three header bytes are weak evidence: only a header as the kernel build writes it (an unknown size,
            // so the stream must end on its end marker) is decoded; any other is kept as a last resort, located.
            if weak && crate::decode_lzma::alone_size(&image[at..]).is_some() {
                lzma.get_or_insert((
                    payload,
                    "located, but its header states a size, which kernel builds do not write".to_owned(),
                ));
                continue;
            }
            match magic.codec {
                Some(_) if Instant::now() >= deadline => {
                    let reason = format!("not decoded: the {} s decode budget was spent", DECODE_DEADLINE.as_secs());
                    if weak {
                        lzma.get_or_insert((payload, reason));
                        continue;
                    }
                    let (payload, reason) = located.unwrap_or((payload, reason));
                    notes.push(format!("the {} payload at {:#x} is {reason}", payload.compression, payload.offset));
                    return Some(payload);
                }
                Some(codec) => match decode(codec, &image[at..], payload.clone(), deadline, notes) {
                    Ok(decoded) => return Some(decoded),
                    Err(reason) if weak => {
                        lzma.get_or_insert((payload, reason));
                    }
                    Err(reason) => {
                        located.get_or_insert((payload, reason));
                    }
                },
                None => return Some(undecoded(payload, notes)),
            }
        }
    }
    if let Some((payload, reason)) = located.or(lzma) {
        notes.push(format!("the {} payload at {:#x} is {reason}", payload.compression, payload.offset));
        return Some(payload);
    }
    None
}

fn undecoded(payload: Payload, notes: &mut Vec<String>) -> Payload {
    notes.push(format!(
        "the payload looks {0}-compressed; decode_file_range does not decode {0} yet, so it is located but not \
         decoded",
        payload.compression
    ));
    payload
}

/// `payload` with what decoding its stream showed, or why it did not decode.
fn decode(
    codec: ContentCodec,
    stream: &[u8],
    mut payload: Payload,
    deadline: Instant,
    notes: &mut Vec<String>,
) -> Result<Payload, String> {
    let decoder = crate::decode_codecs::provider(codec, None, 0, 0).map_err(|error| error.to_string())?;
    let options = DecodeOptions {
        expected_output_size: 0,
        max_output_size: MAX_KERNEL_BYTES,
        max_expansion_ratio: crate::decode_content::MAX_DECODE_EXPANSION_RATIO,
        max_steps: (MAX_KERNEL_BYTES as u64) * 2,
    };
    let decoded =
        decoder.decode(stream, &options, &mut || Instant::now() >= deadline).map_err(|error| match error {
            rampage_decode::DecodeError::Cancelled => {
                format!("not decoded: decoding ran past the {} s budget", DECODE_DEADLINE.as_secs())
            }
            rampage_decode::DecodeError::OutputLimitExceeded => {
                format!("not decoded: it decodes past {} MiB", MAX_KERNEL_BYTES >> 20)
            }
            error => format!("located, but it does not decode ({error})"),
        })?;
    let length = decoded.consumed;
    payload.length = Some(length as u64);
    payload.decoded_size = Some(decoded.bytes.len() as u64);
    // gzip's trailer already holds the size, which decoding checked; the other compressors have it appended.
    payload.size_word_agrees =
        le32(stream, length).filter(|_| codec != ContentCodec::Gzip).map(|size| size as usize == decoded.bytes.len());
    payload.kernel_version = banner(&decoded.bytes);
    if length <= crate::MAX_DECODE_INPUT_BYTES && decoded.bytes.len() <= crate::MAX_DECODE_OUTPUT_BYTES {
        payload.decode_arguments = Some(serde_json::json!({
            "codec": crate::decode_codecs::name(codec),
            "offset": format!("{:#x}", payload.offset),
            "length": length,
            "expected_output_size": decoded.bytes.len(),
        }));
    } else {
        notes.push(format!(
            "the payload ({length} bytes, {} decoded) is past decode_file_range's limits (8 MiB in, 16 MiB out)",
            decoded.bytes.len()
        ));
    }
    Ok(payload)
}

/// The kernel's `Linux version ...` banner, up to its line end.
fn banner(kernel: &[u8]) -> Option<String> {
    let at = kernel.windows(BANNER.len()).position(|window| window == BANNER)?;
    let line = &kernel[at..];
    let end = line.iter().take(256).position(|&byte| byte == b'\n' || byte == 0 || !(0x20..0x7f).contains(&byte));
    Some(String::from_utf8_lossy(&line[..end.unwrap_or(line.len().min(256))]).into_owned())
}

/// One evidence line per fact, for a `file_layout` hint and for guidance.
pub(crate) fn evidence(image: &ZImage) -> Vec<String> {
    let mut lines = vec![format!(
        "ARM Linux zImage, {} endian: header start {:#x}, end {:#x} ({:#x} bytes)",
        image.endianness, image.start_address, image.end_address, image.size
    )];
    if let Some(payload) = &image.payload {
        let mut line = format!("{}-compressed kernel at {:#x}", payload.compression, payload.offset);
        if let (Some(length), Some(size)) = (payload.length, payload.decoded_size) {
            line += &format!(", {length} bytes decoding to {size}");
            if payload.size_word_agrees == Some(true) {
                line += " (the appended size word agrees)";
            }
        }
        lines.push(line);
        if let Some(version) = &payload.kernel_version {
            lines.push(version.clone());
        }
        if let Some(arguments) = &payload.decode_arguments {
            lines.push(format!("decode_file_range or write_decoded_range with {arguments}"));
        }
    }
    if let Some(dtb) = image.appended_dtb {
        lines.push(format!("a device tree is appended at {dtb:#x}"));
    }
    lines.extend(image.notes.iter().cloned());
    lines
}

/// Guidance for a file that is a `zImage` rather than an executable the loaders open.
pub(crate) fn guidance(bytes: &[u8]) -> Option<String> {
    let image = parse_at(bytes, 0, 0, Instant::now() + DECODE_DEADLINE)?;
    Some(format!(
        "The file is an ARM Linux zImage, a decompressor around a compressed kernel, not an executable the loaders \
         open: {}. Decode the kernel to a file with write_decoded_range; the decoded Image is raw ARM code with no \
         header.",
        evidence(&image).join("; ")
    ))
}

#[cfg(test)]
#[path = "zimage_tests.rs"]
mod tests;
