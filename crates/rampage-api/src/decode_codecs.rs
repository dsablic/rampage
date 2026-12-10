//! The codecs `decode_file_range` and `probe_compression` name, and their explicit parameters.

use rampage_decode::{
    Decoder, FlagOrder, LZO1X_WINDOW, Lz4Block, Lz4Frame, Lzo1x, Lzop, Lzss, Lzss4k, OffsetMode, ReferenceLayout,
};
use serde::Serialize;

use crate::ApiError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, Serialize, schemars::JsonSchema)]
pub enum ContentCodec {
    /// The classic 4 KiB ring variant; only `initial_write_offset` and `dictionary_fill` vary.
    #[serde(rename = "lzss-4k")]
    Lzss4k,
    /// LZSS with every variant parameter explicit in `lzss`.
    #[serde(rename = "lzss")]
    Lzss,
    /// The LZ4 block format (no frame header).
    #[serde(rename = "lz4-block")]
    Lz4Block,
    #[serde(rename = "lz4-frame")]
    Lz4Frame,
    #[serde(rename = "lzo1x")]
    Lzo1x,
    #[serde(rename = "lzop")]
    Lzop,
    #[serde(rename = "gzip")]
    Gzip,
    // zlib (RFC 1950), LZMA alone (.lzma, 13-byte header), raw LZMA2 chunks and xz; schema text costs every Raw
    // tool's catalog entry, so the variants are described in decode_file_range's description instead.
    #[serde(rename = "zlib")]
    Zlib,
    #[serde(rename = "lzma")]
    Lzma,
    #[serde(rename = "lzma2")]
    Lzma2,
    #[serde(rename = "xz")]
    Xz,
    // MIDI SysEx payloads unpacked from 7 bits; its `sysex` parameters are decode_file_range's and
    // write_decoded_range's only (a Raw tool's `decode` refuses it), and file_layout's sysex_stream hint gives them.
    #[serde(rename = "sysex")]
    Sysex,
}

impl ContentCodec {
    /// Whether the stream carries its own end, so decoding stops there rather than at an asserted size.
    pub fn self_terminating(self) -> bool {
        matches!(
            self,
            Self::Lz4Frame
                | Self::Lzo1x
                | Self::Lzop
                | Self::Gzip
                | Self::Zlib
                | Self::Lzma
                | Self::Lzma2
                | Self::Xz
                | Self::Sysex
        )
    }
}

impl std::str::FromStr for ContentCodec {
    type Err = String;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "lzss-4k" => Ok(Self::Lzss4k),
            "lzss" => Ok(Self::Lzss),
            "lz4-block" => Ok(Self::Lz4Block),
            "lz4-frame" => Ok(Self::Lz4Frame),
            "lzo1x" => Ok(Self::Lzo1x),
            "lzop" => Ok(Self::Lzop),
            "gzip" => Ok(Self::Gzip),
            "zlib" => Ok(Self::Zlib),
            "lzma" => Ok(Self::Lzma),
            "lzma2" => Ok(Self::Lzma2),
            "xz" => Ok(Self::Xz),
            "sysex" => Ok(Self::Sysex),
            _ => {
                Err("unsupported decoder; select lzss-4k, lzss, lz4-block, lz4-frame, lzo1x, lzop, gzip, zlib, lzma, \
                      lzma2, xz or sysex explicitly"
                    .into())
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LzssFlagOrder {
    /// The least-significant flag bit describes the first token.
    LsbFirst,
    MsbFirst,
}

/// How a reference's two bytes `b0 b1` split into an offset of `window_bits` bits and a length of the rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LzssReferenceLayout {
    /// Offset is `b0` plus the high bits of `b1` above it; length is the low bits of `b1`.
    SplitByte,
    /// Little-endian 16-bit word, offset in the low bits.
    Le16OffsetLow,
    /// Little-endian 16-bit word, length in the low bits.
    Le16LengthLow,
    /// Big-endian 16-bit word, offset in the low bits.
    Be16OffsetLow,
    /// Big-endian 16-bit word, length in the low bits.
    Be16LengthLow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LzssOffsetMode {
    /// Absolute position in a ring of 2^window_bits bytes, filled with `dictionary_fill` and written from
    /// `initial_write_offset`.
    RingPosition,
    /// Distance back from the next output byte.
    Distance,
    /// Distance back minus one.
    DistanceMinusOne,
}

/// Every LZSS variant parameter, explicit. Flag bytes carry eight tokens; literals are one byte; references are
/// two bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LzssParameters {
    /// Offset bits, 10..=13 (a 1, 2, 4 or 8 KiB window); the length field has the other 16 - window_bits bits.
    #[schemars(range(min = 10, max = 13))]
    pub window_bits: u8,
    /// Added to the length field, 2 or 3.
    #[schemars(range(min = 2, max = 3))]
    pub min_match: u8,
    pub flag_order: LzssFlagOrder,
    /// The flag bit value, 0 or 1, that means a literal.
    #[schemars(range(min = 0, max = 1))]
    pub literal_bit: u8,
    pub reference_layout: LzssReferenceLayout,
    pub offset_mode: LzssOffsetMode,
}

impl LzssParameters {
    pub(crate) fn provider(self, initial_write_offset: u16, dictionary_fill: u8) -> Lzss {
        Lzss {
            window_bits: self.window_bits,
            min_match: self.min_match,
            flag_order: match self.flag_order {
                LzssFlagOrder::LsbFirst => FlagOrder::LsbFirst,
                LzssFlagOrder::MsbFirst => FlagOrder::MsbFirst,
            },
            literal_flag: self.literal_bit == 1,
            layout: match self.reference_layout {
                LzssReferenceLayout::SplitByte => ReferenceLayout::SplitByte,
                LzssReferenceLayout::Le16OffsetLow => ReferenceLayout::Le16OffsetLow,
                LzssReferenceLayout::Le16LengthLow => ReferenceLayout::Le16LengthLow,
                LzssReferenceLayout::Be16OffsetLow => ReferenceLayout::Be16OffsetLow,
                LzssReferenceLayout::Be16LengthLow => ReferenceLayout::Be16LengthLow,
            },
            offset_mode: match self.offset_mode {
                LzssOffsetMode::RingPosition => OffsetMode::RingPosition,
                LzssOffsetMode::Distance => OffsetMode::Distance,
                LzssOffsetMode::DistanceMinusOne => OffsetMode::DistanceMinusOne,
            },
            initial_write_offset,
            dictionary_fill,
        }
    }

    pub(crate) fn from_provider(lzss: &Lzss) -> Self {
        Self {
            window_bits: lzss.window_bits,
            min_match: lzss.min_match,
            flag_order: match lzss.flag_order {
                FlagOrder::LsbFirst => LzssFlagOrder::LsbFirst,
                FlagOrder::MsbFirst => LzssFlagOrder::MsbFirst,
            },
            literal_bit: u8::from(lzss.literal_flag),
            reference_layout: match lzss.layout {
                ReferenceLayout::SplitByte => LzssReferenceLayout::SplitByte,
                ReferenceLayout::Le16OffsetLow => LzssReferenceLayout::Le16OffsetLow,
                ReferenceLayout::Le16LengthLow => LzssReferenceLayout::Le16LengthLow,
                ReferenceLayout::Be16OffsetLow => LzssReferenceLayout::Be16OffsetLow,
                ReferenceLayout::Be16LengthLow => LzssReferenceLayout::Be16LengthLow,
            },
            offset_mode: match lzss.offset_mode {
                OffsetMode::RingPosition => LzssOffsetMode::RingPosition,
                OffsetMode::Distance => LzssOffsetMode::Distance,
                OffsetMode::DistanceMinusOne => LzssOffsetMode::DistanceMinusOne,
            },
        }
    }
}

/// The ring start a codec uses when none is supplied: 4078 (0xfee) for `lzss-4k`, zero otherwise.
pub fn default_initial_write_offset(codec: ContentCodec) -> u16 {
    if codec == ContentCodec::Lzss4k { 4078 } else { 0 }
}

fn invalid(message: &str) -> ApiError {
    ApiError::Invalid(message.to_owned())
}

/// The provider for a codec and its parameters, refusing parameters that do not belong to it.
pub(crate) fn provider(
    codec: ContentCodec,
    lzss: Option<LzssParameters>,
    initial_write_offset: u16,
    dictionary_fill: u8,
) -> Result<Box<dyn Decoder>, ApiError> {
    Ok(match (codec, lzss) {
        (ContentCodec::Sysex, _) => {
            return Err(invalid(
                "codec sysex takes its `sysex` parameters, which only decode_file_range and write_decoded_range accept",
            ));
        }
        (ContentCodec::Lzss4k, None) => {
            if initial_write_offset >= 4096 {
                return Err(invalid("LZSS initial_write_offset must be 0..4095"));
            }
            Box::new(Lzss4k { initial_write_offset, dictionary_fill })
        }
        (ContentCodec::Lzss, Some(parameters)) => {
            let provider = parameters.provider(initial_write_offset, dictionary_fill);
            // The provider keeps the literal bit as a flag, so its range is checked here.
            if parameters.literal_bit > 1 || !provider.is_valid() {
                return Err(invalid(
                    "invalid lzss parameters: window_bits 10..=13, min_match 2..=3, literal_bit 0..=1, \
                     initial_write_offset below the window, and initial_write_offset and dictionary_fill zero \
                     unless offset_mode is ring_position",
                ));
            }
            Box::new(provider)
        }
        (ContentCodec::Lzss, None) => return Err(invalid("codec lzss needs explicit lzss parameters")),
        (_, Some(_)) => return Err(invalid("lzss parameters apply only to codec lzss")),
        (_, None) if initial_write_offset != 0 || dictionary_fill != 0 => {
            return Err(ApiError::Invalid(format!("{} takes no initial_write_offset or dictionary_fill", name(codec))));
        }
        (ContentCodec::Lz4Block, None) => Box::new(Lz4Block),
        (ContentCodec::Lz4Frame, None) => Box::new(Lz4Frame),
        (ContentCodec::Lzo1x, None) => Box::new(Lzo1x),
        (ContentCodec::Lzop, None) => Box::new(Lzop),
        (ContentCodec::Gzip, None) => Box::new(crate::decode_gzip::Gzip),
        (ContentCodec::Zlib, None) => Box::new(crate::decode_gzip::Zlib),
        (ContentCodec::Lzma, None) => Box::new(crate::decode_lzma::Lzma::Alone),
        (ContentCodec::Lzma2, None) => Box::new(crate::decode_lzma::Lzma::Lzma2),
        (ContentCodec::Xz, None) => Box::new(crate::decode_lzma::Lzma::Xz),
    })
}

/// The codec's name as requests spell it.
pub fn name(codec: ContentCodec) -> &'static str {
    match codec {
        ContentCodec::Lzss4k => "lzss-4k",
        ContentCodec::Lzss => "lzss",
        ContentCodec::Lz4Block => "lz4-block",
        ContentCodec::Lz4Frame => "lz4-frame",
        ContentCodec::Lzo1x => "lzo1x",
        ContentCodec::Lzop => "lzop",
        ContentCodec::Gzip => "gzip",
        ContentCodec::Zlib => "zlib",
        ContentCodec::Lzma => "lzma",
        ContentCodec::Lzma2 => "lzma2",
        ContentCodec::Xz => "xz",
        ContentCodec::Sysex => "sysex",
    }
}

/// The dictionary (window) size: fixed by the codec, read from an LZMA header, the expected output for raw LZMA2;
/// zero for xz, whose blocks each name their own.
pub(crate) fn dictionary_size(
    codec: ContentCodec,
    lzss: Option<LzssParameters>,
    input: &[u8],
    options: &rampage_decode::DecodeOptions,
) -> usize {
    match (codec, lzss) {
        (ContentCodec::Lzss, Some(parameters)) => 1 << parameters.window_bits,
        (ContentCodec::Lz4Block | ContentCodec::Lz4Frame, _) => 65536,
        (ContentCodec::Lzo1x | ContentCodec::Lzop, _) => LZO1X_WINDOW,
        (ContentCodec::Gzip | ContentCodec::Zlib, _) => 32768,
        (ContentCodec::Lzma, _) => crate::decode_lzma::alone_dictionary(input).unwrap_or(0),
        (ContentCodec::Lzma2, _) => crate::decode_lzma::lzma2_dictionary(rampage_decode::stream_limit(input, options)),
        (ContentCodec::Xz | ContentCodec::Sysex, _) => 0,
        _ => 4096,
    }
}

/// How decoding stops. The LZSS sentence is unchanged from the original `lzss-4k` receipt.
pub(crate) fn end_limitation(codec: ContentCodec) -> &'static str {
    match codec {
        ContentCodec::Lzss4k | ContentCodec::Lzss => {
            "This codec has no end marker: expected output size is an analyst assertion, \
             not a discovered stream boundary."
        }
        ContentCodec::Lz4Block => {
            "Decoding stops at the expected output size, an analyst assertion; the block's own end is not \
             required to coincide with it."
        }
        ContentCodec::Lz4Frame
        | ContentCodec::Lzo1x
        | ContentCodec::Lzop
        | ContentCodec::Gzip
        | ContentCodec::Zlib
        | ContentCodec::Lzma
        | ContentCodec::Lzma2
        | ContentCodec::Xz
        | ContentCodec::Sysex => {
            "Decoding stops at the stream's own end, which must fall at expected_output_size (a mismatch is \
             refused and names the decoded size); input after the end is reported as trailing."
        }
    }
}

pub(crate) fn variant_limitation(codec: ContentCodec) -> &'static str {
    match codec {
        ContentCodec::Lzss4k => {
            "Explicit lzss-4k variant: 4096-byte ring, LSB-first flags, 1=literal, 12-bit offset and length nibble+3."
        }
        ContentCodec::Lzss => "Explicit lzss variant: every parameter is in the receipt's lzss object.",
        ContentCodec::Lz4Block => "LZ4 block format: no frame, checksum or external dictionary; 64 KiB distances.",
        ContentCodec::Lz4Frame => {
            "LZ4 frame (header, block and content xxHash32 checksums verified; no dictionary ID; only the first \
             frame) or the legacy format (magic 0x184c2102; it ends with the input or at a block size that does \
             not fit, such as a decoded-size word a kernel build appends)."
        }
        ContentCodec::Lzo1x => "Raw LZO1X stream (every LZO1X level; lzo-rle refused); no header or checksum.",
        ContentCodec::Lzop => {
            "lzop file: header checksum and every present block Adler-32/CRC-32 verified; only the first member; \
             filters refused."
        }
        ContentCodec::Gzip => {
            "One gzip member: deflate stream, CRC-32 and size trailer verified (the optional header CRC is not \
             checked)."
        }
        ContentCodec::Zlib => {
            "zlib stream (RFC 1950): header check, deflate and Adler-32 trailer verified; a preset dictionary is refused."
        }
        ContentCodec::Lzma => {
            "LZMA alone (.lzma): 13-byte header (properties, dictionary, decoded size); a size of all ones means the \
             stream ends with its end marker."
        }
        ContentCodec::Lzma2 => {
            "Raw LZMA2 chunks, no header: the dictionary is sized to the decode's output limit (the smaller of 16 MiB \
             and 128 times the input), which every valid back-reference fits in."
        }
        ContentCodec::Sysex => {
            "SysEx messages (F0 ... F7) from the range start to the first byte that starts none: each message's \
             header_length and trailer_length bytes are dropped, messages without message_prefix skipped, and each \
             payload unpacked on its own; per-message checksums are not checked."
        }
        ContentCodec::Xz => {
            "One xz stream: header, block headers, CRC32/CRC64/SHA-256 checks, index and footer verified; at most \
             one BCJ or delta filter per block; concatenated streams after the first are trailing input."
        }
    }
}
