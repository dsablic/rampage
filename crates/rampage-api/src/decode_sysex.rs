//! The `sysex` codec: the payloads of a run of MIDI System Exclusive messages, unpacked from 7-bit bytes. Each
//! message (`F0 ... F7`) loses `header_length` bytes from its F0 and `trailer_length` bytes up to and including its
//! F7; messages that do not start with `message_prefix`, or are too short for the header and trailer (an end-of-update
//! message, say), are skipped. Each payload unpacks on its own:
//!
//! - `eight_to_seven`: groups of 8 bytes, one byte of high bits (bit 6 for the first data byte) then 7 data bytes;
//!   a short last group gives one byte fewer than its length. `eight_to_seven_lsb` takes bit 0 for the first byte.
//! - `seven_bit_words`: groups of 5 bytes of 7 bits each, least significant first, give one little-endian 32-bit
//!   word (the top 3 of the 35 bits must be zero); the payload must be a whole number of groups.
//! - `none`: the payload bytes as they are.

use rampage_decode::{DecodeError, DecodeOptions, Decoded, Decoder};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SysexUnpack {
    EightToSeven,
    EightToSevenLsb,
    SevenBitWords,
    None,
}

/// How a SysEx run's messages frame their payloads, and how the payloads unpack.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SysexParameters {
    /// Bytes from each message's F0 (included) to its payload: manufacturer ID, device, command, counters.
    pub header_length: usize,
    /// Bytes after the payload up to and including F7 (a checksum and F7 are 2); at least 1.
    pub trailer_length: usize,
    pub unpack: SysexUnpack,
    /// Hex bytes a message starts with (F0 included) for its payload to count; default every message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_prefix: Option<String>,
}

pub(crate) struct Sysex {
    parameters: SysexParameters,
    prefix: Vec<u8>,
}

impl Sysex {
    pub(crate) fn new(parameters: SysexParameters) -> Result<Self, String> {
        let prefix = match &parameters.message_prefix {
            Some(text) => hex_bytes(text)
                .filter(|bytes| bytes.first() == Some(&0xf0))
                .ok_or("sysex message_prefix must be hex bytes starting with f0")?,
            None => Vec::new(),
        };
        if parameters.header_length == 0 || parameters.trailer_length == 0 {
            return Err("sysex header_length and trailer_length count F0 and F7, so each is at least 1".to_owned());
        }
        if parameters.header_length > MAX_FRAMING || parameters.trailer_length > MAX_FRAMING {
            return Err(format!("sysex header_length and trailer_length are at most {MAX_FRAMING}"));
        }
        Ok(Self { parameters, prefix })
    }
}

/// The longest header or trailer: no SysEx message framing comes near it.
const MAX_FRAMING: usize = 65_536;

/// `text` as bytes: pairs of hex digits, spaces ignored, at most 32 bytes.
fn hex_bytes(text: &str) -> Option<Vec<u8>> {
    let digits: Vec<u8> = text.bytes().filter(|byte| *byte != b' ').collect();
    if !digits.len().is_multiple_of(2) || digits.len() > 64 || !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    digits.chunks(2).map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()).collect()
}

/// Unpacks one payload onto `out`.
fn unpack(payload: &[u8], mode: SysexUnpack, out: &mut Vec<u8>) -> Result<(), DecodeError> {
    match mode {
        SysexUnpack::None => out.extend_from_slice(payload),
        SysexUnpack::EightToSeven | SysexUnpack::EightToSevenLsb => {
            for group in payload.chunks(8) {
                let high = group[0];
                for (index, &byte) in group[1..].iter().enumerate() {
                    let bit = if mode == SysexUnpack::EightToSeven { 6 - index } else { index };
                    out.push(byte | ((high >> bit) & 1) << 7);
                }
            }
        }
        SysexUnpack::SevenBitWords => {
            let (groups, rest) = payload.as_chunks::<5>();
            if !rest.is_empty() {
                return Err(DecodeError::TruncatedInput);
            }
            for group in groups {
                let word = group.iter().rev().fold(0u64, |word, &byte| word << 7 | u64::from(byte));
                out.extend_from_slice(&u32::try_from(word).map_err(|_| DecodeError::InvalidReference)?.to_le_bytes());
            }
        }
    }
    Ok(())
}

impl Decoder for Sysex {
    fn id(&self) -> &'static str {
        "sysex"
    }

    fn decode(
        &self,
        input: &[u8],
        options: &DecodeOptions,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Decoded, DecodeError> {
        let limit = rampage_decode::stream_limit(input, options);
        let (header, trailer) = (self.parameters.header_length, self.parameters.trailer_length);
        let mut out = Vec::new();
        let mut at = 0;
        let mut steps = 0u64;
        if input.first() != Some(&rampage_loaders::sysex::SYSEX_START) {
            return Err(DecodeError::InvalidHeader);
        }
        while input.get(at) == Some(&rampage_loaders::sysex::SYSEX_START) {
            if cancelled() {
                return Err(DecodeError::Cancelled);
            }
            let end = rampage_loaders::sysex::message_end(input, at).ok_or(DecodeError::InvalidHeader)?;
            let message = &input[at..end];
            at = end;
            steps += 1;
            if !message.starts_with(&self.prefix) {
                continue;
            }
            // A message too short for the framing carries no payload.
            let Some(payload) = message.get(header..).and_then(|rest| rest.get(..rest.len().checked_sub(trailer)?))
            else {
                continue;
            };
            unpack(payload, self.parameters.unpack, &mut out)?;
            steps += payload.len() as u64;
            if out.len() > limit {
                return Err(DecodeError::OutputLimitExceeded);
            }
            if steps > options.max_steps {
                return Err(DecodeError::WorkLimitExceeded);
            }
        }
        rampage_decode::check_stream_size(out.len(), options)?;
        Ok(Decoded { bytes: out, consumed: at, steps })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options() -> DecodeOptions {
        DecodeOptions {
            expected_output_size: 0,
            max_output_size: 1 << 20,
            max_expansion_ratio: 128,
            max_steps: 1 << 24,
        }
    }

    fn decode(parameters: SysexParameters, input: &[u8]) -> Result<Decoded, DecodeError> {
        Sysex::new(parameters).unwrap().decode(input, &options(), &mut || false)
    }

    fn parameters(unpack: SysexUnpack, prefix: Option<&str>) -> SysexParameters {
        SysexParameters { header_length: 6, trailer_length: 2, unpack, message_prefix: prefix.map(str::to_owned) }
    }

    #[test]
    fn payloads_unpack_by_each_scheme_and_foreign_messages_are_skipped() {
        // 0x12345678 in five 7-bit groups, low first: 78 2c 51 11 01 -> 0x78 | 0x2c<<7 | 0x51<<14 | 0x11<<21 | 1<<28.
        let word = 0x1234_5678u32;
        let groups: Vec<u8> = (0..5).map(|index| (word >> (7 * index)) as u8 & 0x7f).collect();
        let mut input = vec![0xf0, 0x00, 0x01, 0x02, 0x7d, 0x00, 0x05, 0x00, 0xf7];
        for _ in 0..2 {
            input.extend([0xf0, 0x00, 0x01, 0x02, 0x7e, 0x00]);
            input.extend(&groups);
            input.extend([0x00, 0xf7]);
        }
        input.extend([0x00, 0x00]);
        let decoded = decode(parameters(SysexUnpack::SevenBitWords, Some("f00001027e")), &input).unwrap();
        assert_eq!(decoded.bytes, [word.to_le_bytes(), word.to_le_bytes()].concat());
        assert_eq!(decoded.consumed, input.len() - 2);
        // The 7D message has a 1-byte payload: not a whole group of five.
        assert_eq!(
            decode(parameters(SysexUnpack::SevenBitWords, None), &input).map(|_| ()),
            Err(DecodeError::TruncatedInput)
        );

        // 8-to-7: high bits 0b1000001 set the first (MSB-first) or first and last (LSB-first) bytes' bit 7.
        let message = [0xf0, 0x00, 0x01, 0x02, 0x7e, 0x00, 0x41, 1, 2, 3, 4, 5, 6, 7, 0x03, 8, 9, 0x00, 0xf7];
        let msb = decode(parameters(SysexUnpack::EightToSeven, None), &message).unwrap();
        assert_eq!(msb.bytes, [0x81, 2, 3, 4, 5, 6, 0x87, 8, 9]);
        let lsb = decode(parameters(SysexUnpack::EightToSevenLsb, None), &message).unwrap();
        assert_eq!(lsb.bytes, [0x81, 2, 3, 4, 5, 6, 0x87, 0x88, 0x89]);
        let raw = decode(parameters(SysexUnpack::None, None), &message).unwrap();
        assert_eq!(raw.bytes.len(), message.len() - 8);
        assert!(Sysex::new(parameters(SysexUnpack::None, Some("7e"))).is_err());
        assert!(Sysex::new(parameters(SysexUnpack::None, Some("f0+1"))).is_err());
        let huge = SysexParameters { header_length: usize::MAX, ..parameters(SysexUnpack::None, None) };
        assert!(Sysex::new(huge).is_err());
        // A message shorter than header and trailer is skipped.
        let mut short = message.to_vec();
        short.extend([0xf0, 0x00, 0x01, 0x02, 0xf7]);
        assert_eq!(decode(parameters(SysexUnpack::None, None), &short).unwrap().bytes, raw.bytes);
        assert_eq!(decode(parameters(SysexUnpack::None, None), &[0x00]).map(|_| ()), Err(DecodeError::InvalidHeader));
    }
}
