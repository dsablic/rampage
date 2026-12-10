//! LZO1X: the bitstream every LZO1X compression level (1, 1_15, 999) writes, ending in its own end-of-stream
//! marker. The control flow follows the Linux kernel's `lzo1x_decompress_safe`; the run-length (`lzo-rle`)
//! extension is refused.

use crate::{DecodeError, DecodeOptions, Decoded, Decoder, check_cancelled, take_step};

/// A raw LZO1X stream with no container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Lzo1x;

/// The farthest back an LZO1X match reaches (an M4 match: 0x4000 + 0x7fff).
pub const LZO1X_WINDOW: usize = 0xbfff;
/// The longest run one input byte can add to a length.
const MAX_BYTES_PER_INPUT_BYTE: usize = 255;
/// Zero bytes a length extension may hold before the length could overflow.
const MAX_255_COUNT: usize = usize::MAX / 255 - 2;

impl Decoder for Lzo1x {
    fn id(&self) -> &'static str {
        "lzo1x"
    }

    fn decode(
        &self,
        input: &[u8],
        options: &DecodeOptions,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Decoded, DecodeError> {
        options.preflight(input, MAX_BYTES_PER_INPUT_BYTE)?;
        check_cancelled(cancelled)?;
        let limit = crate::stream_limit(input, options);
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(options.expected_output_size).map_err(|_| DecodeError::AllocationFailure)?;
        let mut steps = 0;
        let consumed = decode_into(input, &mut bytes, 0, limit, &mut steps, options.max_steps, cancelled)?;
        crate::check_stream_size(bytes.len(), options)?;
        Ok(Decoded { bytes, consumed, steps })
    }
}

struct Reader<'a> {
    input: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn byte(&mut self) -> Result<usize, DecodeError> {
        let byte = *self.input.get(self.at).ok_or(DecodeError::TruncatedInput)?;
        self.at += 1;
        Ok(usize::from(byte))
    }

    fn peek(&self) -> Result<u8, DecodeError> {
        self.input.get(self.at).copied().ok_or(DecodeError::TruncatedInput)
    }

    fn le16(&mut self) -> Result<usize, DecodeError> {
        Ok(self.byte()? | (self.byte()? << 8))
    }

    /// A length extension: zero bytes count 255 each, then a final nonzero byte; `base` is added.
    fn extended(&mut self, base: usize) -> Result<usize, DecodeError> {
        let start = self.at;
        while self.peek()? == 0 {
            self.at += 1;
        }
        let zeros = self.at - start;
        if zeros > MAX_255_COUNT {
            return Err(DecodeError::InvalidReference);
        }
        Ok(zeros * 255 + base + self.byte()?)
    }
}

struct Output<'a, 'c> {
    bytes: &'a mut Vec<u8>,
    /// Output before this index belongs to earlier, independent content that matches may not reach.
    floor: usize,
    limit: usize,
    steps: &'a mut u64,
    max_steps: u64,
    cancelled: &'a mut (dyn FnMut() -> bool + 'c),
}

impl Output<'_, '_> {
    fn literals(&mut self, reader: &mut Reader<'_>, count: usize) -> Result<(), DecodeError> {
        if count > self.limit - self.bytes.len() {
            return Err(DecodeError::OutputLimitExceeded);
        }
        let end = reader.at.checked_add(count).filter(|&end| end <= reader.input.len());
        let end = end.ok_or(DecodeError::TruncatedInput)?;
        for &byte in &reader.input[reader.at..end] {
            take_step(self.steps, self.max_steps, self.cancelled)?;
            self.bytes.push(byte);
        }
        reader.at = end;
        Ok(())
    }

    /// Copies `count` bytes from `distance` back, byte by byte so a copy may overlap its own output.
    fn copy(&mut self, distance: usize, count: usize) -> Result<(), DecodeError> {
        if distance == 0 || distance > self.bytes.len() - self.floor {
            return Err(DecodeError::InvalidReference);
        }
        if count > self.limit - self.bytes.len() {
            return Err(DecodeError::OutputLimitExceeded);
        }
        for _ in 0..count {
            take_step(self.steps, self.max_steps, self.cancelled)?;
            self.bytes.push(self.bytes[self.bytes.len() - distance]);
        }
        Ok(())
    }
}

/// Decodes one LZO1X stream from the start of `input`, appending to `bytes` but never past `limit` total bytes;
/// matches may not reach below `floor`. Returns the input consumed through the end-of-stream marker.
pub(crate) fn decode_into(
    input: &[u8],
    bytes: &mut Vec<u8>,
    floor: usize,
    limit: usize,
    steps: &mut u64,
    max_steps: u64,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<usize, DecodeError> {
    let mut reader = Reader { input, at: 0 };
    let mut out = Output { bytes, floor, limit, steps, max_steps, cancelled };
    // The lzo-rle marker: 0x11 0x01 then a version byte.
    if input.len() >= 5 && input[0] == 17 && input[1] == 1 {
        return Err(DecodeError::InvalidHeader);
    }
    // `state` is the literal count after the previous match (0..=3), or 4 after a literal run.
    let mut state;
    let first = reader.peek()?;
    if first > 17 {
        reader.at += 1;
        let count = usize::from(first) - 17;
        out.literals(&mut reader, count)?;
        state = if count < 4 { count } else { 4 };
    } else {
        state = 0;
    }
    loop {
        take_step(out.steps, out.max_steps, out.cancelled)?;
        let t = reader.byte()?;
        let (distance, count, next);
        if t < 16 {
            if state == 0 {
                let count = if t == 0 { reader.extended(15)? } else { t } + 3;
                out.literals(&mut reader, count)?;
                state = 4;
                continue;
            }
            next = t & 3;
            if state != 4 {
                // A two-byte match within the last 1 KiB.
                distance = 1 + (t >> 2) + (reader.byte()? << 2);
                count = 2;
            } else {
                // A three-byte match 2 KiB to 3 KiB back.
                distance = 1 + 0x800 + (t >> 2) + (reader.byte()? << 2);
                count = 3;
            }
        } else if t >= 64 {
            next = t & 3;
            distance = 1 + ((t >> 2) & 7) + (reader.byte()? << 3);
            count = (t >> 5) + 1;
        } else if t >= 32 {
            let length = t & 31;
            count = if length == 0 { reader.extended(31)? } else { length } + 2;
            let word = reader.le16()?;
            distance = 1 + (word >> 2);
            next = word & 3;
        } else {
            let high = (t & 8) << 11;
            let length = t & 7;
            count = if length == 0 { reader.extended(7)? } else { length } + 2;
            let word = reader.le16()?;
            let back = high + (word >> 2);
            next = word & 3;
            if back == 0 {
                // The end-of-stream marker is 0x11 0x00 0x00.
                return if count == 3 { Ok(reader.at) } else { Err(DecodeError::InvalidReference) };
            }
            distance = back + 0x4000;
        }
        out.copy(distance, count)?;
        out.literals(&mut reader, next)?;
        state = next;
    }
}
