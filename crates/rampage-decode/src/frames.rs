//! Containers around block codecs: lzop (LZO1X blocks) and LZ4 frames, modern and legacy. Both carry their own
//! end, so decoding stops there and the input after it is left unconsumed.

use crate::checksum::{adler32, crc32, xxh32};
use crate::{DecodeError, DecodeOptions, Decoded, Decoder, check_cancelled, take_step};

/// The longest run one input byte can add to a length, for either block codec.
const MAX_BYTES_PER_INPUT_BYTE: usize = 255;

struct Cursor<'a> {
    input: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], DecodeError> {
        let end = self.at.checked_add(count).filter(|&end| end <= self.input.len());
        let bytes = &self.input[self.at..end.ok_or(DecodeError::TruncatedInput)?];
        self.at += count;
        Ok(bytes)
    }

    fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }

    fn be16(&mut self) -> Result<u16, DecodeError> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn be32(&mut self) -> Result<u32, DecodeError> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn le32(&mut self) -> Result<u32, DecodeError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn remaining(&self) -> usize {
        self.input.len() - self.at
    }
}

/// Starts a container decode: budget checks and an output buffer for the expected size.
fn start(
    input: &[u8],
    options: &DecodeOptions,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(Vec<u8>, usize), DecodeError> {
    options.preflight(input, MAX_BYTES_PER_INPUT_BYTE)?;
    check_cancelled(cancelled)?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(options.expected_output_size).map_err(|_| DecodeError::AllocationFailure)?;
    Ok((bytes, crate::stream_limit(input, options)))
}

/// An lzop file: its header (checksum verified) and LZO1X blocks up to the end-of-stream block. Only the first
/// member is decoded; filters are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Lzop;

const LZOP_MAGIC: [u8; 9] = [0x89, b'L', b'Z', b'O', 0, 0x0d, 0x0a, 0x1a, 0x0a];
const F_ADLER32_D: u32 = 0x1;
const F_ADLER32_C: u32 = 0x2;
const F_H_EXTRA_FIELD: u32 = 0x40;
const F_CRC32_D: u32 = 0x100;
const F_CRC32_C: u32 = 0x200;
const F_H_FILTER: u32 = 0x800;
const F_H_CRC32: u32 = 0x1000;
/// lzop's own block-size ceiling.
const LZOP_MAX_BLOCK: usize = 64 * 1024 * 1024;

/// Reads the lzop header and returns its flags.
fn lzop_header(cursor: &mut Cursor<'_>) -> Result<u32, DecodeError> {
    if cursor.take(LZOP_MAGIC.len()).map_err(|_| DecodeError::InvalidHeader)? != LZOP_MAGIC {
        return Err(DecodeError::InvalidHeader);
    }
    let checked = cursor.at;
    let version = cursor.be16()?;
    let _library_version = cursor.be16()?;
    if version < 0x0900 {
        return Err(DecodeError::InvalidHeader);
    }
    if version >= 0x0940 {
        let _version_needed = cursor.be16()?;
    }
    // Methods 1, 2 and 3 are LZO1X-1, LZO1X-1(15) and LZO1X-999: one bitstream.
    if !(1..=3).contains(&cursor.u8()?) {
        return Err(DecodeError::InvalidHeader);
    }
    if version >= 0x0940 {
        let _level = cursor.u8()?;
    }
    let flags = cursor.be32()?;
    if flags & F_H_FILTER != 0 {
        return Err(DecodeError::InvalidHeader);
    }
    let _mode = cursor.be32()?;
    let _mtime = cursor.take(if version >= 0x0940 { 8 } else { 4 })?;
    let name_length = usize::from(cursor.u8()?);
    cursor.take(name_length)?;
    let covered = &cursor.input[checked..cursor.at];
    let expected = if flags & F_H_CRC32 != 0 { crc32(covered) } else { adler32(covered) };
    if cursor.be32()? != expected {
        return Err(DecodeError::ChecksumMismatch);
    }
    if flags & F_H_EXTRA_FIELD != 0 {
        let length = cursor.be32()? as usize;
        cursor.take(length)?;
        let _checksum = cursor.be32()?;
    }
    Ok(flags)
}

/// Checks the Adler-32 and CRC-32 a block carries for `bytes`, each only when present.
fn lzop_checks(bytes: &[u8], adler: Option<u32>, crc: Option<u32>) -> Result<(), DecodeError> {
    if adler.is_some_and(|sum| sum != adler32(bytes)) || crc.is_some_and(|sum| sum != crc32(bytes)) {
        return Err(DecodeError::ChecksumMismatch);
    }
    Ok(())
}

impl Decoder for Lzop {
    fn id(&self) -> &'static str {
        "lzop"
    }

    fn decode(
        &self,
        input: &[u8],
        options: &DecodeOptions,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Decoded, DecodeError> {
        let (mut bytes, limit) = start(input, options, cancelled)?;
        let mut cursor = Cursor { input, at: 0 };
        let flags = lzop_header(&mut cursor)?;
        let present = |flag: u32, cursor: &mut Cursor<'_>| -> Result<Option<u32>, DecodeError> {
            if flags & flag != 0 { cursor.be32().map(Some) } else { Ok(None) }
        };
        let mut steps = 0;
        loop {
            take_step(&mut steps, options.max_steps, cancelled)?;
            let decoded_length = cursor.be32()? as usize;
            if decoded_length == 0 {
                break;
            }
            let encoded_length = cursor.be32()? as usize;
            if decoded_length > LZOP_MAX_BLOCK || encoded_length == 0 || encoded_length > decoded_length {
                return Err(DecodeError::InvalidHeader);
            }
            let decoded_adler = present(F_ADLER32_D, &mut cursor)?;
            let decoded_crc = present(F_CRC32_D, &mut cursor)?;
            let (encoded_adler, encoded_crc) = if encoded_length < decoded_length {
                (present(F_ADLER32_C, &mut cursor)?, present(F_CRC32_C, &mut cursor)?)
            } else {
                (None, None)
            };
            let block = cursor.take(encoded_length)?;
            if decoded_length > limit - bytes.len() {
                return Err(DecodeError::OutputLimitExceeded);
            }
            let start = bytes.len();
            if encoded_length == decoded_length {
                // A block that did not compress is stored as is.
                bytes.extend_from_slice(block);
                steps = steps.saturating_add(decoded_length as u64);
                if steps > options.max_steps {
                    return Err(DecodeError::WorkLimitExceeded);
                }
            } else {
                lzop_checks(block, encoded_adler, encoded_crc)?;
                let end = start + decoded_length;
                let used =
                    crate::lzo::decode_into(block, &mut bytes, start, end, &mut steps, options.max_steps, cancelled)?;
                if used != block.len() || bytes.len() != end {
                    return Err(DecodeError::InvalidReference);
                }
            }
            lzop_checks(&bytes[start..], decoded_adler, decoded_crc)?;
        }
        crate::check_stream_size(bytes.len(), options)?;
        Ok(Decoded { bytes, consumed: cursor.at, steps })
    }
}

/// An LZ4 frame (magic 0x184d2204; header, block and content checksums verified; no dictionary ID) or the legacy
/// format (magic 0x184c2102) Linux kernels and initramfs images use. A legacy stream has no end mark: it ends with
/// the input or at a block size that does not fit what is left (such as a size word the build appended).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Lz4Frame;

const LZ4_FRAME_MAGIC: u32 = 0x184d_2204;
const LZ4_LEGACY_MAGIC: u32 = 0x184c_2102;
const LZ4_LEGACY_BLOCK: usize = 8 * 1024 * 1024;

impl Decoder for Lz4Frame {
    fn id(&self) -> &'static str {
        "lz4-frame"
    }

    fn decode(
        &self,
        input: &[u8],
        options: &DecodeOptions,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Decoded, DecodeError> {
        let (bytes, limit) = start(input, options, cancelled)?;
        let mut cursor = Cursor { input, at: 0 };
        let (bytes, steps) = match cursor.le32().map_err(|_| DecodeError::InvalidHeader)? {
            LZ4_FRAME_MAGIC => lz4_frame(&mut cursor, bytes, limit, options.max_steps, cancelled)?,
            LZ4_LEGACY_MAGIC => lz4_legacy(&mut cursor, bytes, limit, options.max_steps, cancelled)?,
            _ => return Err(DecodeError::InvalidHeader),
        };
        crate::check_stream_size(bytes.len(), options)?;
        Ok(Decoded { bytes, consumed: cursor.at, steps })
    }
}

fn lz4_frame(
    cursor: &mut Cursor<'_>,
    mut bytes: Vec<u8>,
    limit: usize,
    max_steps: u64,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(Vec<u8>, u64), DecodeError> {
    let descriptor = cursor.at;
    let flags = cursor.u8()?;
    let block_descriptor = cursor.u8()?;
    // Version 01, no reserved bits, no dictionary ID; block sizes 4..=7 (64 KiB to 4 MiB).
    if flags >> 6 != 1 || flags & 0b11 != 0 || block_descriptor & 0x8f != 0 || block_descriptor >> 4 < 4 {
        return Err(DecodeError::InvalidHeader);
    }
    let independent = flags & 0x20 != 0;
    let block_checksums = flags & 0x10 != 0;
    let content_checksum = flags & 0x04 != 0;
    let content_size = if flags & 0x08 != 0 {
        let size = cursor.take(8)?;
        Some(u64::from_le_bytes(size.try_into().map_err(|_| DecodeError::TruncatedInput)?))
    } else {
        None
    };
    let header_check = cursor.u8()?;
    if header_check != (xxh32(&cursor.input[descriptor..cursor.at - 1]) >> 8) as u8 {
        return Err(DecodeError::ChecksumMismatch);
    }
    let block_maximum = 1usize << (8 + 2 * (block_descriptor >> 4));
    let mut steps = 0;
    loop {
        take_step(&mut steps, max_steps, cancelled)?;
        let word = cursor.le32()?;
        if word == 0 {
            break;
        }
        let stored = word & 0x8000_0000 != 0;
        let length = (word & 0x7fff_ffff) as usize;
        if length > block_maximum {
            return Err(DecodeError::InvalidHeader);
        }
        let block = cursor.take(length)?;
        if block_checksums && cursor.le32()? != xxh32(block) {
            return Err(DecodeError::ChecksumMismatch);
        }
        let start = bytes.len();
        let end = limit.min(start.saturating_add(block_maximum));
        if stored {
            if length > end - start {
                return Err(DecodeError::OutputLimitExceeded);
            }
            bytes.extend_from_slice(block);
            steps = steps.saturating_add(length as u64);
            if steps > max_steps {
                return Err(DecodeError::WorkLimitExceeded);
            }
        } else {
            let floor = if independent { start } else { 0 };
            (bytes, steps) = crate::lz4::decode_block_into(block, bytes, floor, end, steps, max_steps, cancelled)?;
        }
    }
    if content_checksum && cursor.le32()? != xxh32(&bytes) {
        return Err(DecodeError::ChecksumMismatch);
    }
    if content_size.is_some_and(|size| size != bytes.len() as u64) {
        return Err(DecodeError::InvalidHeader);
    }
    Ok((bytes, steps))
}

fn lz4_legacy(
    cursor: &mut Cursor<'_>,
    mut bytes: Vec<u8>,
    limit: usize,
    max_steps: u64,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(Vec<u8>, u64), DecodeError> {
    let mut steps = 0;
    let mut blocks = 0;
    while cursor.remaining() >= 4 {
        take_step(&mut steps, max_steps, cancelled)?;
        let before = cursor.at;
        let length = cursor.le32()? as usize;
        if length == LZ4_LEGACY_MAGIC as usize {
            // Concatenated legacy streams repeat the magic.
            continue;
        }
        // A word past the compressed bound of a full block is not a block length: data after the stream.
        if length == 0 || length > cursor.remaining() || length > LZ4_LEGACY_BLOCK + LZ4_LEGACY_BLOCK / 255 + 16 {
            cursor.at = before;
            break;
        }
        let block = cursor.take(length)?;
        let start = bytes.len();
        let end = limit.min(start.saturating_add(LZ4_LEGACY_BLOCK));
        (bytes, steps) = crate::lz4::decode_block_into(block, bytes, start, end, steps, max_steps, cancelled)?;
        blocks += 1;
    }
    if blocks == 0 {
        return Err(DecodeError::TruncatedInput);
    }
    Ok((bytes, steps))
}
