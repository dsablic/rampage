//! Inno Setup's call-instruction filter, which its compiler applies to executables before compressing them (the
//! data entry's "call instruction optimized" flag). The relative 32-bit target of every x86 `E8` (CALL) and `E9`
//! (JMP) whose high byte is `00` or `FF` is made absolute in its 24 low bits, and the high byte is inverted when
//! bit 23 of the original target is set, so that near calls to one function compress to one byte pattern. The
//! file is transformed in 64 KiB blocks, each on its own: an instruction in a block's last four bytes is left as is.
//! This is the 5.2.0 and later form, which 6.x writes.

use crate::error::Result;

/// The block the filter works in.
pub(crate) const BLOCK: usize = 0x10000;

/// Applies (`encode`) or undoes the filter on one block whose first byte is at `block_start` in the file.
pub(crate) fn transform(block: &mut [u8], block_start: u64, encode: bool) {
    if block.len() < 5 {
        return;
    }
    let candidates = block.len() - 4;
    let mut at = 0;
    while at < candidates {
        if block[at] != 0xe8 && block[at] != 0xe9 {
            at += 1;
            continue;
        }
        at += 1;
        if block[at + 3] == 0x00 || block[at + 3] == 0xff {
            // The address of the next instruction, in 24 bits: the encoded target is relative to the file.
            let next = (block_start as u32).wrapping_add(at as u32).wrapping_add(4) & 0xff_ffff;
            let mut target = u32::from(block[at]) | u32::from(block[at + 1]) << 8 | u32::from(block[at + 2]) << 16;
            if !encode {
                target = target.wrapping_sub(next);
            }
            if target & 0x80_0000 != 0 {
                block[at + 3] = !block[at + 3];
            }
            if encode {
                target = target.wrapping_add(next);
            }
            block[at] = target as u8;
            block[at + 1] = (target >> 8) as u8;
            block[at + 2] = (target >> 16) as u8;
        }
        at += 4;
    }
}

/// Undoes the filter on a file streamed through it in pieces of any size.
pub(crate) struct CallDecoder {
    block: Vec<u8>,
    start: u64,
}

impl CallDecoder {
    pub(crate) fn new() -> Self {
        Self { block: Vec::with_capacity(BLOCK), start: 0 }
    }

    pub(crate) fn push(&mut self, mut data: &[u8], sink: &mut dyn FnMut(&[u8]) -> Result<()>) -> Result<()> {
        while !data.is_empty() {
            let take = (BLOCK - self.block.len()).min(data.len());
            self.block.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.block.len() == BLOCK {
                self.flush(sink)?;
            }
        }
        Ok(())
    }

    /// Passes on the last, partial block.
    pub(crate) fn finish(mut self, sink: &mut dyn FnMut(&[u8]) -> Result<()>) -> Result<()> {
        if self.block.is_empty() { Ok(()) } else { self.flush(sink) }
    }

    fn flush(&mut self, sink: &mut dyn FnMut(&[u8]) -> Result<()>) -> Result<()> {
        transform(&mut self.block, self.start, false);
        sink(&self.block)?;
        self.start += self.block.len() as u64;
        self.block.clear();
        Ok(())
    }
}

/// Applies the filter to a whole file, as the Inno Setup compiler does: for building test installers.
#[doc(hidden)]
pub fn encode_call_instructions(data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    for (index, block) in out.chunks_mut(BLOCK).enumerate() {
        transform(block, (index * BLOCK) as u64, true);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(data: &[u8], piece: usize) -> Vec<u8> {
        let mut decoder = CallDecoder::new();
        let mut out = Vec::new();
        let mut sink = |chunk: &[u8]| {
            out.extend_from_slice(chunk);
            Ok(())
        };
        for chunk in data.chunks(piece) {
            decoder.push(chunk, &mut sink).unwrap();
        }
        decoder.finish(&mut sink).unwrap();
        out
    }

    #[test]
    fn a_call_target_becomes_absolute_and_back() {
        // At offset 0x10: CALL +0x20 (next instruction at 0x15, target 0x35); JMP -0x10 (high byte FF).
        let mut code = vec![0x90u8; 0x40];
        code[0x10..0x15].copy_from_slice(&[0xe8, 0x20, 0, 0, 0]);
        code[0x20..0x25].copy_from_slice(&[0xe9, 0xf0, 0xff, 0xff, 0xff]);
        let encoded = encode_call_instructions(&code);
        assert_eq!(&encoded[0x10..0x15], &[0xe8, 0x35, 0, 0, 0], "absolute target 0x35");
        // -0x10 from 0x25 is 0x15; bit 23 of the relative value was set, so FF flips to 00.
        assert_eq!(&encoded[0x20..0x25], &[0xe9, 0x15, 0, 0, 0x00]);
        assert_eq!(decode(&encoded, 7), code);
    }

    #[test]
    fn round_trips_across_blocks_and_pieces() {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut data: Vec<u8> = (0..(BLOCK * 2 + 1234))
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect();
        // Plenty of candidates, some straddling the block boundary (left as they are).
        for at in (0..data.len()).step_by(37) {
            data[at] = 0xe8;
        }
        for at in [BLOCK - 5, BLOCK - 4, BLOCK - 2, BLOCK * 2 - 1] {
            data[at] = 0xe9;
        }
        let encoded = encode_call_instructions(&data);
        assert_ne!(encoded, data);
        for piece in [1, 4096, BLOCK, BLOCK + 3, data.len()] {
            assert_eq!(decode(&encoded, piece), data, "pieces of {piece}");
        }
        // An instruction in a block's last four bytes is not touched.
        assert_eq!(encoded[BLOCK - 4..BLOCK], data[BLOCK - 4..BLOCK]);
    }

    #[test]
    fn short_input_passes_through() {
        assert_eq!(decode(&[0xe8, 1, 2, 0], 1), [0xe8, 1, 2, 0]);
        assert!(decode(&[], 1).is_empty());
    }
}
