//! What a RISC-V function may do with registers from its entry on.

/// s0, s1 and s2 to s11.
const CALLEE_SAVED: u32 = 0x0FFC_0300;
const LINK: u32 = 1 << 1;
const STACK: u32 = 2;
/// The link register of calls to `__riscv_save_N`, which saves for its caller.
const ALTERNATE_LINK: u32 = 5;

/// Registers stored on the stack so far, as bits.
#[derive(Default)]
pub(crate) struct Frame {
    saved: u32,
    /// The code has moved the stack pointer down.
    pub(super) opened: bool,
    /// Registers have 64 bits, which a few compressed instructions depend on.
    wide: bool,
}

enum Access {
    /// Registers read and written, as bits.
    Uses(u32, u32),
    /// A register stored to the stack, and one loaded from it.
    Saves(u32),
    Restores(u32),
    /// The stack pointer moves by this much.
    Moves(i32),
    /// `__riscv_save_N` opens the frame and saves the return address with as many registers as it is told.
    SavesAll,
}

impl Frame {
    pub(super) fn new(wide: bool) -> Self {
        Self { wide, ..Self::default() }
    }

    pub(super) fn links(&self) -> bool {
        self.saved & LINK != 0
    }

    /// Takes an instruction of 4 bytes, or one of 2 in the low half of `word`.
    pub(super) fn step(&mut self, word: u32) -> bool {
        let access = if word & 3 == 3 { full(word) } else { self.compressed(word) };
        match access {
            Access::Uses(reads, writes) => (reads | writes) & CALLEE_SAVED & !self.saved == 0,
            Access::Saves(register) => {
                // Nothing below the stack pointer is the function's, nor above it before it has a frame.
                self.saved |= register;
                self.opened
            }
            // A reload of what was never stored.
            Access::Restores(register) => register & (CALLEE_SAVED | LINK) & !self.saved == 0,
            Access::Moves(by) => {
                self.opened |= by < 0;
                self.opened
            }
            Access::SavesAll => {
                self.opened = true;
                self.saved |= CALLEE_SAVED | LINK;
                true
            }
        }
    }

    fn compressed(&self, half: u32) -> Access {
        let bit = |shift: u32| 1u32 << (half >> shift & 31);
        // The registers x8 to x15 of the short fields.
        let short = |shift: u32| 1u32 << (8 + (half >> shift & 7));
        let number = half >> 7 & 31;
        match (half & 3, half >> 13 & 7) {
            (0, 0) => Access::Uses(0, short(2)),
            // Of floating-point registers.
            (0, 1 | 5) => Access::Uses(short(7), 0),
            (0, 3 | 7) if !self.wide => Access::Uses(short(7), 0),
            (0, 2 | 3) => Access::Uses(short(7), short(2)),
            (0, _) => Access::Uses(short(7) | short(2), 0),
            // `c.addi sp` and `c.addi16sp`; bit 12 is the sign.
            (1, 0) if number == STACK => Access::Moves(if half >> 12 & 1 != 0 { -1 } else { 1 }),
            (1, 3) if number == STACK => Access::Moves(if half >> 12 & 1 != 0 { -1 } else { 1 }),
            // `c.jal`.
            (1, 1) if !self.wide => Access::Uses(0, 0),
            (1, 0..=3) => Access::Uses(0, bit(7)),
            (1, 4) => Access::Uses(if half >> 10 & 3 == 3 { short(2) } else { 0 }, short(7)),
            (1, 6 | 7) => Access::Uses(short(7), 0),
            (1, _) => Access::Uses(0, 0),
            (2, 0) => Access::Uses(0, bit(7)),
            (2, 2) => Access::Restores(bit(7)),
            (2, 3) if self.wide => Access::Restores(bit(7)),
            (2, 4) => Access::Uses(bit(2), bit(7)),
            (2, 6) if !self.wide => Access::Saves(bit(2)),
            (2, 7) if self.wide => Access::Saves(bit(2)),
            // Half a register, or a floating-point one, keeps nothing.
            (2, 5..=7) => {
                if self.opened {
                    Access::Uses(0, 0)
                } else {
                    Access::Moves(1)
                }
            }
            _ => Access::Uses(0, 0),
        }
    }
}

fn full(word: u32) -> Access {
    let bit = |shift: u32| 1u32 << (word >> shift & 31);
    let (rd, rs1, rs2) = (bit(7), bit(15), bit(20));
    let stack = word >> 15 & 31 == STACK;
    let kind = word >> 12 & 7;
    match word & 0x7F {
        // `jal t0` and `jalr t0`.
        0x6F | 0x67 if word >> 7 & 31 == ALTERNATE_LINK => Access::SavesAll,
        0x37 | 0x17 | 0x6F => Access::Uses(0, rd),
        0x13 if stack && word >> 7 & 31 == STACK && kind == 0 => Access::Moves(word as i32 >> 20),
        // `lw` and `ld`.
        0x03 if stack && matches!(kind, 2 | 3) => Access::Restores(rd),
        0x67 | 0x03 | 0x13 | 0x1B => Access::Uses(rs1, rd),
        0x07 | 0x27 => Access::Uses(rs1, 0),
        0x23 if stack && matches!(kind, 2 | 3) => Access::Saves(rs2),
        0x23 | 0x63 => Access::Uses(rs1 | rs2, 0),
        0x33 | 0x3B | 0x2F => Access::Uses(rs1 | rs2, rd),
        // Control registers; from `csrrwi` on the source is a number.
        0x73 if kind >= 5 => Access::Uses(0, rd),
        0x73 if kind != 0 => Access::Uses(rs1, rd),
        _ => Access::Uses(0, 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(wide: bool, code: &[u32]) -> (bool, Frame) {
        let mut frame = Frame::new(wide);
        (code.iter().all(|&word| frame.step(word)), frame)
    }

    #[test]
    fn a_riscv_entry_uses_only_what_it_was_given_or_saved() {
        // lw a5, 0(a0); add a0, a5, a1; ret
        assert!(run(true, &[0x0005_2783, 0x00B7_8533, 0x0000_8067]).0);
        // mv a0, s1; sw a0, 0(s0); addi s2, a0, 1; ld ra, 8(sp); ld s0, 0(sp); addi sp, sp, 16; sd a0, 8(sp)
        for word in [0x0004_8513, 0x00A4_2023, 0x0015_0913, 0x0081_3083, 0x0001_3403, 0x0101_0113, 0x00A1_3423] {
            assert!(!run(true, &[word]).0, "{word:#x}");
        }
        // addi sp, sp, -16; sd ra, 8(sp); sd s0, 0(sp); mv s0, a0; ld ra, 8(sp)
        let (possible, frame) = run(true, &[0xFF01_0113, 0x0011_3423, 0x0081_3023, 0x0005_0413, 0x0081_3083]);
        assert!(possible && frame.opened && frame.links());
        // jal t0, __riscv_save_N
        let (possible, frame) = run(true, &[0x0100_02EF, 0x0005_0413]);
        assert!(possible && frame.opened && frame.links());
    }

    #[test]
    fn compressed_instructions_are_read_by_the_register_width() {
        // c.addi sp, -16; c.sdsp ra, 8(sp); c.sdsp s0, 0(sp); c.mv s0, a0; c.ldsp ra, 8(sp)
        let (possible, frame) = run(true, &[0x1141, 0xE406, 0xE022, 0x842A, 0x60A2]);
        assert!(possible && frame.opened && frame.links());
        // c.addi16sp sp, -32; c.swsp ra, 28(sp); c.swsp s0, 24(sp); c.lwsp s0, 24(sp)
        let (possible, frame) = run(false, &[0x1101, 0xCE06, 0xCC22, 0x4462]);
        assert!(possible && frame.opened && frame.links());
        // c.mv a0, s1; c.ldsp ra, 8(sp); c.addi sp, 16; c.lw a0, 0(s0); c.sdsp a0, 8(sp); c.li s2, 1
        for half in [0x8526, 0x60A2, 0x0141, 0x4008, 0xE42A, 0x4905] {
            assert!(!run(true, &[half]).0, "{half:#x}");
        }
        // c.lw a0, 0(a0); c.add a0, a1; c.jr ra
        assert!(run(true, &[0x4108, 0x952E, 0x8082]).0);
    }
}
