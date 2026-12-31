//! What an m68k function may do with registers from its entry on.

/// d2 to d7 and a2 to a6, as bits from d0 and then a0.
const CALLEE_SAVED: u16 = 0x7CFC;

/// Registers stored on the stack so far, as bits.
#[derive(Default)]
pub(crate) struct Frame {
    saved: u16,
    /// The code has moved the stack pointer down for a frame.
    pub(super) opened: bool,
    /// The code has run `link`, or stored several registers on the stack.
    pub(super) proven: bool,
}

/// The registers an effective address reads, given its mode and register.
fn read(mode: u16, register: u16) -> u16 {
    match mode {
        0 => 1 << register,
        1..=6 => 1 << (register + 8),
        _ => 0,
    }
}

impl Frame {
    /// Takes the instruction whose first four bytes are `word`.
    pub(super) fn step(&mut self, word: u32) -> bool {
        let (opcode, next) = ((word >> 16) as u16, word as u16);
        let (mode, register) = (opcode >> 3 & 7, opcode & 7);
        let into = opcode >> 9 & 7;
        let mut used = read(mode, register);
        match opcode {
            // `link a6, #-N`, and `movem.l …, -(sp)`.
            0x4E50..=0x4E57 | 0x4808..=0x480F | 0x48E7 => {
                self.opened = true;
                self.proven = true;
                return true;
            }
            // `unlk`, and `movem.l (sp)+, …`.
            0x4E58..=0x4E5F | 0x4CDF => return self.opened,
            // `lea -N(sp), sp`.
            0x4FEF => {
                self.opened |= next & 0x8000 != 0;
                return self.opened;
            }
            // `subq.l #N, sp`.
            _ if opcode & 0xF1FF == 0x518F => {
                self.opened = true;
                return true;
            }
            // `move.l rN, -(sp)` saves it, or passes it on.
            0x2F00..=0x2F0F => {
                self.saved |= used;
                return true;
            }
            // `move.l (sp)+, rN`.
            _ if opcode & 0xF03F == 0x201F => {
                let loaded = if opcode >> 6 & 7 == 1 { 1 << (into + 8) } else { 1 << into };
                return opcode >> 6 & 7 > 1 || loaded & CALLEE_SAVED & !self.saved == 0;
            }
            _ => {}
        }
        match opcode >> 12 {
            // `move` reads what leads to its destination too, but not a register it sets.
            1..=3 if opcode >> 6 & 7 >= 2 => used |= read(opcode >> 6 & 7, into),
            // Branches, `moveq`, and instructions of the coprocessor's and others'.
            6 | 7 | 0xA | 0xF => used = 0,
            // The register is where these start only for `lea`, `jsr`, `clr`, `tst` and their like.
            4 if opcode & 0xFFC0 == 0x4E40 => used = 0,
            _ => {}
        }
        used & CALLEE_SAVED & !self.saved == 0 || self.opened
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_prologue_tells_an_entry_from_code_that_uses_a_frame() {
        let run = |code: &[u32]| {
            let mut frame = Frame::default();
            (code.iter().all(|&word| frame.step(word)), frame.opened, frame.proven)
        };
        assert_eq!(run(&[0x4E56_FFF0]), (true, true, true)); // link.w a6, #-16
        assert_eq!(run(&[0x48E7_3030]), (true, true, true)); // movem.l d2-d3/a2-a3, -(sp)
        assert_eq!(run(&[0x4FEF_FFF0]), (true, true, false)); // lea -16(sp), sp
        assert_eq!(run(&[0x4FEF_000C]), (false, false, false)); // lea 12(sp), sp
        assert_eq!(run(&[0x206F_0004, 0x2010_4E75]), (true, false, false)); // movea.l 4(sp), a0; move.l (a0), d0
        assert_eq!(run(&[0x202E_0008]), (false, false, false)); // move.l 8(a6), d0
        assert_eq!(run(&[0x2F02_242F]), (true, false, false)); // move.l d2, -(sp)
        assert_eq!(run(&[0x2F02_242F, 0x241F_4E75]), (true, false, false)); // and move.l (sp)+, d2
        assert_eq!(run(&[0x241F_4E75]), (false, false, false));
        assert_eq!(run(&[0x4E5E_4E75]), (false, false, false)); // unlk a6
        assert_eq!(run(&[0x4E92_508F]), (false, false, false)); // jsr (a2)
    }
}
