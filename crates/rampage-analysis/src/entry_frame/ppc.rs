//! What a PowerPC function may do with registers from its entry on.

/// r14 to r31.
const CALLEE_SAVED: u32 = 0xFFFF_C000;
const STACK: u32 = 1;
/// The number of the link register among the special ones.
const LINK: u32 = 8;

/// Registers stored on the stack so far, as bits.
#[derive(Default)]
pub(crate) struct Frame {
    saved: u32,
    /// The code has moved the stack pointer down.
    pub(super) opened: bool,
    /// The code has read the return address, and stored r0 after that.
    link_read: bool,
    pub(super) link_saved: bool,
    /// The code has stored something below the stack pointer.
    below: bool,
    /// The code has computed r2 from its own address in r12.
    based: bool,
    /// Registers have 64 bits. The 288 bytes below the stack pointer are the function's then, and it may store its
    /// arguments, the return address and the condition register in its caller's frame.
    wide: bool,
}

impl Frame {
    pub(super) fn new(wide: bool) -> Self {
        Self { wide, ..Self::default() }
    }

    pub(super) fn proven(&self) -> bool {
        self.based || self.opened && self.link_read
    }

    /// Whether the code may store `register` at `offset` from the stack pointer.
    fn may_store(&self, register: u32, offset: i32) -> bool {
        let link = register == 0 && self.link_read;
        self.opened
            || if self.wide {
                offset < 0 || offset == 8 || offset == 16 && link || offset >= 32 && (3..=10).contains(&register)
            } else {
                offset == 4 && link
            }
    }

    pub(super) fn step(&mut self, word: u32) -> bool {
        let field = |shift: u32| word >> shift & 31;
        let (target, base, index) = (field(21), field(16), field(11));
        let (rt, ra, rb) = (1u32 << target, 1u32 << base, 1u32 << index);
        let offset = i32::from(word as i16);
        let stack = base == STACK;
        // `lmw` and `stmw` go on to r31.
        let several = u32::MAX << target;
        // Loads of what nothing has stored below the stack pointer.
        if stack && offset < 0 && !self.opened && !self.below && matches!(word >> 26, 32..=35 | 40..=43 | 46 | 58) {
            return false;
        }
        let (reads, writes) = match word >> 26 {
            14 | 15 if stack && target == STACK => {
                self.opened |= offset < 0;
                return self.opened;
            }
            opcode @ (14 | 15) => {
                self.based |= opcode == 15 && target == 2 && base == 12;
                (ra, rt)
            }
            7 | 8 | 12 | 13 => (ra, rt),
            10 | 11 => (ra, 0),
            20 | 21 | 24..=29 => (rt, ra),
            23 => (rt | rb, ra),
            30 => (rt | if matches!(word >> 1 & 15, 8 | 9) { rb } else { 0 }, ra),
            // `stwu r1, -N(r1)` and `stdu`.
            37 | 62 if stack && target == STACK => {
                self.opened |= offset < 0;
                return self.opened;
            }
            opcode @ (36..=39 | 44 | 45 | 47 | 62) if stack => {
                let offset = if opcode == 62 { offset & !3 } else { offset };
                if !self.may_store(target, offset) {
                    return false;
                }
                self.below |= offset < 0;
                let whole = opcode == 62 || !self.wide && matches!(opcode, 36 | 47);
                if !whole {
                    return rt & CALLEE_SAVED & !self.saved == 0;
                }
                self.link_saved |= target == 0 && self.link_read;
                self.saved |= if opcode == 47 { several } else { rt };
                return true;
            }
            36..=39 | 44 | 45 | 62 => (ra | rt, 0),
            47 => (ra | several, 0),
            opcode @ (32 | 33 | 46 | 58) if stack => {
                // The stack pointer's old value closes a frame, and r0 takes the return address back.
                let closes = target == STACK && !self.opened || target == 0 && !self.link_saved;
                let loaded = if opcode == 46 { several } else { rt };
                return !closes && loaded & CALLEE_SAVED & !self.saved == 0;
            }
            32..=35 | 40..=43 | 58 => (ra, rt),
            46 => (ra, several),
            // Floating-point and vector registers.
            52..=55 if stack && !self.opened && (!self.wide || offset >= 0) => return false,
            48..=55 | 57 | 61 => (ra, 0),
            31 => return self.extended(word, target, (rt, ra, rb)),
            _ => (0, 0),
        };
        (reads | writes) & CALLEE_SAVED & !self.saved == 0
    }

    /// The instructions of opcode 31, by their extended one.
    fn extended(&mut self, word: u32, target: u32, (rt, ra, rb): (u32, u32, u32)) -> bool {
        let special = word >> 16 & 31 | (word >> 11 & 31) << 5;
        let used = match word >> 1 & 1023 {
            339 => {
                self.link_read |= special == LINK;
                rt
            }
            // `mtlr r0` before a return.
            467 if special == LINK && target == 0 && !self.link_saved => return false,
            467 | 371 | 19 | 144 => rt,
            // `stdux r1, r1, rN` and `stwux`.
            181 | 183 if target == STACK && ra == 1 << STACK => {
                self.opened = true;
                rb
            }
            // Comparisons, traps and the cache's; the first field is no register.
            0 | 32 | 4 | 68 | 54 | 86 | 246 | 278 | 598 | 854 | 982 | 1014 => ra | rb,
            // Loads and stores of floating-point and vector registers.
            7 | 39 | 71 | 103 | 135 | 167 | 199 | 231 | 359 | 487 | 6 | 38 => ra | rb,
            535 | 567 | 599 | 631 | 663 | 695 | 727 | 759 | 855 | 887 | 983 => ra | rb,
            12 | 76 | 140 | 268 | 332 | 364 | 396 | 524 | 588 | 652 | 716 | 780 | 844 | 908 | 972 => ra | rb,
            // Moves between those and the general ones.
            51 | 115 | 179 | 211 | 243 => ra,
            // Shifts by a number.
            824 | 826 | 827 => rt | ra,
            _ => rt | ra | rb,
        };
        used & CALLEE_SAVED & !self.saved == 0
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
    fn a_powerpc_entry_uses_only_what_it_was_given_or_saved() {
        for wide in [false, true] {
            // lwz r9, 0(r3); add r3, r9, r4; srawi r3, r3, 31; blr
            assert!(run(wide, &[0x8123_0000, 0x7C69_2214, 0x7C63_FE70, 0x4E80_0020]).0);
            // mr r3, r31; stw r3, 0(r30); addi r29, r3, 1; lwz r1, 0(r1); addi r1, r1, 32; mtlr r0
            for word in [0x7FE3_FB78, 0x907E_0000, 0x3BA3_0001, 0x8021_0000, 0x3821_0020, 0x7C08_03A6] {
                assert!(!run(wide, &[word]).0, "{word:#x}");
            }
        }
        // mflr r0; stwu r1, -32(r1); stw r0, 36(r1); stmw r30, 24(r1); mr r31, r3; lwz r0, 36(r1); mtlr r0
        let code = [0x7C08_02A6, 0x9421_FFE0, 0x9001_0024, 0xBFC1_0018, 0x7C7F_1B78, 0x8001_0024, 0x7C08_03A6];
        let (possible, frame) = run(false, &code);
        assert!(possible && frame.opened && frame.proven() && frame.link_saved);
        // lwz r0, 36(r1); lwz r30, 24(r1); stw r3, 8(r1); stw r0, 4(r1)
        for word in [0x8001_0024, 0x83C1_0018, 0x9061_0008, 0x9001_0004] {
            assert!(!run(false, &[word]).0, "{word:#x}");
        }
    }

    #[test]
    fn a_64_bit_powerpc_entry_saves_before_it_opens_its_frame() {
        // mflr r0; std r31, -8(r1); std r0, 16(r1); stdu r1, -48(r1); mr r31, r3; ld r31, 40(r1)
        let code = [0x7C08_02A6, 0xFBE1_FFF8, 0xF801_0010, 0xF821_FFD1, 0x7C7F_1B78, 0xEBE1_0028];
        let (possible, frame) = run(true, &code);
        assert!(possible && frame.proven() && frame.link_saved);
        // addis r2, r12, 2
        assert!(run(true, &[0x3C4C_0002]).1.proven());
        // stw r3, -16(r1); lwz r3, -16(r1)
        assert!(run(true, &[0x9061_FFF0, 0x8061_FFF0]).0);
        // ld r31, 40(r1); std r9, 24(r1); stw r31, -8(r1); lwz r3, -16(r1)
        for word in [0xEBE1_0028, 0xF921_0018, 0x93E1_FFF8, 0x8061_FFF0] {
            assert!(!run(true, &[word]).0, "{word:#x}");
        }
    }
}
