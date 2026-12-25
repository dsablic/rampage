//! What a Thumb function's own instructions may do with registers and the stack, which tells the entry of a function
//! from code in the middle of one.

/// What straight-line Thumb code from an entry has saved: the callee-saved registers (r4 to r11) it may read, and the
/// bytes it has pushed. Code in the middle of a function reads registers and pops words its function saved earlier.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ThumbFrame {
    /// Bit per register written or saved.
    set: u16,
    pushed: u32,
}

/// Bits of r4 to r11.
const CALLEE_SAVED: u16 = 0x0FF0;
/// Bits of r8 to r11.
const HIGH_SAVED: u16 = 0x0F00;

impl ThumbFrame {
    /// Whether the code may read `register`: any but a callee-saved one it has not written or saved.
    pub fn may_read(&self, register: u16) -> bool {
        1u16.checked_shl(u32::from(register)).is_none_or(|bit| bit & CALLEE_SAVED & !self.set == 0)
    }

    /// Takes in another path to the same place: what either saved. False when it adds nothing.
    pub fn join(&mut self, other: Self) -> bool {
        let joined = Self { set: self.set | other.set, pushed: self.pushed.max(other.pushed) };
        let changed = joined != *self;
        *self = joined;
        changed
    }

    /// Takes one instruction; false when an entry could not have run it. Only the common forms are read; others
    /// count as reading nothing.
    pub fn step(&mut self, first: u16, second: Option<u16>) -> bool {
        let (reads, writes) = match second {
            Some(second) => match self.wide(first, second) {
                Some(effect) => effect,
                None => return false,
            },
            None => match self.narrow(first) {
                Some(effect) => effect,
                None => return false,
            },
        };
        if reads & CALLEE_SAVED & !self.set != 0 {
            return false;
        }
        self.set |= writes;
        true
    }

    fn pop(&mut self, registers: u16) -> bool {
        match self.pushed.checked_sub(4 * registers.count_ones()) {
            Some(left) => {
                self.pushed = left;
                true
            }
            None => false,
        }
    }

    /// The registers a 16-bit instruction reads and writes, as bits; `None` for a pop of words never pushed.
    fn narrow(&mut self, op: u16) -> Option<(u16, u16)> {
        let low = |shift: u16| 1u16 << (op >> shift & 7);
        Some(match op >> 11 {
            0b00000..=0b00010 => (low(3), low(0)),
            0b00011 => (low(3) | if op & 0x400 == 0 { low(6) } else { 0 }, low(0)),
            0b00100 => (0, low(8)),
            0b00101..=0b00111 => (low(8), low(8)),
            0b01000 if op & 0x400 == 0 => {
                // Data processing: `rsbs` and `mvns` read only their operand.
                (low(3) | if matches!(op >> 6 & 15, 9 | 15) { 0 } else { low(0) }, low(0))
            }
            0b01000 => {
                let destination = 1u16 << (op & 7 | op >> 4 & 8);
                let source = 1u16 << (op >> 3 & 15);
                match op >> 8 & 3 {
                    // `mov r8, r8` is Thumb-1's nop.
                    2 if source == destination => (0, 0),
                    // Thumb-1 code saves r8 to r11 by way of a low register or lr.
                    2 if source & HIGH_SAVED != 0 && destination & (0xFF | 1 << 14) != 0 => (0, destination),
                    2 => (source, destination),
                    3 => (source, 0),
                    _ => (source | destination, destination),
                }
            }
            0b01001 | 0b10011 | 0b10100 | 0b10101 => (0, low(8)),
            0b01010 | 0b01011 if op & 0x0E00 < 0x0600 => (low(0) | low(3) | low(6), 0),
            0b01010 | 0b01011 => (low(3) | low(6), low(0)),
            0b01100 | 0b01110 | 0b10000 => (low(0) | low(3), 0),
            0b01101 | 0b01111 | 0b10001 => (low(3), low(0)),
            0b10010 => (low(8), 0),
            0b10110 | 0b10111 => match op >> 8 & 15 {
                0 if op & 0x80 == 0 => {
                    // `add sp, #n`: only what was pushed or reserved can be released.
                    self.pushed = self.pushed.checked_sub(u32::from(op & 0x7F) * 4)?;
                    (0, 0)
                }
                0 => {
                    self.pushed += u32::from(op & 0x7F) * 4;
                    (0, 0)
                }
                4 | 5 => {
                    self.pushed += 4 * (op & 0x1FF).count_ones();
                    (0, op & 0xFF)
                }
                12 | 13 => {
                    if !self.pop(op & 0x1FF) {
                        return None;
                    }
                    (0, op & 0xFF)
                }
                1 | 3 | 9 | 11 => (low(0), 0),
                2 | 10 => (low(3), low(0)),
                _ => (0, 0),
            },
            // Storing all of r4 to r7 saves them (`setjmp`, a context switch).
            0b11000 if op & 0xF0 == 0xF0 => (low(8), op & 0xFF),
            0b11000 => (low(8) | op & 0xFF, 0),
            0b11001 => (low(8), op & 0xFF),
            _ => (0, 0),
        })
    }

    /// As [`Self::narrow`], for a 32-bit instruction: the base or first operand register, and the registers its
    /// second halfword may name as destinations.
    fn wide(&mut self, first: u16, second: u16) -> Option<(u16, u16)> {
        let base = 1u16 << (first & 15);
        let destinations = 1u16 << (second >> 8 & 15) | 1u16 << (second >> 12);
        Some(match first {
            // push.w and pop.w
            0xE92D => {
                self.pushed += 4 * second.count_ones();
                (0, second)
            }
            0xE8BD => {
                if !self.pop(second) {
                    return None;
                }
                (0, second)
            }
            // str rT, [sp, #-n]! and strd rT, rT2, [sp, #-n]! save registers.
            0xF84D if second & 0x0F00 == 0x0D00 => {
                self.pushed += u32::from(second & 0xFF);
                (0, 1u16 << (second >> 12))
            }
            0xE96D => {
                self.pushed += u32::from(second & 0xFF) * 4;
                (0, destinations)
            }
            // ldr rT, [sp], #n and ldrd rT, rT2, [sp], #n restore them.
            0xF85D if second & 0x0F00 == 0x0B00 => {
                self.pushed = self.pushed.checked_sub(u32::from(second & 0xFF))?;
                (0, 1u16 << (second >> 12))
            }
            0xE8FD => {
                self.pushed = self.pushed.checked_sub(u32::from(second & 0xFF) * 4)?;
                (0, destinations)
            }
            // Coprocessor and floating point, then branches and system instructions.
            _ if first & 0xEC00 == 0xEC00 => (0, 0),
            _ if first & 0xF800 == 0xF000 && second & 0x8000 != 0 => (0, 0),
            // movw, movt: the low bits are part of the constant.
            _ if first & 0xFBF0 == 0xF240 || first & 0xFBF0 == 0xF2C0 => (0, 1u16 << (second >> 8 & 15)),
            _ => (base, destinations),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs `code` from its first halfword; whether an entry could have run all of it.
    fn entry(code: &[u16]) -> bool {
        let mut frame = ThumbFrame::default();
        let mut at = 0;
        while at < code.len() {
            let wide = code[at] >= 0xE800;
            if !frame.step(code[at], wide.then(|| code[at + 1])) {
                return false;
            }
            at += if wide { 2 } else { 1 };
        }
        true
    }

    #[test]
    fn an_entry_reads_only_what_it_was_given_or_saved() {
        // ldr r3, [r0]; str r1, [r3]; bx lr
        assert!(entry(&[0x6803, 0x6019, 0x4770]));
        // str r1, [r4]: r4 is the caller's.
        assert!(!entry(&[0x6021]));
        // push {r4}; mov r4, r0; str r1, [r4]; pop {r4}; bx lr
        assert!(entry(&[0xB410, 0x4604, 0x6021, 0xBC10, 0x4770]));
        // movs r4, #1; adds r0, r4, r0: written first.
        assert!(entry(&[0x2401, 0x1820]));
        // add r0, r8 and ldr.w r0, [r8]: the high registers count too.
        assert!(!entry(&[0x4440]));
        assert!(!entry(&[0xF8D8, 0x0000]));
        // push.w {r8, lr}; ldr.w r0, [r8]; pop.w {r8, pc}
        assert!(entry(&[0xE92D, 0x4100, 0xF8D8, 0x0000, 0xE8BD, 0x8100]));
        // movw r2, #0x4000 with 4 in the low bits is no read of r4.
        assert!(entry(&[0xF244, 0x0200]));
        // strd r4, r5, [sp, #-8]!; ldrd r4, r5, [sp], #8; bx lr
        assert!(entry(&[0xE96D, 0x4502, 0xE8FD, 0x4502, 0x4770]));
    }

    #[test]
    fn an_entry_releases_only_the_stack_it_took() {
        // pop {r4, pc} and add sp, #8 end functions that began elsewhere.
        assert!(!entry(&[0xBD10]));
        assert!(!entry(&[0xB002]));
        assert!(!entry(&[0xE8BD, 0x8010]));
        // sub sp, #8; add sp, #8; bx lr
        assert!(entry(&[0xB082, 0xB002, 0x4770]));
        // push {r4, lr}; pop {r4, r5, pc}: one word too many.
        assert!(!entry(&[0xB510, 0xBD30]));
    }

    /// Thumb-1 code pushes r8 to r11 from low registers; `setjmp` stores the caller's registers.
    #[test]
    fn saving_a_register_reads_nothing_of_the_callers() {
        // push {r4-r7, lr}; mov r7, r9; mov lr, r8; push {r7, lr}
        assert!(entry(&[0xB5F0, 0x464F, 0x46C6, 0xB580]));
        // stmia r0!, {r4-r7}; mov r1, r8
        assert!(entry(&[0xC0F0, 0x4641]));
        // stmia r1!, {r2, r4}
        assert!(!entry(&[0xC114]));
        // mov r8, r8: a nop.
        assert!(entry(&[0x46C0]));
        // mov sp, r7: the frame pointer of the function this is a piece of.
        assert!(!entry(&[0x46BD]));
    }
}
