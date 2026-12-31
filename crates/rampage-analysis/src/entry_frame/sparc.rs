//! What a SPARC function may do with registers from its entry on. Its caller's window is current until it runs `save`,
//! so code that uses `%l0` to `%i7` before that is inside a function.

const STACK: u32 = 14;
/// `%l0`, the first register of the window that a function does not share with its caller's `%o0` to `%o7`.
const FIRST_LOCAL: u32 = 16;

#[derive(Default)]
pub(crate) struct Frame {
    /// The code has run `save`.
    pub(super) opened: bool,
}

impl Frame {
    pub(super) fn step(&mut self, word: u32) -> bool {
        let field = |shift: u32| word >> shift & 31;
        let (target, first, operation) = (field(25), field(14), word >> 19 & 63);
        let second = if word >> 13 & 1 == 0 { field(0) } else { 0 };
        let own = |registers: &[u32]| self.opened || registers.iter().all(|&register| register < FIRST_LOCAL);
        match word >> 30 {
            // `unimp`: a table's word.
            0 if word >> 22 & 7 == 0 => false,
            // `sethi`; branches name no register, but for `brz` and its kin.
            0 if word >> 22 & 7 == 4 => own(&[target]),
            0 if word >> 22 & 7 == 3 => own(&[first]),
            0 | 1 => true,
            // `save %sp, -N, %sp`, or with N in a register.
            2 if operation == 0x3C => {
                self.opened |= target == STACK && first == STACK;
                true
            }
            // `restore`.
            2 if operation == 0x3D => self.opened,
            // Traps, and floating-point operations, whose registers are others.
            2 if matches!(operation, 0x34 | 0x35 | 0x36 | 0x3A) => true,
            2 => own(&[target, first, second]),
            // Floating-point loads and stores.
            _ if matches!(operation, 0x20..=0x27 | 0x30..=0x37) => own(&[first, second]),
            _ => own(&[target, first, second]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_save_gives_a_function_its_window() {
        let run = |code: &[u32]| {
            let mut frame = Frame::default();
            (code.iter().all(|&word| frame.step(word)), frame.opened)
        };
        // sethi %hi(0x5400), %g1; save %sp, -176, %sp; ld [%i0], %l0
        assert_eq!(run(&[0x0300_0015, 0x9DE3_BF50, 0xE006_0000]), (true, true));
        assert_eq!(run(&[0xE006_0000]), (false, false)); // ld [%i0], %l0
        assert_eq!(run(&[0x9002_2001, 0x81C3_E008]), (true, false)); // add %o0, 1, %o0; retl
        assert_eq!(run(&[0x81C7_E008]), (false, false)); // ret
        assert_eq!(run(&[0x81E8_0000]), (false, false)); // restore
    }
}
