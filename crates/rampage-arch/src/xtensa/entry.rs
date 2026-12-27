//! What Xtensa code of the call0 ABI (ESP8266) may do from a function's entry on, which tells an entry from data and
//! from code in the middle of a function. At an entry `a0` holds the return address, `a1` the stack pointer and `a2`
//! to `a7` the arguments; `a8` to `a11` hold nothing, and `a12` to `a15` the caller's values, which a function saves
//! before it uses the registers.

use super::{Decoded, Effect, Operand, decode};
use crate::{EntryStep, Flow};

/// The registers something was passed in: the return address, the stack pointer and the arguments.
const AT_ENTRY: u16 = 0x00ff;
/// What a call leaves defined besides what the callee preserves: its results.
const RESULTS: u16 = 0x003c;
const CALLEE_SAVED: u16 = 0xf000;
/// `a0`, which the call wrote and nothing reads before it is loaded again, and `a1`.
const KEPT_BY_CALLS: u16 = CALLEE_SAVED | 0x0003;

/// The state of straight-line call0 code since an entry.
#[derive(Debug, Clone)]
pub struct XtensaEntry {
    /// The registers that hold a value of this function's, as bits.
    defined: u16,
    /// The callee-saved registers stored to the stack.
    saved: u16,
    called: bool,
}

impl Default for XtensaEntry {
    fn default() -> Self {
        Self { defined: AT_ENTRY, saved: 0, called: false }
    }
}

/// Instructions only the windowed ABI has a use for, and custom ones no compiler emits.
fn foreign(decoded: &Decoded) -> bool {
    matches!(decoded.effect, Effect::Call { window: 1.. })
        || matches!(
            decoded.mnemonic,
            "entry" | "retw" | "retw.n" | "movsp" | "rotw" | "l32e" | "s32e" | "cust0" | "cust1" | "imp"
        )
}

/// The AR register an instruction writes.
fn written(effect: Effect) -> Option<u8> {
    match effect {
        Effect::LoadLiteral { t, .. } | Effect::Constant { t, .. } | Effect::Load { t, float: false, .. } => Some(t),
        Effect::Copy { to, .. } | Effect::AddImmediate { to, .. } | Effect::AddScaled { to, .. } => Some(to),
        Effect::Writes(register) => Some(register),
        _ => None,
    }
}

impl XtensaEntry {
    /// Takes the instruction at the start of `bytes`; `is_code` tells whether an address is code of the image, which
    /// a direct call reaches.
    pub fn step(&mut self, bytes: &[u8], address: u64, is_code: impl FnOnce(u64) -> bool) -> EntryStep {
        let Some(decoded) = u32::try_from(address).ok().and_then(|pc| decode(bytes, pc)) else {
            return EntryStep::Impossible;
        };
        if decoded.flow == Flow::Halt {
            return if self.called { EntryStep::PastEnd } else { EntryStep::Impossible };
        }
        if foreign(&decoded) || matches!(decoded.flow, Flow::Call(target) if !is_code(target)) {
            return EntryStep::Impossible;
        }
        let writes = written(decoded.effect);
        let store = matches!(decoded.effect, Effect::Store { base: 1, .. });
        // The register written comes first, where it is not also read (`xsr`, `s32c1i`, `lsiu`).
        let updates = matches!(decoded.mnemonic, "xsr" | "s32c1i" | "lsiu" | "ssiu" | "lsxu" | "ssxu" | "mac16");
        for (index, operand) in decoded.operands.iter().enumerate() {
            let Operand::Ar(register) = *operand else { continue };
            let bit = 1 << register;
            if index == 0 && store && bit & CALLEE_SAVED != 0 && self.defined & bit == 0 {
                self.saved |= bit;
            } else if !(index == 0 && writes == Some(register) && !updates) && self.defined & bit == 0 {
                return EntryStep::Impossible;
            }
        }
        if let Some(register) = writes {
            let bit = 1 << register;
            if bit & CALLEE_SAVED & !self.saved != 0 {
                return EntryStep::Impossible;
            }
            self.defined |= bit;
        }
        if matches!(decoded.effect, Effect::Call { .. }) {
            self.called = true;
            self.defined = self.defined & KEPT_BY_CALLS | RESULTS;
        }
        EntryStep::Possible
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The verdict on straight-line code: that of the first instruction that is not possible.
    fn verdict(code: &[u8]) -> EntryStep {
        let mut entry = XtensaEntry::default();
        let mut at = 0;
        while at < code.len() {
            let step = entry.step(&code[at..], 0x4020_0000 + at as u64, |target| target >= 0x4020_0000);
            if step != EntryStep::Possible {
                return step;
            }
            at += if code[at] & 0xf >= 8 { 2 } else { 3 };
        }
        EntryStep::Possible
    }

    #[test]
    fn callee_saved_registers_are_saved_before_they_are_used() {
        // addi a1, a1, -16; s32i.n a12, a1, 4; mov.n a12, a2; mov.n a3, a12
        assert_eq!(verdict(&[0x12, 0xc1, 0xf0, 0xc9, 0x11, 0xcd, 0x02, 0x3d, 0x0c]), EntryStep::Possible);
        // mov.n a12, a2 with nothing saved; mov.n a3, a12, the caller's
        assert_eq!(verdict(&[0xcd, 0x02]), EntryStep::Impossible);
        assert_eq!(verdict(&[0x3d, 0x0c]), EntryStep::Impossible);
    }

    #[test]
    fn scratch_registers_hold_nothing_at_an_entry_nor_after_a_call() {
        // mov.n a3, a7 (an argument); mov.n a3, a8
        assert_eq!(verdict(&[0x3d, 0x07]), EntryStep::Possible);
        assert_eq!(verdict(&[0x3d, 0x08]), EntryStep::Impossible);
        // movi.n a8, 0; mov.n a3, a8; call0 +4; mov.n a3, a2; then mov.n a3, a8
        let code = [0x0c, 0x08, 0x3d, 0x08, 0x05, 0x00, 0x00, 0x3d, 0x02, 0x3d, 0x08];
        assert_eq!(verdict(&code[..9]), EntryStep::Possible);
        assert_eq!(verdict(&code), EntryStep::Impossible);
    }

    #[test]
    fn padding_ends_code_only_after_a_call() {
        assert_eq!(verdict(&[0, 0, 0]), EntryStep::Impossible);
        assert_eq!(verdict(&[0x05, 0x00, 0x00, 0, 0, 0]), EntryStep::PastEnd);
    }

    #[test]
    fn windowed_code_and_calls_out_of_the_image_are_impossible() {
        // entry a1, 32; retw.n; call8 +4; call0 far below the image
        assert_eq!(verdict(&[0x36, 0x41, 0x00]), EntryStep::Impossible);
        assert_eq!(verdict(&[0x1d, 0xf0]), EntryStep::Impossible);
        assert_eq!(verdict(&[0x25, 0x00, 0x00]), EntryStep::Impossible);
        assert_eq!(verdict(&[0x05, 0x00, 0x80]), EntryStep::Impossible);
    }
}
