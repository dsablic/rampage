//! What A32, AArch64, MIPS, RISC-V, PowerPC, SPARC and m68k code may do with registers from a function's entry on,
//! which tells an
//! entry from code in the middle of a function: only the latter uses callee-saved registers nothing has saved, or
//! reloads what it never stored, writes to a frame it never opened or closes one. [`ThumbFrame`] is the same for Thumb.

mod m68k;
mod ppc;
mod riscv;
mod sparc;

use rampage_loaders::thumb_frame::ThumbFrame;

/// The state of straight-line code since an entry.
pub(crate) enum EntryFrame {
    Thumb { frame: ThumbFrame, opened: bool, link: bool },
    A32(Saved),
    Mips(Saved),
    A64(SavedA64),
    Riscv(riscv::Frame),
    Ppc(ppc::Frame),
    Sparc(sparc::Frame),
    M68k(m68k::Frame),
}

/// The same as [`Saved`] for AArch64, by the bits of [`rampage_arch::registers::RegisterAccess`].
#[derive(Default)]
pub(crate) struct SavedA64 {
    saved: u64,
    opened: bool,
    /// The code has signed the return address, as an entry does before it stores it.
    signed: bool,
}

/// Registers stored on the stack so far, as bits.
#[derive(Default)]
pub(crate) struct Saved {
    saved: u32,
    /// The code has moved the stack pointer down.
    opened: bool,
    /// The code has computed `$gp` from its own address.
    based: bool,
}

impl Saved {
    /// Whether an entry may use `registers`: any but the callee-saved ones it has not saved.
    fn may_use(&self, registers: u32, callee_saved: u32) -> bool {
        registers & callee_saved & !self.saved == 0
    }
}

/// r4 to r11.
const ARM_CALLEE_SAVED: u32 = 0x0FF0;
const ARM_LINK: u32 = 1 << 14;
/// $s0 to $s7 and $fp.
const MIPS_CALLEE_SAVED: u32 = 0x40FF_0000;
/// $a0 to $a3.
const MIPS_ARGUMENTS: u32 = 0xF0;
const MIPS_STACK: u32 = 29;
const MIPS_GLOBAL: u32 = 1 << 28;
const MIPS_LINK: u32 = 1 << 31;

/// x19 to x29 and the low halves of v8 to v15.
const A64_CALLEE_SAVED: u64 = 0x3FF8_0000 | 0xFF00 << 32;
const A64_LINK: u64 = 1 << 30;

impl EntryFrame {
    /// `wide` when registers have 64 bits.
    pub(crate) fn riscv(wide: bool) -> Self {
        Self::Riscv(riscv::Frame::new(wide))
    }

    pub(crate) fn ppc(wide: bool) -> Self {
        Self::Ppc(ppc::Frame::new(wide))
    }

    pub(crate) fn sparc() -> Self {
        Self::Sparc(sparc::Frame::default())
    }

    pub(crate) fn m68k() -> Self {
        Self::M68k(m68k::Frame::default())
    }

    pub(crate) fn a64() -> Self {
        Self::A64(SavedA64::default())
    }

    pub(crate) fn thumb() -> Self {
        Self::Thumb { frame: ThumbFrame::default(), opened: false, link: false }
    }

    pub(crate) fn a32() -> Self {
        Self::A32(Saved::default())
    }

    pub(crate) fn mips() -> Self {
        Self::Mips(Saved::default())
    }

    /// Whether the code has moved the stack pointer down, as only a function's own start does.
    pub(crate) fn opened(&self) -> bool {
        match self {
            Self::Thumb { opened, .. } => *opened,
            Self::A32(saved) | Self::Mips(saved) => saved.opened,
            Self::A64(saved) => saved.opened,
            Self::Riscv(frame) => frame.opened,
            Self::Ppc(frame) => frame.opened,
            Self::Sparc(frame) => frame.opened,
            Self::M68k(frame) => frame.opened,
        }
    }

    /// Whether the code has done what none but an entry does, whatever seems to run into it: pushed the return address,
    /// or computed `$gp` (PowerPC64's r2) from its own address.
    pub(crate) fn proven(&self) -> bool {
        match self {
            Self::Thumb { link, .. } => *link,
            Self::A32(saved) => saved.opened && saved.saved & ARM_LINK != 0,
            Self::Mips(saved) => saved.based,
            Self::A64(saved) => saved.signed || saved.opened && saved.saved & A64_LINK != 0,
            Self::Riscv(frame) => frame.opened && frame.links(),
            Self::Ppc(frame) => frame.proven(),
            Self::Sparc(frame) => frame.opened,
            Self::M68k(frame) => frame.proven,
        }
    }

    /// Whether the return address is saved, so the code may call.
    pub(crate) fn may_call(&self) -> bool {
        match self {
            Self::Thumb { link, .. } => *link,
            Self::A32(saved) => saved.saved & ARM_LINK != 0,
            Self::Mips(saved) => saved.saved & MIPS_LINK != 0,
            Self::A64(saved) => saved.saved & A64_LINK != 0,
            Self::Riscv(frame) => frame.links(),
            Self::Ppc(frame) => frame.link_saved,
            Self::Sparc(frame) => frame.opened,
            // A call puts the return address on the stack.
            Self::M68k(_) => true,
        }
    }

    /// Takes one instruction: a Thumb one's halfwords, else its word in `first`. False when an entry could not have
    /// run it. Forms not read count as reading nothing.
    pub(crate) fn step(&mut self, first: u32, second: Option<u16>) -> bool {
        match self {
            Self::Thumb { frame, opened, link } => {
                let first = first as u16;
                // `str rN, [sp, #…]` before the function has a frame.
                if !*opened && second.is_none() && first & 0xF800 == 0x9000 {
                    return false;
                }
                match second {
                    // `push.w {…}` and `str.w rN, [sp, #-4]!`.
                    Some(second) if first == 0xE92D => {
                        *opened = true;
                        *link |= second & 0x4000 != 0;
                    }
                    Some(second) if first == 0xF84D && second & 0x0FFF == 0x0D04 => {
                        *opened = true;
                        *link |= second >> 12 == 14;
                    }
                    // `sub.w sp, sp, #…`.
                    Some(second) if first & 0xFBEF == 0xF1AD && second & 0x0F00 == 0x0D00 => *opened = true,
                    None if first & 0xFE00 == 0xB400 => {
                        *opened = true;
                        *link |= first & 0x100 != 0;
                    }
                    None if first & 0xFF80 == 0xB080 => *opened = true,
                    _ => {}
                }
                frame.step(first, second)
            }
            Self::A32(saved) => a32(saved, first),
            Self::Mips(saved) => mips(saved, first),
            Self::A64(saved) => a64(saved, first),
            Self::Riscv(frame) => frame.step(first),
            Self::Ppc(frame) => frame.step(first),
            Self::Sparc(frame) => frame.step(first),
            Self::M68k(frame) => frame.step(first),
        }
    }
}

fn a32(saved: &mut Saved, word: u32) -> bool {
    let at = |shift: u32| 1u32 << (word >> shift & 15);
    let bit = |index: u32| word >> index & 1 != 0;
    let stack = word >> 16 & 15 == 13;
    let (reads, writes) = match word >> 25 & 7 {
        _ if word >> 28 == 15 => (0, 0),
        0 if bit(7) && bit(4) => match word >> 5 & 3 {
            // Multiplies: `mul rd, rm, rs`, the long forms also writing bits 12 to 15.
            0 if !bit(24) => (at(0) | at(8), at(16) | at(12)),
            0 => (at(0) | at(16), at(12)),
            _ => {
                let index = if bit(22) { 0 } else { at(0) };
                let value = at(12);
                match (bit(20), word >> 5 & 3) {
                    (true, _) => (at(16) | index, value),
                    (false, 2) => (at(16) | index, value | value << 1),
                    (false, _) => (at(16) | index | value, 0),
                }
            }
        },
        kind @ (0 | 1) => {
            let operand = if kind == 1 { 0 } else { at(0) | if bit(4) { at(8) } else { 0 } };
            match word >> 21 & 15 {
                8..=11 if !bit(20) => match (kind, word >> 21 & 15) {
                    // `movw` and `movt`; the other immediate forms are hints and `msr`.
                    (1, 8 | 10) => (0, at(12)),
                    (1, _) => (0, 0),
                    // `bx`, `blx`, `clz` and the like.
                    _ => (at(0), if word >> 4 & 15 == 1 && bit(22) { at(12) } else { 0 }),
                },
                8..=11 => (at(16) | operand, 0),
                13 | 15 => (operand, at(12)),
                2 if stack && word >> 12 & 15 == 13 => {
                    saved.opened = true;
                    (operand, 0)
                }
                // `add sp, sp, #N` closes a frame.
                4 if stack && word >> 12 & 15 == 13 && !saved.opened => return false,
                _ => (at(16) | operand, at(12)),
            }
        }
        // Media instructions: `uxtb`, `ubfx`, `sdiv`.
        3 if bit(4) => (at(0), at(12) | at(16)),
        kind @ (2 | 3) => {
            let base = at(16) | if kind == 3 { at(0) } else { 0 };
            let value = at(12);
            match (bit(20), stack && !bit(23) && bit(24) && bit(21)) {
                // `str rN, [sp, #-4]!` saves.
                (false, writes_back) if stack => {
                    saved.opened |= writes_back;
                    if !saved.opened && bit(23) {
                        return false;
                    }
                    saved.saved |= value;
                    (0, 0)
                }
                (false, _) => (base | value, 0),
                // A reload of what was never stored; `pc` takes the stored `lr`.
                (true, _) if stack => {
                    let link = if value == 1 << 15 { ARM_LINK } else { 0 };
                    return (value & (ARM_CALLEE_SAVED | ARM_LINK) | link) & !saved.saved == 0;
                }
                (true, _) => (base, value),
            }
        }
        4 => {
            let list = word & 0xFFFF;
            match (bit(20), stack) {
                (false, true) => {
                    saved.opened |= bit(21) && !bit(23);
                    saved.saved |= list;
                    (0, 0)
                }
                (false, false) => (at(16) | list, 0),
                // A pop of what was never pushed; `pc` takes the pushed `lr`.
                (true, true) => {
                    let link = if list & 0x8000 != 0 { ARM_LINK } else { 0 };
                    return (list & (ARM_CALLEE_SAVED | ARM_LINK) | link) & !saved.saved == 0;
                }
                (true, false) => (at(16), list),
            }
        }
        _ => (0, 0),
    };
    saved.may_use(reads | writes, ARM_CALLEE_SAVED)
}

fn a64(saved: &mut SavedA64, word: u32) -> bool {
    let stack = word >> 5 & 31 == 31;
    let load = word >> 22 & 1 != 0;
    // `paciasp` and `pacibsp`.
    if matches!(word, 0xD503_233F | 0xD503_237F) {
        saved.signed = true;
        return true;
    }
    // `add sp, sp, #N` closes a frame.
    if word & 0xFF80_03FF == 0x9100_03FF && !saved.opened {
        return false;
    }
    // `sub sp, sp, #N`.
    if word & 0xFF80_03FF == 0xD100_03FF {
        saved.opened = true;
        return true;
    }
    let bit = |shift: u32| {
        let number = word >> shift & 31;
        let vector = word >> 26 & 1 != 0;
        if vector { 1u64 << 32 << number } else { 1u64 << number & !(1 << 31) }
    };
    // `stp` and `ldp`, `str` and `ldr`, but for those with an index register, by the stack pointer.
    let (pair, single) = (word & 0x3A00_0000 == 0x2800_0000, word & 0x3A00_0000 == 0x3800_0000);
    // Those of half a general register or less keep nothing.
    let whole = word >> 26 & 1 != 0 || word >> 30 == if pair { 2 } else { 3 };
    if stack && whole && (pair || single && (word >> 24 & 1 != 0 || word >> 21 & 1 == 0)) {
        let registers = bit(0) | if pair { bit(10) } else { 0 };
        let after = if pair { word >> 23 & 3 == 1 } else { word >> 24 & 1 == 0 && word >> 10 & 3 == 1 };
        // An entry neither pops nor writes to its caller's frame.
        let below = if pair { word >> 21 & 1 != 0 } else { word >> 24 & 1 == 0 && word >> 20 & 1 != 0 };
        if !saved.opened && (after || !load && !below) {
            return false;
        }
        if load {
            // A reload of what was never stored.
            return registers & (A64_CALLEE_SAVED | A64_LINK) & !saved.saved == 0;
        }
        let writes_back = if pair { word >> 23 & 3 == 3 } else { word >> 24 & 1 == 0 && word >> 10 & 3 == 3 };
        saved.opened |= writes_back;
        saved.saved |= registers;
        return true;
    }
    let Some(access) = rampage_arch::registers::a64_access(word) else { return true };
    (access.reads | access.writes) & A64_CALLEE_SAVED & !saved.saved == 0
}

/// `addu $gp, $gp, $t9` and `daddu $gp, $gp, $t9`.
const MIPS_BASE: [u32; 2] = [0x0399_E021, 0x0399_E02D];

fn mips(saved: &mut Saved, word: u32) -> bool {
    saved.based |= MIPS_BASE.contains(&word);
    let number = |shift: u32| word >> shift & 31;
    let (rs, rt, rd) = (1u32 << number(21), 1u32 << number(16), 1u32 << number(11));
    let stack = number(21) == MIPS_STACK;
    let kept = MIPS_CALLEE_SAVED | MIPS_LINK;
    let (reads, writes) = match word >> 26 {
        0 => match word & 63 {
            0 | 2 | 3 => (rt, rd),
            8 | 9 | 17 | 19 => (rs, 0),
            12 | 13 | 15 => (0, 0),
            16 | 18 => (0, rd),
            24..=27 | 48..=54 => (rs | rt, 0),
            _ => (rs | rt, rd),
        },
        1 | 6 | 7 | 22 | 23 => (rs, 0),
        2 | 3 => (0, 0),
        4 | 5 | 20 | 21 => (rs | rt, 0),
        // `addiu $sp, $sp, -N`, and the 64-bit form.
        9 | 25 if stack && number(16) == MIPS_STACK => {
            saved.opened |= word & 0x8000 != 0;
            // `addiu $sp, $sp, N` closes one.
            if !saved.opened {
                return false;
            }
            (0, 0)
        }
        8..=14 | 24 | 25 => (rs, rt),
        15 => (rs, rt),
        // Coprocessor moves: from (`mfc1`, `cfc1`, `mfhc1`) and to it.
        16..=18 => match number(21) {
            0..=3 => (0, rt),
            4..=7 => (rt, 0),
            _ => (0, 0),
        },
        19 => (rs | rt, 0),
        28 => (rs | rt, rd),
        31 => match word & 63 {
            0 | 3 => (rs, rt),
            4 => (rs | rt, rt),
            59 => (0, rt),
            _ => (rs | rt, rd),
        },
        // Loads; one of a kept register, or `$gp`, from the stack restores it.
        32..=39 | 48 | 55 => {
            if stack && rt & (kept | MIPS_GLOBAL) & !saved.saved != 0 {
                return false;
            }
            (rs, rt)
        }
        // Stores; one of a whole register to the stack saves it.
        // Without a frame, a function may store its arguments where its caller left room for them.
        43 | 63 if stack => {
            if !saved.opened && rt & MIPS_ARGUMENTS == 0 {
                return false;
            }
            saved.saved |= rt;
            (0, 0)
        }
        40..=43 | 46 | 56 | 63 => (rs | rt, 0),
        // Floating-point loads and stores.
        49 | 53 | 57 | 61 => (rs, 0),
        _ => (0, 0),
    };
    saved.may_use(reads | writes, MIPS_CALLEE_SAVED)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether an entry could have run all of `code`, and the state it leaves.
    fn run(mut frame: EntryFrame, code: &[u32]) -> (bool, EntryFrame) {
        let possible = code.iter().all(|&word| frame.step(word, None));
        (possible, frame)
    }

    #[test]
    fn an_a32_entry_uses_only_what_it_was_given_or_saved() {
        let entry = |code: &[u32]| run(EntryFrame::a32(), code).0;
        // ldr r3, [r0]; add r0, r3, r1, lsl r2; bx lr
        assert!(entry(&[0xE590_3000, 0xE083_0211, 0xE12F_FF1E]));
        // str r1, [r4]; mov r0, r5; mul r0, r6, r1; ldrh r0, [r7]; add r4, r0, #1: r4 to r7 are the caller's.
        for word in [0xE584_1000, 0xE1A0_0005, 0xE000_0196, 0xE1D7_00B0, 0xE280_4001] {
            assert!(!entry(&[word]), "{word:#x}");
        }
        // movw r0, #0x4004 and movt r0, #0x5005 read no register.
        assert!(entry(&[0xE304_0004, 0xE345_0005]));
        // push {r4, lr}; mov r4, r0; pop {r4, pc}
        let (possible, frame) = run(EntryFrame::a32(), &[0xE92D_4010, 0xE1A0_4000, 0xE8BD_8010]);
        assert!(possible && frame.opened() && frame.proven() && frame.may_call());
        // pop {r4, pc}; ldr r4, [sp, #8]; ldr pc, [sp], #4: nothing was pushed.
        for word in [0xE8BD_8010, 0xE59D_4008, 0xE49D_F004] {
            assert!(!entry(&[word]), "{word:#x}");
        }
        // str lr, [sp, #-4]!
        assert!(run(EntryFrame::a32(), &[0xE52D_E004]).1.proven());
        // sub sp, sp, #8; ldr r0, [sp, #8] opens a frame and saves nothing.
        let (possible, frame) = run(EntryFrame::a32(), &[0xE24D_D008, 0xE59D_0008]);
        assert!(possible && frame.opened() && !frame.proven() && !frame.may_call());
    }

    #[test]
    fn an_aarch64_entry_uses_only_what_it_was_given_or_saved() {
        let entry = |code: &[u32]| run(EntryFrame::a64(), code).0;
        // ldr w8, [x0]; add x0, x8, x1; ret
        assert!(entry(&[0xB940_0008, 0x8B01_0100, 0xD65F_03C0]));
        // mov x0, x19; str x0, [x20]; ldr x19, [sp, #16]; ldp x29, x30, [sp], #32; fmov d0, d8; add x21, x0, #1;
        // str w19, [sp, #12]
        for word in [0xB900_0FF3, 0xAA13_03E0, 0xF900_0280, 0xF940_0BF3, 0xA8C2_7BFD, 0x1E60_4100, 0x9100_0415] {
            assert!(!entry(&[word]), "{word:#x}");
        }
        // stp x29, x30, [sp, #-32]!; mov x29, sp; str x19, [sp, #16]; mov x19, x0; ldr x19, [sp, #16];
        // ldp x29, x30, [sp], #32
        let code = [0xA9BE_7BFD, 0x9100_03FD, 0xF900_0BF3, 0xAA00_03F3, 0xF940_0BF3, 0xA8C2_7BFD];
        let (possible, frame) = run(EntryFrame::a64(), &code);
        assert!(possible && frame.opened() && frame.proven() && frame.may_call());
        // sub sp, sp, #32 opens a frame and saves nothing; str x30, [sp, #-16]! saves; paciasp comes before.
        let (possible, frame) = run(EntryFrame::a64(), &[0xD100_83FF]);
        assert!(possible && frame.opened() && !frame.proven() && !frame.may_call());
        assert!(run(EntryFrame::a64(), &[0xF81F_0FFE]).1.proven());
        assert!(run(EntryFrame::a64(), &[0xD503_233F]).1.proven());
        // ldr x8, [sp, #8] reads an argument, and stur x0, [sp, #-8] writes below the frame. str x0, [sp, #8],
        // add sp, sp, #32 and ldr x0, [sp], #16 need a frame.
        assert!(entry(&[0xF940_07E8]) && entry(&[0xF81F_83E0]));
        assert!(!entry(&[0xF900_07E0]) && !entry(&[0x9100_83FF]) && !entry(&[0xF841_07E0]));
    }

    #[test]
    fn a_mips_entry_uses_only_what_it_was_given_or_saved() {
        let entry = |code: &[u32]| run(EntryFrame::mips(), code).0;
        // lw $v0, 0($a0); addu $v0, $v0, $a1; jr $ra
        assert!(entry(&[0x8C82_0000, 0x0045_1021, 0x03E0_0008]));
        // sw $a0, 0($s0); move $v0, $s1; addiu $s0, $a0, 1; lw $s4, 164($fp); lw $ra, 28($sp); lw $s0, 24($sp);
        // lw $gp, 16($sp)
        for word in [0xAE04_0000, 0x0220_1025, 0x2490_0001, 0x8FD4_00A4, 0x8FBF_001C, 0x8FB0_0018, 0x8FBC_0010] {
            assert!(!entry(&[word]), "{word:#x}");
        }
        // addiu $sp, $sp, -32; sw $ra, 28($sp); sw $s0, 24($sp); move $s0, $a0; lw $ra, 28($sp)
        let (possible, frame) =
            run(EntryFrame::mips(), &[0x27BD_FFE0, 0xAFBF_001C, 0xAFB0_0018, 0x0080_8025, 0x8FBF_001C]);
        assert!(possible && frame.opened() && frame.may_call() && !frame.proven());
        // sw $a0, 0($sp) goes where the caller left room; sw $v0, 16($sp), and addiu $sp, $sp, 32, need a frame.
        assert!(entry(&[0xAFA4_0000]));
        assert!(!entry(&[0xAFA2_0010]) && !entry(&[0x27BD_0020]));
        // lui $gp, 3; addiu $gp, $gp, -8; addu $gp, $gp, $t9
        assert!(run(EntryFrame::mips(), &[0x3C1C_0003, 0x279C_FFF8, 0x0399_E021]).1.proven());
    }

    #[test]
    fn a_thumb_entry_is_proven_by_a_pushed_return_address() {
        // push {r4, lr}; push {r4}; sub sp, #8
        for (first, opened, proven) in [(0xB510, true, true), (0xB410, true, false), (0xB082, true, false)] {
            let (possible, frame) = run(EntryFrame::thumb(), &[first]);
            assert!(possible && frame.opened() == opened && frame.proven() == proven, "{first:#x}");
        }
        // push.w {r4, r8, lr}, and str.w lr, [sp, #-4]!
        for (first, second) in [(0xE92D, 0x4110), (0xF84D, 0xED04)] {
            let mut frame = EntryFrame::thumb();
            assert!(frame.step(first, Some(second)) && frame.proven(), "{first:#x}");
        }
        // sub.w sp, sp, #0x100
        let mut frame = EntryFrame::thumb();
        assert!(frame.step(0xF5AD, Some(0x7D80)) && frame.opened() && !frame.proven());
    }
}
