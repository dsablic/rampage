//! Function starts only an image's relocated words name, where code mostly has no unwind table that lists its
//! functions: method tables, callbacks in structures, the initialisers a runtime calls through a table. That is ELF on
//! 32-bit ARM, MIPS, SPARC and m68k, and PE on 32-bit x86, whose instructions hold relocated addresses too (`push
//! offset f`). The
//! relocations say which words hold addresses, so no number is taken for one, but a word may still point into the
//! middle of a function (the labels of a computed `goto` or a `switch`, the handlers of a `__try`) or at data among
//! the code.
//!
//! What a word points at decides. Code that moves the stack pointer down before it reads a callee-saved register it
//! has not saved is a function's entry; where it pushes the return address, or computes `$gp` from its own address, it
//! is one whatever discovery finds, so it is known from the start. Code that reaches its end without either (a leaf, a
//! tail call) is one unless a word in the same unbroken run points at code no entry can hold, as some label of an
//! interpreter's table always does. Code that calls or jumps away through a register with nothing saved could be a
//! label's or a wrapper's: it counts beside a function already found, and where the word stands alone. x86 code shows
//! what it is by [`rampage_arch::X86Entry`]'s rules.

use std::collections::{BTreeMap, BTreeSet};

use rampage_arch::{Arch, Disassembler, EntryStep, Flow, X86Entry, x86_padding};
use rampage_loaders::{Binary, Format, exidx_allows};

use crate::discover::{Block, Program, XrefKind};
use crate::entry_frame::EntryFrame;
use crate::memory::Memory;
use crate::vtable_writers::ends_flow;

/// Rounds of discovery the pass may add starts to.
pub(crate) const MAX_ROUNDS: usize = 8;
/// Bytes past a target within which a jump stays in its function.
const MAX_FORWARD: u64 = 1024;
/// Instructions a target's straight-line code may take to show what it is.
const MAX_WALK: usize = 256;

/// Whether the pass reads `binary`.
pub(crate) fn applies(binary: &Binary) -> bool {
    match binary.format {
        Format::Elf => {
            (binary.arch == Arch::Arm && !binary.m_profile()
                || matches!(binary.arch, Arch::Mips | Arch::M68k | Arch::Sparc | Arch::Sparc64))
                && binary.has_dynamic_section()
        }
        Format::Pe => binary.arch == Arch::X86,
        _ => false,
    }
}

struct Pointer {
    target: u64,
    thumb: bool,
    /// The unbroken run of code pointers the word lies in.
    run: usize,
    /// The word lies in a global offset table, whose neighbours say nothing about it.
    offset_table: bool,
}

pub(crate) struct RelocatedPass {
    pointers: Vec<Pointer>,
}

/// What the code a word points at shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// It does what only an entry does ([`EntryFrame::proven`]).
    Proven,
    /// It opens a stack frame.
    Entry,
    /// It runs to an end and does nothing an entry may not.
    Leaf,
    /// It calls or jumps away through a register with nothing saved: a wrapper, or a label's code.
    Unsure,
    /// It is no entry.
    Inside,
}

impl RelocatedPass {
    pub(crate) fn new(binary: &Binary) -> Self {
        let arm = binary.arch == Arch::Arm;
        let any_address = binary.arch == Arch::X86;
        let width = u64::from(binary.stored_pointer_size().unwrap_or(4));
        let mips16 = binary.mips16_ranges();
        let mut pointers: Vec<Pointer> = Vec::new();
        let mut previous = None;
        let mut run = 0;
        for (slot, value) in binary.loaded_pointers().words {
            let thumb = arm && value & 1 != 0;
            let target = if thumb { value & !1 } else { value };
            let unit = if binary.arch == Arch::M68k { 2 } else { 4 };
            if !binary.is_code(target) || !thumb && !any_address && !target.is_multiple_of(unit) {
                continue;
            }
            let judged = matches!(binary.arch, Arch::M68k | Arch::Sparc | Arch::Sparc64);
            if judged && !Memory::may_point_to_code(binary, target) {
                continue;
            }
            // A MIPS GOT's local entries hold the pages addresses are formed from.
            let offset_table = binary.in_global_offset_table(slot);
            if binary.arch == Arch::Mips && offset_table || mips16.iter().any(|range| range.contains(&target)) {
                continue;
            }
            if previous != Some(slot.wrapping_sub(width)) {
                run += 1;
            }
            previous = Some(slot);
            pointers.push(Pointer { target, thumb, run, offset_table });
        }
        Self { pointers }
    }

    /// The targets inside a function `program` found: one whose code runs from its start to there with no other
    /// function between. A block a function further off jumps to may be a function of its own, reached by tail calls.
    fn held(&self, program: &Program, known: &BTreeSet<u64>) -> BTreeSet<u64> {
        let targets: BTreeSet<u64> = self.pointers.iter().map(|pointer| pointer.target).collect();
        let mut held = BTreeSet::new();
        for function in &program.functions {
            let start = function.address;
            for block in &function.blocks {
                held.extend(targets.range(block.start..block.end).copied().filter(|&target| {
                    target != block.start || start < target && known.range(start + 1..=target).next().is_none()
                }));
            }
        }
        held
    }

    /// The starts, with whether each is Thumb, whose own code proves them, whatever discovery finds. Known from the
    /// first discovery on, they cost no round of their own.
    pub(crate) fn proven(&self, binary: &Binary, decoder: &mut dyn Disassembler) -> Vec<(u64, bool)> {
        let known = BTreeSet::new();
        let mut judge = Judge { binary, decoder, known: &known };
        let pointers: BTreeSet<(u64, bool)> =
            self.pointers.iter().map(|pointer| (pointer.target, pointer.thumb)).collect();
        pointers
            .into_iter()
            .filter(|&(target, thumb)| {
                exidx_allows(&binary.arm_exidx_ranges, target) && judge.verdict(target, thumb) == Verdict::Proven
            })
            .collect()
    }

    /// The starts, with whether each is Thumb, that the pointers give and `program` has not found.
    pub(crate) fn round(&self, binary: &Binary, program: &Program, decoder: &mut dyn Disassembler) -> Vec<(u64, bool)> {
        let known: BTreeSet<u64> = program.functions.iter().map(|function| function.address).collect();
        let held = self.held(program, &known);
        let mut judge = Judge { binary, decoder, known: &known };
        let mut verdicts: BTreeMap<(u64, bool), Verdict> = BTreeMap::new();
        let mut inside: BTreeSet<usize> = BTreeSet::new();
        // Runs that hold a function already found, and lone words, unlike a table of labels.
        let mut likely: BTreeSet<usize> = BTreeSet::new();
        for pointers in self.pointers.chunk_by(|a, b| a.run == b.run) {
            if let [lone] = pointers
                && !lone.offset_table
            {
                likely.insert(lone.run);
            }
        }
        for pointer in &self.pointers {
            if known.contains(&pointer.target) {
                likely.insert(pointer.run);
                continue;
            }
            let verdict = *verdicts.entry((pointer.target, pointer.thumb)).or_insert_with(|| {
                let verdict = judge.verdict(pointer.target, pointer.thumb);
                // A function that seems to run on into another (past a call that never returns) holds its start.
                // So does x86 code that saves a register and reuses it, whatever block seems to run into it.
                let saves = binary.arch == Arch::X86 && verdict == Verdict::Entry;
                let held = held.contains(&pointer.target) && verdict != Verdict::Proven && !saves;
                if held || !exidx_allows(&binary.arm_exidx_ranges, pointer.target) { Verdict::Inside } else { verdict }
            });
            if verdict == Verdict::Inside {
                inside.insert(pointer.run);
            }
        }
        let taken = |wanted: &dyn Fn(&Pointer, Verdict) -> bool| -> Vec<(u64, bool)> {
            let found: BTreeSet<(u64, bool)> = self
                .pointers
                .iter()
                .filter(|pointer| {
                    verdicts.get(&(pointer.target, pointer.thumb)).is_some_and(|&verdict| wanted(pointer, verdict))
                })
                .map(|pointer| (pointer.target, pointer.thumb))
                .collect();
            found.into_iter().collect()
        };
        let mut entries = taken(&|_, verdict| matches!(verdict, Verdict::Proven | Verdict::Entry));
        if binary.arch == Arch::X86 {
            entries.extend(judge.tail_called(program).into_iter().map(|to| (to, false)));
            entries.sort_unstable();
            entries.dedup();
        }
        if !entries.is_empty() {
            return entries;
        }
        taken(&|pointer, verdict| {
            !inside.contains(&pointer.run)
                && (verdict == Verdict::Leaf || verdict == Verdict::Unsure && likely.contains(&pointer.run))
        })
    }
}

/// Tells the entries of functions from code inside one.
pub(crate) struct Judge<'a> {
    pub(crate) binary: &'a Binary,
    pub(crate) decoder: &'a mut dyn Disassembler,
    /// The functions found so far.
    pub(crate) known: &'a BTreeSet<u64>,
}

/// `jr $t9`, which C code uses only to call.
const MIPS_JUMP_CALL: u32 = 0x0320_0008;

fn opening(frame: &EntryFrame) -> Option<Verdict> {
    if frame.proven() { Some(Verdict::Proven) } else { frame.opened().then_some(Verdict::Entry) }
}

impl Judge<'_> {
    fn mips(&self) -> bool {
        matches!(self.binary.arch, Arch::Mips | Arch::Mips64)
    }

    fn riscv(&self) -> bool {
        matches!(self.binary.arch, Arch::Riscv32 | Arch::Riscv64)
    }

    pub(crate) fn verdict(&mut self, target: u64, thumb: bool) -> Verdict {
        let mips = self.mips();
        if matches!(self.binary.arch, Arch::X86 | Arch::X86_64) {
            return self.x86_verdict(target);
        }
        let mut frame = match (self.binary.arch, thumb) {
            (Arch::Mips | Arch::Mips64, _) => EntryFrame::mips(),
            (Arch::Aarch64, _) => EntryFrame::a64(),
            (arch @ (Arch::Riscv32 | Arch::Riscv64), _) => EntryFrame::riscv(arch == Arch::Riscv64),
            (arch @ (Arch::PowerPc | Arch::PowerPc64), _) => EntryFrame::ppc(arch == Arch::PowerPc64),
            (Arch::Sparc | Arch::Sparc64, _) => EntryFrame::sparc(),
            (Arch::M68k, _) => EntryFrame::m68k(),
            (_, true) => EntryFrame::thumb(),
            (_, false) => EntryFrame::a32(),
        };
        let mut unsure = false;
        let mut at = target;
        for _ in 0..MAX_WALK {
            let from = at;
            // RISC-V calls and jumps far away by two instructions, the second through a register the first sets.
            let decoded = if at != target && self.riscv() { self.decode_next(at) } else { self.decode(at, thumb) };
            let Some((flow, conditional, len)) = decoded else { return Verdict::Inside };
            if flow == Flow::Invalid || len == 0 || !self.step(&mut frame, at, thumb, len) {
                return Verdict::Inside;
            }
            // ARM code that has called with the return address unsaved is no entry's, whatever it runs on into (the
            // next function, past a call that never returns). MIPS code finds its own address by such a call.
            if let Some(verdict) = opening(&frame) {
                return if unsure && !mips { Verdict::Unsure } else { verdict };
            }
            at += len;
            unsure |= matches!(flow, Flow::Call(_) | Flow::IndirectCall) && !frame.may_call();
            let ends = ends_flow(flow, conditional);
            // A MIPS or SPARC branch runs the instruction after it.
            if self.delay_slot() != 0 && (ends || flow != Flow::Next) {
                if !self.step(&mut frame, at, thumb, 4) {
                    return Verdict::Inside;
                }
                if let Some(verdict) = opening(&frame) {
                    return verdict;
                }
                at += 4;
            }
            if !ends {
                continue;
            }
            let sure = if unsure { Verdict::Unsure } else { Verdict::Leaf };
            match flow {
                Flow::Return => return sure,
                Flow::Jump(to) if (target..at).contains(&to) || self.known.contains(&to) || self.is_stub(to) => {
                    return sure;
                }
                Flow::Jump(to) if (at..target + MAX_FORWARD).contains(&to) => at = to,
                Flow::IndirectJump if mips && self.word(from) == Some(MIPS_JUMP_CALL) => return sure,
                _ => return Verdict::Unsure,
            }
        }
        Verdict::Unsure
    }

    /// The code that builds a frame of its own and that `program`'s functions reach only by an unconditional jump,
    /// none running on into it: a function they tail-call, not a block of theirs.
    fn tail_called(&mut self, program: &Program) -> Vec<u64> {
        let mut jumps: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        for xref in program.xrefs.iter().filter(|xref| xref.kind == XrefKind::Jump && !self.known.contains(&xref.to)) {
            jumps.entry(xref.to).or_default().push(xref.from);
        }
        jumps.retain(|&to, _| self.verdict(to, false) == Verdict::Proven);
        jumps.retain(|&to, sources| {
            sources
                .iter()
                .all(|&from| matches!(self.decode(from, false), Some((Flow::Jump(target), false, _)) if target == to))
        });
        for block in program.functions.iter().flat_map(|function| &function.blocks) {
            if jumps.contains_key(&block.end) && self.runs_on(program, block, false) {
                jumps.remove(&block.end);
            }
        }
        jumps.into_keys().collect()
    }

    /// Whether the code of `block` goes on behind it.
    pub(crate) fn runs_on(&mut self, program: &Program, block: &Block, thumb: bool) -> bool {
        let mut at = block.start;
        while let Some((flow, conditional, len)) = self.decode(at, thumb).filter(|&(.., len)| len != 0) {
            // A MIPS branch that ends a block runs the instruction after it.
            let slot = if flow == Flow::Next { 0 } else { self.delay_slot() };
            if at + len + slot >= block.end {
                return !ends_flow(flow, conditional) && program.noreturn_calls.binary_search(&at).is_err();
            }
            at += len;
        }
        true
    }

    /// [`Self::verdict`] of x86 code.
    fn x86_verdict(&mut self, target: u64) -> Verdict {
        let binary = self.binary;
        let mut entry = X86Entry::new(binary.arch == Arch::X86_64, binary.format == Format::Elf);
        let mut jumped = false;
        let mut at = target;
        for _ in 0..MAX_WALK {
            let (Some(bytes), Some((flow, _, len))) = (binary.code_from(at), self.decode(at, false)) else {
                return Verdict::Inside;
            };
            match entry.step(&bytes[..bytes.len().min(16)], at, |callee| binary.code_from(callee)) {
                EntryStep::Possible => {}
                EntryStep::PastEnd => return Verdict::Unsure,
                EntryStep::Impossible => return Verdict::Inside,
            }
            match (entry.proven(), entry.opened()) {
                (false, false) => {}
                // The frame of a function this code tail-calls, as a `switch` case may.
                _ if jumped => return Verdict::Unsure,
                (true, _) => return Verdict::Proven,
                (false, true) => return Verdict::Entry,
            }
            at += len;
            match flow {
                Flow::Return if entry.may_return() => return Verdict::Leaf,
                Flow::Return | Flow::Invalid => return Verdict::Inside,
                Flow::Jump(to) if (target..at).contains(&to) || self.known.contains(&to) => return Verdict::Leaf,
                Flow::Jump(to) if (at..target + MAX_FORWARD).contains(&to) => {
                    at = to;
                    jumped = true;
                }
                Flow::IndirectJump if entry.may_leave() => return Verdict::Leaf,
                Flow::Jump(_) | Flow::IndirectJump | Flow::Halt => return Verdict::Unsure,
                _ => {}
            }
        }
        Verdict::Unsure
    }

    pub(crate) fn decode(&mut self, at: u64, thumb: bool) -> Option<(Flow, bool, u64)> {
        self.decoder.set_code_modes(&[(at, thumb)]);
        self.decoder.begin_run();
        self.decode_next(at)
    }

    /// Reads the instruction at `at`, which runs after the last one read.
    fn decode_next(&mut self, at: u64) -> Option<(Flow, bool, u64)> {
        let bytes = self.binary.code_from(at)?;
        let bytes = &bytes[..bytes.len().min(16)];
        let insn = self.decoder.decode(bytes, at);
        Some((insn.flow, insn.conditional, u64::from(insn.len)))
    }

    /// The address the instruction at `at` reads or computes from its own.
    pub(crate) fn data_ref(&mut self, at: u64, thumb: bool) -> Option<u64> {
        let bytes = self.binary.code_from(at)?;
        self.decoder.set_code_modes(&[(at, thumb)]);
        self.decoder.begin_run();
        self.decoder.decode(&bytes[..bytes.len().min(16)], at).data_ref
    }

    /// Whether a call and then padding come just before `at`: code a call that never returns ends, and the filler up to
    /// the next function.
    pub(crate) fn padded_after_call(&mut self, at: u64, thumb: bool) -> bool {
        let unit = match self.binary.arch {
            // Instructions of any length cannot be read backwards.
            Arch::X86 | Arch::X86_64 => return false,
            Arch::Riscv32 | Arch::Riscv64 | Arch::M68k => 2,
            _ if thumb => 2,
            _ => 4,
        };
        let slot = self.delay_slot() != 0;
        let mut end = at;
        while let Some(previous) = end.checked_sub(unit).filter(|&at| self.padding(at, thumb) == Some(unit)) {
            end = previous;
        }
        let mut calls = |before: u64| {
            end.checked_sub(before).is_some_and(|call| {
                matches!(self.decode(call, thumb), Some((Flow::Call(_) | Flow::IndirectCall, false, 4)))
            })
        };
        // The delay slot of a call may read as padding.
        end != at && (calls(4) || slot && calls(8))
    }

    /// The bytes behind a jump that run with it.
    pub(crate) fn delay_slot(&self) -> u64 {
        u64::from(self.binary.arch.delay_slots()) * 4
    }

    fn step(&self, frame: &mut EntryFrame, at: u64, thumb: bool, len: u64) -> bool {
        if thumb {
            let Some(first) = self.halfword(at) else { return false };
            return frame.step(u32::from(first), if len == 4 { self.halfword(at + 2) } else { None });
        }
        // The bits that say an instruction of RISC-V code has 4 bytes.
        if self.riscv()
            && let Some(half) = self.halfword(at).filter(|half| half & 3 != 3)
        {
            return frame.step(u32::from(half), None);
        }
        self.word(at).is_some_and(|word| frame.step(word, None))
    }

    /// The bytes of the zero or `nop` at `at`, as between functions; `None` where there is something else.
    pub(crate) fn padding(&self, at: u64, thumb: bool) -> Option<u64> {
        if let Arch::X86 | Arch::X86_64 = self.binary.arch {
            let code = self.binary.code_from(at)?;
            return x86_padding(&code[..code.len().min(16)], self.binary.arch == Arch::X86_64).map(|len| len as u64);
        }
        if self.riscv() {
            // `c.nop`, and `nop`.
            return match self.halfword(at)? {
                0 | 1 => Some(2),
                0x13 if self.halfword(at + 2) == Some(0) => Some(4),
                _ => None,
            };
        }
        // `nop`, and what aligns a function to 4 bytes.
        if self.binary.arch == Arch::M68k {
            return self.halfword(at).filter(|half| matches!(half, 0 | 0x4E71)).map(|_| 2);
        }
        if !thumb {
            let arch = self.binary.arch;
            // LLD fills the gaps of MIPS code with `sigrie 1`.
            let filler = |word: &u32| match *word {
                0 => true,
                0x0417_0001 => self.mips(),
                0xE320_F000 | 0xE1A0_0000 => arch == Arch::Arm,
                // `nop`, and the `trap` LLD fills gaps with.
                0x0100_0000 => matches!(arch, Arch::Sparc | Arch::Sparc64),
                0x6000_0000 | 0x7FE0_0008 => matches!(arch, Arch::PowerPc | Arch::PowerPc64),
                // Before an `adr` it is what LLD made of an `adrp`, and code.
                0xD503_201F => {
                    arch == Arch::Aarch64 && self.word(at + 4).is_none_or(|next| next & 0x9F00_0000 != 0x1000_0000)
                }
                _ => false,
            };
            return self.word(at).filter(filler).map(|_| 4);
        }
        match self.halfword(at)? {
            0 | 0xBF00 | 0x46C0 => Some(2),
            0xF3AF if self.halfword(at + 2) == Some(0x8000) => Some(4),
            _ => None,
        }
    }

    /// The last instruction of the code from `start` to `end`: its address, and where it leads.
    pub(crate) fn last_instruction(&mut self, start: u64, end: u64) -> Option<(u64, Flow)> {
        let mut at = start;
        loop {
            let (flow, _, len) = self.decode(at, false).filter(|&(.., len)| len != 0)?;
            if at + len >= end {
                return (at + len == end).then_some((at, flow));
            }
            at += len;
        }
    }

    /// Whether the instruction at `at` is `bx` with a register.
    pub(crate) fn exchanges(&self, at: u64, thumb: bool) -> bool {
        if thumb {
            return self.halfword(at).is_some_and(|half| half & 0xFF87 == 0x4700);
        }
        self.word(at).is_some_and(|word| word & 0x0FFF_FFF0 == 0x012F_FF10)
    }

    fn halfword(&self, at: u64) -> Option<u16> {
        let bytes: [u8; 2] = self.binary.code_from(at)?.get(..2)?.try_into().ok()?;
        Some(if self.binary.target().big_endian { u16::from_be_bytes(bytes) } else { u16::from_le_bytes(bytes) })
    }

    fn word(&self, at: u64) -> Option<u32> {
        let bytes: [u8; 4] = self.binary.code_from(at)?.get(..4)?.try_into().ok()?;
        Some(if self.binary.target().big_endian { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) })
    }

    /// Whether `address` lies in a section of import stubs.
    pub(crate) fn is_stub(&self, address: u64) -> bool {
        self.binary.sections.iter().any(|section| {
            section.name.starts_with(".plt")
                && address.checked_sub(section.address).is_some_and(|offset| offset < section.size)
        })
    }
}
