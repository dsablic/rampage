//! Function starts only an ELF image's relocated data names, on 32-bit ARM and MIPS, whose C code mostly has no
//! unwind table that lists its functions: method tables, callbacks in structures. The dynamic relocations say which
//! words hold addresses, so no number is taken for one, but a word may still point into the middle of a function (the
//! labels of a computed `goto`) or at data among the code.
//!
//! What a word points at decides. Code that moves the stack pointer down before it reads a callee-saved register it
//! has not saved is a function's entry; where it pushes the return address, or computes `$gp` from its own address, it
//! is one whatever discovery finds, so it is known from the start. Code that reaches its end without either (a leaf, a
//! tail call) is one unless a word in the same unbroken run points at code no entry can hold, as some label of an
//! interpreter's table always does. Code that calls or jumps away through a register with nothing saved could be a
//! label's or a wrapper's: it counts beside a function already found, and where the word stands alone.

use std::collections::{BTreeMap, BTreeSet};

use rampage_arch::{Arch, Disassembler, Flow};
use rampage_loaders::{Binary, Format, exidx_allows};

use crate::discover::Program;
use crate::entry_frame::EntryFrame;
use crate::vtable_writers::ends_flow;

/// Rounds of discovery the pass may add starts to.
pub(crate) const MAX_ROUNDS: usize = 8;
/// Bytes past a target within which a jump stays in its function.
const MAX_FORWARD: u64 = 1024;
/// Instructions a target's straight-line code may take to show what it is.
const MAX_WALK: usize = 256;

/// Whether the pass reads `binary`.
pub(crate) fn applies(binary: &Binary) -> bool {
    binary.format == Format::Elf
        && (binary.arch == Arch::Arm && !binary.m_profile() || binary.arch == Arch::Mips)
        && binary.has_dynamic_section()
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
enum Verdict {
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
        let width = u64::from(binary.stored_pointer_size().unwrap_or(4));
        let mips16 = binary.mips16_ranges();
        let mut pointers: Vec<Pointer> = Vec::new();
        let mut previous = None;
        let mut run = 0;
        for (slot, value) in binary.loaded_pointers().words {
            let thumb = arm && value & 1 != 0;
            let target = if thumb { value & !1 } else { value };
            if !binary.is_code(target) || !thumb && target & 3 != 0 {
                continue;
            }
            // A MIPS GOT's local entries hold the pages addresses are formed from.
            let offset_table = binary.in_global_offset_table(slot);
            if !arm && offset_table || mips16.iter().any(|range| range.contains(&target)) {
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
                let held = held.contains(&pointer.target) && verdict != Verdict::Proven;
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
        let entries = taken(&|_, verdict| matches!(verdict, Verdict::Proven | Verdict::Entry));
        if !entries.is_empty() {
            return entries;
        }
        taken(&|pointer, verdict| {
            !inside.contains(&pointer.run)
                && (verdict == Verdict::Leaf || verdict == Verdict::Unsure && likely.contains(&pointer.run))
        })
    }
}

struct Judge<'a> {
    binary: &'a Binary,
    decoder: &'a mut dyn Disassembler,
    known: &'a BTreeSet<u64>,
}

/// `jr $t9`, which C code uses only to call.
const MIPS_JUMP_CALL: u32 = 0x0320_0008;

fn opening(frame: &EntryFrame) -> Option<Verdict> {
    if frame.proven() { Some(Verdict::Proven) } else { frame.opened().then_some(Verdict::Entry) }
}

impl Judge<'_> {
    fn verdict(&mut self, target: u64, thumb: bool) -> Verdict {
        let mips = self.binary.arch == Arch::Mips;
        let mut frame = match (mips, thumb) {
            (true, _) => EntryFrame::mips(),
            (false, true) => EntryFrame::thumb(),
            (false, false) => EntryFrame::a32(),
        };
        let mut unsure = false;
        let mut at = target;
        for _ in 0..MAX_WALK {
            let from = at;
            let Some((flow, conditional, len)) = self.decode(at, thumb) else { return Verdict::Inside };
            if flow == Flow::Invalid || len == 0 || !self.step(&mut frame, at, thumb, len) {
                return Verdict::Inside;
            }
            if let Some(verdict) = opening(&frame) {
                return verdict;
            }
            at += len;
            unsure |= matches!(flow, Flow::Call(_) | Flow::IndirectCall) && !frame.may_call();
            let ends = ends_flow(flow, conditional);
            // A MIPS branch runs the instruction after it.
            if mips && (ends || flow != Flow::Next) {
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

    fn decode(&mut self, at: u64, thumb: bool) -> Option<(Flow, bool, u64)> {
        let bytes = self.binary.code_from(at)?;
        let bytes = &bytes[..bytes.len().min(8)];
        self.decoder.set_code_modes(&[(at, thumb)]);
        self.decoder.begin_run();
        let insn = self.decoder.decode(bytes, at);
        Some((insn.flow, insn.conditional, u64::from(insn.len)))
    }

    fn step(&self, frame: &mut EntryFrame, at: u64, thumb: bool, len: u64) -> bool {
        let big_endian = self.binary.target().big_endian;
        let half = |at: u64| -> Option<u16> {
            let bytes: [u8; 2] = self.binary.code_from(at)?.get(..2)?.try_into().ok()?;
            Some(if big_endian { u16::from_be_bytes(bytes) } else { u16::from_le_bytes(bytes) })
        };
        if thumb {
            let Some(first) = half(at) else { return false };
            return frame.step(u32::from(first), if len == 4 { half(at + 2) } else { None });
        }
        self.word(at).is_some_and(|word| frame.step(word, None))
    }

    fn word(&self, at: u64) -> Option<u32> {
        let bytes: [u8; 4] = self.binary.code_from(at)?.get(..4)?.try_into().ok()?;
        Some(if self.binary.target().big_endian { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) })
    }

    /// Whether `address` lies in a section of import stubs.
    fn is_stub(&self, address: u64) -> bool {
        self.binary.sections.iter().any(|section| {
            section.name.starts_with(".plt")
                && address.checked_sub(section.address).is_some_and(|offset| offset < section.size)
        })
    }
}
