//! Functions of ARM, AArch64, MIPS and x86 code that others only ever tail-call (`b.w strtod` at the end of `atof`). Nothing calls such
//! a function, so discovery takes its code for part of each function that jumps to it.
//!
//! A jump leads to a function of its own when every way there is an unconditional jump, no code runs on into the
//! target, the target's code does nothing an entry may not (see [`EntryFrame`]), and one of these holds:
//!
//! - the target pushes the return address, which a function does once, at its start;
//! - every jump there crosses the start of another function (or goes back past its own), as no jump within a function
//!   does: a part of a function placed far away returns to it or uses registers it saved, and fails the judge;
//! - a short function's jump skips nothing but padding and literals, which a compiler emits only to reach the next
//!   function: its own next block it would run on into.
//!
//! [`EntryFrame`]: crate::entry_frame::EntryFrame

use std::collections::{BTreeMap, BTreeSet};

use rampage_arch::{Arch, Disassembler, Flow};
use rampage_loaders::{Binary, Format, exidx_allows, unwind_allows};

use crate::discover::{Program, XrefKind};
use crate::relocated_pointers::{Judge, Verdict};
use crate::table_pointers::SymbolExtents;

/// Rounds of discovery this pass and [`gap_starts`](crate::gap_starts) may add starts to: a function whose code ends
/// in a jump to another found by it is judged once that one is known.
pub(crate) const MAX_ROUNDS: usize = 24;
/// Bytes from a function's start within which a jump over its literals is no jump over a literal pool placed in the
/// middle of a long function: a 16-bit load reaches 1 KiB.
const SHORT: u64 = 512;

/// Whether the passes read `binary`. A Go program lists all its functions itself, and so does a Mach-O one.
pub(crate) fn applies(binary: &Binary) -> bool {
    let read = match binary.arch {
        Arch::Arm | Arch::Mips | Arch::Mips64 => true,
        Arch::Aarch64 => !matches!(binary.format, Format::MachO | Format::Pe),
        Arch::X86
        | Arch::X86_64
        | Arch::Riscv32
        | Arch::Riscv64
        | Arch::PowerPc
        | Arch::PowerPc64
        | Arch::Sparc
        | Arch::Sparc64
        | Arch::M68k => binary.format == Format::Elf,
        _ => false,
    };
    read && !binary.is_sleigh_raw() && binary.go_table.is_none()
}

/// The starts, with whether each is Thumb, that `program`'s jumps lead to and it has not found. `bounds` holds the
/// functions known before the first round: a wrong start among later ones must not make others.
pub(crate) fn round(
    binary: &Binary,
    program: &Program,
    bounds: &BTreeSet<u64>,
    decoder: &mut dyn Disassembler,
) -> Vec<(u64, bool)> {
    let known: BTreeSet<u64> = program.functions.iter().map(|function| function.address).collect();
    // The branches an A32 `switch` runs into (`addls pc, pc, r3, lsl #2`), the default's first.
    let cases: BTreeSet<u64> = program
        .functions
        .iter()
        .flat_map(|function| &function.switches)
        .flat_map(|switch| switch.cases.iter().copied().chain([switch.jump + 4]))
        .collect();
    let mut jumps: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let symbols = SymbolExtents::of(binary);
    // MIPS16e code has no frame the judge reads.
    let mips16 = binary.mips16_ranges();
    // PowerPC's `bl` over a word whose address it takes is a jump, which goes on in the same function.
    let links = |from: u64| {
        matches!(binary.arch, Arch::PowerPc | Arch::PowerPc64)
            && binary.code_from(from).and_then(|code| code.first_chunk::<4>()).is_some_and(|&word| {
                let word = if binary.big_endian { u32::from_be_bytes(word) } else { u32::from_le_bytes(word) };
                word & 1 == 1
            })
    };
    // A `switch` leads to its cases by a jump through a register, as RISC-V code leaves for a function far away.
    let dispatches: BTreeSet<u64> =
        program.functions.iter().flat_map(|function| &function.switches).map(|switch| switch.jump).collect();
    let wanted_from = |from: u64| !dispatches.contains(&from) && !links(from);
    let wanted = |to: u64| {
        !known.contains(&to)
            && !symbols.inside(to)
            && exidx_allows(&binary.arm_exidx_ranges, to)
            && unwind_allows(&binary.unwind_ranges, to)
            && mips16.iter().all(|range| !range.contains(&to))
    };
    for xref in
        program.xrefs.iter().filter(|xref| xref.kind == XrefKind::Jump && wanted(xref.to) && wanted_from(xref.from))
    {
        jumps.entry(xref.to).or_default().push(xref.from);
    }
    let modes: BTreeMap<u64, bool> = program.code_modes.iter().copied().collect();
    let target = binary.target();
    let thumb = |at: u64| modes.get(&at).copied().unwrap_or_else(|| binary.m_profile() || target.is_thumb(at));
    let mut judge = Judge { binary, decoder, known: &known };
    jumps.retain(|&to, sources| {
        if judge.is_stub(to) {
            return false;
        }
        let verdict = judge.verdict(to, thumb(to));
        let crosses = |from: u64| from != to && bounds.range(from.min(to) + 1..=from.max(to)).next().is_some();
        let leads = |judge: &mut Judge, from: u64| match verdict {
            Verdict::Proven => crosses(from) || !cases.contains(&from),
            Verdict::Entry | Verdict::Leaf if cases.contains(&from) => false,
            Verdict::Entry | Verdict::Leaf => {
                crosses(from) || skips_no_code(judge, program, &known, from, to, thumb(from))
            }
            Verdict::Unsure | Verdict::Inside => false,
        };
        sources.iter().all(|&from| leads(&mut judge, from))
            && sources.iter().all(|&from| match judge.decode(from, thumb(from)) {
                Some((Flow::Jump(target), false, _)) => target == to,
                // The second instruction of a RISC-V jump far away, whose target discovery has read from both.
                Some((Flow::IndirectJump, false, _)) => matches!(binary.arch, Arch::Riscv32 | Arch::Riscv64),
                // Discovery takes a call to what the same function jumps to for a far branch.
                Some((Flow::Call(target), false, _)) => target == to && verdict == Verdict::Proven,
                _ => false,
            })
    });
    for block in program.functions.iter().flat_map(|function| &function.blocks) {
        // Another function's code runs through the target, unless it only seems to past a call that never returns.
        let inside: Vec<u64> =
            jumps.range(block.start + 1..block.end.max(block.start + 1)).map(|(&to, _)| to).collect();
        for to in inside {
            if !judge.padded_after_call(to, thumb(to)) {
                jumps.remove(&to);
            }
        }
        if jumps.contains_key(&block.end) && judge.runs_on(program, block, thumb(block.start)) {
            jumps.remove(&block.end);
        }
    }
    // A word of a literal pool is no code.
    jumps.retain(|&to, _| {
        !program
            .xrefs_to(to)
            .iter()
            .any(|xref| xref.kind == XrefKind::Data && judge.data_ref(xref.from, thumb(xref.from)) == Some(to))
    });
    jumps.into_keys().map(|to| (to, thumb(to))).collect()
}

/// Whether nothing but padding and words the code loads lies between the jump at `from`, near the start of a function,
/// and `to` after it.
fn skips_no_code(judge: &mut Judge, program: &Program, known: &BTreeSet<u64>, from: u64, to: u64, thumb: bool) -> bool {
    let Some(&start) = known.range(..=from).next_back() else { return false };
    if to <= from || to - start > SHORT {
        return false;
    }
    // Assembly may keep a word among its code and jump over it to its return.
    if matches!(judge.decode(to, thumb), None | Some((Flow::Return, ..))) {
        return false;
    }
    let Some((_, _, len)) = judge.decode(from, thumb) else { return false };
    // A MIPS jump runs the instruction after it.
    let mut at = from + len + judge.delay_slot();
    while at < to {
        let loaded = |at: u64| program.xrefs_to(at).iter().any(|xref| xref.kind == XrefKind::Data);
        if at.is_multiple_of(4) && loaded(at) {
            at += 4;
        } else if let Some(len) = judge.padding(at, thumb) {
            at += len;
        } else {
            return false;
        }
    }
    true
}
