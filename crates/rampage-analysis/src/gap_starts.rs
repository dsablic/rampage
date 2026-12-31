//! Functions that nothing discovery follows leads to, in the gaps between the functions it found: the parts of a library
//! a linker takes along with the ones a program calls, handlers only a computed address reaches.
//!
//! A gap is read from its start, where the code before it ends, past literals and padding. What follows is a function
//! when it does nothing an entry may not (see [`EntryFrame`]) and all of its code is what a function holds: every
//! instruction is valid, every jump and call leads into it, to a function or into another gap, and nothing between its
//! instructions is left over; the `nop` a linker puts behind a call for an instruction it no longer needs is none. A
//! function that pushes the return address may leave some over where it jumps through a register, since discovery finds
//! the cases of its `switch` later. Behind a jump through a register discovery could not follow, only such a function counts: the cases of a `switch` read as small functions. The next function is looked for
//! behind the last; what is no function (data, or the rest of one discovery could not follow) ends the search of its gap.
//!
//! [`EntryFrame`]: crate::entry_frame::EntryFrame

use std::collections::{BTreeMap, BTreeSet};

use rampage_arch::{Arch, Disassembler, Flow, JumpTable};
use rampage_loaders::{Binary, exidx_allows, unwind_allows};

use crate::discover::{Program, XrefKind, switch_entry};
use crate::relocated_pointers::{Judge, Verdict};
use crate::table_pointers::SymbolExtents;
use crate::vtable_writers::{Covered, ends_flow};

/// Instructions of one function the pass reads.
const MAX_INSTRUCTIONS: usize = 1 << 14;
/// Bytes of the longest call instruction, and its delay slot.
const MAX_CALL: u64 = 16;
/// Instructions left over behind a call that never returns the pass reads past.
const MAX_LEFT_OVER: usize = 64;

/// The starts, with whether each is Thumb, of functions in the gaps `program` leaves.
pub(crate) fn round(binary: &Binary, program: &Program, decoder: &mut dyn Disassembler) -> Vec<(u64, bool)> {
    let known: BTreeSet<u64> = program.functions.iter().map(|function| function.address).collect();
    let symbols = SymbolExtents::of(binary);
    // The others keep no words among their instructions: what they name there is the address of a function.
    let pools = binary.arch == Arch::Arm;
    let mut reader = Reader {
        judge: Judge { binary, decoder, known: &known },
        covered: Covered::of(program),
        pools,
        loaded: program.xrefs.iter().filter(|xref| pools && xref.kind == XrefKind::Data).map(|xref| xref.to).collect(),
        noreturn: &program.noreturn,
        noreturn_calls: &program.noreturn_calls,
    };
    let unfollowed = unfollowed_jumps(&mut reader.judge, program);
    let mut found = Vec::new();
    for (from, to, thumb) in gaps(binary, program) {
        let Some(range) = binary.code_ranges().iter().find(|range| range.contains(&from)) else { continue };
        let limit = to.min(range.end);
        let mut literals = BTreeSet::new();
        let mut at = from;
        loop {
            at = reader.skip_filler(at, limit, thumb, &literals);
            let allowed = exidx_allows(&binary.arm_exidx_ranges, at) && unwind_allows(&binary.unwind_ranges, at);
            let refused = symbols.inside(at) || !allowed;
            if at >= limit || refused || reader.judge.is_stub(at) {
                break;
            }
            let mut verdict = reader.judge.verdict(at, thumb);
            // Position-independent 32-bit PowerPC code keeps the distance to its global offset table just before it.
            if binary.arch == Arch::PowerPc
                && matches!(verdict, Verdict::Inside | Verdict::Unsure)
                && at + 4 < limit
                && reader.judge.verdict(at + 4, thumb) == Verdict::Proven
            {
                at += 4;
                verdict = Verdict::Proven;
            }
            let enters = match verdict {
                Verdict::Proven => true,
                Verdict::Entry | Verdict::Leaf => !unfollowed.contains(&from),
                Verdict::Unsure | Verdict::Inside => false,
            };
            if !enters {
                // What a compiler that did not know that the call before the gap never returns wrote behind it.
                match reader.after_last_call(from, limit, thumb).filter(|_| at == from) {
                    Some(next) => at = next,
                    None => break,
                }
                continue;
            }
            let Some(body) = reader.body(at, limit, thumb) else { break };
            // Hand-written code leaves lone returns behind that nothing uses.
            let lone = body.instructions == 1 && !at.is_multiple_of(4);
            if !lone && (body.whole || body.switches && verdict == Verdict::Proven) {
                found.push((at, thumb));
            }
            if !body.whole {
                break;
            }
            literals = body.literals;
            at = body.end;
        }
    }
    found
}

/// The ends of the blocks that end in a jump through a register, or a table, whose targets discovery did not find. A
/// `bx` is a call through a pointer at a function's end instead, and a jump through an import's slot calls the import.
fn unfollowed_jumps(judge: &mut Judge, program: &Program) -> BTreeSet<u64> {
    let mut ends = BTreeSet::new();
    let modes: BTreeMap<u64, bool> = program.code_modes.iter().copied().collect();
    let target = judge.binary.target();
    let slots: BTreeSet<u64> = judge.binary.import_slots.iter().map(|slot| slot.address).collect();
    let imports: BTreeSet<u64> =
        program.xrefs.iter().filter(|xref| slots.contains(&xref.to)).map(|xref| xref.from).collect();
    for function in &program.functions {
        let followed = |at: u64| {
            function.switches.binary_search_by_key(&at, |switch| switch.jump).is_ok() || imports.contains(&at)
        };
        for block in &function.blocks {
            if let Arch::X86 | Arch::X86_64 | Arch::Riscv32 | Arch::Riscv64 = judge.binary.arch {
                if let Some((at, Flow::IndirectJump)) = judge.last_instruction(block.start, block.end)
                    && !followed(at)
                {
                    ends.insert(block.end);
                }
                continue;
            }
            let thumb = modes
                .get(&block.start)
                .copied()
                .unwrap_or_else(|| judge.binary.m_profile() || target.is_thumb(block.start));
            // The jump is the last instruction, 2 or 4 bytes long, but for a delay slot.
            let slot = judge.delay_slot();
            let last = block.end.wrapping_sub(slot);
            for at in [last.wrapping_sub(4), last.wrapping_sub(2)] {
                if at < block.start || !thumb && !at.is_multiple_of(4) {
                    continue;
                }
                if let Some((Flow::IndirectJump, _, len)) = judge.decode(at, thumb)
                    && at + len == last
                    && !judge.exchanges(at, thumb)
                    && !followed(at)
                {
                    ends.insert(block.end);
                }
            }
        }
    }
    ends
}

/// The stretches between the blocks of `program`, from the last one to the end of the address space, and from the start
/// of a code section to its first block, with whether the code beside each is Thumb.
fn gaps(binary: &Binary, program: &Program) -> Vec<(u64, u64, bool)> {
    let modes: BTreeMap<u64, bool> = program.code_modes.iter().copied().collect();
    let target = binary.target();
    let thumb_at = |at: u64| modes.get(&at).copied().unwrap_or_else(|| binary.m_profile() || target.is_thumb(at));
    let mut blocks: Vec<(u64, u64)> = program
        .functions
        .iter()
        .flat_map(|function| function.blocks.iter().map(|block| (block.start, block.end)))
        .collect();
    blocks.sort_unstable();
    let mut gaps = Vec::new();
    if !binary.code_holds_data() {
        for range in binary.code_ranges() {
            if let Some(&(first, _)) = blocks.get(blocks.partition_point(|&(start, _)| start < range.start))
                && range.start < first
                && first < range.end
            {
                gaps.push((range.start, first, thumb_at(first)));
            }
        }
    }
    let mut last: Option<(u64, bool)> = None;
    for (start, end) in blocks {
        if let Some((from, thumb)) = last
            && from < start
        {
            gaps.push((from, start, thumb));
        }
        if last.is_none_or(|(from, _)| from < end) {
            last = Some((end, thumb_at(start)));
        }
    }
    gaps.extend(last.map(|(from, thumb)| (from, u64::MAX, thumb)));
    gaps
}

/// The cases of a `switch` that jumps through `table`; `None` when some entry is unreadable.
fn cases(binary: &Binary, table: &JumpTable) -> Option<BTreeSet<u64>> {
    (0..table.entries).map(|index| switch_entry(binary, table, index).map(|(target, _)| target)).collect()
}

/// All the code one start leads to.
struct Body {
    /// The end of the code furthest on.
    end: u64,
    /// Every byte up to there is code, a literal it loads or padding.
    whole: bool,
    /// It jumps through a register.
    switches: bool,
    instructions: usize,
    /// The words it loads.
    literals: BTreeSet<u64>,
}

struct Reader<'a> {
    judge: Judge<'a>,
    covered: Covered,
    /// The code may keep the words it loads among its instructions.
    pools: bool,
    /// The addresses discovered code reads.
    loaded: BTreeSet<u64>,
    noreturn: &'a [u64],
    noreturn_calls: &'a [u64],
}

impl Reader<'_> {
    /// The next address from `at` that holds neither padding nor a word discovered code or `literals` names.
    fn skip_filler(&self, mut at: u64, limit: u64, thumb: bool, literals: &BTreeSet<u64>) -> u64 {
        while at < limit {
            if at.is_multiple_of(4) && (literals.contains(&at) || self.loaded.contains(&at)) {
                at += 4;
            } else if let Some(len) = self.judge.padding(at, thumb) {
                at += len;
            } else {
                break;
            }
        }
        at
    }

    /// The end of the code from `from` to the first return or jump, if a call that never returns comes just before it.
    fn after_last_call(&mut self, from: u64, limit: u64, thumb: bool) -> Option<u64> {
        let slot = self.judge.delay_slot();
        let first = self.noreturn_calls.partition_point(|&call| call < from.saturating_sub(MAX_CALL));
        let mut calls = self.noreturn_calls[first..].iter().take_while(|&&call| call < from);
        calls.find(|&&call| self.judge.decode(call, thumb).is_some_and(|(.., len)| call + len + slot == from))?;
        let mut at = from;
        for _ in 0..MAX_LEFT_OVER {
            let (flow, conditional, len) = self.judge.decode(at, thumb).filter(|&(flow, ..)| flow != Flow::Invalid)?;
            at += len + if flow == Flow::Next { 0 } else { slot };
            if at > limit || len == 0 {
                return None;
            }
            if ends_flow(flow, conditional) {
                return Some(at);
            }
        }
        None
    }

    /// Whether code may leave for `to`: a function, or code nothing has read yet.
    fn leads_on(&self, to: u64) -> bool {
        self.judge.known.contains(&to) || self.judge.binary.is_code(to) && !self.covered.contains(to)
    }

    /// Where the code of a function goes on behind a call that padding follows, if it does: linkers fill the place of
    /// instructions they no longer need with `nop`. It does where what follows is no function's start, or lies between
    /// other parts of this one (`seen`).
    fn resume(
        &mut self,
        start: u64,
        limit: u64,
        thumb: bool,
        seen: &BTreeMap<u64, u64>,
        literals: &BTreeSet<u64>,
        paused: &mut BTreeSet<u64>,
    ) -> Option<u64> {
        while let Some(at) = paused.pop_first() {
            let next = self.skip_filler(at, limit, thumb, literals);
            if next >= limit || next <= start || seen.contains_key(&next) {
                continue;
            }
            let goes_on = match self.judge.verdict(next, thumb) {
                Verdict::Inside | Verdict::Unsure => true,
                Verdict::Leaf => seen.last_key_value().is_some_and(|(&last, _)| next < last),
                Verdict::Entry | Verdict::Proven => false,
            };
            if goes_on {
                return Some(next);
            }
        }
        None
    }

    /// The code `start` leads to below `limit`; `None` when some of it is not what a function holds.
    fn body(&mut self, start: u64, limit: u64, thumb: bool) -> Option<Body> {
        let mut seen: BTreeMap<u64, u64> = BTreeMap::new();
        let mut literals = BTreeSet::new();
        let mut switches = false;
        let mut work = vec![start];
        // The calls with padding behind them, by where that starts: nothing says that they return.
        let mut paused: BTreeSet<u64> = BTreeSet::new();
        while let Some(mut at) = work.pop().or_else(|| self.resume(start, limit, thumb, &seen, &literals, &mut paused))
        {
            self.judge.decoder.set_code_modes(&[(at, thumb)]);
            self.judge.decoder.begin_run();
            let mut called = false;
            while !seen.contains_key(&at) {
                // A call that never returns ends the code before its literals and padding.
                if called && (at >= limit || literals.contains(&at) || self.judge.padding(at, thumb).is_some()) {
                    paused.insert(at);
                    break;
                }
                if at >= limit || seen.len() == MAX_INSTRUCTIONS {
                    return None;
                }
                let bytes = self.judge.binary.code_from(at)?;
                let insn = self.judge.decoder.decode(&bytes[..bytes.len().min(16)], at);
                let len = u64::from(insn.len);
                if insn.flow == Flow::Invalid || len == 0 {
                    return None;
                }
                seen.insert(at, len);
                literals.extend(insn.data_ref.filter(|_| self.pools).map(|word| word & !3));
                at += len;
                called = false;
                let goes_on = match insn.flow {
                    Flow::Next | Flow::IndirectCall => true,
                    Flow::Call(to) => {
                        if !self.leads_on(to) {
                            return None;
                        }
                        called = self.noreturn.binary_search(&to).is_err();
                        called || insn.conditional
                    }
                    Flow::Jump(to) | Flow::ConditionalJump(to) => {
                        if (start..limit).contains(&to) {
                            work.push(to);
                        } else if !self.leads_on(to) {
                            return None;
                        }
                        insn.conditional || matches!(insn.flow, Flow::ConditionalJump(_))
                    }
                    Flow::IndirectJump => {
                        switches = true;
                        let table = self.judge.decoder.jump_table().filter(|table| !table.open_ended);
                        let cases = table.and_then(|table| cases(self.judge.binary, &table));
                        let own = |cases: &BTreeSet<u64>| cases.iter().all(|case| (start..limit).contains(case));
                        work.extend(cases.filter(own).into_iter().flatten());
                        insn.conditional
                    }
                    _ => insn.conditional,
                };
                let slot = self.judge.delay_slot();
                if insn.flow != Flow::Next && slot != 0 {
                    if at + slot > limit {
                        return None;
                    }
                    seen.entry(at).or_insert(slot);
                    at += slot;
                }
                if !goes_on {
                    break;
                }
            }
        }
        let end = seen.last_key_value().map(|(at, len)| at + len)?;
        let mut at = start;
        while at < end {
            at = match seen.get(&at) {
                Some(len) => at + len,
                None => match self.skip_filler(at, end, thumb, &literals) {
                    next if next == at => break,
                    next => next,
                },
            };
        }
        Some(Body { end, whole: at >= end, switches, instructions: seen.len(), literals })
    }
}
