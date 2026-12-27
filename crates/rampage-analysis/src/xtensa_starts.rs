//! Function starts in Xtensa code found by their prologues, for functions only reached through pointers (task
//! entries, handler tables, callbacks). A windowed-ABI function (ESP32) must open with `entry a1, frame`, and every
//! call target is 4-byte aligned; a call0-ABI function (ESP8266) that keeps a frame opens with `addi a1, a1, -frame`.
//! A candidate is kept only when straight-line decoding from it reaches a return or jump without an invalid
//! instruction, which rules out literal-pool words that happen to match.

use std::collections::BTreeSet;

use rampage_arch::{Arch, Disassembler, EntryStep, Flow, XtensaDisassembler, XtensaEntry};
use rampage_loaders::Binary;

use crate::discover::Program;
use crate::memory::Memory;

/// Instructions decoded from a candidate before it must have reached a return or an unconditional jump.
const MAX_CHECKED_INSTRUCTIONS: usize = 256;

/// Whether the 3 bytes at the start of `bytes` are this ABI's prologue.
fn prologue(bytes: &[u8], call0: bool) -> bool {
    let [first, second, third, ..] = *bytes else { return false };
    if call0 {
        // addi a1, a1, imm8: a negative multiple of 16.
        first == 0x12 && second == 0xc1 && third >= 0x80 && third & 0xf == 0
    } else {
        // entry a1, imm12 << 3 with a frame of at least 16 bytes.
        let frame = (u32::from(third) << 4) | u32::from(second >> 4);
        first == 0x36 && second & 0xf == 1 && frame >= 2
    }
}

/// Whether the word at `address` is an address of the image. No function opens with one: data does (an object whose
/// first member is a pointer), and a literal pool.
fn holds_an_address(binary: &Binary, address: u64) -> bool {
    let word = binary.read(address, 4).and_then(|word| word.try_into().ok()).map(u32::from_le_bytes);
    word.is_some_and(|word| binary.segment_containing(u64::from(word)).is_some())
}

/// What straight-line decoding from an address finds up to the first return, jump or call that never comes back.
struct Run {
    /// The literals its `l32r` instructions load.
    literals: BTreeSet<u64>,
    /// The first instruction that is no plain one: a branch, a call or the end.
    leaves: u64,
    instructions: BTreeSet<u64>,
    /// Whether a function's entry could run it all ([`XtensaEntry`]; call0 code only).
    enters: bool,
}

/// The straight-line run from `address`, or `None` when an invalid instruction comes first.
fn run(binary: &Binary, decoder: &mut XtensaDisassembler, address: u64) -> Option<Run> {
    decoder.reset();
    let mut found = Run { literals: BTreeSet::new(), leaves: u64::MAX, instructions: BTreeSet::new(), enters: true };
    let mut entry = XtensaEntry::default();
    let mut called = false;
    let mut at = address;
    for _ in 0..MAX_CHECKED_INSTRUCTIONS {
        let bytes = binary.code_from(at)?;
        let insn = decoder.decode_with_memory(bytes, at, &|target, size| binary.read_pointer(target, size));
        // The padding after a call that does not come back.
        if called && pads_to_an_entry(binary, at) {
            break;
        }
        called = matches!(insn.flow, Flow::Call(_) | Flow::IndirectCall);
        match entry.step(bytes, at, |target| binary.is_code(target)) {
            EntryStep::Possible => {}
            EntryStep::Impossible => found.enters = false,
            EntryStep::PastEnd => break,
        }
        if insn.flow != Flow::Next {
            found.leaves = found.leaves.min(at);
        }
        found.instructions.insert(at);
        // l32r
        if bytes[0] & 0xf == 1 {
            found.literals.extend(insn.data_ref);
        }
        match insn.flow {
            Flow::Invalid => return None,
            Flow::Return | Flow::Jump(_) | Flow::IndirectJump | Flow::Halt => break,
            _ => at += u64::from(insn.len),
        }
    }
    Some(found)
}

/// Whether nothing but zero padding, and at least one byte of it, lies between `address` and a windowed function.
fn pads_to_an_entry(binary: &Binary, address: u64) -> bool {
    let next = address.next_multiple_of(4);
    let zeros = |bytes: &[u8]| bytes.iter().all(|&byte| byte == 0);
    next != address
        && binary.read(address, next - address).is_some_and(zeros)
        && binary.read(next, 3).is_some_and(|bytes| prologue(bytes, false))
}

/// Whether straight-line decoding from `address` ends in a return, jump or call that never comes back before any
/// invalid instruction.
fn decodes_cleanly(binary: &Binary, decoder: &mut XtensaDisassembler, address: u64) -> bool {
    run(binary, decoder, address).is_some()
}

/// Bytes GCC may schedule before a call0 prologue (argument moves and literal loads).
const MAX_SCHEDULED_BEFORE_PROLOGUE: u64 = 24;

/// Whether `before` (the bytes ahead of a candidate start) ends a function: a return, then up to 3 bytes of zero
/// padding (`ill`).
fn ends_function(before: &[u8]) -> bool {
    let zeros = before.iter().rev().take(3).take_while(|&&byte| byte == 0).count();
    (0..=zeros).map(|padding| &before[..before.len() - padding]).any(|before| {
        [&[0x0d, 0xf0][..], &[0x1d, 0xf0], &[0x80, 0x00, 0x00], &[0x90, 0x00, 0x00]]
            .iter()
            .any(|&end| before.ends_with(end))
    })
}

/// The code of the functions discovered so far.
struct Code {
    /// Each block's start, sorted, with the furthest end of the blocks up to it.
    blocks: Vec<(u64, u64)>,
}

impl Code {
    fn of(program: &Program) -> Self {
        let blocks = program.functions.iter().flat_map(|function| &function.blocks);
        let mut blocks: Vec<(u64, u64)> = blocks.map(|block| (block.start, block.end)).collect();
        blocks.sort_unstable();
        let mut furthest = 0;
        for (_, end) in &mut blocks {
            furthest = furthest.max(*end);
            *end = furthest;
        }
        Self { blocks }
    }

    /// The end of the code that starts before `address`, past `address` when that is inside it.
    fn end_before(&self, address: u64) -> u64 {
        match self.blocks.partition_point(|&(start, _)| start < address) {
            0 => 0,
            index => self.blocks[index - 1].1,
        }
    }

    fn contains(&self, address: u64) -> bool {
        address < self.end_before(address.saturating_add(1))
    }

    /// Whether code ends right before `address`, or within the padding to it.
    fn ends_at(&self, binary: &Binary, address: u64) -> bool {
        let Some(padding @ 0..=3) = address.checked_sub(self.end_before(address)) else { return false };
        padding == 0 || binary.read(address - padding, padding).is_some_and(|bytes| bytes.iter().all(|&byte| byte == 0))
    }
}

/// Code after a start in which the loads from its literal pool are looked for.
const MAX_LITERAL_USE: u64 = 1024;

/// Whether the code at `start` soon loads the word right before it, the last of the function's literal pool.
fn follows_its_pool(binary: &Binary, start: u64) -> bool {
    let Some(pool) = start.checked_sub(4) else { return false };
    let mut decoder = XtensaDisassembler::new();
    let mut seen = BTreeSet::new();
    let mut paths = vec![start];
    while let Some(mut at) = paths.pop() {
        while (start..start.saturating_add(MAX_LITERAL_USE)).contains(&at) && seen.insert(at) {
            let Some(bytes) = binary.code_from(at) else { break };
            let insn = decoder.decode(bytes, at);
            if bytes[0] & 0xf == 1 && insn.data_ref == Some(pool) {
                return true;
            }
            match insn.flow {
                Flow::Invalid | Flow::Return | Flow::IndirectJump | Flow::Halt => break,
                Flow::Jump(target) => at = target,
                Flow::ConditionalJump(target) => {
                    paths.push(target);
                    at += u64::from(insn.len);
                }
                _ => at += u64::from(insn.len),
            }
        }
    }
    false
}

/// Whether the code before `start` ends there: with a return, with a block of a function, or with the literal pool of
/// the function at `start`, which GCC places right before it.
fn begins_after_an_end(binary: &Binary, code: &Code, start: u64) -> bool {
    follows_a_return(binary, start)
        || code.ends_at(binary, start)
        || start.checked_sub(4).is_some_and(|word| holds_an_address(binary, word))
        || follows_its_pool(binary, start)
}

/// Whether a return, and padding, is right before `start`.
fn follows_a_return(binary: &Binary, start: u64) -> bool {
    (1..=6).rev().find_map(|length| binary.read(start.checked_sub(length)?, length)).is_some_and(ends_function)
}

/// Where the call0 function whose `addi a1, a1, -frame` is at `prologue` starts: GCC schedules argument moves, literal
/// loads and arithmetic ahead of the stack adjustment, so the start is the first 4-byte aligned address just after
/// the previous function's return (and padding) or the function's own literals from which plain instructions lead to
/// the prologue. `prologue` itself when no such address is near.
fn scheduled_start(binary: &Binary, decoder: &mut XtensaDisassembler, code: &Code, base: u64, prologue: u64) -> u64 {
    let lowest = prologue.saturating_sub(MAX_SCHEDULED_BEFORE_PROLOGUE).max(base).next_multiple_of(4);
    (lowest..prologue)
        .step_by(4)
        .find(|&start| {
            !holds_an_address(binary, start)
                && run(binary, decoder, start).is_some_and(|run| {
                    run.instructions.contains(&prologue)
                        && run.leaves > prologue
                        && run.enters
                        && run.literals.range(start..prologue).next().is_none()
                        && begins_after_an_end(binary, code, start)
                })
        })
        .unwrap_or(prologue)
}

/// Text of this length or more after a return is a string, not instructions that read as text (`l32i a2, a3, 0` is
/// `"#` and a zero).
const MIN_TEXT: u64 = 6;

/// Whether `address`, which holds printable characters and a zero, starts a string rather than call0 code.
pub(crate) fn is_text(binary: &Binary, address: u64) -> bool {
    !binary.xtensa_call0()
        || !follows_a_return(binary, address)
        || binary.read(address, MIN_TEXT).is_none_or(|bytes| bytes.iter().all(|&byte| byte != 0))
}

/// Whether a code pointer to `address` may name a function: windowed code must open with `entry`, and call0 code
/// must decode to its first return or jump, and do nothing an entry cannot.
pub(crate) fn may_start_function(binary: &Binary, address: u64) -> bool {
    let Some(code) = binary.code_from(address) else { return false };
    if binary.xtensa_call0() {
        // GCC opens no function with a jump; a table's word often reads as one.
        return code[0] & 0x3f != 6
            && !holds_an_address(binary, address)
            && run(binary, &mut XtensaDisassembler::new(), address).is_some_and(|run| run.enters);
    }
    code.len() >= 3 && code[0] == 0x36 && code[1] & 0xf == 1
}

/// Whether a call and zero padding, at least a byte of it, are right before the windowed function at `start`. The call
/// does not come back, though the code before may have been read past it.
pub(crate) fn follows_a_last_call(binary: &Binary, start: u64) -> bool {
    !binary.xtensa_call0()
        && (1..=3).any(|padding| {
            let Some(before) = start.checked_sub(3 + padding).and_then(|at| binary.read(at, 3 + padding)) else {
                return false;
            };
            let call = before[0] & 0xf == 5 || before[0] & 0xcf == 0xc0 && before[1] & 0xf0 == 0 && before[2] == 0;
            call && before[3..].iter().all(|&byte| byte == 0)
        })
}

/// Prologue starts in the executable segments of an Xtensa image, of which `program` is what was discovered so far.
pub(crate) fn prologue_seeds(binary: &Binary, program: &Program) -> Vec<u64> {
    if binary.arch != Arch::Xtensa || binary.big_endian {
        return Vec::new();
    }
    let call0 = binary.xtensa_call0();
    let mut decoder = XtensaDisassembler::new();
    let code = Code::of(program);
    let mut seeds = Vec::new();
    for segment in binary.segments.iter().filter(|segment| segment.perms.execute && segment.size >= 3) {
        let Some(bytes) = binary.read(segment.address, segment.size.min(segment.file_size)) else { continue };
        let first = segment.address.next_multiple_of(4) - segment.address;
        for offset in (first as usize..bytes.len().saturating_sub(2)).step_by(4) {
            let address = segment.address + offset as u64;
            if prologue(&bytes[offset..], call0) && decodes_cleanly(binary, &mut decoder, address) {
                let start = match call0 {
                    true => scheduled_start(binary, &mut decoder, &code, segment.address, address),
                    false => address,
                };
                seeds.push(start);
            }
        }
    }
    seeds
}

/// Rounds of discovery that may add functions of pointer tables: one table's functions can load another's address.
pub(crate) const MAX_TABLE_ROUNDS: usize = 4;
/// Code pointers in a row that make a table. One or two are as often numbers.
const MIN_TABLE: usize = 3;

/// Call0 functions (ESP8266) that only pointers in data name, which no prologue need show: a command table's handlers
/// load their literals first. One pointer is enough (a record of a type and its handler) to an address that follows
/// the end of other code: a return, a block of a function, or literals the code there loads. Elsewhere it takes a
/// table: [`MIN_TABLE`] or more words in a row that may each start
/// a function ([`Memory::may_point_to_code`]), also where discovery took the words for code; one with more than a
/// quarter of them inside blocks of functions is a switch's.
pub(crate) fn table_seeds(binary: &Binary, program: &Program) -> Vec<u64> {
    if binary.arch != Arch::Xtensa || binary.big_endian || !binary.xtensa_call0() {
        return Vec::new();
    }
    let code = Code::of(program);
    let starts: BTreeSet<u64> = program.functions.iter().map(|function| function.address).collect();
    let mut seeds = BTreeSet::new();
    let mut judge = |table: &[(u64, u64)]| {
        let new = |word: u64| !starts.contains(&word) && !code.contains(word);
        let named = table.iter().filter(|&&(at, word)| new(word) && !code.contains(at)).map(|&(_, word)| word);
        seeds.extend(named.filter(|&word| begins_after_an_end(binary, &code, word)));
        if table.len() >= MIN_TABLE
            && table.iter().any(|&(_, word)| word != table[0].1)
            && table.iter().filter(|&&(_, word)| !starts.contains(&word) && code.contains(word)).count()
                <= table.len() / 4
        {
            seeds.extend(table.iter().map(|&(_, word)| word).filter(|&word| new(word)));
        }
    };
    for segment in &binary.segments {
        let Some(bytes) = binary.read(segment.address, segment.size.min(segment.file_size)) else { continue };
        let first = segment.address.next_multiple_of(4) - segment.address;
        let mut table = Vec::new();
        let words = bytes.get(first as usize..).unwrap_or_default().as_chunks::<4>().0;
        for (at, &word) in (segment.address + first..).step_by(4).zip(words) {
            let word = u64::from(u32::from_le_bytes(word));
            if binary.is_code(word) && (starts.contains(&word) || binary.may_point_to_code(word)) {
                table.push((at, word));
            } else {
                judge(&table);
                table.clear();
            }
        }
        judge(&table);
    }
    seeds.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::prologue;

    #[test]
    fn prologues_by_abi() {
        assert!(prologue(&[0x36, 0x41, 0x00], false));
        assert!(prologue(&[0x36, 0x81, 0x01], false));
        assert!(!prologue(&[0x36, 0x42, 0x00], false));
        assert!(!prologue(&[0x36, 0x01, 0x00], false));
        assert!(prologue(&[0x12, 0xc1, 0xf0], true));
        assert!(!prologue(&[0x12, 0xc1, 0x10], true));
        assert!(!prologue(&[0x36, 0x41, 0x00], true));
    }
}
