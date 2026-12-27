//! Scope tables of structured exception handling (`__try`/`__except`/`__finally`).
//!
//! On x64 and ARM64 the data of `__C_specific_handler` is a count and that many (begin, end, filter or termination
//! handler, `__except` body) RVAs.
//!
//! On x86 a function links a registration record into `fs:[0]` that names a scope table and a frame handler,
//! `_except_handler3` or `_except_handler4`, and keeps the number of the innermost `__try` it is in (its level) in a
//! frame slot. The table is an array of (enclosing level, filter or null for a `__finally`, handler) with no count;
//! level -1 means outside every `__try`. The newer handler's table starts with four words that place the frame's
//! security cookies, writes the outermost level as -2, and is XORed with the image's cookie in the record at run time,
//! but the address in the code is plain.

use std::collections::{BTreeMap, BTreeSet};

use super::unwind::UnwindRange;
use super::{EhFunction, EhReport, MAX_RECORDS, RANGE_BYTES, Reader, SCOPE_BYTES, SectionKind, SehScope, at, element};

/// Upper bound on the scopes of one function.
const MAX_SCOPES: u32 = 4096;
/// Bytes on each side of an `fs:[0]` access searched for the rest of the registration.
const REGISTRATION_SPAN: usize = 96;

/// The `__C_specific_handler` scope table of `range`.
pub(super) fn scope_table(reader: &Reader, range: &UnwindRange) -> Option<Vec<SehScope>> {
    let count = reader.u32(range.data)?;
    if count == 0 || count > MAX_SCOPES {
        return None;
    }
    let mut scopes = Vec::new();
    for index in 0..u64::from(count) {
        reader.spend(4)?;
        reader.retain(SCOPE_BYTES)?;
        let entry = element(at(range.data, 4)?, index, 16)?;
        let start = reader.code_reference(entry)??;
        // The end can be the end of the code section.
        let end = reader.reference(at(entry, 4)?)??;
        let handler = reader.u32(at(entry, 8)?)?;
        let target = reader.code_reference(at(entry, 12)?)?;
        let funclet = if handler == 1 { None } else { Some(reader.code_reference(at(entry, 8)?)??) };
        let kind = match (target, funclet) {
            (None, Some(_)) => "finally",
            (Some(_), None) => "except_always",
            (Some(_), Some(_)) => "except",
            (None, None) => return None,
        };
        if end <= start {
            return None;
        }
        scopes.push(SehScope {
            start: Some(start),
            end: Some(end),
            level: None,
            enclosing: None,
            kind,
            funclet,
            target,
        });
    }
    Some(scopes)
}

/// Whether every scope lies inside the unwind range that names the table, which tells the scope table of a statically
/// linked, unnamed `__C_specific_handler` from other handlers' data.
pub(super) fn inside(scopes: &[SehScope], range: &UnwindRange) -> bool {
    scopes.iter().all(|scope| scope.start >= Some(range.start) && scope.end <= Some(range.end))
}

/// One place that registers an x86 scope table.
struct Registration {
    /// The instruction that names the table.
    instruction: u64,
    table: u32,
    handler: u32,
}

fn word(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?))
}

/// The length of the instruction at `offset` if it reads or writes `fs:[0]`.
fn fs_zero_access(bytes: &[u8], offset: usize) -> Option<usize> {
    let (opcode, length) = match bytes.get(offset + 1..offset + 3)? {
        // mov eax, fs:[0]; mov fs:[0], eax
        [0xa1 | 0xa3, _] => (1, 6),
        // push dword fs:[0]
        [0xff, 0x35] => (2, 7),
        // mov reg, fs:[0]; mov fs:[0], reg
        [0x8b | 0x89, modrm] if modrm & 0xc7 == 0x05 => (2, 7),
        _ => return None,
    };
    (word(bytes, offset + 1 + opcode)? == 0).then_some(length)
}

/// `mov dword [ebp+disp], imm32` instructions in `bytes`: (offset, displacement, immediate).
fn frame_stores(bytes: &[u8]) -> Vec<(usize, i32, u32)> {
    let store = |offset: usize| match bytes.get(offset..offset + 3)? {
        [0xc7, 0x45, disp] => Some((offset, i32::from(*disp as i8), word(bytes, offset + 3)?)),
        [0xc7, 0x85, _] => Some((offset, word(bytes, offset + 2)? as i32, word(bytes, offset + 6)?)),
        _ => None,
    };
    (0..bytes.len()).filter_map(store).collect()
}

/// The shared prologue helper (`__SEH_prolog`, `__SEH_prolog4`, `__SEH_prolog4_GS`) whose `fs:[0]` read is at
/// `offset`: `push handler`, the read (`push fs:[0]`, or through eax), then the frame set up from the size its caller
/// pushed. Gives the helper's offset and the handler.
fn prologue_helper(bytes: &[u8], offset: usize, length: usize) -> Option<(usize, u32)> {
    let start = offset.checked_sub(5)?;
    let after = bytes.get(offset + length..)?;
    let after = after.strip_prefix(&[0x50]).unwrap_or(after);
    // mov eax, [esp+0x10]; mov [esp+0x10], ebp; lea ebp, [esp+0x10]
    let frame = [0x8b, 0x44, 0x24, 0x10, 0x89, 0x6c, 0x24, 0x10, 0x8d, 0x6c, 0x24, 0x10];
    (bytes[start] == 0x68 && after.starts_with(&frame)).then_some(())?;
    Some((start, word(bytes, start + 1)?))
}

/// The registrations in one code section at `start`, and the prologue helpers it holds with their handlers.
fn registrations(
    reader: &Reader,
    start: u64,
    bytes: &[u8],
    helpers: &mut BTreeMap<u64, u32>,
) -> Option<Vec<Registration>> {
    let mut found = Vec::new();
    let is_table = |value: u32| value.is_multiple_of(4) && reader.u32(u64::from(value)).is_some();
    let is_handler = |value: u32| reader.binary.is_code(u64::from(value));
    for offset in (0..bytes.len()).filter(|&offset| bytes[offset] == 0x64) {
        let Some(length) = fs_zero_access(bytes, offset) else { continue };
        reader.spend(REGISTRATION_SPAN as u64 / 8)?;
        if let Some((helper, handler)) = prologue_helper(bytes, offset, length) {
            if is_handler(handler) {
                helpers.insert(at(start, helper as u64)?, handler);
            }
            continue;
        }
        let near = offset.saturating_sub(REGISTRATION_SPAN);
        let window = &bytes[near..(offset + REGISTRATION_SPAN / 2).min(bytes.len())];
        // cl.exe: `push -1` (or -2), `push table`, `push handler`.
        let pushed = window.windows(12).enumerate().find_map(|(index, code)| match code {
            [0x6a, 0xff | 0xfe, 0x68, _, _, _, _, 0x68, ..] => {
                let (table, handler) = (word(code, 3)?, word(code, 8)?);
                (is_table(table) && is_handler(handler)).then_some((index + 2, table, handler))
            }
            _ => None,
        });
        // clang-cl: both stored into the record, the table in the word after the handler.
        let stored = || {
            let stores = frame_stores(window);
            stores.iter().find_map(|&(index, disp, table)| {
                let handler =
                    stores.iter().find(|&&(_, other, value)| other.wrapping_add(4) == disp && is_handler(value));
                handler.filter(|_| is_table(table)).map(|&(_, _, handler)| (index, table, handler))
            })
        };
        if let Some((index, table, handler)) = pushed.or_else(stored) {
            reader.retain(RANGE_BYTES)?;
            found.push(Registration { instruction: at(start, (near + index) as u64)?, table, handler });
        }
    }
    Some(found)
}

/// Calls of the prologue helpers, directly or through a `jmp` (incremental linking), that follow a `push table`.
fn helper_calls(reader: &Reader, start: u64, bytes: &[u8], helpers: &BTreeMap<u64, u32>) -> Option<Vec<Registration>> {
    let mut found = Vec::new();
    for offset in 5..bytes.len().saturating_sub(4) {
        if bytes[offset] != 0xe8 || bytes[offset - 5] != 0x68 {
            continue;
        }
        reader.spend(1)?;
        let displacement = i64::from(word(bytes, offset + 1)? as i32);
        let Some(target) = at(start, offset as u64 + 5).and_then(|next| next.checked_add_signed(displacement)) else {
            continue;
        };
        let helper = helpers
            .get(&target)
            .or_else(|| super::x86_jump_target(reader, target).and_then(|target| helpers.get(&target)));
        if let Some(&handler) = helper {
            reader.retain(RANGE_BYTES)?;
            let instruction = at(start, offset as u64 - 5)?;
            found.push(Registration { instruction, table: word(bytes, offset - 4)?, handler });
        }
    }
    Some(found)
}

/// The scopes of the x86 table at `table`, which ends before `limit` (the next table a function names) or at the first
/// entry that is none, and whether it is `_except_handler4`'s.
fn x86_scope_table(reader: &Reader, table: u64, limit: Option<u64>) -> Option<(bool, Vec<SehScope>)> {
    let field = |offset: u64| reader.i32(at(table, offset)?);
    reader.spend(5)?;
    // The frame offsets of the `/GS` cookie (-2 without one) and of the record's, each with what it is XORed with.
    let frame_offset = |value: i32| value < 0 && value % 4 == 0;
    let cookies = || {
        let (gs, gs_xor, eh, eh_xor) = (field(0)?, field(4)?, field(8)?, field(12)?);
        Some((gs == -2 || frame_offset(gs)) && gs_xor >= 0 && frame_offset(eh) && eh_xor >= 0 && field(16)? == -2)
    };
    let newer = cookies() == Some(true);
    let (first, outside) = if newer { (at(table, 16)?, -2) } else { (table, -1) };
    let mut scopes = Vec::new();
    for index in 0..MAX_SCOPES {
        let entry = element(first, u64::from(index), 12)?;
        if limit.is_some_and(|limit| entry.saturating_add(12) > limit) {
            break;
        }
        reader.spend(3)?;
        let read = || {
            let filter = reader.code_reference(at(entry, 4)?)?;
            Some((reader.i32(entry)?, filter, reader.code_reference(at(entry, 8)?)??))
        };
        let Some((enclosing, filter, handler)) = read() else { break };
        // A level encloses only later ones, so the chain ends.
        if enclosing != outside && !(0..index as i32).contains(&enclosing) {
            break;
        }
        reader.retain(SCOPE_BYTES)?;
        let (kind, funclet, target) = match filter {
            None => ("finally", Some(handler), None),
            Some(filter) if always(reader, filter) => ("except_always", Some(filter), Some(handler)),
            Some(filter) => ("except", Some(filter), Some(handler)),
        };
        let enclosing = Some(enclosing).filter(|&level| level != outside);
        scopes.push(SehScope { start: None, end: None, level: Some(index as i32), enclosing, kind, funclet, target });
    }
    (!scopes.is_empty()).then_some((newer, scopes))
}

/// Whether the filter at `address` only returns `EXCEPTION_EXECUTE_HANDLER` (1).
fn always(reader: &Reader, address: u64) -> bool {
    // mov eax, 1; ret / xor eax, eax; inc eax; ret / push 1; pop eax; ret
    let constant: [&[u8]; 3] = [&[0xb8, 1, 0, 0, 0, 0xc3], &[0x33, 0xc0, 0x40, 0xc3], &[0x6a, 0x01, 0x58, 0xc3]];
    reader.binary.code_from(address).is_some_and(|code| constant.iter().any(|bytes| code.starts_with(bytes)))
}

/// Reports every x86 function that registers a scope table. `None` once the budget is spent.
pub(super) fn x86_functions(reader: &Reader, report: &mut EhReport) -> Option<()> {
    let code: Vec<(u64, &[u8])> = reader
        .binary
        .sections
        .iter()
        .filter(|section| section.kind == SectionKind::Code)
        .filter_map(|section| Some((section.address, reader.binary.code_from(section.address)?)))
        .collect();
    let mut helpers = BTreeMap::new();
    let mut found = Vec::new();
    for &(start, bytes) in &code {
        found.extend(registrations(reader, start, bytes, &mut helpers)?);
    }
    if !helpers.is_empty() {
        for &(start, bytes) in &code {
            found.extend(helper_calls(reader, start, bytes, &helpers)?);
        }
    }
    // Several `fs:[0]` accesses of one function find the same registration.
    let mut tables: BTreeMap<u32, (u32, BTreeSet<u64>)> = BTreeMap::new();
    for registration in found {
        let entry = tables.entry(registration.table).or_insert((registration.handler, BTreeSet::new()));
        entry.1.insert(registration.instruction);
    }
    let starts: Vec<u32> = tables.keys().copied().collect();
    for (index, (table, (handler, registrations))) in tables.into_iter().enumerate() {
        if report.functions.len() >= MAX_RECORDS {
            break;
        }
        let limit = starts.get(index + 1).map(|&next| u64::from(next));
        let Some((newer, scopes)) = x86_scope_table(reader, u64::from(table), limit) else {
            report.undecoded_handlers += 1;
            continue;
        };
        let handler = u64::from(handler);
        report.functions.push(EhFunction {
            function: None,
            function_end: None,
            kind: if newer { "except_handler4" } else { "except_handler3" },
            handler: Some(handler),
            handler_import: reader.import_thunk(handler).map(str::to_owned),
            registrations: registrations.into_iter().collect(),
            table: u64::from(table),
            max_state: 0,
            unwind: Vec::new(),
            try_blocks: Vec::new(),
            scopes,
        });
    }
    Some(())
}
