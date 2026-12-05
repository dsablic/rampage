//! `__CxxFrameHandler4` tables (cl.exe x64's default since Visual Studio 2019 16.3): a compressed `FuncInfo4` per
//! unwind range, holding the RVAs of an unwind map, a try map and an IP-to-state map whose counts, states and offsets
//! are compressed integers. There is no magic number, so a statically linked handler with no name is taken as FH4
//! only when every table its ranges name decodes and validates (see `x64_functions`).
//!
//! Format (docs/plans/2026-12-05-msvc-fh4.md): a header byte (catch funclet, separated code, BBT flags, unwind map,
//! try map, `EHs`, `noexcept`, a reserved bit that is 0), a compressed BBT word, the unwind and try map RVAs when
//! present, the IP-to-state map RVA (of a segment map for separated code) and, for a catch funclet, a compressed frame
//! offset. A catch funclet's own range names a `FuncInfo4` of its own that shares its parent's maps, unless the
//! funclet has states of its own (a nested try, objects to destroy), when its maps are its own too.

use super::{
    AddressRange, CatchHandler, MAX_CATCHES, MAX_IP_ENTRIES, MAX_STATES, MAX_TRY_BLOCKS, RANGE_BYTES, Reader,
    SectionKind, TryBlock, UNWIND_BYTES, UnwindAction, at,
};

/// Upper bound on the segments of one separated function's segment map.
const MAX_SEGMENTS: u32 = 4096;

/// The `FuncInfo4` of one unwind range.
pub(super) struct Table {
    /// The range is a catch funclet's.
    pub catch: bool,
    pub unwind_map: Option<u64>,
    pub try_map: Option<u64>,
    /// (address, state) of the range's IP-to-state map, in address order, each inside the range.
    pub ip_states: Vec<(u64, i32)>,
}

/// Reads fields one after another from `at`.
struct Cursor<'r, 'a> {
    reader: &'r Reader<'a>,
    at: u64,
}

impl Cursor<'_, '_> {
    fn byte(&mut self) -> Option<u8> {
        let byte = *self.reader.binary.read(self.at, 1)?.first()?;
        self.at = at(self.at, 1)?;
        Some(byte)
    }

    fn i32(&mut self) -> Option<i32> {
        let value = self.reader.i32(self.at)?;
        self.at = at(self.at, 4)?;
        Some(value)
    }

    /// A compressed unsigned integer: the low bits of its first byte give its length (`0`: one byte, `01`: two,
    /// `011`: three, `0111`: four, `1111`: a four-byte value follows), and the value is its little-endian bytes
    /// shifted right by that length.
    fn compressed(&mut self) -> Option<u32> {
        let first = self.reader.binary.read(self.at, 1)?[0];
        let length = (first.trailing_ones() + 1) as usize;
        if length > 4 {
            let value = self.reader.u32(at(self.at, 1)?)?;
            self.at = at(self.at, 5)?;
            return Some(value);
        }
        let bytes = self.reader.binary.read(self.at, length as u64)?;
        let value = bytes.iter().rev().fold(0u32, |value, &byte| (value << 8) | u32::from(byte)) >> length;
        self.at = at(self.at, length as u64)?;
        Some(value)
    }

    /// A 4-byte RVA to file-backed data; `None` when null or not data.
    fn data(&mut self) -> Option<u64> {
        let rva = self.i32()?;
        let target = self.reader.image_base.checked_add_signed(i64::from(rva)).filter(|_| rva > 0)?;
        self.reader.is_data(target).then_some(target)
    }

    /// A 4-byte RVA to code; `None` when null or not code.
    fn code(&mut self) -> Option<u64> {
        let rva = self.i32()?;
        let target = self.reader.image_base.checked_add_signed(i64::from(rva)).filter(|_| rva > 0)?;
        self.reader.binary.is_code(target).then_some(target)
    }
}

/// The compressed integer at `address` and the address after it.
#[cfg(test)]
pub(super) fn compressed_at(reader: &Reader, address: u64) -> Option<(u32, u64)> {
    let mut cursor = Cursor { reader, at: address };
    Some((cursor.compressed()?, cursor.at))
}

/// Parses and validates the `FuncInfo4` at `address`, the table of the unwind range `start..end`: its maps must be
/// data and every IP-to-state entry inside the range. The unwind and try maps are parsed separately, once per
/// function (`unwind_map`, `try_map`).
pub(super) fn table(reader: &Reader, address: u64, start: u64, end: u64) -> Option<Table> {
    reader.spend(6)?;
    // Inside a data section, not the headers: a cookie offset or a scope count read as an RVA lands there.
    let in_section = reader.binary.sections.iter().any(|section| {
        matches!(section.kind, SectionKind::Data | SectionKind::ReadOnlyData)
            && (section.address..section.address.saturating_add(section.size)).contains(&address)
    });
    if !in_section || !reader.is_data(address) {
        return None;
    }
    let mut cursor = Cursor { reader, at: address };
    let header = cursor.byte()?;
    if header & 0x80 != 0 {
        return None;
    }
    if header & 0x04 != 0 {
        cursor.compressed()?;
    }
    let unwind_map = if header & 0x08 != 0 { Some(cursor.data()?) } else { None };
    let try_map = if header & 0x10 != 0 { Some(cursor.data()?) } else { None };
    let separated = header & 0x02 != 0;
    // A separated function's segment map lists each code segment's own IP map; a segment it does not list has no
    // states.
    let ip_map = if separated {
        let segments = cursor.data()?;
        let mut segment = Cursor { reader, at: segments };
        let count = segment.compressed()?;
        if count > MAX_SEGMENTS {
            return None;
        }
        let mut found = None;
        for _ in 0..count {
            reader.spend(2)?;
            let (segment_start, map) = (segment.i32()?, segment.i32()?);
            // The first entry for the segment counts, as at run time.
            if found.is_none() && reader.image_base.checked_add_signed(i64::from(segment_start)) == Some(start) {
                found = (map != 0).then(|| reader.image_base.checked_add_signed(i64::from(map))).flatten();
            }
        }
        found
    } else {
        // A null IP map has no entries.
        match cursor.i32()? {
            0 => None,
            rva => Some(reader.image_base.checked_add_signed(i64::from(rva))?),
        }
    };
    if header & 0x01 != 0 {
        cursor.compressed()?;
    }
    let mut ip_states = Vec::new();
    if let Some(map) = ip_map {
        if !reader.is_data(map) {
            return None;
        }
        let mut entries = Cursor { reader, at: map };
        let count = entries.compressed()?;
        if count > MAX_IP_ENTRIES {
            return None;
        }
        let mut ip = start;
        for _ in 0..count {
            reader.spend(2)?;
            reader.retain(RANGE_BYTES)?;
            ip = at(ip, u64::from(entries.compressed()?))?;
            let state = i64::from(entries.compressed()?) - 1;
            if ip >= end || state >= i64::from(MAX_STATES) {
                return None;
            }
            ip_states.push((ip, state as i32));
        }
    }
    Some(Table { catch: header & 0x01 != 0, unwind_map, try_map, ip_states })
}

/// The unwind map at `address`: per state, the state it unwinds to (each entry gives the byte distance back to that
/// state's entry; one reaching before the first entry is -1) and its action. Destructor actions name the destructor
/// and the object's frame offset (or the offset of a pointer to it); a funclet action names a cleanup funclet.
pub(super) fn unwind_map(reader: &Reader, address: u64) -> Option<Vec<UnwindAction>> {
    let mut cursor = Cursor { reader, at: address };
    let count = cursor.compressed()?;
    if count > MAX_STATES {
        return None;
    }
    let first = cursor.at;
    let mut starts = Vec::new();
    let mut entries = Vec::new();
    for state in 0..count {
        reader.spend(3)?;
        reader.retain(UNWIND_BYTES)?;
        let start = cursor.at;
        starts.push(start);
        let packed = cursor.compressed()?;
        let target = start.checked_sub(u64::from(packed >> 2));
        let (kind, action, object) = match packed & 3 {
            0 => (None, None, None),
            1 => (Some("destructor"), Some(cursor.code()?), Some(cursor.compressed()?)),
            2 => (Some("destructor_via_pointer"), Some(cursor.code()?), Some(cursor.compressed()?)),
            _ => (Some("funclet"), Some(cursor.code()?), None),
        };
        entries.push((state as i32, target, kind, action, object));
    }
    entries
        .into_iter()
        .map(|(state, target, kind, action, object)| {
            let to_state = match target {
                Some(target) if target >= first => starts.binary_search(&target).ok()? as i32,
                _ => -1,
            };
            // A state unwinds to an earlier one, so the map has no cycle.
            (to_state < state).then_some(UnwindAction { state, to_state, action, kind, object })
        })
        .collect()
}

/// The try map at `address`, for a function of `states` states: per try block its state range and its catches
/// (adjectives, caught type, catch funclet).
pub(super) fn try_map(reader: &Reader, address: u64, states: u32) -> Option<Vec<TryBlock>> {
    let mut cursor = Cursor { reader, at: address };
    let count = cursor.compressed()?;
    if count > MAX_TRY_BLOCKS {
        return None;
    }
    let mut blocks = Vec::new();
    for _ in 0..count {
        reader.spend(5)?;
        let try_low = cursor.compressed()?;
        let try_high = cursor.compressed()?;
        let catch_high = cursor.compressed()?;
        if !(try_low <= try_high && try_high <= catch_high && catch_high < states) {
            return None;
        }
        let handlers = cursor.data()?;
        let mut array = Cursor { reader, at: handlers };
        let catch_count = array.compressed()?;
        if catch_count == 0 || catch_count > MAX_CATCHES {
            return None;
        }
        let mut catches = Vec::new();
        for _ in 0..catch_count {
            reader.spend(4)?;
            let header = array.byte()?;
            // Two high bits unused, and continuation count 3 reserved.
            if header & 0xc0 != 0 || (header >> 4) & 3 == 3 {
                return None;
            }
            let adjectives = if header & 0x01 != 0 { array.compressed()? } else { 0 };
            let type_descriptor = if header & 0x02 != 0 {
                match array.i32()? {
                    0 => None,
                    rva => Some(reader.image_base.checked_add_signed(i64::from(rva))?),
                }
            } else {
                None
            };
            let mangled = match type_descriptor {
                Some(descriptor) => Some(reader.type_name(descriptor)?),
                None => None,
            };
            if header & 0x04 != 0 {
                array.compressed()?;
            }
            let handler = array.code()?;
            for _ in 0..(header >> 4) & 3 {
                if header & 0x08 != 0 {
                    array.i32()?;
                } else {
                    array.compressed()?;
                }
            }
            catches.push(CatchHandler { adjectives, type_descriptor, mangled, handler });
        }
        blocks.push(TryBlock {
            try_low: try_low as i32,
            try_high: try_high as i32,
            catch_high: catch_high as i32,
            ranges: Vec::<AddressRange>::new(),
            catches,
        });
    }
    Some(blocks)
}
