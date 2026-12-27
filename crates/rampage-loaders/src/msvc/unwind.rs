//! The unwind ranges of an x64 or ARM64 image's exception directory (`.pdata`), and where each one's language handler
//! and handler data lie.
//!
//! An x64 entry is 12 bytes (begin, end, unwind info). An ARM64 one is 8: the begin, then either a packed description
//! (low bits 1 or 2; it cannot name a handler) or the RVA of an `.xdata` record. That record's first word holds the
//! range's length, a handler bit (`X`), a bit for a single packed epilogue (`E`), the epilogue count and the number of
//! unwind code words; when both counts are 0 a second word holds larger ones. The epilogue scopes (one word each,
//! none with `E`) and the unwind codes follow, then the handler's RVA and its data.

use super::{Arch, EhReport, Reader, at};

/// One unwind range and where its language handler and handler data lie.
pub(super) struct UnwindRange {
    pub start: u64,
    pub end: u64,
    pub handler: u64,
    pub data: u64,
}

const ARM64_HAS_HANDLER: u32 = 1 << 20;
const ARM64_PACKED_EPILOGUE: u32 = 1 << 21;
/// The unwind code `end_c`: first in a record, it marks a piece of a function split from its prologue.
const ARM64_END_C: u8 = 0xe5;

/// An ARM64 `.xdata` record.
pub(crate) struct Arm64Record {
    /// Bytes of code it describes.
    pub length: u64,
    /// It describes a piece of a function split off from the piece that holds the prologue.
    pub fragment: bool,
    /// Address of the handler's RVA, which its data follows.
    pub handler_field: Option<u64>,
}

/// The `.xdata` record at `address`, read through `word` (little-endian).
pub(crate) fn arm64_record(address: u64, word: impl Fn(u64) -> Option<u32>) -> Option<Arm64Record> {
    let header = word(address)?;
    if (header >> 18) & 3 != 0 {
        return None;
    }
    let (mut epilogues, mut code_words) = ((header >> 22) & 0x1f, header >> 27);
    let mut next = at(address, 4)?;
    if epilogues == 0 && code_words == 0 {
        let extended = word(next)?;
        (epilogues, code_words) = (extended & 0xffff, (extended >> 16) & 0xff);
        next = at(next, 4)?;
    }
    // With the packed-epilogue bit the count is the index of the epilogue's first code, and no scope follows.
    if header & ARM64_PACKED_EPILOGUE == 0 {
        next = at(next, u64::from(epilogues) * 4)?;
    }
    let fragment = code_words != 0 && word(next)?.to_le_bytes()[0] == ARM64_END_C;
    let handler_field = if header & ARM64_HAS_HANDLER != 0 { Some(at(next, u64::from(code_words) * 4)?) } else { None };
    Some(Arm64Record { length: u64::from(header & 0x3_ffff) * 4, fragment, handler_field })
}

/// The ranges that name a language handler, in address order. One whose handler is not code counts as undecoded.
pub(super) fn ranges(reader: &Reader, report: &mut EhReport) -> Vec<UnwindRange> {
    let Some((directory, size)) = reader.binary.pe_layout().and_then(|layout| layout.exception_directory) else {
        return Vec::new();
    };
    let available = reader.binary.read_to_segment_end(directory).unwrap_or_default();
    let table = &available[..size.min(available.len() as u64) as usize];
    let mut found = Vec::new();
    let mut keep = |start: u64, end: u64, handler_field: u64| {
        let Some(data) = at(handler_field, 4) else { return };
        match reader.code_reference(handler_field) {
            Some(Some(handler)) => found.push(UnwindRange { start, end, handler, data }),
            _ => report.undecoded_handlers += 1,
        }
    };
    let address = |rva: u32| reader.image_base.checked_add(u64::from(rva));
    if reader.binary.arch == Arch::Aarch64 {
        for entry in table.as_chunks::<8>().0 {
            let (begin, unwind) = (word(entry, 0), word(entry, 4));
            if begin == 0 || unwind & 3 != 0 || unwind == 0 {
                continue;
            }
            let (Some(start), Some(info)) = (address(begin), address(unwind)) else { continue };
            let Some(record) = arm64_record(info, |at| reader.u32(at)) else { continue };
            let (Some(field), Some(end)) = (record.handler_field, at(start, record.length)) else { continue };
            keep(start, end, field);
        }
    } else {
        for entry in table.as_chunks::<12>().0 {
            let (begin, end, unwind) = (word(entry, 0), word(entry, 4), word(entry, 8));
            if begin == 0 || end <= begin || unwind & 1 != 0 {
                continue;
            }
            let Some(info) = address(unwind) else { continue };
            let Some(header) = reader.binary.read(info, 4) else { continue };
            let flags = header[0] >> 3;
            // Bit 0 and 1: an exception or termination handler follows the unwind codes; bit 2: chained info.
            if flags & 0x4 != 0 || flags & 0x3 == 0 {
                continue;
            }
            let codes = u64::from(header[2]).div_ceil(2) * 4;
            let (Some(field), Some(start), Some(end)) = (at(info, 4 + codes), address(begin), address(end)) else {
                continue;
            };
            keep(start, end, field);
        }
    }
    found.sort_by_key(|range| range.start);
    found
}

/// The little-endian word at `offset` of a directory entry.
fn word(entry: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(entry[offset..offset + 4].try_into().unwrap())
}
