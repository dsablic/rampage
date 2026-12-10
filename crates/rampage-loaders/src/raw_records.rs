//! Intel HEX and Motorola S-record text, and binary load-record streams, as a source of Raw regions. Addresses come
//! from the data records; runs of contiguous records become one region each. Every record's checksum is verified,
//! nothing is filled or merged across a gap (unless [`coalesce_runs`] or [`merge_gaps`] is asked to, within a byte
//! budget), and
//! overlapping records are refused. The start address (Intel HEX 03/05, S7/S8/S9, a load stream's header) is
//! returned as written; whether it becomes the entry is the Raw admission's reported verdict.

use serde::Serialize;

use crate::LoadError;

/// Largest record text admitted: 64 MiB of data (the native Raw cap) in 16-byte Intel HEX records is about 180 MiB.
pub const MAX_RAW_RECORD_TEXT_BYTES: usize = 192 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RawRecordFormat {
    /// Intel HEX (`:LLAAAATT...CC`), with extended segment and extended linear address records.
    Ihex,
    /// Motorola S-records (S1/S2/S3 data, S7/S8/S9 start address).
    Srec,
    /// A binary boot stream of 16-byte block headers, see [`parse_load_records`].
    LoadRecords,
}

impl RawRecordFormat {
    pub fn name(self) -> &'static str {
        match self {
            RawRecordFormat::Ihex => "ihex",
            RawRecordFormat::Srec => "srec",
            RawRecordFormat::LoadRecords => "load_records",
        }
    }
}

/// What a record file holds: contiguous byte runs by ascending address, and the start address it states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawRecords {
    pub format: RawRecordFormat,
    /// Contiguous runs, ascending and disjoint: (address of the first byte, bytes).
    pub runs: Vec<(u64, Vec<u8>)>,
    /// Data records read.
    pub data_records: usize,
    /// The start-address record's value as written (a Thumb entry keeps bit 0), when the file has one.
    pub start_address: Option<u64>,
    /// Bytes after the end record that are no record (a binary blob appended to the text), ignored.
    pub trailing_bytes: usize,
    /// For a load stream: where, from its first byte, the next stream starts, when the trailing bytes begin with
    /// another complete, valid load stream.
    pub next_stream: Option<usize>,
}

fn malformed(format: RawRecordFormat, line: usize, message: impl std::fmt::Display) -> LoadError {
    LoadError::Malformed(format!("Raw {} record line {line}: {message}", format.name()))
}

fn hex_bytes(text: &[u8]) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let digit = |byte: u8| char::from(byte).to_digit(16).map(|digit| digit as u8);
    text.as_chunks::<2>().0.iter().map(|&[high, low]| Some(digit(high)? << 4 | digit(low)?)).collect()
}

fn big_endian(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0, |value, &byte| value << 8 | u64::from(byte))
}

/// Parses `text` as `format`, admitting at most `max_data_bytes` of record data. Refuses a bad checksum, an unknown
/// record type, a missing end record, a record after it (other bytes after it are ignored), overlapping records and addresses past 32 bits.
pub fn parse_raw_records(text: &[u8], format: RawRecordFormat, max_data_bytes: usize) -> Result<RawRecords, LoadError> {
    if format == RawRecordFormat::LoadRecords {
        return parse_load_records(text, max_data_bytes);
    }
    if text.len() > MAX_RAW_RECORD_TEXT_BYTES {
        return Err(LoadError::Malformed(format!(
            "Raw {} record text exceeds {MAX_RAW_RECORD_TEXT_BYTES} bytes",
            format.name()
        )));
    }
    // Every record's bytes in one buffer, each record a range of it: a large file has millions of records.
    let mut buffer: Vec<u8> = Vec::new();
    let mut records: Vec<(u64, std::ops::Range<usize>)> = Vec::new();
    let mut trailing_start = None;
    let mut line_start = 0;
    let mut data_bytes = 0_usize;
    let mut start_address = None;
    let mut ended = false;
    // Intel HEX: the base the last extended segment (02) or extended linear (04) address record set.
    let mut upper = 0_u64;
    for (index, raw_line) in text.split(|&byte| byte == b'\n').enumerate() {
        let number = index + 1;
        let at = line_start;
        line_start += raw_line.len() + 1;
        let line = raw_line.trim_ascii();
        if line.is_empty() {
            continue;
        }
        let bad = |message: &str| malformed(format, number, message);
        if ended {
            // Bytes that are no record (a binary blob appended to the text) are ignored and counted; a record
            // anywhere after the end record is refused, as its data would be dropped.
            let record = match format {
                RawRecordFormat::Ihex => line.starts_with(b":"),
                RawRecordFormat::Srec | RawRecordFormat::LoadRecords => matches!(line, [b'S', b'0'..=b'9', ..]),
            };
            if record {
                return Err(bad("a record follows the end record"));
            }
            trailing_start.get_or_insert(at);
            continue;
        }
        let mut data = |address: u64, bytes: &[u8]| -> Result<(), LoadError> {
            if bytes.is_empty() {
                return Ok(());
            }
            if address.checked_add(bytes.len() as u64).is_none_or(|end| end > 1 << 32) {
                return Err(bad("data lies past the 32-bit address space"));
            }
            data_bytes += bytes.len();
            if data_bytes > max_data_bytes {
                return Err(LoadError::Malformed(format!(
                    "Raw {} records hold more than {max_data_bytes} data bytes",
                    format.name()
                )));
            }
            records.push((address, buffer.len()..buffer.len() + bytes.len()));
            buffer.extend_from_slice(bytes);
            Ok(())
        };
        match format {
            RawRecordFormat::Ihex => {
                let body = line.strip_prefix(b":").and_then(hex_bytes).ok_or_else(|| bad("not ':' and hex digits"))?;
                if body.len() < 5 || body.len() != usize::from(body[0]) + 5 {
                    return Err(bad("length field disagrees with the record"));
                }
                if body.iter().fold(0_u8, |sum, &byte| sum.wrapping_add(byte)) != 0 {
                    return Err(bad("checksum mismatch"));
                }
                let offset = big_endian(&body[1..3]);
                let payload = &body[4..body.len() - 1];
                match (body[3], payload.len()) {
                    (0, _) => data(upper + offset, payload)?,
                    (1, 0) => ended = true,
                    (2, 2) => upper = big_endian(payload) << 4,
                    (3, 4) => start_address = Some((big_endian(&payload[..2]) << 4) + big_endian(&payload[2..])),
                    (4, 2) => upper = big_endian(payload) << 16,
                    (5, 4) => start_address = Some(big_endian(payload)),
                    (1..=5, _) => return Err(bad("record type has the wrong length")),
                    _ => return Err(bad("unknown record type")),
                }
            }
            // Load records are binary and parsed by `parse_load_records`.
            RawRecordFormat::Srec | RawRecordFormat::LoadRecords => {
                let kind = match line {
                    [b'S', kind @ b'0'..=b'9', ..] => kind - b'0',
                    _ => return Err(bad("not 'S', a type digit and hex digits")),
                };
                let body = hex_bytes(&line[2..]).ok_or_else(|| bad("not hex digits"))?;
                if body.len() < 2 || body.len() != usize::from(body[0]) + 1 {
                    return Err(bad("count field disagrees with the record"));
                }
                if body.iter().fold(0_u8, |sum, &byte| sum.wrapping_add(byte)) != 0xff {
                    return Err(bad("checksum mismatch"));
                }
                let address_bytes = match kind {
                    0 | 1 | 5 | 9 => 2,
                    2 | 6 | 8 => 3,
                    3 | 7 => 4,
                    _ => return Err(bad("unknown record type")),
                };
                let fields = &body[1..body.len() - 1];
                if fields.len() < address_bytes {
                    return Err(bad("record is shorter than its address"));
                }
                let (address, payload) = fields.split_at(address_bytes);
                match kind {
                    1..=3 => data(big_endian(address), payload)?,
                    7..=9 if payload.is_empty() => {
                        start_address = Some(big_endian(address));
                        ended = true;
                    }
                    7..=9 => return Err(bad("start-address record carries data")),
                    // S0 header text and S5/S6 record counts carry no mapped bytes.
                    _ => {}
                }
            }
        }
    }
    if !ended {
        return Err(LoadError::Malformed(format!(
            "Raw {} records have no end record: the file is truncated or not {}",
            format.name(),
            format.name()
        )));
    }
    let data_records = records.len();
    records.sort_by_key(|(address, _)| *address);
    let mut runs: Vec<(u64, Vec<u8>)> = Vec::new();
    for (address, range) in records {
        let bytes = &buffer[range];
        match runs.last_mut() {
            Some((base, run)) if *base + run.len() as u64 == address => run.extend_from_slice(bytes),
            Some((base, run)) if *base + run.len() as u64 > address => {
                return Err(LoadError::Malformed(format!(
                    "Raw {} records overlap at {address:#x}; nothing is chosen between them",
                    format.name()
                )));
            }
            _ => runs.push((address, bytes.to_vec())),
        }
    }
    if runs.is_empty() {
        return Err(LoadError::Malformed(format!("Raw {} records hold no data", format.name())));
    }
    let trailing_bytes = trailing_start.map_or(0, |start: usize| text.len().saturating_sub(start));
    Ok(RawRecords { format, runs, data_records, start_address, trailing_bytes, next_stream: None })
}

/// Load-stream block flags: the block's argument word is a fill pattern and no data bytes follow it.
pub const BLOCK_FILL: u32 = 0x0100;
/// The block's data bytes follow it but are not loaded.
const BLOCK_IGNORE: u32 = 0x1000;
/// The stream's first block: its argument is the stream's byte count after it.
const BLOCK_FIRST: u32 = 0x4000;
/// The stream's last block.
const BLOCK_FINAL: u32 = 0x8000;
/// Gaps between a load stream's runs that are alignment padding, merged when it is mapped.
pub const LOAD_STREAM_ALIGNMENT_GAP: u64 = 64;
/// Blocks a stream must hold besides its first for the shape to count as a load stream.
pub const MIN_LOAD_RECORDS: usize = 3;

/// One block of a load stream as read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadBlock {
    /// Offset of the block header in the stream.
    pub offset: usize,
    pub flags: u32,
    pub address: u64,
    pub count: usize,
    pub argument: u32,
}

impl LoadBlock {
    /// Data bytes following the header in the stream.
    fn data_bytes(&self) -> usize {
        if self.flags & BLOCK_FILL != 0 { 0 } else { self.count }
    }

    /// Whether the block maps bytes at its address.
    fn loads(&self) -> bool {
        self.flags & BLOCK_IGNORE == 0 && self.count > 0
    }
}

/// The blocks of the load stream at the start of `bytes` and the stream's length, or why it is none. A stream is a
/// first block (flag 0x4000; address: the entry; argument: the stream's byte count after the first header and its
/// own data) and then blocks `{flags, address, count, argument}`, four little-endian words, each followed by
/// `count` data bytes unless it is a fill block (flag 0x100, the argument word repeated over `count` bytes). The
/// flags word's top byte is the same signature in every block, and every header's sixteen bytes XOR to zero (its
/// second byte is the checksum). The blocks must end exactly at the stated length, with at least
/// [`MIN_LOAD_RECORDS`] blocks after the first; a final block (flag 0x8000), when there is one, comes last (not every
/// stream has one, so it is not required).
pub fn load_stream_blocks(bytes: &[u8]) -> Result<(Vec<LoadBlock>, usize), String> {
    let header = |at: usize| -> Option<LoadBlock> {
        let words: [u32; 4] = std::array::from_fn(|index| {
            bytes.get(at + index * 4..at + index * 4 + 4).map_or(0, |word| u32::from_le_bytes(word.try_into().unwrap()))
        });
        let raw = bytes.get(at..at.checked_add(16)?)?;
        if raw.iter().fold(0, |sum, &byte| sum ^ byte) != 0 {
            return None;
        }
        Some(LoadBlock {
            offset: at,
            flags: words[0] & 0xffff,
            address: u64::from(words[1]),
            count: words[2] as usize,
            argument: words[3],
        })
    };
    let first = header(0).ok_or("the first 16 bytes are no block header whose bytes XOR to zero")?;
    if first.flags & BLOCK_FIRST == 0 {
        return Err("the first block header lacks the first-block flag (0x4000)".into());
    }
    let signature = bytes[3];
    let start = 16 + first.data_bytes();
    let end = start
        .checked_add(first.argument as usize)
        .filter(|&end| end <= bytes.len())
        .ok_or_else(|| format!("the first block states {:#x} bytes after it; the file holds fewer", first.argument))?;
    let mut blocks = vec![first];
    let mut at = start;
    while at < end {
        let block = header(at).ok_or_else(|| format!("no block header whose bytes XOR to zero at {at:#x}"))?;
        if bytes[at + 3] != signature || block.flags & BLOCK_FIRST != 0 {
            return Err(format!("the block at {at:#x} has another signature or a first-block flag"));
        }
        if blocks.last().is_some_and(|last| last.flags & BLOCK_FINAL != 0) {
            return Err(format!("a block at {at:#x} follows the final block"));
        }
        at = at
            .checked_add(16 + block.data_bytes())
            .filter(|&next| next <= end)
            .ok_or_else(|| format!("the block at {at:#x} runs past the stream's stated end {end:#x}"))?;
        if block.loads() && block.address.checked_add(block.count as u64).is_none_or(|end| end > 1 << 32) {
            return Err(format!("the block at {:#x} lies past the 32-bit address space", block.offset));
        }
        blocks.push(block);
    }
    if blocks.len() <= MIN_LOAD_RECORDS {
        return Err(format!(
            "the stream holds {} blocks after its first; at least {MIN_LOAD_RECORDS} are needed",
            blocks.len() - 1
        ));
    }
    Ok((blocks, end))
}

/// The address ranges a load stream's `blocks` (from [`load_stream_blocks`]) map, ascending, contiguous blocks and
/// gaps of at most `max_gap` bytes joined: computed from the headers, no bytes materialised. `None` when two blocks
/// overlap, which [`parse_load_records`] refuses.
pub fn load_stream_extents(blocks: &[LoadBlock], max_gap: u64) -> Option<Vec<std::ops::Range<u64>>> {
    let mut loaded: Vec<std::ops::Range<u64>> = blocks
        .iter()
        .skip(1)
        .filter(|block| block.loads())
        .map(|block| block.address..block.address + block.count as u64)
        .collect();
    loaded.sort_by_key(|range| range.start);
    let mut extents: Vec<std::ops::Range<u64>> = Vec::new();
    let mut reached = 0;
    for range in loaded {
        if range.start < reached {
            return None;
        }
        reached = range.end;
        match extents.last_mut() {
            Some(last) if range.start <= last.end.saturating_add(max_gap) => last.end = range.end,
            _ => extents.push(range),
        }
    }
    Some(extents)
}

/// `count` bytes of a fill block's repeated `argument` word.
fn fill_pattern(argument: u32, count: usize) -> Vec<u8> {
    argument.to_le_bytes().into_iter().cycle().take(count).collect()
}

/// Parses the load stream at the start of `bytes` (see [`load_stream_blocks`]) into contiguous runs: data blocks
/// map their bytes, fill blocks their repeated pattern, ignored blocks (flag 0x1000) nothing. The first block's
/// address is the start address; bytes after the stream (further streams) are `trailing_bytes`.
pub fn parse_load_records(bytes: &[u8], max_data_bytes: usize) -> Result<RawRecords, LoadError> {
    let format = RawRecordFormat::LoadRecords;
    let (blocks, end) = load_stream_blocks(bytes)
        .map_err(|reason| LoadError::Malformed(format!("Raw load_records: not a load stream: {reason}")))?;
    let mut runs: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut total = 0_usize;
    let mut loaded: Vec<&LoadBlock> = blocks[1..].iter().filter(|block| block.loads()).collect();
    loaded.sort_by_key(|block| block.address);
    for block in loaded {
        total += block.count;
        if total > max_data_bytes {
            return Err(LoadError::Malformed(format!("Raw load_records blocks hold more than {max_data_bytes} bytes")));
        }
        let content: Vec<u8> = if block.flags & BLOCK_FILL != 0 {
            fill_pattern(block.argument, block.count)
        } else {
            bytes[block.offset + 16..block.offset + 16 + block.count].to_vec()
        };
        match runs.last_mut() {
            Some((base, run)) if *base + run.len() as u64 == block.address => run.extend_from_slice(&content),
            Some((base, run)) if *base + run.len() as u64 > block.address => {
                return Err(LoadError::Malformed(format!(
                    "Raw load_records blocks overlap at {:#x}; nothing is chosen between them",
                    block.address
                )));
            }
            _ => runs.push((block.address, content)),
        }
    }
    if runs.is_empty() {
        return Err(LoadError::Malformed("Raw load_records blocks hold no data".into()));
    }
    Ok(RawRecords {
        format,
        runs,
        data_records: blocks.len() - 1,
        start_address: Some(blocks[0].address),
        trailing_bytes: bytes.len() - end,
        next_stream: (end < bytes.len() && load_stream_blocks(&bytes[end..]).is_ok()).then_some(end),
    })
}

/// [`rewrite_raw_records`] for a load stream: each data block's bytes are replaced in place (headers carry no data
/// checksum). A fill block cannot hold other bytes than its pattern, and an ignored block is copied as it is.
fn rewrite_load_records(
    bytes: &[u8],
    mut current: impl FnMut(u64, usize) -> Option<Vec<u8>>,
) -> Result<(Vec<u8>, usize), LoadError> {
    let bad = |message: String| LoadError::Malformed(format!("Raw load_records: {message}"));
    let (blocks, _) = load_stream_blocks(bytes).map_err(|reason| bad(format!("not a load stream: {reason}")))?;
    let mut output = bytes.to_vec();
    let mut rewritten = 0;
    for block in blocks[1..].iter().filter(|block| block.loads()) {
        let replacement = current(block.address, block.count)
            .filter(|replacement| replacement.len() == block.count)
            .ok_or_else(|| bad(format!("no bytes for the block at {:#x}", block.offset)))?;
        if block.flags & BLOCK_FILL != 0 {
            let pattern = block.argument.to_le_bytes();
            if replacement.iter().enumerate().any(|(index, &byte)| byte != pattern[index % 4]) {
                return Err(bad(format!(
                    "the fill block at {:#x} ({:#x}, {} bytes) was changed; a fill block holds only its pattern",
                    block.offset, block.address, block.count
                )));
            }
            continue;
        }
        let data = block.offset + 16..block.offset + 16 + block.count;
        if output[data.clone()] != replacement[..] {
            output[data].copy_from_slice(&replacement);
            rewritten += 1;
        }
    }
    Ok((output, rewritten))
}

/// Gaps [`coalesce_runs`] fills: at most this many bytes each.
pub const MAX_COALESCED_GAP: u64 = 256 * 1024;

/// Merges `runs` (ascending, disjoint) across their smallest gaps, zero-filled, until at most `target` remain or
/// the next gap exceeds [`MAX_COALESCED_GAP`]; see [`merge_gaps`] for `budget` and `barriers`. Returns the gaps
/// filled and their bytes. Runs already within `target` are left as they are.
pub fn coalesce_runs(
    runs: &mut Vec<(u64, Vec<u8>)>,
    target: usize,
    budget: usize,
    barriers: &[std::ops::Range<u64>],
) -> Result<(usize, u64), String> {
    if runs.len() <= target.max(1) {
        return Ok((0, 0));
    }
    let mut gaps: Vec<u64> = runs.windows(2).map(|pair| pair[1].0 - (pair[0].0 + pair[0].1.len() as u64)).collect();
    gaps.sort_unstable();
    // The largest gap filled: enough of the smallest ones to reach the target, within the bound.
    let excess = runs.len() - target.max(1);
    merge_gaps(runs, gaps[excess - 1].min(MAX_COALESCED_GAP), budget, barriers)
}

/// Merges `runs` (ascending, disjoint) across every gap of at most `max_gap` bytes that overlaps none of
/// `barriers` (regions stated beside the runs), zero-filled. Refuses, before allocating, when the merged runs would
/// hold more than `budget` bytes. Returns the gaps filled and their bytes.
pub fn merge_gaps(
    runs: &mut Vec<(u64, Vec<u8>)>,
    max_gap: u64,
    budget: usize,
    barriers: &[std::ops::Range<u64>],
) -> Result<(usize, u64), String> {
    let joins: Vec<bool> = runs
        .windows(2)
        .map(|pair| {
            let gap = pair[0].0 + pair[0].1.len() as u64..pair[1].0;
            gap.end - gap.start <= max_gap
                && !barriers.iter().any(|barrier| barrier.start < gap.end && gap.start < barrier.end)
        })
        .collect();
    let gap_bytes: u64 = runs
        .windows(2)
        .zip(&joins)
        .filter(|(_, join)| **join)
        .map(|(pair, _)| pair[1].0 - (pair[0].0 + pair[0].1.len() as u64))
        .sum();
    let data: u64 = runs.iter().map(|(_, bytes)| bytes.len() as u64).sum();
    if data + gap_bytes > budget as u64 {
        return Err(format!(
            "the runs with the {gap_bytes} zero-filled gap bytes merging them would hold more than {budget} bytes"
        ));
    }
    let mut merged: Vec<(u64, Vec<u8>)> = Vec::with_capacity(runs.len());
    for (index, (base, bytes)) in runs.drain(..).enumerate() {
        if index > 0
            && joins[index - 1]
            && let Some((last, run)) = merged.last_mut()
        {
            let space = base - (*last + run.len() as u64);
            run.resize(run.len() + space as usize, 0);
            run.extend_from_slice(&bytes);
            continue;
        }
        merged.push((base, bytes));
    }
    *runs = merged;
    Ok((joins.iter().filter(|join| **join).count(), gap_bytes))
}

/// Rewrites the data records of `text` (already admitted by [`parse_raw_records`]) with the bytes `current`
/// returns for each record's address and length, keeping every other byte as written: record order and
/// lengths, extended-address, header, count and start records, line endings, whitespace and hex-digit case.
/// A record whose bytes are unchanged is copied verbatim; a changed one gets a recomputed checksum. Returns the
/// new text and the number of records rewritten.
pub fn rewrite_raw_records(
    text: &[u8],
    format: RawRecordFormat,
    mut current: impl FnMut(u64, usize) -> Option<Vec<u8>>,
) -> Result<(Vec<u8>, usize), LoadError> {
    if format == RawRecordFormat::LoadRecords {
        return rewrite_load_records(text, current);
    }
    let trailing = parse_raw_records(text, format, usize::MAX)?.trailing_bytes;
    // Bytes after the end record that are no record are copied as they are.
    let (text, tail) = text.split_at(text.len() - trailing);
    let mut output = Vec::with_capacity(text.len() + tail.len());
    let mut rewritten = 0;
    let mut upper = 0_u64;
    for (index, line) in text.split_inclusive(|&byte| byte == b'\n').enumerate() {
        let bad = |message: &str| malformed(format, index + 1, message);
        let start = line.iter().position(|byte| !byte.is_ascii_whitespace()).unwrap_or(line.len());
        let end = line.iter().rposition(|byte| !byte.is_ascii_whitespace()).map_or(start, |end| end + 1);
        let record = &line[start..end];
        // (offset of the payload's first hex digit in `record`, address, payload bytes, body) for a data record.
        let data = match format {
            _ if record.is_empty() => None,
            RawRecordFormat::Ihex => {
                let body = hex_bytes(&record[1..]).ok_or_else(|| bad("not hex digits"))?;
                let payload = &body[4..body.len() - 1];
                match body[3] {
                    0 => Some((9, upper + big_endian(&body[1..3]), payload.to_vec(), body)),
                    2 => {
                        upper = big_endian(payload) << 4;
                        None
                    }
                    4 => {
                        upper = big_endian(payload) << 16;
                        None
                    }
                    _ => None,
                }
            }
            RawRecordFormat::Srec | RawRecordFormat::LoadRecords => {
                let body = hex_bytes(&record[2..]).ok_or_else(|| bad("not hex digits"))?;
                match record[1] {
                    kind @ b'1'..=b'3' => {
                        let width = usize::from(kind - b'0') + 1;
                        let payload = body[1 + width..body.len() - 1].to_vec();
                        Some((4 + 2 * width, big_endian(&body[1..1 + width]), payload, body))
                    }
                    _ => None,
                }
            }
        };
        let Some((at, address, payload, mut body)) = data.filter(|(_, _, payload, _)| !payload.is_empty()) else {
            output.extend_from_slice(line);
            continue;
        };
        let replacement = current(address, payload.len()).ok_or_else(|| bad("no bytes for this data record"))?;
        if replacement.len() != payload.len() {
            return Err(bad("replacement bytes differ in length from the record"));
        }
        if replacement == payload {
            output.extend_from_slice(line);
            continue;
        }
        let first = body.len() - 1 - payload.len();
        body[first..first + payload.len()].copy_from_slice(&replacement);
        let sum = body[..body.len() - 1].iter().fold(0_u8, |sum, &byte| sum.wrapping_add(byte));
        *body.last_mut().expect("record checksum") = match format {
            RawRecordFormat::Ihex => sum.wrapping_neg(),
            RawRecordFormat::Srec | RawRecordFormat::LoadRecords => !sum,
        };
        let lower = record.iter().any(|byte| (b'a'..=b'f').contains(byte));
        let digits = rampage_arch::hex::bytes(&body[first..]);
        let digits = if lower { digits } else { digits.to_ascii_uppercase() };
        output.extend_from_slice(&line[..start]);
        output.extend_from_slice(&record[..at]);
        output.extend_from_slice(digits.as_bytes());
        output.extend_from_slice(&line[end..]);
        rewritten += 1;
    }
    output.extend_from_slice(tail);
    Ok((output, rewritten))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ihex(text: &str) -> Result<RawRecords, LoadError> {
        parse_raw_records(text.as_bytes(), RawRecordFormat::Ihex, 1024)
    }

    fn srec(text: &str) -> Result<RawRecords, LoadError> {
        parse_raw_records(text.as_bytes(), RawRecordFormat::Srec, 1024)
    }

    #[test]
    fn intel_hex_runs_follow_extended_addresses_and_merge_only_contiguous_records() {
        let parsed = ihex(
            ":020000040800F2\r\n:0400000001020304F2\r\n:0400040005060708DE\r\n:020010000A0BD9\n\
             :020000042000DA\n:02000000AABB99\n:0400000508000101ED\n:00000001FF\n\n",
        )
        .unwrap();
        assert_eq!(
            parsed.runs,
            [
                (0x0800_0000, vec![1, 2, 3, 4, 5, 6, 7, 8]),
                (0x0800_0010, vec![0x0a, 0x0b]),
                (0x2000_0000, vec![0xaa, 0xbb])
            ]
        );
        assert_eq!((parsed.data_records, parsed.start_address), (4, Some(0x0800_0101)));
        // Extended segment addresses and a CS:IP start record are real-mode linear addresses.
        let parsed = ihex(":020000021000EC\n:0100100055 9A\n".replace(' ', "").as_str());
        assert!(parsed.unwrap_err().to_string().contains("no end record"));
        let parsed = ihex(":020000021000EC\n:01001000559A\n:0400000310000020C9\n:00000001FF\n").unwrap();
        assert_eq!((parsed.runs, parsed.start_address), (vec![(0x10010, vec![0x55])], Some(0x10020)));
    }

    #[test]
    fn rewriting_keeps_unchanged_records_verbatim_and_recomputes_changed_checksums() {
        let hex =
            ":020000040800F2\r\n:0400000001020304F2\r\n:0400040005060708DE\r\n:0400000508000101ED\r\n:00000001FF\r\n";
        let image = |patch: Option<(u64, u8)>| {
            move |address: u64, length: usize| {
                let mut bytes: Vec<u8> = (0..length as u64).map(|at| (address + at - 0x0800_0000 + 1) as u8).collect();
                if let Some((at, value)) = patch
                    && (address..address + length as u64).contains(&at)
                {
                    bytes[(at - address) as usize] = value;
                }
                Some(bytes)
            }
        };
        let (same, count) = rewrite_raw_records(hex.as_bytes(), RawRecordFormat::Ihex, image(None)).unwrap();
        assert_eq!((same.as_slice(), count), (hex.as_bytes(), 0));
        let (patched, count) =
            rewrite_raw_records(hex.as_bytes(), RawRecordFormat::Ihex, image(Some((0x0800_0005, 0x60)))).unwrap();
        assert_eq!(count, 1);
        let expected = hex.replace(":0400040005060708DE", ":040004000560070884");
        assert_eq!(std::str::from_utf8(&patched).unwrap(), expected);
        assert_eq!(ihex(&expected).unwrap().runs, [(0x0800_0000, vec![1, 2, 3, 4, 5, 0x60, 7, 8])]);
        let srec = "S00600004844521B\nS107000001020304EE\nS9030000FC\n";
        let (patched, count) =
            rewrite_raw_records(srec.as_bytes(), RawRecordFormat::Srec, |_, _| Some(vec![1, 2, 3, 5])).unwrap();
        assert_eq!(count, 1);
        assert_eq!(std::str::from_utf8(&patched).unwrap(), "S00600004844521B\nS107000001020305ED\nS9030000FC\n");
    }

    #[test]
    fn bytes_that_are_no_record_after_the_end_record_are_ignored() {
        let mut text = b":0400000001020304F2\n:00000001FF\n".to_vec();
        text.extend_from_slice(&[0x00, 0x9f, b'\n', 0xff, b'M', b'\n']);
        assert_eq!(ihex(std::str::from_utf8(&text[..text.len() - 6]).unwrap()).unwrap().runs, [(0, vec![1, 2, 3, 4])]);
        let records = parse_raw_records(&text, RawRecordFormat::Ihex, 1 << 20).unwrap();
        assert_eq!(records.runs, [(0, vec![1, 2, 3, 4])]);
        assert_eq!(records.trailing_bytes, 6);
        let (patched, count) =
            rewrite_raw_records(&text, RawRecordFormat::Ihex, |_, _| Some(vec![1, 2, 3, 5])).unwrap();
        assert_eq!(count, 1);
        assert!(patched.ends_with(&[0x00, 0x9f, b'\n', 0xff, b'M', b'\n']));
        // A record anywhere after the end record is refused, not dropped.
        text.extend_from_slice(b":0400000001020304F2\n");
        let error = parse_raw_records(&text, RawRecordFormat::Ihex, 1 << 20).unwrap_err().to_string();
        assert!(error.contains("a record follows the end record"), "{error}");
    }

    #[test]
    fn intel_hex_refuses_bad_checksums_types_overlaps_and_trailing_records() {
        for (text, expected) in [
            (":0400000001020304F3\n:00000001FF\n", "line 1: checksum mismatch"),
            (":0400000001020304\n:00000001FF\n", "length field"),
            ("0400000001020304F2\n", "not ':'"),
            (":00000006FA\n:00000001FF\n", "unknown record type"),
            (":00000001FF\n:0400000001020304F2\n", "follows the end record"),
            (":0400000001020304F2\n:020002000909EA\n:00000001FF\n", "overlap at 0x2"),
            (":00000001FF\n", "hold no data"),
            (":0100000400FB\n:00000001FF\n", "wrong length"),
        ] {
            let error = ihex(text).unwrap_err().to_string();
            assert!(error.contains(expected), "{text:?}: {error}");
        }
        let error = parse_raw_records(b":0400000001020304F2\n:00000001FF\n", RawRecordFormat::Ihex, 3).unwrap_err();
        assert!(error.to_string().contains("more than 3 data bytes"), "{error}");
    }

    #[test]
    fn s_records_read_all_three_address_widths_and_the_start_record() {
        let parsed = srec(
            "S00600004844521B\nS107001001020304DE\nS207010000AABBCCC6\nS30A200000001122334455D6\n\
             S5030003F9\nS70508000101F0\n"
                .replace(' ', "")
                .as_str(),
        )
        .unwrap();
        assert_eq!(
            parsed.runs,
            [
                (0x10, vec![1, 2, 3, 4]),
                (0x1_0000, vec![0xaa, 0xbb, 0xcc]),
                (0x2000_0000, vec![0x11, 0x22, 0x33, 0x44, 0x55])
            ]
        );
        assert_eq!((parsed.data_records, parsed.start_address), (3, Some(0x0800_0101)));
        for (text, expected) in [
            ("S107001001020304DF\nS9030000FC\n", "checksum mismatch"),
            ("S107001001020304DE\n", "no end record"),
            ("S4030000FC\nS9030000FC\n", "unknown record type"),
            ("X1070010010203049C\n", "not 'S'"),
            ("S9030000FC\nS107001001020304DE\n", "follows the end record"),
            ("S9030000FC\n", "hold no data"),
        ] {
            let error = srec(text).unwrap_err().to_string();
            assert!(error.contains(expected), "{text:?}: {error}");
        }
    }

    /// A load-stream block header with signature `0xa5` whose checksum byte makes its bytes XOR to zero.
    fn block(flags: u32, address: u32, count: u32, argument: u32) -> Vec<u8> {
        let mut header: Vec<u8> =
            [0xa500_0000 | flags, address, count, argument].iter().flat_map(|word| word.to_le_bytes()).collect();
        header[2] = header.iter().fold(0, |sum, byte| sum ^ byte);
        header
    }

    /// A stream: first block (entry, its length after it), then `blocks` as (flags, address, data or fill count).
    fn stream(entry: u32, blocks: &[(u32, u32, Vec<u8>, u32)]) -> Vec<u8> {
        let mut body = Vec::new();
        for (flags, address, data, argument) in blocks {
            let count = if flags & BLOCK_FILL != 0 { *argument } else { data.len() as u32 };
            let fill_word = if flags & BLOCK_FILL != 0 { 0xdead_beef } else { 0 };
            body.extend(block(0x0002 | flags, *address, count, fill_word));
            if flags & BLOCK_FILL == 0 {
                body.extend(data);
            }
        }
        let mut bytes = block(0x5002 | BLOCK_FIRST, entry, 0, body.len() as u32);
        bytes.extend(body);
        bytes
    }

    #[test]
    fn load_streams_map_data_and_fill_blocks_and_refuse_anything_inexact() {
        let blocks = vec![
            (0, 0x1000, vec![1, 2, 3, 4], 0),
            (BLOCK_FILL, 0x1004, Vec::new(), 6),
            (0, 0x100a, vec![9, 9], 0),
            (BLOCK_IGNORE, 0x4000, vec![7; 8], 0),
            (0, 0x2000, vec![5; 4], 0),
            (BLOCK_FINAL, 0x3000, Vec::new(), 0),
        ];
        let mut bytes = stream(0x1001, &blocks);
        let length = bytes.len();
        bytes.extend(b"next stream");
        let parsed = parse_raw_records(&bytes, RawRecordFormat::LoadRecords, 1 << 20).unwrap();
        assert_eq!(
            parsed.runs,
            [(0x1000, vec![1, 2, 3, 4, 0xef, 0xbe, 0xad, 0xde, 0xef, 0xbe, 9, 9]), (0x2000, vec![5; 4])]
        );
        assert_eq!((parsed.data_records, parsed.start_address, parsed.trailing_bytes), (6, Some(0x1001), 11));
        assert_eq!(load_stream_blocks(&bytes).unwrap().1, length);
        // Trailing bytes that are no stream give no next stream; a second stream right after the first does.
        assert_eq!(parsed.next_stream, None);
        let mut two = bytes[..length].to_vec();
        two.extend(stream(0x2001, &blocks));
        assert_eq!(parse_raw_records(&two, RawRecordFormat::LoadRecords, 1 << 20).unwrap().next_stream, Some(length));

        // Data blocks are rewritten in place; a fill block keeps its pattern.
        let (rewritten, count) = rewrite_raw_records(&bytes, RawRecordFormat::LoadRecords, |address, length| {
            Some(if address == 0x2000 {
                vec![6; length]
            } else {
                parsed.runs[0].1[(address - 0x1000) as usize..][..length].to_vec()
            })
        })
        .unwrap();
        assert_eq!(count, 1);
        assert_eq!(parse_raw_records(&rewritten, RawRecordFormat::LoadRecords, 1 << 20).unwrap().runs[1].1, vec![6; 4]);
        let error = rewrite_raw_records(&bytes, RawRecordFormat::LoadRecords, |_, length| Some(vec![0; length]))
            .unwrap_err()
            .to_string();
        assert!(error.contains("fill block"), "{error}");

        let mut corrupt = bytes.clone();
        corrupt[20] ^= 1;
        let mut short = bytes[..length].to_vec();
        short[12] = short[12].wrapping_add(4);
        short[2] ^= 4;
        let few = stream(0x1001, &blocks[..2]);
        let overlap =
            stream(0x1001, &[(0, 0x1000, vec![1; 8], 0), (0, 0x1004, vec![2; 4], 0), (0, 0x2000, vec![3; 4], 0)]);
        let after_final = stream(
            0x1001,
            &[
                (0, 0x1000, vec![1; 4], 0),
                (BLOCK_FINAL, 0x2000, vec![], 0),
                (0, 0x3000, vec![3; 4], 0),
                (0, 0x4000, vec![3; 4], 0),
            ],
        );
        for (bytes, expected) in [
            (corrupt, "XOR to zero"),
            (short, "fewer"),
            (few, "at least 3"),
            (overlap, "overlap"),
            (after_final, "follows the final block"),
            (b"FORM\0\0\0\x10ILBMBMHD\0\0\0\0".to_vec(), "XOR to zero"),
        ] {
            let error = parse_raw_records(&bytes, RawRecordFormat::LoadRecords, 1 << 20).unwrap_err().to_string();
            assert!(error.contains(expected), "{expected}: {error}");
        }
    }

    #[test]
    fn coalescing_fills_the_smallest_gaps_up_to_the_bound() {
        let mut runs = vec![(0, vec![1; 4]), (8, vec![2; 4]), (0x100, vec![3; 4]), (0x10_0000, vec![4; 4])];
        assert_eq!(coalesce_runs(&mut runs.clone(), 4, 1 << 20, &[]), Ok((0, 0)));
        // A stated region in a gap keeps the runs around it apart.
        let mut barred = runs.clone();
        assert_eq!(coalesce_runs(&mut barred, 2, 1 << 20, &[std::ops::Range { start: 0x80, end: 0x90 }]), Ok((1, 4)));
        assert_eq!(barred.len(), 3);
        // The budget is checked before any gap is filled.
        let error = coalesce_runs(&mut runs.clone(), 2, 0x100, &[]).unwrap_err();
        assert!(error.contains("more than 256 bytes"), "{error}");
        assert_eq!(coalesce_runs(&mut runs, 2, 1 << 20, &[]), Ok((2, 4 + 0xf4)));
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[0].1.len(), 0x104);
        assert_eq!(&runs[0].1[4..8], &[0; 4]);
        // A gap past the bound is never filled, whatever the target.
        let mut far = vec![(0, vec![1; 4]), (MAX_COALESCED_GAP + 8, vec![2; 4])];
        assert_eq!(coalesce_runs(&mut far, 1, 1 << 30, &[]), Ok((0, 0)));
        assert_eq!(far.len(), 2);
    }
}
