//! `integrity_checks`: checksum, CRC and digest fields that protect an image, the ranges they cover, whether they
//! still hold after byte patches, and corrected values written as further patches.
//!
//! Checks are found in the original (unpatched) image, where a stored value matches by construction; the
//! effective (patched) image is then measured against each one. Evidence: a bounded brute-force match of every
//! algorithm over candidate ranges against candidate stored-value locations; code that holds CRC tables or
//! polynomials and the addresses it and its callers reference; optionally the image's own routine run by
//! `evaluate_function` over the range, which also checks each value a fix writes.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use rampage_analysis::discover::XrefKind;
use rampage_loaders::{Binary, Format};
use serde::Serialize;
use serde_json::Value;

use crate::evaluate::{EvaluateArgument, EvaluateRequest, IntegerText, MemoryWrite, StopReason};
use crate::{ApiError, PatchReceipt, Project, XrefQuery};

mod algorithms;
mod container;
#[cfg(test)]
mod tests;

pub(crate) use container::ContainerScan;
pub use container::ContainerStream;

pub use algorithms::{ALL as ALGORITHMS, Algorithm};

/// Mapped blocks searched; further ones are reported, not searched.
const MAX_BLOCKS: usize = 16;
/// Longest gap between two sections at their load addresses read as erased flash (0xff) inside one block, such as the
/// one before a checksum at the end of flash.
const MAX_LOAD_GAP: u64 = 1 << 20;
/// Shortest run of 0x00 or 0xff bytes treated as padding between parts of an image.
const MIN_FILL_RUN: usize = 32;
const MAX_FILL_RUNS: usize = 16;
/// Header words read as stored-value candidates at the start of each block and after each padding run.
const HEADER_WORDS: u64 = 16;
const MAX_CODE_CONSTANTS: usize = 64;
/// Range starts per block and width, in priority order.
const MAX_STARTS: usize = 32;
/// Shortest range considered.
const MIN_RANGE: u64 = 16;
/// Shortest range for an algorithm that is not strong (a 16- or 8-bit value, a sum or an XOR).
const MIN_WEAK_RANGE: u64 = 64;
/// Bytes fed to all algorithms together before the search stops.
pub const SEARCH_BUDGET_BYTES: u64 = 256 << 20;
const MAX_MATCHES: usize = 4096;
/// Value lookups (one per range end and algorithm) before the search stops, independent of the byte budget.
pub const SEARCH_LOOKUP_BUDGET: u64 = 1 << 22;
const MAX_CHECKS: usize = 32;
const MAX_EMULATIONS: usize = 4;
const MAX_EMULATED_RANGE: u64 = 64 * 1024;
const MAX_ROUTINES: usize = 8;

/// What `integrity_checks` does besides reporting.
#[derive(Debug, Clone, Default)]
pub struct IntegrityRequest {
    /// Run the image's own CRC routine over a matched range with evaluate_function to confirm it, and over each
    /// range as a fix write leaves it (`FixWrite::device_check`).
    pub emulate: bool,
    /// Write corrected stored values for invalid checks as byte patches.
    pub fix: bool,
    /// Only these check ids (default: every invalid check of medium or high confidence).
    pub ids: Vec<usize>,
    pub source_sha256: Option<String>,
    pub expected_revision: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StoredField {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    pub size: usize,
    /// `little`, `big`, or `bytes` for a one-byte value or a digest.
    pub endian: &'static str,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct CoveredRange {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub start: u64,
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub end: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct IntegrityCheck {
    pub id: usize,
    pub algorithm: &'static str,
    pub parameters: Value,
    /// `memory` (addresses), `load` (the load addresses of an ELF32 image, where a section's initial values lie in
    /// flash: `stored.address` and `ranges`), or `file` (file offsets: the PE header checksum).
    pub space: &'static str,
    pub stored: StoredField,
    pub ranges: Vec<CoveredRange>,
    /// Hex of the stored bytes in the effective (patched) image, as they lie in memory.
    pub stored_hex: String,
    /// Hex of the value computed over the effective image, in the stored byte order.
    pub computed_hex: String,
    /// The stored bytes read as an integer at the field's width and byte order (`stored.endian`); absent for a
    /// digest. A JSON number up to 2^53-1, a `0x` hex string above it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stored_value: Option<Value>,
    /// The computed value as an integer, read like `stored_value`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub computed_value: Option<Value>,
    pub valid: bool,
    pub confidence: &'static str,
    pub score: f64,
    pub confirmed_by_emulation: bool,
    pub evidence: Vec<String>,
    /// Checks whose stored value lies inside this check's range: they are fixed first.
    pub depends_on: Vec<usize>,
    /// Other ranges or algorithms that matched the same stored value less well.
    pub alternatives: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct RoutineRow {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub algorithms: Vec<&'static str>,
    pub evidence: Vec<String>,
    #[serde(serialize_with = "rampage_arch::hex::addresses")]
    pub callers: Vec<u64>,
    /// A Raw Thumb routine discovery did not find, located from the code that loads its polynomial literal: the
    /// range from its `push {..., lr}` prologue to its first return.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inferred_range: Option<CoveredRange>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchedBlock {
    pub name: String,
    /// `load` for a part of the image at its load addresses; absent for run addresses.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub space: Option<&'static str>,
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub start: u64,
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub end: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchStats {
    pub blocks: Vec<SearchedBlock>,
    pub blocks_omitted: usize,
    pub algorithms: usize,
    pub candidate_fields: usize,
    pub range_starts: usize,
    pub bytes_hashed: u64,
    pub budget_bytes: u64,
    /// Computed values looked up among the candidate stored values.
    pub lookups: u64,
    pub lookup_budget: u64,
    /// Work items skipped because the byte or lookup budget ran out; matches may be missing when true.
    pub budget_exhausted: bool,
    pub skipped_items: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct FixWrite {
    pub check: usize,
    /// The address `patch_bytes` takes: the run address, also of a value a `load` check names by its load address.
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    pub current_hex: String,
    pub replacement_hex: String,
    /// `current_hex` and `replacement_hex` read as integers like a check's `stored_value`; absent for a digest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_value: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replacement_value: Option<Value>,
    /// `patch` (a patch record over the original bytes), `revert` (the original bytes are correct again) or
    /// `unsupported` with the reason in `detail`, `preview_only` (no independent evidence; pass its id), or
    /// `blocked` (its range covers another check's stale value that is not being fixed; named in `detail`).
    pub action: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// With `emulate`: the image's own routine run over the range as this write leaves it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_check: Option<DeviceCheck>,
}

/// Whether the device's own code computes the value a fix writes.
#[derive(Debug, Clone, Serialize)]
pub struct DeviceCheck {
    /// `agrees`, `disagrees`, or `unconfirmed` (no routine, or it could not be run to a result; never blocks a fix).
    /// The routine's value is compared as a number: the byte order it is stored in is not confirmed.
    pub status: &'static str,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FixReport {
    pub applied: bool,
    pub writes: Vec<FixWrite>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IntegrityReport {
    pub checks: Vec<IntegrityCheck>,
    pub checks_total: usize,
    pub invalid: usize,
    pub routines: Vec<RoutineRow>,
    pub search: SearchStats,
    /// Writes that would correct (preview) or corrected (applied) the invalid checks, in dependency order.
    pub fix: FixReport,
    /// The patch receipt to review a fix or an export with, when the image takes patches.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt: Option<PatchReceipt>,
    pub notes: Vec<String>,
    /// A Raw project mapped from a container file: the compressed streams its records describe, each record's
    /// checksum a check in `checks`, with the decoded image's `raw` selector.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub container_streams: Vec<ContainerStream>,
    /// What to run next: for a container, integrity_checks on the decoded image's functions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

/// The report, the effective project after any fix, and the annotation transition a fix made.
pub struct IntegrityOutcome {
    pub report: IntegrityReport,
    pub project: Arc<Project>,
    pub transition: Option<(Arc<()>, Arc<()>)>,
}

// ---------------------------------------------------------------------------------------------------------------
// Image blocks

/// One contiguous run of mapped bytes the search reads.
struct Block<'a> {
    name: String,
    start: u64,
    bytes: &'a [u8],
    /// End of the bytes before trailing 0x00/0xff padding.
    content_end: u64,
    /// Interior padding runs `[start, end)`.
    fills: Vec<(u64, u64)>,
}

impl<'a> Block<'a> {
    fn new(name: String, start: u64, bytes: &'a [u8]) -> Self {
        let fill = |byte: u8| byte == 0 || byte == 0xff;
        let content = match bytes.last() {
            Some(&last) if fill(last) => bytes.iter().rposition(|&byte| byte != last).map_or(0, |index| index + 1),
            _ => bytes.len(),
        };
        let mut fills = Vec::new();
        let mut at = 0;
        while at < content && fills.len() < MAX_FILL_RUNS {
            if !fill(bytes[at]) {
                at += 1;
                continue;
            }
            let run = bytes[at..content].iter().take_while(|&&byte| byte == bytes[at]).count();
            if run >= MIN_FILL_RUN && at > 0 {
                fills.push((start + at as u64, start + (at + run) as u64));
            }
            at += run;
        }
        Block { name, start, bytes, content_end: start + content as u64, fills }
    }

    fn end(&self) -> u64 {
        self.start + self.bytes.len() as u64
    }

    fn slice(&self, start: u64, end: u64) -> &[u8] {
        &self.bytes[(start - self.start) as usize..(end - self.start) as usize]
    }
}

/// The mapped bytes of `binary` as blocks: a Raw project's backed regions (its RAM regions too), or a native
/// image's file-backed readable segments, ascending and without overlaps.
fn blocks(binary: &Binary) -> (Vec<Block<'_>>, usize) {
    let mut found: Vec<(String, u64, &[u8])> = Vec::new();
    if let Some(raw) = binary.raw_code_image() {
        for region in raw.regions().iter().filter(|region| region.backed()) {
            found.push((region.name.clone(), region.base_address, &binary.image_bytes()[region.data_range()]));
        }
    } else {
        for segment in binary.segments.iter().filter(|segment| segment.perms.read && segment.file_size > 0) {
            if let Some(bytes) = binary.read(segment.address, segment.file_size) {
                found.push((segment.name.clone(), segment.address, bytes));
            }
        }
    }
    found.sort_by_key(|(_, start, _)| *start);
    let mut blocks: Vec<Block> = Vec::new();
    let mut omitted = 0;
    for (name, start, bytes) in found {
        if bytes.is_empty() || blocks.last().is_some_and(|last| last.end() > start) {
            continue;
        }
        if blocks.len() == MAX_BLOCKS {
            omitted += 1;
            continue;
        }
        blocks.push(Block::new(name, start, bytes));
    }
    (blocks, omitted)
}

type OwnedBlock = (String, u64, Vec<u8>);

fn views(image: &[OwnedBlock]) -> Vec<Block<'_>> {
    image.iter().map(|(name, start, bytes)| Block::new(name.clone(), *start, bytes)).collect()
}

/// An ELF32 image as it lies in flash: its sections at their load addresses, those that run elsewhere (`.data`)
/// after the code. Every address a load block shares with a memory block holds the same byte in both.
#[derive(Default)]
struct LoadImage {
    /// (run address, load address, length) of each section that runs elsewhere.
    moved: Vec<(u64, u64, u64)>,
    blocks: Vec<OwnedBlock>,
}

impl LoadImage {
    /// The load image of `binary`, whose memory blocks are `memory`: empty when every section is loaded where it
    /// runs, and refused when a load address is also the run address of something else.
    fn new(binary: &Binary, memory: &[Block]) -> Result<Self, String> {
        let moved = crate::image_export::moved_sections(binary);
        let bytes = binary.file_bytes();
        for section in &moved {
            let end = section.load + section.file.len() as u64;
            if let Some(block) = memory.iter().find(|block| block.start < end && section.load < block.end()) {
                return Err(format!(
                    "{} runs at {:#x} but is loaded at {:#x}, where {} runs: checks are searched at run addresses only",
                    section.name, section.run, section.load, block.name
                ));
            }
        }
        if moved.is_empty() {
            return Ok(Self::default());
        }
        let sections = crate::image_export::elf32_load_sections(bytes).and_then(Result::ok).unwrap_or_default();
        let mut blocks: Vec<OwnedBlock> = Vec::new();
        for section in sections {
            let contents = &bytes[section.file];
            if let Some((name, start, block)) = blocks.last_mut() {
                let end = *start + block.len() as u64;
                if section.load - end <= MAX_LOAD_GAP {
                    match read(memory, end, section.load) {
                        Some(gap) => block.extend_from_slice(gap),
                        None => block.resize((section.load - *start) as usize, 0xff),
                    }
                    block.extend_from_slice(contents);
                    let first = name.split(" to ").next().unwrap_or_default();
                    *name = format!("{first} to {}", section.name);
                    continue;
                }
            }
            if blocks.len() == MAX_BLOCKS {
                break;
            }
            blocks.push((section.name, section.load, contents.to_vec()));
        }
        let moved = moved.iter().map(|section| (section.run, section.load, section.file.len() as u64)).collect();
        Ok(Self { moved, blocks })
    }

    /// Where the `width` bytes that run at `run` are loaded.
    fn load_address(&self, run: u64, width: u64) -> Option<u64> {
        if let Some((from, to, _)) = self.moved.iter().find(|(from, _, len)| *from <= run && run + width <= from + len)
        {
            return Some(to + (run - from));
        }
        let holds = |(_, start, bytes): &OwnedBlock| *start <= run && run + width <= start + bytes.len() as u64;
        self.blocks.iter().any(holds).then_some(run)
    }

    /// Where the `width` bytes loaded at `load` run; `None` for bytes no section holds whole.
    fn run_address(&self, load: u64, width: u64, memory: &[Block]) -> Option<u64> {
        match self.moved.iter().find(|(_, to, len)| *to < load + width && load < to + len) {
            Some((from, to, len)) => (*to <= load && load + width <= to + len).then(|| from + (load - to)),
            None => read(memory, load, load + width).map(|_| load),
        }
    }
}

/// The image's blocks in both address spaces: `load` is empty unless a section is loaded where it does not run.
struct Image<'a> {
    memory: Vec<Block<'a>>,
    load: Vec<Block<'a>>,
}

impl<'a> Image<'a> {
    fn of(&self, load: bool) -> &[Block<'a>] {
        if load { &self.load } else { &self.memory }
    }

    /// The bytes of `check`'s range that no memory block holds, by load address: the flash copy of initial values and
    /// erased flash, which the device's routine reads.
    fn unmapped(&self, check: &Found) -> Vec<(u64, Vec<u8>)> {
        let mut parts = Vec::new();
        let (mut at, end) = check.range;
        if !check.load || end - at > MAX_EMULATED_RANGE {
            return parts;
        }
        while at < end {
            let mapped = self.memory.iter().find(|block| block.start <= at && at < block.end());
            let next = match mapped {
                Some(block) => block.end().min(end),
                None => self
                    .memory
                    .iter()
                    .map(|block| block.start)
                    .filter(|&start| start > at)
                    .min()
                    .map_or(end, |start| start.min(end)),
            };
            if mapped.is_none()
                && let Some(bytes) = read(&self.load, at, next)
            {
                parts.push((at, bytes.to_vec()));
            }
            at = next;
        }
        parts
    }
}

/// An owned copy of the image that planned writes can change.
struct Draft {
    memory: Vec<OwnedBlock>,
    load: Vec<OwnedBlock>,
}

impl Draft {
    fn new(binary: &Binary) -> Self {
        let (memory, _) = blocks(binary);
        let load = LoadImage::new(binary, &memory).unwrap_or_default().blocks;
        let memory = memory.into_iter().map(|block| (block.name, block.start, block.bytes.to_vec())).collect();
        Self { memory, load }
    }

    fn view(&self) -> Image<'_> {
        Image { memory: views(&self.memory), load: views(&self.load) }
    }

    fn write(&mut self, check: &Found, bytes: &[u8]) {
        write_into(&mut self.memory, check.field, bytes);
        if let Some(address) = check.field_load {
            write_into(&mut self.load, address, bytes);
        }
    }
}

fn write_into(image: &mut [OwnedBlock], address: u64, bytes: &[u8]) {
    for (_, start, block) in image.iter_mut() {
        let Some(offset) = address.checked_sub(*start).and_then(|offset| usize::try_from(offset).ok()) else {
            continue;
        };
        if offset + bytes.len() <= block.len() {
            block[offset..offset + bytes.len()].copy_from_slice(bytes);
            return;
        }
    }
}

fn read<'a>(blocks: &'a [Block], start: u64, end: u64) -> Option<&'a [u8]> {
    let block = blocks.iter().find(|block| block.start <= start && end <= block.end())?;
    Some(block.slice(start, end))
}

fn erased(bytes: &[u8]) -> bool {
    bytes.iter().all(|&byte| byte == 0) || bytes.iter().all(|&byte| byte == 0xff)
}

fn uniform(bytes: &[u8]) -> bool {
    bytes.iter().all(|&byte| byte == bytes[0])
}

// ---------------------------------------------------------------------------------------------------------------
// Code evidence

/// CRC families code can reveal, with the algorithms each admits.
fn family_algorithms(family: &str) -> &'static [Algorithm] {
    match family {
        "crc32-reflected" => &[Algorithm::Crc32, Algorithm::Crc32Jamcrc],
        "crc32c" => &[Algorithm::Crc32c],
        "crc32-msb-first" => &[Algorithm::Crc32Bzip2, Algorithm::Crc32Mpeg2, Algorithm::Crc32Mpeg2Words],
        "crc16-arc" => &[Algorithm::Crc16Arc, Algorithm::Crc16Modbus],
        "crc16-ccitt" => &[Algorithm::Crc16CcittFalse, Algorithm::Crc16Xmodem],
        "crc16-kermit" => &[Algorithm::Crc16Kermit],
        _ => &[],
    }
}

/// 16-bit polynomials a table-less CRC-16 loop forms in a register (a 16-bit immediate, or a literal word on cores
/// without `movw`), and their family: 0xa001 is 0x8005 reflected, 0x8408 is 0x1021 reflected.
const POLYNOMIALS_16: [(u32, &str); 3] = [(0xa001, "crc16-arc"), (0x8408, "crc16-kermit"), (0x1021, "crc16-ccitt")];

/// Thumb `mov.w`/`movs.w` modified immediate (ThumbExpandImm of `i:imm3:imm8`).
fn thumb_expand_immediate(imm12: u32) -> u32 {
    let imm8 = imm12 & 0xff;
    if imm12 >> 10 == 0 {
        return match (imm12 >> 8) & 3 {
            0 => imm8,
            1 => imm8 * 0x0001_0001,
            2 => imm8 * 0x0100_0100,
            _ => imm8 * 0x0101_0101,
        };
    }
    (0x80 | (imm12 & 0x7f)).rotate_right(imm12 >> 7)
}

/// Constants Thumb code forms in a register with one instruction: a `movw` no `movt` of the same register completes
/// within 64 bytes, or a `mov.w` modified immediate. (`movs` takes 8 bits, which forms no CRC-16 polynomial.)
/// (address of the instruction, value); little-endian halfwords, every halfword position tried.
fn thumb_narrow_constants(bytes: &[u8], base: u64) -> Vec<(u64, u32)> {
    let mut found = Vec::new();
    let mut pending: [Option<(usize, u32)>; 16] = [None; 16];
    let halfword = |at: usize| u32::from(u16::from_le_bytes([bytes[at], bytes[at + 1]]));
    let mut at = (base % 2) as usize;
    while at + 4 <= bytes.len() {
        let (first, second) = (halfword(at), halfword(at + 2));
        let register = ((second >> 8) & 0xf) as usize;
        for slot in &mut pending {
            if let Some((movw, value)) = *slot
                && at - movw > 64
            {
                found.push((base + movw as u64, value));
                *slot = None;
            }
        }
        if second & 0x8000 == 0 {
            let imm12 = (((first >> 10) & 1) << 11) | (((second >> 12) & 7) << 8) | (second & 0xff);
            match first & 0xfbf0 {
                0xf240 => {
                    if let Some((movw, value)) = pending[register].replace((at, ((first & 0xf) << 12) | imm12)) {
                        found.push((base + movw as u64, value));
                    }
                }
                0xf2c0 => pending[register] = None,
                _ if first & 0xfbef == 0xf04f => found.push((base + at as u64, thumb_expand_immediate(imm12))),
                _ => {}
            }
        }
        at += 2;
    }
    found.extend(pending.into_iter().flatten().map(|(movw, value)| (base + movw as u64, value)));
    found
}

/// Constants A32 code forms with one instruction: `movw` (ARMv6T2+) or `mov` with a rotated 8-bit immediate.
/// (address, value); little-endian words at word alignment.
fn arm_narrow_constants(bytes: &[u8], base: u64) -> Vec<(u64, u32)> {
    let mut found = Vec::new();
    // A movw stands alone unless a movt of the same register completes it within 64 bytes.
    let mut pending: [Option<(usize, u32)>; 16] = [None; 16];
    let mut at = ((4 - base % 4) % 4) as usize;
    while at + 4 <= bytes.len() {
        for slot in &mut pending {
            if let Some((movw, value)) = *slot
                && at - movw > 64
            {
                found.push((base + movw as u64, value));
                *slot = None;
            }
        }
        let word = u32::from_le_bytes(bytes[at..at + 4].try_into().expect("word"));
        let register = ((word >> 12) & 0xf) as usize;
        if word >> 28 != 0xf {
            if word & 0x0ff0_0000 == 0x0300_0000 {
                let value = ((word >> 4) & 0xf000) | (word & 0xfff);
                if let Some((movw, value)) = pending[register].replace((at, value)) {
                    found.push((base + movw as u64, value));
                }
            } else if word & 0x0ff0_0000 == 0x0340_0000 {
                pending[register] = None;
            } else if word & 0x0fef_0000 == 0x03a0_0000 {
                found.push((base + at as u64, (word & 0xff).rotate_right(2 * ((word >> 8) & 0xf))));
            }
        }
        at += 4;
    }
    found.extend(pending.into_iter().flatten().map(|(movw, value)| (base + movw as u64, value)));
    found.sort_unstable();
    found
}

/// Whether the instruction at `address` loads a PC-relative literal: Thumb `ldr rt, [pc, #imm]`, Thumb-2 `ldr.w rt,
/// [pc, #±imm]`, or A32 `ldr rt, [pc, #±imm]`.
fn loads_literal(binary: &Binary, address: u64) -> bool {
    if binary.thumb.iter().any(|range| range.contains(&address)) {
        let Some(bytes) = binary.read(address, 4).or_else(|| binary.read(address, 2)) else { return false };
        let first = u16::from_le_bytes([bytes[0], bytes[1]]);
        return first & 0xf800 == 0x4800 || first & 0xff7f == 0xf85f;
    }
    binary.read(address, 4).is_some_and(|bytes| {
        let word = u32::from_le_bytes(bytes.try_into().expect("word"));
        word >> 28 != 0xf && word & 0x0f7f_0000 == 0x051f_0000
    })
}

/// 32-bit polynomial words a table-less CRC loop loads, and their family.
const POLYNOMIALS: [(u32, &str); 4] = [
    (0xedb8_8320, "crc32-reflected"),
    (0x04c1_1db7, "crc32-msb-first"),
    (0x82f6_3b78, "crc32c"),
    (0x1edc_6f41, "crc32c"),
];

struct Routine {
    address: u64,
    /// Set for a routine inferred from a literal load outside every discovered function.
    inferred_end: Option<u64>,
    name: Option<String>,
    families: BTreeSet<&'static str>,
    evidence: Vec<String>,
    callers: Vec<u64>,
    /// Image addresses this routine and its callers reference or load as constants.
    constants: BTreeSet<u64>,
}

impl Routine {
    fn admits(&self, algorithm: Algorithm) -> bool {
        self.families.iter().any(|family| family_algorithms(family).contains(&algorithm))
    }
}

#[derive(Default)]
struct CodeEvidence {
    routines: Vec<Routine>,
    /// Image addresses the routines and their callers reference or load as constants.
    constants: BTreeSet<u64>,
}

fn word_at(bytes: &[u8], big_endian: bool) -> u32 {
    let word: [u8; 4] = bytes[..4].try_into().expect("word");
    if big_endian { u32::from_be_bytes(word) } else { u32::from_le_bytes(word) }
}

/// Aligned words in the blocks equal to `value`: literal-pool slots holding a constant.
fn slots_holding(blocks: &[Block], value: u32, big_endian: bool, cap: usize) -> Vec<u64> {
    const PAGE: usize = 4096;
    let mut slots = Vec::new();
    for block in blocks {
        let skew = ((4 - block.start % 4) % 4) as usize;
        let Some(aligned) = block.bytes.get(skew..) else { continue };
        let is_value = |word: &[u8; 4]| word_at(word, big_endian) == value;
        // Few pages hold the value, and asking a page whether it does takes no branch per word.
        for (page, bytes) in (0u64..).zip(aligned.chunks(PAGE)) {
            if slots.len() >= cap {
                return slots;
            }
            let (words, _) = bytes.as_chunks::<4>();
            if words.iter().fold(false, |found, word| found | is_value(word)) {
                let start = block.start + skew as u64 + page * PAGE as u64;
                let words = (0u64..).zip(words).filter(|(_, word)| is_value(word));
                slots.extend(words.map(|(index, _)| start + 4 * index).take(cap - slots.len()));
            }
        }
    }
    slots
}

/// Whether a disassembled ARM load reads a PC-relative literal: its operand is the resolved slot address
/// (`ldr r0, 0x20278`), with no base register in brackets.
fn literal_load(text: &str) -> bool {
    let (mnemonic, operands) = text.split_once(' ').unwrap_or((text, ""));
    let mnemonic = mnemonic.to_ascii_lowercase();
    (mnemonic.starts_with("ldr") || mnemonic.starts_with("vldr")) && !operands.contains('[')
}

/// The literal-pool slots `function` loads from.
fn literal_slots(project: &Project, function: u64) -> BTreeSet<u64> {
    let Ok(listing) = project.function_listing_for_frame(function) else { return BTreeSet::new() };
    listing
        .blocks
        .iter()
        .flatten()
        .filter(|line| line.accesses && literal_load(&line.text))
        .filter_map(|line| line.data_ref)
        .collect()
}

/// Addresses the function forms without leaving a data reference: Thumb-2 `movw`/`movt` pairs, and the addresses its
/// loads and stores resolve to through a constant base (`mov r1, #0x840; ldrh r1, [r1]`). Other immediates (counts,
/// masks, arguments) are not addresses. Only those `keep` admits, at most 256.
fn immediate_addresses(project: &Project, function: u64, keep: impl Fn(u64) -> bool) -> Vec<u64> {
    let Ok(listing) = project.function_listing_for_frame(function) else { return Vec::new() };
    let mut values: Vec<u64> = listing
        .blocks
        .iter()
        .flatten()
        .filter(|line| line.accesses && !literal_load(&line.text))
        .filter_map(|line| line.data_ref)
        .collect();
    let thumb = project.binary.thumb.iter().any(|range| range.contains(&function));
    if thumb && !project.binary.big_endian {
        for block in &listing.blocks {
            let (Some(first), Some(last)) = (block.first(), block.last()) else { continue };
            let end = last.address + last.bytes.len() as u64 / 2;
            if let Some(bytes) = project.binary.read(first.address, end - first.address) {
                values
                    .extend(thumb_wide_constants(bytes, first.address).into_iter().map(|(_, value)| u64::from(value)));
            }
        }
    }
    values.retain(|&value| keep(value));
    values.sort_unstable();
    values.dedup();
    values.truncate(256);
    values
}

/// 32-bit constants Thumb-2 code forms with a MOVW then a MOVT of the same register at most 64 bytes later:
/// (address of the MOVT, value). Little-endian halfwords; every halfword position is tried.
fn thumb_wide_constants(bytes: &[u8], base: u64) -> Vec<(u64, u32)> {
    let mut found = Vec::new();
    let mut low: [Option<(usize, u32)>; 16] = [None; 16];
    let halfword = |at: usize| u32::from(u16::from_le_bytes([bytes[at], bytes[at + 1]]));
    let mut at = (base % 2) as usize;
    while at + 4 <= bytes.len() {
        let (first, second) = (halfword(at), halfword(at + 2));
        let kind = first & 0xfbf0;
        if (kind == 0xf240 || kind == 0xf2c0) && second & 0x8000 == 0 {
            let register = ((second >> 8) & 0xf) as usize;
            let value =
                ((first & 0xf) << 12) | (((first >> 10) & 1) << 11) | (((second >> 12) & 7) << 8) | (second & 0xff);
            if kind == 0xf240 {
                low[register] = Some((at, value));
            } else if let Some((movw, low_half)) = low[register].take()
                && at - movw <= 64
            {
                found.push((base + at as u64, (value << 16) | low_half));
            }
        }
        at += 2;
    }
    found
}

/// CRC polynomials MIPS code forms in a register, in the discovered functions: a 32-bit one from a `lui` and
/// `ori`/`addiu` pair (the decoder's formed constant), and a 16-bit one as an instruction's immediate. Small numbers
/// such as 0x1021 are common, so a 16-bit one counts only in a function that also shifts by one bit and XORs, as a
/// bitwise CRC-16 loop does (`xori $v0, $v0, 0xa001` is both). Returns at most 16 of each, the 32-bit sites first.
type PolynomialSite = (u64, &'static str, String);
fn mips_polynomial_sites(project: &Project) -> (Vec<PolynomialSite>, Vec<PolynomialSite>) {
    const MAX_SITES: usize = 16;
    let (mut wide, mut narrow) = (Vec::new(), Vec::new());
    let (Ok(analysis), Ok(mut decoder)) = (project.analysis(), crate::decoder::project_decoder(project)) else {
        return (wide, narrow);
    };
    for function in &analysis.program.functions {
        if wide.len() >= MAX_SITES && narrow.len() >= MAX_SITES {
            break;
        }
        decoder.begin_function(function.address);
        let (mut shifts_by_one, mut xors) = (false, false);
        let mut candidates = Vec::new();
        for block in &function.blocks {
            decoder.reset();
            let mut at = block.start;
            while at < block.end {
                let Some(code) = project.binary.code_from(at) else { break };
                let insn = decoder.decode(code, at);
                let length = u64::from(insn.len.max(1));
                if let Some(value) = insn.immediate.and_then(|value| u32::try_from(value).ok())
                    && let Some(&(_, family)) = POLYNOMIALS.iter().find(|(polynomial, _)| *polynomial == value)
                    && wide.len() < MAX_SITES
                {
                    wide.push((at, family, format!("polynomial {value:#010x} formed by lui and ori/addiu")));
                }
                let bytes = &code[..usize::try_from(length).unwrap_or(4).min(code.len())];
                let text = decoder.format(bytes, at);
                let mnemonic = text.split(' ').next().unwrap_or_default();
                let immediates: Vec<u64> = decoder
                    .operands(bytes, at)
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|operand| operand.immediate)
                    .collect();
                shifts_by_one |= matches!(mnemonic, "srl" | "sll") && immediates.last() == Some(&1);
                xors |= matches!(mnemonic, "xor" | "xori");
                for &value in &immediates {
                    if let Some(&(_, family)) =
                        POLYNOMIALS_16.iter().find(|(polynomial, _)| u64::from(*polynomial) == value)
                    {
                        candidates.push((at, family, format!("polynomial {value:#06x} formed by an immediate")));
                    }
                }
                at += length;
            }
        }
        if shifts_by_one && xors {
            narrow.extend(candidates.into_iter().take(MAX_SITES - narrow.len().min(MAX_SITES)));
        }
    }
    (wide, narrow)
}

fn code_evidence(project: &Project, image: &Image, notes: &mut Vec<String>) -> CodeEvidence {
    let blocks = image.memory.as_slice();
    let mut evidence = CodeEvidence::default();
    if let Err(error) = project.analysis() {
        notes.push(format!("no code evidence: analysis unavailable ({error})"));
        return evidence;
    }
    let big_endian = project.binary.big_endian;
    // (address the code references, family, what it is)
    let mut anchors: Vec<(u64, &'static str, String)> = Vec::new();
    let scan = rampage_constants::scan_binary_report(&project.binary, rampage_constants::ConstantDb::bundled());
    for hit in scan.hits.iter().filter(|hit| hit.algorithm.starts_with("CRC") && hit.complete) {
        let family = match hit.what.as_ref() {
            what if what.contains("0xEDB88320") => "crc32-reflected",
            what if what.contains("0x82F63B78") => "crc32c",
            what if what.contains("0x04C11DB7") => "crc32-msb-first",
            what if what.contains("0xA001") => "crc16-arc",
            what if what.contains("0x1021") => "crc16-ccitt",
            _ => continue,
        };
        anchors.push((hit.address, family, format!("{} at {:#x}", hit.what, hit.address)));
        for slot in slots_holding(blocks, hit.address as u32, big_endian, 8) {
            anchors.push((slot, family, format!("pointer to {} at {:#x}", hit.what, hit.address)));
        }
    }
    for (value, family) in POLYNOMIALS {
        for slot in slots_holding(blocks, value, big_endian, 8) {
            anchors.push((slot, family, format!("polynomial {value:#010x} literal at {slot:#x}")));
        }
    }
    // (referencing instruction, family, what): xrefs to each anchor, and polynomials Thumb code forms in a register
    // with a movw/movt pair, which leave no literal to reference.
    let mut sites: Vec<(u64, &'static str, String)> = Vec::new();
    anchors.truncate(64);
    for (address, family, what) in &anchors {
        let Ok(page) = project.xrefs(XrefQuery::To(*address), None, Some(64)) else { continue };
        sites.extend(page.items.iter().map(|row| (row.from, *family, what.clone())));
    }
    if !project.binary.thumb.is_empty() && !project.binary.big_endian {
        for block in blocks {
            for (site, value) in thumb_wide_constants(block.bytes, block.start) {
                if !project.binary.thumb.iter().any(|range| range.contains(&site)) {
                    continue;
                }
                if let Some(&(_, family)) = POLYNOMIALS.iter().find(|(polynomial, _)| *polynomial == value) {
                    sites.push((site, family, format!("polynomial {value:#010x} formed by movw/movt")));
                }
                // A CRC table whose address the code forms in a register leaves no reference to it either.
                for (_, family, what) in anchors.iter().filter(|(address, ..)| *address == u64::from(value)) {
                    sites.push((site, family, format!("{what}, its address formed by movw/movt")));
                }
            }
        }
    }
    // CRC-16 polynomials in ARM code: formed by one 16-bit or modified immediate, in Thumb or A32 code, or loaded from
    // a literal pool by a PC-relative load (cores without movw). Small numbers are common, so these weaker sites come
    // after the others, with their own cap.
    sites.truncate(128);
    let mut narrow = Vec::new();
    if project.binary.arch == rampage_arch::Arch::Arm && !project.binary.big_endian {
        for (value, family) in POLYNOMIALS_16 {
            for slot in slots_holding(blocks, value, big_endian, 8) {
                let Ok(page) = project.xrefs(XrefQuery::To(slot), None, Some(16)) else { continue };
                narrow.extend(
                    page.items
                        .iter()
                        .filter(|row| loads_literal(&project.binary, row.from))
                        .map(|row| (row.from, family, format!("polynomial {value:#06x} literal at {slot:#x}"))),
                );
            }
        }
        let thumb = |address: u64| project.binary.thumb.iter().any(|range| range.contains(&address));
        // A word outside Thumb code is A32 code only inside a function that is not Thumb either.
        let arm = |address: u64| {
            !thumb(address) && matches!(project.function_containing(address), Ok(Some(function)) if !thumb(function))
        };
        for block in blocks {
            let formed = thumb_narrow_constants(block.bytes, block.start)
                .into_iter()
                .map(|(site, value)| (site, value, true))
                .chain(
                    arm_narrow_constants(block.bytes, block.start)
                        .into_iter()
                        .map(|(site, value)| (site, value, false)),
                );
            for (site, value, in_thumb) in formed {
                let Some(&(_, family)) = POLYNOMIALS_16.iter().find(|(polynomial, _)| *polynomial == value) else {
                    continue;
                };
                if if in_thumb { thumb(site) } else { arm(site) } {
                    narrow.push((site, family, format!("polynomial {value:#06x} formed by an immediate")));
                }
            }
        }
    }
    if matches!(project.binary.arch, rampage_arch::Arch::Mips | rampage_arch::Arch::Mips64) {
        let (wide, mips_narrow) = mips_polynomial_sites(project);
        sites.extend(wide.into_iter().take(16));
        narrow.extend(mips_narrow);
    }
    sites.extend(narrow.into_iter().take(16));
    // A Raw Cortex-M routine discovery did not reach (called only through code it did not find) still loads its
    // polynomial with a PC-relative `ldr`: find those loads and the routine around them.
    let raw_thumb = project.binary.raw_code_image().is_some() && project.binary.m_profile();
    let mut inferred: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
    if raw_thumb && let Ok(mut decoder) = project.binary.decoder() {
        let tables = crc_table_ranges(&scan.hits);
        for (slot, family, what) in anchors.iter().filter(|(_, _, what)| what.starts_with("polynomial")) {
            if tables.iter().any(|table| table.contains(slot)) {
                continue;
            }
            let referenced =
                project.xrefs(XrefQuery::To(*slot), None, Some(1)).is_ok_and(|page| !page.items.is_empty());
            if referenced {
                continue;
            }
            for site in thumb_literal_loads(blocks, *slot) {
                if matches!(project.function_containing(site), Ok(Some(_))) {
                    continue;
                }
                if let Some(range) = thumb_routine_around(blocks, site)
                    && decodes_cleanly(&project.binary, decoder.as_mut(), range.0, range.1)
                {
                    inferred.insert(site, range);
                    sites.push((site, family, format!("{what}, loaded by `ldr` outside every discovered function")));
                }
            }
        }
    }
    let mut routines: BTreeMap<u64, Routine> = BTreeMap::new();
    for (site, family, what) in sites {
        let (function, inferred_end) = match (project.function_containing(site), inferred.get(&site)) {
            (Ok(Some(function)), _) => (function, None),
            (_, Some(&(start, end))) => (start, Some(end)),
            _ => continue,
        };
        if routines.len() == MAX_ROUTINES && !routines.contains_key(&function) {
            continue;
        }
        let routine = routines.entry(function).or_insert_with(|| Routine {
            address: function,
            inferred_end,
            name: Some(project.function_name(function)),
            families: BTreeSet::new(),
            evidence: Vec::new(),
            callers: Vec::new(),
            constants: BTreeSet::new(),
        });
        routine.families.insert(family);
        if let Some(end) = inferred_end {
            let line = format!(
                "not a discovered function: start inferred from the push {{..., lr}} prologue at {function:#x}, end \
                 at the first return after the literal load, before {end:#x} (may end early)"
            );
            if !routine.evidence.contains(&line) {
                routine.evidence.push(line);
            }
        }
        let line = format!("{what} at {site:#x}");
        if routine.evidence.len() < 8 && !routine.evidence.contains(&line) {
            routine.evidence.push(line);
        }
    }
    let in_image =
        |address: u64| blocks.iter().chain(&image.load).any(|block| block.start <= address && address <= block.end());
    for routine in routines.values_mut() {
        if let Ok(page) = project.xrefs(XrefQuery::To(routine.address), None, Some(64)) {
            for row in page.items.iter().filter(|row| row.kind == XrefKind::Call) {
                if let Ok(Some(caller)) = project.function_containing(row.from)
                    && !routine.callers.contains(&caller)
                    && routine.callers.len() < 8
                {
                    routine.callers.push(caller);
                }
            }
        }
        for function in std::iter::once(routine.address).chain(routine.callers.iter().copied()) {
            let mut values = Vec::new();
            // Only the routine's own pool: a caller's pool slot may be where a post-build tool wrote the expected
            // value (`ldr r1, =expected; cmp r0, r1`).
            let pool = if function == routine.address { literal_slots(project, function) } else { BTreeSet::new() };
            if let Ok(page) = project.xrefs(XrefQuery::From(function), None, Some(512)) {
                for row in page.items.iter().filter(|row| row.kind == XrefKind::Data) {
                    // A literal-pool load references the constant it loads, not its slot: the CRC routine's pool
                    // word is no stored value of any check.
                    if !pool.contains(&row.to) {
                        values.push(row.to);
                    }
                    if let Some(bytes) = read(blocks, row.to, row.to + 4).filter(|_| row.to.is_multiple_of(4)) {
                        values.push(u64::from(word_at(bytes, big_endian)));
                    }
                }
            }
            // Addresses code forms in registers may leave no data reference: a table or range formed by movw/movt,
            // or a stored value read after `mov r1, #0x840`.
            // Those in a block's header words are layout candidates already, and small counts land there in an
            // image based at 0, so they are left out.
            let header =
                |value: u64| blocks.iter().any(|block| value >= block.start && value - block.start < 4 * HEADER_WORDS);
            values.extend(immediate_addresses(project, function, |value| in_image(value) && !header(value)));
            for value in values.into_iter().filter(|&value| in_image(value)) {
                if evidence.constants.len() < MAX_CODE_CONSTANTS {
                    evidence.constants.insert(value);
                }
                if routine.constants.len() < MAX_CODE_CONSTANTS {
                    routine.constants.insert(value);
                }
            }
        }
    }
    evidence.routines = routines.into_values().collect();
    evidence
}

// ---------------------------------------------------------------------------------------------------------------
// Brute-force search

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Origin {
    /// From the image's layout: a block or content end, a padding boundary or a header word.
    Layout,
    /// An address code references.
    Code,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Endian {
    Little,
    Big,
    Bytes,
}

impl Endian {
    fn name(self) -> &'static str {
        match self {
            Endian::Little => "little",
            Endian::Big => "big",
            Endian::Bytes => "bytes",
        }
    }

    /// The stored bytes of a value computed little-endian.
    fn encode(self, value: &[u8]) -> Vec<u8> {
        match self {
            Endian::Big => value.iter().rev().copied().collect(),
            _ => value.to_vec(),
        }
    }
}

#[derive(Debug, Clone)]
struct Match {
    algorithm: Algorithm,
    /// The stored value's run address (in a search of load addresses, its load address until it is placed).
    field: u64,
    /// The stored value's load address, in an image with a load layout.
    field_load: Option<u64>,
    /// The range is in load addresses.
    load: bool,
    endian: Endian,
    range: (u64, u64),
    adjacent: bool,
}

struct Search<'a> {
    blocks: &'a [Block<'a>],
    /// Blocks another search reads: a range inside one of them is left to it.
    searched: &'a [Block<'a>],
    big_endian: bool,
    constants: &'a BTreeSet<u64>,
    stats: SearchStats,
    matches: Vec<Match>,
    /// Lookups of 1- and 2-byte values, which a chance match answers about once per 128 and 32768 of.
    weak_lookups: [u64; 2],
}

/// Stored-value candidates of one width: address and origin.
fn fields(blocks: &[Block], constants: &BTreeSet<u64>, width: usize) -> BTreeMap<u64, Origin> {
    let width = width as u64;
    let align = width.min(4);
    let mut fields = BTreeMap::new();
    for block in blocks {
        let mut add = |address: u64, origin: Origin| {
            let fits = address >= block.start && address + width <= block.end() && address.is_multiple_of(align);
            if fits && !erased(block.slice(address, address + width)) {
                let entry = fields.entry(address).or_insert(origin);
                *entry = (*entry).min(origin);
            }
        };
        let mut ends = vec![block.end(), block.content_end];
        ends.extend(block.fills.iter().map(|&(start, _)| start));
        for end in ends {
            // The value ends there, aligned down to its own width.
            if let Some(field) = end.checked_sub(width) {
                add(field - field % align, Origin::Layout);
            }
        }
        let mut headers = vec![block.start];
        headers.extend(block.fills.iter().map(|&(_, end)| end));
        for header in headers {
            for word in 0..HEADER_WORDS {
                add(header + 4 * word, Origin::Layout);
            }
        }
        for &constant in constants.range(block.start..block.end()) {
            add(constant, Origin::Code);
        }
    }
    fields
}

impl Search<'_> {
    fn run(&mut self, algorithms: &[Algorithm]) {
        let mut items: Vec<(u8, usize, usize, u64, u64)> = Vec::new(); // (tier, algorithm, block, start, cost)
        let mut fields_by_width: HashMap<usize, BTreeMap<u64, Origin>> = HashMap::new();
        for &algorithm in algorithms {
            fields_by_width
                .entry(algorithm.width())
                .or_insert_with(|| fields(self.blocks, self.constants, algorithm.width()));
        }
        self.stats.candidate_fields = fields_by_width.values().map(BTreeMap::len).sum();
        // Candidate stored values by their bytes as a little-endian computation would produce them, so each
        // computed value is one lookup however many candidates there are.
        let mut indexes: HashMap<usize, ValueIndex> = HashMap::new();
        for (&width, fields) in &fields_by_width {
            let mut index = ValueIndex::new();
            for &field in fields.keys() {
                let Some(stored) = read(self.blocks, field, field + width as u64) else { continue };
                if width == 1 || width > 8 {
                    index.entry(stored.to_vec()).or_default().push((field, Endian::Bytes));
                } else {
                    index.entry(stored.to_vec()).or_default().push((field, Endian::Little));
                    index.entry(stored.iter().rev().copied().collect()).or_default().push((field, Endian::Big));
                }
            }
            indexes.insert(width, index);
        }
        let mut starts_total = 0;
        for (index, &algorithm) in algorithms.iter().enumerate() {
            let fields = &fields_by_width[&algorithm.width()];
            for (block_index, block) in self.blocks.iter().enumerate() {
                let mut starts: Vec<(u8, u64)> = vec![(0, block.start)];
                starts.extend(block.fills.iter().map(|&(_, end)| (0, end)));
                starts.extend(self.constants.range(block.start..block.end()).map(|&constant| (1, constant)));
                // A header value covering what follows it.
                starts.extend(
                    fields
                        .range(block.start..block.end())
                        .filter(|(_, origin)| **origin == Origin::Layout)
                        .map(|(&field, _)| (2, field + algorithm.width() as u64))
                        .filter(|&(_, start)| {
                            start <= block.start + 4 * HEADER_WORDS + 4
                                || block
                                    .fills
                                    .iter()
                                    .any(|&(_, end)| (end..end + 4 * HEADER_WORDS + 4).contains(&start))
                        }),
                );
                starts.sort();
                starts.dedup_by_key(|(_, start)| *start);
                starts.retain(|&(_, start)| start + MIN_RANGE <= block.end());
                starts.truncate(MAX_STARTS);
                starts_total += starts.len();
                for (tier, start) in starts {
                    items.push((tier, index, block_index, start, block.end() - start));
                }
            }
        }
        self.stats.range_starts = starts_total;
        items.sort_by_key(|&(tier, algorithm, block, start, _)| (tier, algorithm, block, start));
        for (_, algorithm, block, start, cost) in items {
            if self.stats.bytes_hashed + cost > self.stats.budget_bytes {
                self.stats.budget_exhausted = true;
                self.stats.skipped_items += 1;
                continue;
            }
            self.stats.bytes_hashed += cost;
            let algorithm = algorithms[algorithm];
            let width = algorithm.width();
            self.stream(algorithm, &self.blocks[block], start, &fields_by_width[&width], &indexes[&width]);
        }
    }

    /// Feeds `block` from `start` to its end through `algorithm`, comparing the value at every candidate range end
    /// with the candidate stored values.
    fn stream(
        &mut self,
        algorithm: Algorithm,
        block: &Block,
        start: u64,
        fields: &BTreeMap<u64, Origin>,
        index: &ValueIndex,
    ) {
        let width = algorithm.width() as u64;
        let mut ends: BTreeSet<u64> = BTreeSet::new();
        ends.extend([block.end(), block.content_end]);
        ends.extend(block.fills.iter().map(|&(fill, _)| fill));
        ends.extend(self.constants.range(block.start..=block.end()).copied());
        ends.extend(fields.range(block.start..block.end()).map(|(&field, _)| field));
        let layout_start = start == block.start || block.fills.iter().any(|&(_, fill)| fill == start);
        let mut state = algorithm.start(self.big_endian);
        let mut at = start;
        for end in ends.into_iter().filter(|&end| end >= start + MIN_RANGE) {
            state.update(block.slice(at, end));
            at = end;
            // A weak value sits right after or right before a range of at least MIN_WEAK_RANGE bytes whose far end
            // is a layout boundary; a strong one may sit anywhere outside its range.
            let layout_end =
                end == block.end() || end == block.content_end || block.fills.iter().any(|&(fill, _)| fill == end);
            if !algorithm.strong() && (end - start < MIN_WEAK_RANGE || !(layout_start || layout_end)) {
                continue;
            }
            if read(self.searched, start, end).is_some() {
                continue;
            }
            if self.stats.lookups >= self.stats.lookup_budget {
                self.stats.budget_exhausted = true;
                self.stats.skipped_items += 1;
                return;
            }
            self.stats.lookups += 1;
            if let Some(count) = self.weak_lookups.get_mut(algorithm.width().wrapping_sub(1)) {
                *count += 1;
            }
            let Some(value) = state.value() else { continue };
            let Some(hits) = index.get(&value) else { continue };
            for &(field, endian) in hits {
                let admitted = if algorithm.strong() {
                    field + width <= start || field >= end
                } else {
                    (field == end && layout_start) || (field + width == start && layout_end)
                };
                if !admitted || uniform(block.slice(start, end)) {
                    continue;
                }
                self.matches.push(Match {
                    algorithm,
                    field,
                    field_load: None,
                    load: false,
                    endian,
                    range: (start, end),
                    adjacent: field == end || field + width == start,
                });
                if self.matches.len() >= MAX_MATCHES {
                    return;
                }
            }
        }
    }
}

/// Candidate stored values keyed by their bytes in little-endian computation order: (address, byte order).
type ValueIndex = HashMap<Vec<u8>, Vec<(u64, Endian)>>;

// ---------------------------------------------------------------------------------------------------------------
// Checks

/// One check as found: what it computes, over what, stored where.
#[derive(Debug, Clone)]
struct Found {
    algorithm: Option<Algorithm>,
    field: u64,
    field_load: Option<u64>,
    load: bool,
    endian: Endian,
    range: (u64, u64),
    score: f64,
    emulated: bool,
    /// The routine whose run confirmed it, and whether its second argument is the length (else the end).
    routine: Option<(u64, bool)>,
    /// Code references the stored value or a range bound.
    code_bound: bool,
    evidence: Vec<String>,
    alternatives: usize,
}

fn base_score(algorithm: Algorithm) -> f64 {
    match algorithm {
        Algorithm::Sha256 | Algorithm::Md5 => 0.7,
        algorithm if algorithm.strong() && algorithm.crc().is_some() => 0.55,
        algorithm if algorithm.strong() => 0.45,
        algorithm if algorithm.crc().is_some_and(|crc| crc.width == 16) => 0.3,
        Algorithm::Fletcher16 => 0.25,
        _ => 0.2,
    }
}

fn confidence(score: f64) -> &'static str {
    if score >= 0.75 {
        "high"
    } else if score >= 0.5 {
        "medium"
    } else {
        "low"
    }
}

/// The addresses of a match that code references: its stored value, and for a strong algorithm a range bound that is
/// not another match's stored value (a bound there is that value's evidence: a weak chance match ending at a CRC's
/// field would otherwise borrow the CRC's reference). A weak value counts code evidence only at its own field.
fn code_addresses(found: &Match, code: &CodeEvidence, fields: &BTreeSet<u64>) -> Vec<u64> {
    let (start, end) = found.range;
    let mut addresses = vec![found.field];
    addresses.extend(found.field_load);
    if found.algorithm.strong() {
        addresses.extend([start, end].into_iter().filter(|bound| !fields.contains(bound)));
    }
    addresses.retain(|address| code.constants.contains(address));
    addresses.sort_unstable();
    addresses.dedup();
    addresses
}

fn score_match(found: &Match, code: &CodeEvidence, fields: &BTreeSet<u64>) -> (f64, Vec<String>) {
    let (start, end) = found.range;
    let mut evidence = vec![format!(
        "brute force: the {} of {start:#x}..{end:#x}{} in the original image equals the {} value stored at {:#x}",
        found.algorithm.name(),
        if found.load { " (load addresses)" } else { "" },
        found.endian.name(),
        found.field
    )];
    let mut score = base_score(found.algorithm);
    if found.adjacent {
        score += 0.1;
    }
    let addresses = code_addresses(found, code, fields);
    // A routine counts only when it (or a caller) references this check's value or range.
    let referenced = |routine: &&Routine| addresses.iter().any(|address| routine.constants.contains(address));
    if let Some(routine) = code.routines.iter().filter(referenced).find(|routine| routine.admits(found.algorithm)) {
        score += 0.2;
        evidence.push(format!(
            "code: {} at {:#x} holds {} constants ({})",
            routine.name.as_deref().unwrap_or("routine"),
            routine.address,
            routine.families.iter().copied().collect::<Vec<_>>().join(", "),
            routine.evidence.first().map_or("", String::as_str)
        ));
    }
    if !addresses.is_empty() {
        score += 0.1;
        let referenced: Vec<String> = addresses.iter().map(|address| format!("{address:#x}")).collect();
        evidence.push(format!("code: the CRC routine or its callers reference {}", referenced.join(", ")));
    }
    (score.min(0.95), evidence)
}

/// One best match per stored value; the others count as its alternatives. Returns the checks kept and the values
/// dropped as likely chance matches inside a stronger check's range, which a fix of that check must not cover
/// while they are stale.
fn select(matches: Vec<Match>, code: &CodeEvidence) -> (Vec<Found>, Vec<Found>) {
    let mut by_field: BTreeMap<u64, Vec<(f64, Vec<String>, Match)>> = BTreeMap::new();
    let fields: BTreeSet<u64> =
        matches.iter().flat_map(|found| std::iter::once(found.field).chain(found.field_load)).collect();
    for found in matches {
        let (score, evidence) = score_match(&found, code, &fields);
        by_field.entry(found.field).or_default().push((score, evidence, found));
    }
    let mut checks: Vec<Found> = Vec::new();
    for (_, mut candidates) in by_field {
        // Highest score, then the longer range, then the stronger algorithm.
        candidates.sort_by(|a, b| {
            b.0.total_cmp(&a.0)
                .then((b.2.range.1 - b.2.range.0).cmp(&(a.2.range.1 - a.2.range.0)))
                .then(a.2.algorithm.cmp(&b.2.algorithm))
        });
        let alternatives = candidates.len() - 1;
        let (score, evidence, best) = candidates.swap_remove(0);
        checks.push(Found {
            algorithm: Some(best.algorithm),
            field: best.field,
            field_load: best.field_load,
            load: best.load,
            endian: best.endian,
            range: best.range,
            score,
            emulated: false,
            routine: None,
            code_bound: !code_addresses(&best, code, &fields).is_empty(),
            evidence,
            alternatives,
        });
    }
    // A stored value inside a higher-scored check's range is usually a chance match on the bytes that check covers;
    // it is dropped unless code references it.
    checks.sort_by(|a, b| b.score.total_cmp(&a.score).then(a.field.cmp(&b.field)));
    let mut kept: Vec<Found> = Vec::new();
    let mut dropped = Vec::new();
    for check in checks {
        let covered = kept.iter().any(|other| {
            let field = if other.load { check.field_load } else { Some(check.field) };
            other.score > check.score && field.is_some_and(|field| (other.range.0..other.range.1).contains(&field))
        });
        if !covered || check.code_bound {
            kept.push(check);
        } else {
            dropped.push(check);
        }
    }
    (kept, dropped)
}

/// The 1- and 2-byte matches the search would find by chance, for each width: (lookups, matches expected by chance).
/// Each lookup can meet a stored value right after or right before its range, and a 2-byte value is indexed in both
/// byte orders.
fn chance_rates(weak_lookups: [u64; 2]) -> [(u64, u64); 2] {
    [(weak_lookups[0], (2 * weak_lookups[0]) >> 8), (weak_lookups[1], (4 * weak_lookups[1]) >> 16)]
}

/// How many more matches than chance predicts make a width's matches evidence on their own.
const CHANCE_EXCESS: u64 = 4;

/// Takes out of `found` the 1- and 2-byte matches that are no evidence: the search tried enough values of that width
/// that about one matches anyway, no code references them, and there are not many more of them than chance
/// predicts. An emulated run may still bring them back. A large image hits this for its 8-bit sums and CRCs; a small
/// one keeps them.
fn take_chance_matches(found: &mut Vec<Found>, rates: [(u64, u64); 2]) -> Vec<Found> {
    let mut taken = Vec::new();
    for (index, (_, expected)) in rates.into_iter().enumerate() {
        let weak = |check: &Found| width(check) == index + 1 && !check.code_bound && !check.emulated;
        let count = found.iter().filter(|check| weak(check)).count() as u64;
        if expected == 0 || count == 0 || count > CHANCE_EXCESS * expected {
            continue;
        }
        taken.extend(found.extract_if(.., |check| weak(check)));
    }
    taken
}

/// One note per width for the chance matches still left out after emulation.
fn chance_notes(omitted: &[Found], rates: [(u64, u64); 2], emulated: bool, notes: &mut Vec<String>) {
    for (index, (lookups, expected)) in rates.into_iter().enumerate() {
        let bits = 8 * (index + 1);
        let count = omitted.iter().filter(|check| width(check) == index + 1).count();
        if count == 0 {
            continue;
        }
        notes.push(format!(
            "{count} {bits}-bit match{} omitted: the search compared {lookups} {bits}-bit values, so about {expected} \
             would match by chance, and no code references them{}",
            if count == 1 { "" } else { "es" },
            if emulated { " and no emulated run computes them" } else { " (emulation was not requested)" }
        ));
    }
}

/// Whether `inner`'s stored value lies in `outer`'s range.
fn covers(outer: &Found, inner: &Found) -> bool {
    let field = if outer.load { inner.field_load } else { Some(inner.field) };
    field.is_some_and(|field| field < outer.range.1 && outer.range.0 < field + width(inner) as u64)
}

/// Whether the value stored for `check` differs from its value computed over `image`.
fn stale(check: &Found, image: &Image, big_endian: bool) -> bool {
    let stored = read(&image.memory, check.field, check.field + width(check) as u64);
    let computed = compute(check, image, big_endian);
    matches!((stored, computed), (Some(stored), Some(computed)) if stored != computed.as_slice())
}

/// A check's value over `blocks` as the routine returns it: a number, for a value of at most 4 bytes.
fn routine_value(algorithm: Algorithm, blocks: &[Block], range: (u64, u64), big_endian: bool) -> Option<u64> {
    if range.1 - range.0 > MAX_EMULATED_RANGE || algorithm.width() > 4 {
        return None;
    }
    let mut state = algorithm.start(big_endian);
    state.update(read(blocks, range.0, range.1)?);
    state.number()
}

/// Runs `routine(start, second)` over the image with `mapped` added and `memory` written first: its returned value cut
/// to the width of `algorithm`'s value, and the steps it took; or why it gave no value.
fn run_routine(
    project: &Project,
    routine: u64,
    (start, end): (u64, u64),
    second: u64,
    algorithm: Algorithm,
    memory: Vec<MemoryWrite>,
    mapped: &[(u64, Vec<u8>)],
) -> Result<(u64, u64), String> {
    let request = EvaluateRequest {
        at: format!("{routine:#x}"),
        args: vec![
            EvaluateArgument::Integer(IntegerText::Unsigned(start)),
            EvaluateArgument::Integer(IntegerText::Unsigned(second)),
        ],
        memory,
        max_steps: Some((200 * (end - start) + 100_000).min(crate::evaluate::MAX_STEPS)),
        timeout_ms: Some(5_000),
        ..Default::default()
    };
    let report = project.evaluate_mapped(&request, mapped).map_err(|error| format!("could not run: {error}"))?;
    let mask = if algorithm.width() >= 8 { u64::MAX } else { (1u64 << (8 * algorithm.width())) - 1 };
    match report.result.as_ref().and_then(|result| result.unsigned.as_u64()) {
        Some(value) if report.stop == StopReason::Returned => Ok((value & mask, report.steps)),
        _ => Err(format!("did not return a value: {}", report.detail)),
    }
}

/// Runs the image's CRC routine over each matched range it admits; a result equal to the computed value confirms.
fn emulate(project: &Project, code: &CodeEvidence, image: &Image, checks: &mut [Found], notes: &mut Vec<String>) {
    let mut runs = 0;
    for check in checks.iter_mut() {
        let Some(algorithm) = check.algorithm else { continue };
        let (start, end) = check.range;
        let Some(expected) = routine_value(algorithm, image.of(check.load), check.range, project.binary.big_endian)
        else {
            continue;
        };
        let mapped = image.unmapped(check);
        'routines: for routine in code.routines.iter().filter(|routine| routine.admits(algorithm)) {
            for (second, label) in [(end - start, "length"), (end, "end")] {
                if runs == MAX_EMULATIONS {
                    notes.push(format!("emulation stopped after {MAX_EMULATIONS} runs"));
                    return;
                }
                runs += 1;
                let Ok((value, steps)) =
                    run_routine(project, routine.address, check.range, second, algorithm, vec![], &mapped)
                else {
                    continue;
                };
                if value == expected {
                    check.emulated = true;
                    check.routine = Some((routine.address, label == "length"));
                    check.score = 0.98;
                    check.evidence.push(format!(
                        "emulation: evaluate_function({:#x}, {start:#x}, {label} {second:#x}) returned {expected:#x} \
                         in {steps} steps",
                        routine.address
                    ));
                    break 'routines;
                }
            }
        }
    }
}

/// Runs the routine that confirmed `check` over its range in `image` (the effective image with `written`, the
/// fix's earlier values, over it): whether the device's own code computes the value a fix writes there.
fn device_check(project: &Project, check: &Found, image: &Image, written: &[(u64, Vec<u8>)]) -> DeviceCheck {
    let unconfirmed = |detail: String| DeviceCheck { status: "unconfirmed", detail };
    let (Some((routine, length)), Some(algorithm)) = (check.routine, check.algorithm) else {
        return unconfirmed("no routine of the image was confirmed to compute this check".into());
    };
    let Some(expected) = routine_value(algorithm, image.of(check.load), check.range, project.binary.big_endian) else {
        return unconfirmed("the range is not in the image or is longer than 64 KiB".into());
    };
    let (start, end) = check.range;
    let second = if length { end - start } else { end };
    let memory = written
        .iter()
        .map(|(address, bytes)| MemoryWrite { address: format!("{address:#x}"), hex: hex(bytes) })
        .collect();
    let call = format!("evaluate_function({routine:#x}, {start:#x}, {second:#x})");
    match run_routine(project, routine, check.range, second, algorithm, memory, &image.unmapped(check)) {
        Ok((value, steps)) if value == expected => {
            // The run returns a number; the byte order it is stored in is the check's, which the run does not see.
            DeviceCheck {
                status: "agrees",
                detail: format!("{call} returned {value:#x} in {steps} steps (the stored byte order is not confirmed)"),
            }
        }
        Ok((value, _)) => DeviceCheck {
            status: "disagrees",
            detail: format!("{call} returned {value:#x}, not the recomputed {expected:#x}"),
        },
        Err(reason) => unconfirmed(format!("{call} {reason}")),
    }
}

/// The PE optional-header CheckSum: its file offset when the file has one.
pub(crate) fn pe_checksum_offset(bytes: &[u8]) -> Option<usize> {
    if bytes.get(..2)? != b"MZ" {
        return None;
    }
    let header = u32::from_le_bytes(bytes.get(0x3c..0x40)?.try_into().ok()?) as usize;
    if bytes.get(header..header + 4)? != b"PE\0\0" {
        return None;
    }
    let offset = header.checked_add(24 + 64)?;
    (offset + 4 <= bytes.len()).then_some(offset)
}

/// The PE image checksum over `bytes` with the CheckSum field at `field` taken as zero.
pub(crate) fn pe_checksum(bytes: &[u8], field: usize) -> u32 {
    let mut sum: u64 = 0;
    for (index, pair) in bytes.chunks(2).enumerate() {
        let at = index * 2;
        if (field..field + 4).contains(&at) {
            continue;
        }
        let word = u64::from(pair[0]) | pair.get(1).map_or(0, |&high| u64::from(high) << 8);
        sum += word;
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum = (sum & 0xffff) + (sum >> 16);
    (sum as u32).wrapping_add(bytes.len() as u32)
}

fn hex(bytes: &[u8]) -> String {
    rampage_arch::hex::bytes(bytes)
}

/// A stored field's bytes as the integer the device reads at their width and byte order: a JSON number up to
/// 2^53-1 (exact in every JSON reader), a `0x` hex string above it. `None` for a digest or no bytes.
fn field_value(bytes: &[u8], endian: Endian) -> Option<Value> {
    if bytes.is_empty() || bytes.len() > 8 || (endian == Endian::Bytes && bytes.len() > 1) {
        return None;
    }
    let mut ordered = bytes.to_vec();
    if endian == Endian::Little {
        ordered.reverse();
    }
    let value = ordered.iter().fold(0u64, |value, &byte| (value << 8) | u64::from(byte));
    Some(if value < 1 << 53 { Value::from(value) } else { Value::from(format!("{value:#x}")) })
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2).filter_map(|at| u8::from_str_radix(&text[2 * at..2 * at + 2], 16).ok()).collect()
}

/// The check's value over the blocks of one image, in the stored byte order.
fn compute(found: &Found, image: &Image, big_endian: bool) -> Option<Vec<u8>> {
    let algorithm = found.algorithm?;
    let value = algorithm.compute(read(image.of(found.load), found.range.0, found.range.1)?, big_endian)?;
    Some(found.endian.encode(&value))
}

fn algorithm_name(found: &Found) -> &'static str {
    found.algorithm.map_or("checksum", Algorithm::name)
}

fn width(found: &Found) -> usize {
    found.algorithm.map_or(4, Algorithm::width)
}

/// Fixing order of the chosen checks: a check whose range covers another's stored value comes after it.
fn fix_order(checks: &[Found], chosen: &[bool]) -> Result<Vec<usize>, String> {
    let depends = |index: usize| -> Vec<usize> {
        (0..checks.len())
            .filter(|&other| other != index && chosen[other])
            .filter(|&other| covers(&checks[index], &checks[other]))
            .collect()
    };
    let mut order = Vec::new();
    let mut state = vec![0u8; checks.len()]; // 0 new, 1 visiting, 2 done
    fn visit(
        index: usize,
        depends: &dyn Fn(usize) -> Vec<usize>,
        state: &mut [u8],
        order: &mut Vec<usize>,
    ) -> Result<(), String> {
        match state[index] {
            2 => return Ok(()),
            1 => return Err(format!("checks form a cycle through check {index}: each covers another's value")),
            _ => {}
        }
        state[index] = 1;
        for dependency in depends(index) {
            visit(dependency, depends, state, order)?;
        }
        state[index] = 2;
        order.push(index);
        Ok(())
    }
    for index in (0..checks.len()).filter(|&index| chosen[index]) {
        visit(index, &depends, &mut state, &mut order)?;
    }
    Ok(order)
}

/// The target of a Thumb PC-relative `ldr` (T1 `ldr rt, [pc, #imm8*4]` or T2 `ldr.w rt, [pc, #+/-imm12]`) at
/// `at` of `bytes` (mapped at `address`), with the instruction's length.
fn thumb_literal_target(bytes: &[u8], at: usize, address: u64) -> Option<(u64, u64)> {
    let halfword = |at: usize| bytes.get(at..at + 2).map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
    let first = halfword(at)?;
    let base = (address + 4) & !3;
    if first & 0xf800 == 0x4800 {
        return Some((base + u64::from(first & 0xff) * 4, 2));
    }
    if first == 0xf8df || first == 0xf85f {
        let imm = u64::from(halfword(at + 2)? & 0xfff);
        let target = if first == 0xf8df { base + imm } else { base.checked_sub(imm)? };
        return Some((target, 4));
    }
    None
}

/// Thumb instructions within 4 KiB of `slot` that load it PC-relative (`ldr.w rt, [pc, #-imm12]` may follow its
/// literal); at most 8.
fn thumb_literal_loads(blocks: &[Block], slot: u64) -> Vec<u64> {
    let Some(block) = blocks.iter().find(|block| block.start <= slot && slot < block.end()) else { return Vec::new() };
    let first = slot.saturating_sub(4096).max(block.start);
    let first = first + (first - block.start) % 2;
    let last = (slot + 4096).min(block.end());
    (first..last)
        .step_by(2)
        .filter(|&address| {
            thumb_literal_target(block.bytes, (address - block.start) as usize, address)
                .is_some_and(|(target, _)| target == slot)
        })
        .take(8)
        .collect()
}

/// The length of the Thumb instruction whose first halfword is `first`.
fn thumb_length(first: u16) -> u64 {
    if first >> 11 >= 0b11101 { 4 } else { 2 }
}

/// The routine holding the Thumb instruction at `site`: the nearest `push {..., lr}` within 1 KiB before it from
/// which instructions, stepped by their lengths, land on `site` (early returns between are allowed), to just after
/// the first return after `site`, within 1 KiB. The end may be early when the routine returns from several places.
fn thumb_routine_around(blocks: &[Block], site: u64) -> Option<(u64, u64)> {
    let block = blocks.iter().find(|block| block.start <= site && site < block.end())?;
    let halfword = |address: u64| {
        let at = address.checked_sub(block.start)? as usize;
        block.bytes.get(at..at + 2).map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
    };
    let returns = |address: u64| -> bool {
        let Some(first) = halfword(address) else { return false };
        first == 0x4770
            || first & 0xff00 == 0xbd00
            || (first == 0xe8bd && halfword(address + 2).is_some_and(|next| next & 0x8000 != 0))
    };
    let pushes = |address: u64| -> bool {
        let Some(first) = halfword(address) else { return false };
        first & 0xff00 == 0xb500 || (first == 0xe92d && halfword(address + 2).is_some_and(|next| next & 0x4000 != 0))
    };
    // From `start`, stepping by instruction length, the instruction at `site` is reached.
    let lands = |start: u64| {
        let mut address = start;
        while address < site {
            let Some(first) = halfword(address) else { return false };
            address += thumb_length(first);
        }
        address == site
    };
    let lowest = site.saturating_sub(1024).max(block.start);
    let start =
        (1..=(site - lowest) / 2).map(|step| site - 2 * step).find(|&address| pushes(address) && lands(address))?;
    let highest = (site + 1024).min(block.end());
    let mut address = site;
    while address + 2 <= highest {
        let first = halfword(address)?;
        let length = thumb_length(first);
        if returns(address) {
            return Some((start, address + length));
        }
        address += length;
    }
    None
}

/// CRC routines a Raw Cortex-M image holds where discovery did not reach them, as `integrity_checks` infers them
/// (`inferred_range`): a polynomial literal no discovered code references, a PC-relative `ldr` of it outside every
/// discovered function, and a `push {..., lr}` prologue before the load from which the instructions land on it.
/// Each start with that evidence, at most [`MAX_INFERRED_SEEDS`], by address.
pub(crate) fn inferred_crc_starts(project: &Project) -> Vec<crate::rows::InferredSeed> {
    let binary = &project.binary;
    if binary.raw_code_image().is_none() || !binary.m_profile() || binary.big_endian || project.analysis().is_err() {
        return Vec::new();
    }
    let (blocks, _) = blocks(binary);
    // A reflected CRC-32 table holds the polynomial itself (entry 128): a slot inside a table is no literal.
    let scan = rampage_constants::scan_binary_report(binary, rampage_constants::ConstantDb::bundled());
    let tables = crc_table_ranges(&scan.hits);
    let Ok(mut decoder) = binary.decoder() else { return Vec::new() };
    let mut found: BTreeMap<u64, String> = BTreeMap::new();
    for (value, family) in POLYNOMIALS {
        for slot in slots_holding(&blocks, value, false, 8) {
            if tables.iter().any(|table| table.contains(&slot)) {
                continue;
            }
            let referenced = project.xrefs(XrefQuery::To(slot), None, Some(1)).is_ok_and(|page| !page.items.is_empty());
            if referenced {
                continue;
            }
            for site in thumb_literal_loads(&blocks, slot) {
                if matches!(project.function_containing(site), Ok(Some(_))) {
                    continue;
                }
                if let Some((start, end)) = thumb_routine_around(&blocks, site)
                    && decodes_cleanly(binary, decoder.as_mut(), start, end)
                {
                    found.entry(start).or_insert_with(|| {
                        format!(
                            "{family} polynomial {value:#010x} literal at {slot:#x}, loaded by `ldr` at {site:#x} \
                             after the push {{..., lr}} prologue at {start:#x}; no discovered code reached it"
                        )
                    });
                }
            }
        }
    }
    let mut starts: Vec<crate::rows::InferredSeed> = found
        .into_iter()
        .take(MAX_INFERRED_SEEDS)
        .map(|(address, reason)| crate::rows::InferredSeed {
            address,
            kind: crate::rows::InferredSeedKind::CrcRoutine,
            reason,
        })
        .collect();
    // The code that checks with the routine is as undiscovered as the routine itself: a direct `bl` to an inferred
    // start from outside every discovered function, inside a `push {..., lr}` routine that decodes cleanly, seeds
    // that routine too, and so on for its own callers, a few rounds deep.
    let mut frontier: BTreeSet<u64> = starts.iter().map(|seed| seed.address).collect();
    for _ in 0..CALLER_ROUNDS {
        if frontier.is_empty() || starts.len() >= MAX_INFERRED_SEEDS {
            break;
        }
        let mut next = BTreeSet::new();
        for (site, target) in thumb_calls_into(&blocks, &frontier) {
            if starts.len() >= MAX_INFERRED_SEEDS {
                break;
            }
            if matches!(project.function_containing(site), Ok(Some(_))) {
                continue;
            }
            let Some((start, end)) = thumb_routine_around(&blocks, site) else { continue };
            if starts.iter().any(|seed| seed.address == start)
                || matches!(project.function_containing(start), Ok(Some(_)))
                || !decodes_cleanly(binary, decoder.as_mut(), start, end)
            {
                continue;
            }
            starts.push(crate::rows::InferredSeed {
                address: start,
                kind: crate::rows::InferredSeedKind::CrcCaller,
                reason: format!(
                    "calls the inferred routine at {target:#x} with `bl` at {site:#x} after the push {{..., lr}} \
                     prologue at {start:#x}; no discovered code reached it"
                ),
            });
            next.insert(start);
        }
        frontier = next;
    }
    starts
}

/// Rounds of callers of inferred CRC routines seeded after the routines themselves.
const CALLER_ROUNDS: usize = 3;

/// Discovered functions of a Raw Cortex-M image that load a CRC polynomial and that nothing refers to, or only their
/// callers do, which nothing refers to in turn; and those callers. The check of an image is often reached this way
/// (through a table, from another stage), and is worth reading first.
pub(crate) fn unreferenced_crc_code(project: &Project) -> Vec<(u64, crate::rows::InferredSeedKind)> {
    use crate::rows::InferredSeedKind::{CrcCaller, CrcRoutine};
    let binary = &project.binary;
    if binary.raw_code_image().is_none() || !binary.m_profile() || project.analysis().is_err() {
        return Vec::new();
    }
    let callers = |function: u64| -> BTreeSet<u64> {
        let rows = project.xrefs(XrefQuery::To(function), None, None).map(|page| page.items).unwrap_or_default();
        // An xref from outside every function (a pointer in data) stands for a caller of its own.
        let caller = |from: u64| project.function_containing(from).ok().flatten().unwrap_or(from);
        rows.iter().map(|row| caller(row.from)).filter(|&caller| caller != function).collect()
    };
    let (blocks, _) = blocks(binary);
    let scan = rampage_constants::scan_binary_report(binary, rampage_constants::ConstantDb::bundled());
    let tables = crc_table_ranges(&scan.hits);
    let mut found: Vec<(u64, crate::rows::InferredSeedKind)> = Vec::new();
    for (value, _) in POLYNOMIALS {
        for slot in slots_holding(&blocks, value, binary.target().data_big_endian, 8) {
            if tables.iter().any(|table| table.contains(&slot)) {
                continue;
            }
            for routine in callers(slot) {
                // Each way up from the routine must end in a function nothing refers to, a few calls away.
                let mut above = BTreeSet::new();
                let mut frontier = BTreeSet::from([routine]);
                for _ in 0..=CALLER_ROUNDS {
                    frontier = frontier.iter().flat_map(|&function| callers(function)).collect();
                    frontier.retain(|&caller| caller != routine && above.insert(caller));
                }
                let known = |address: &u64| matches!(project.function_containing(*address), Ok(Some(_)));
                let reached = above.iter().any(|&caller| Some(caller) == binary.entry || !known(&caller));
                if !frontier.is_empty() || reached || !known(&routine) || Some(routine) == binary.entry {
                    continue;
                }
                let code = [(routine, CrcRoutine)].into_iter().chain(above.into_iter().map(|at| (at, CrcCaller)));
                for (address, kind) in code {
                    if found.len() < MAX_INFERRED_SEEDS && found.iter().all(|&(seen, _)| seen != address) {
                        found.push((address, kind));
                    }
                }
            }
        }
    }
    found
}

/// Every Thumb `bl` at a halfword boundary of a block whose target is one of `targets`, by site; at most 64.
fn thumb_calls_into(blocks: &[Block], targets: &BTreeSet<u64>) -> Vec<(u64, u64)> {
    let mut calls = Vec::new();
    for block in blocks {
        let halfwords: Vec<u16> = block.bytes.as_chunks::<2>().0.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
        for (index, pair) in halfwords.windows(2).enumerate() {
            let site = block.start + 2 * index as u64;
            if let Some(target) = crate::xrefs::thumb_bl_target(pair[0], pair[1], site)
                && targets.contains(&target)
            {
                calls.push((site, target));
                if calls.len() == 64 {
                    return calls;
                }
            }
        }
    }
    calls
}

/// The address ranges of the CRC tables a constants scan found.
fn crc_table_ranges(hits: &[rampage_constants::ConstantHit]) -> Vec<std::ops::Range<u64>> {
    hits.iter()
        .filter(|hit| hit.algorithm.starts_with("CRC") && hit.length > 4)
        .map(|hit| hit.address..hit.address + hit.length as u64)
        .collect()
}

/// Whether every instruction from `start` up to `end` decodes as Thumb code, stepping by instruction lengths.
fn decodes_cleanly(binary: &Binary, decoder: &mut dyn rampage_arch::Disassembler, start: u64, end: u64) -> bool {
    decoder.begin_run();
    let mut address = start;
    while address < end {
        let Some(code) = binary.code_from(address) else { return false };
        let insn = decoder.decode(&code[..code.len().min(4)], address);
        if insn.flow == rampage_arch::Flow::Invalid || insn.len == 0 {
            return false;
        }
        address += u64::from(insn.len);
    }
    address == end
}

/// Inferred CRC routine starts seeded into one Raw project's discovery.
pub(crate) const MAX_INFERRED_SEEDS: usize = 16;

/// The functions holding CRC code evidence (CRC tables, polynomial literals), as `integrity_checks` finds them.
pub(crate) fn crc_routine_addresses(project: &Project) -> BTreeSet<u64> {
    let (blocks, _) = blocks(&project.binary);
    let mut notes = Vec::new();
    // Only discovered functions: an inferred routine is no function lock_mechanisms can trace.
    code_evidence(project, &Image { memory: blocks, load: Vec::new() }, &mut notes)
        .routines
        .iter()
        .filter(|routine| routine.inferred_end.is_none())
        .map(|routine| routine.address)
        .collect()
}

impl Project {
    /// The compressed streams container records describe in this Raw project's file-range regions, found once.
    fn container_scan(&self) -> Arc<ContainerScan> {
        Arc::clone(self.container_scan.get_or_init(|| {
            Arc::new(container::scan(&self.binary, self.raw_source.get().map(std::path::PathBuf::as_path)))
        }))
    }

    /// Finds integrity checks in the original image, measures them on this (effective) image, and with
    /// `request.fix` writes corrected stored values as reviewed byte patches in dependency order.
    pub fn integrity_checks(self: &Arc<Self>, request: &IntegrityRequest) -> Result<IntegrityOutcome, ApiError> {
        let source = self.patch_source();
        let mut notes = Vec::new();
        let (memory, blocks_omitted) = blocks(&source.binary);
        let load = LoadImage::new(&source.binary, &memory).unwrap_or_else(|reason| {
            notes.push(reason);
            LoadImage::default()
        });
        let original = Image { memory, load: views(&load.blocks) };
        let code = code_evidence(&source, &original, &mut notes);
        for section in crate::image_export::moved_sections(&source.binary).iter().filter(|_| !load.blocks.is_empty()) {
            notes.push(format!(
                "{} runs at {:#x} but is loaded at {:#x}: the image at its load addresses was searched too (space load, \
                 gaps read as 0xff)",
                section.name, section.run, section.load
            ));
        }
        let mut stats = SearchStats {
            blocks: Vec::new(),
            blocks_omitted,
            algorithms: ALGORITHMS.len(),
            candidate_fields: 0,
            range_starts: 0,
            bytes_hashed: 0,
            budget_bytes: 0,
            lookups: 0,
            lookup_budget: 0,
            budget_exhausted: false,
            skipped_items: 0,
        };
        let mut matches = Vec::new();
        let mut weak_lookups = [0; 2];
        // Run addresses first. A section loaded elsewhere (firmware `.data` initial values, after the code in flash) is
        // inside the flash image a check may cover, so ranges only that layout holds are searched in it.
        for in_load in [false, true] {
            let searched_blocks = original.of(in_load);
            if in_load && searched_blocks.is_empty() {
                continue;
            }
            let mut search = Search {
                blocks: searched_blocks,
                searched: if in_load { &original.memory } else { &[] },
                big_endian: source.binary.big_endian,
                constants: &code.constants,
                stats: SearchStats {
                    blocks: Vec::new(),
                    budget_bytes: SEARCH_BUDGET_BYTES,
                    lookup_budget: SEARCH_LOOKUP_BUDGET,
                    ..stats.clone()
                },
                matches: Vec::new(),
                weak_lookups: [0; 2],
            };
            (search.stats.bytes_hashed, search.stats.lookups) = (0, 0);
            search.run(&ALGORITHMS);
            if search.matches.len() >= MAX_MATCHES {
                notes.push(format!("the search stopped at {MAX_MATCHES} matches"));
            }
            stats.blocks.extend(searched_blocks.iter().map(|block| SearchedBlock {
                name: block.name.clone(),
                space: in_load.then_some("load"),
                start: block.start,
                end: block.end(),
            }));
            stats.candidate_fields += search.stats.candidate_fields;
            stats.range_starts += search.stats.range_starts;
            stats.bytes_hashed += search.stats.bytes_hashed;
            stats.budget_bytes += search.stats.budget_bytes;
            stats.lookups += search.stats.lookups;
            stats.lookup_budget += search.stats.lookup_budget;
            stats.budget_exhausted |= search.stats.budget_exhausted;
            stats.skipped_items = search.stats.skipped_items;
            for (total, count) in weak_lookups.iter_mut().zip(search.weak_lookups) {
                *total += count;
            }
            matches.extend(search.matches.into_iter().filter_map(|mut found| {
                let width = found.algorithm.width() as u64;
                if in_load {
                    found.load = true;
                    found.field_load = Some(found.field);
                    found.field = load.run_address(found.field, width, &original.memory)?;
                } else {
                    found.field_load = load.load_address(found.field, width);
                }
                Some(found)
            }));
        }
        let (mut found, mut suspects) = select(matches, &code);
        let scan = source.container_scan();
        notes.extend(scan.notes.iter().cloned());
        let streams = scan.streams.clone();
        for stream in streams.iter().filter_map(|stream| stream.found.as_ref()) {
            found.retain(|check| check.field != stream.field);
            found.push(stream.clone());
        }
        found.sort_by(|a, b| b.score.total_cmp(&a.score).then(a.field.cmp(&b.field)));
        // Chance matches leave before the cut, so they neither push out better checks nor use emulation slots
        // reserved for them; they stay suspects for the fix-time coverage warning.
        let rates = chance_rates(weak_lookups);
        let mut chance = take_chance_matches(&mut found, rates);
        suspects.extend(found.split_off(found.len().min(MAX_CHECKS * 2)));
        if request.emulate {
            emulate(&source, &code, &original, &mut found, &mut notes);
            // A value dropped as a chance match inside another check's range is a check after all when the image's
            // own routine computes it.
            emulate(&source, &code, &original, &mut suspects, &mut notes);
            found.extend(suspects.extract_if(.., |suspect| suspect.emulated));
            emulate(&source, &code, &original, &mut chance, &mut notes);
            found.extend(chance.extract_if(.., |check| check.emulated));
            found.sort_by(|a, b| b.score.total_cmp(&a.score).then(a.field.cmp(&b.field)));
        }
        chance_notes(&chance, rates, request.emulate, &mut notes);
        suspects.extend(chance);
        let checks_total = found.len();
        suspects.extend(found.split_off(found.len().min(MAX_CHECKS)));
        if checks_total > MAX_CHECKS {
            notes.push(format!("{} lower-scored checks omitted", checks_total - MAX_CHECKS));
        }
        for routine in &code.routines {
            if !found.iter().any(|check| check.algorithm.is_some_and(|algorithm| routine.admits(algorithm))) {
                notes.push(format!(
                    "{} at {:#x} holds {} code, but no check of that kind was identified: a value it computes may be \
                     stored inside a found check's range, and fixing that check would then cover a stale value",
                    routine.name.as_deref().unwrap_or("a routine"),
                    routine.address,
                    routine.families.iter().copied().collect::<Vec<_>>().join(", ")
                ));
            }
        }
        let pe_field =
            (source.binary.format == Format::Pe).then(|| pe_checksum_offset(source.binary.file_bytes())).flatten();
        let receipt = self.patch_receipt().ok();

        let mut project = Arc::clone(self);
        let mut writes = Vec::new();
        let mut transition: Option<(Arc<()>, Arc<()>)> = None;
        if let Some(&unknown) = request.ids.iter().find(|&&id| id >= found.len() + usize::from(pe_field.is_some())) {
            return Err(ApiError::Invalid(format!("no check with id {unknown}")));
        }
        // By default only checks with independent evidence are written: confirmed by emulation, or a stored value or
        // range bound the code references. Anything else is fixed only when its id is given.
        let chosen: Vec<bool> =
            found
                .iter()
                .enumerate()
                .map(|(index, found)| {
                    if request.ids.is_empty() {
                        found.emulated || found.code_bound
                    } else {
                        request.ids.contains(&index)
                    }
                })
                .collect();
        let order = fix_order(&found, &chosen).map_err(ApiError::Invalid)?;
        let tokens = match (request.fix, &request.source_sha256, &request.expected_revision) {
            (false, ..) => None,
            (true, Some(source_sha256), Some(revision)) => Some((source_sha256.clone(), revision.clone())),
            (true, ..) => {
                return Err(ApiError::Invalid(
                    "fix requires source_sha256 and expected_revision from this tool's receipt (or list_patches)"
                        .into(),
                ));
            }
        };
        // Plan: every write is validated (admission, preimage, overlapping records, record budget) before any is
        // committed. Values of dependent checks are computed as the writes before them land.
        let existing = if receipt.is_some() { self.list_patches()? } else { Vec::new() };
        let mut planned = Vec::new();
        for &index in &order {
            let check = &found[index];
            let field_end = check.field + width(check) as u64;
            let stored = read(&original.memory, check.field, field_end)
                .map(<[u8]>::to_vec)
                .ok_or_else(|| ApiError::Invalid(format!("check {index}: its stored value is not in the image")))?;
            let previous = existing.iter().find(|patch| {
                let length = patch.original_hex.len() as u64 / 2;
                patch.address < field_end && check.field < patch.address + length
            });
            if let Some(patch) = previous
                && (patch.address != check.field || patch.original_hex.len() / 2 != width(check))
            {
                let message = format!(
                    "check {index}: the patch at {:#x} overlaps the stored value at {:#x} without matching it exactly; \
                     revert or adjust that patch first",
                    patch.address, check.field
                );
                if request.fix && receipt.is_some() {
                    return Err(ApiError::Invalid(message));
                }
                notes.push(message);
            }
            if receipt.is_some()
                && let Err(error) = source.check_patch_admission(check.field, width(check), true)
            {
                let message = format!("check {index}: the stored value cannot be patched: {error}");
                // A preview reports what it cannot write instead of failing the whole report.
                if request.fix {
                    return Err(ApiError::Invalid(message));
                }
                notes.push(message);
                continue;
            }
            planned.push((index, stored, previous.cloned()));
        }
        let new_records = planned.iter().filter(|(_, _, previous)| previous.is_none()).count();
        if request.fix && existing.len() + new_records > crate::MAX_ACTIVE_PATCHES {
            return Err(ApiError::Invalid("the fix would exceed the active patch budget".into()));
        }
        let mut revision = tokens.as_ref().map(|(_, revision)| revision.clone());
        let mut applied: Vec<(u64, Option<crate::BytePatch>)> = Vec::new();
        let mut failure = None;
        // The image as the planned writes leave it, whether or not they are committed: each later value is computed
        // over the earlier ones, so a preview shows what a fix would write.
        let mut image = Draft::new(&project.binary);
        let mut written: Vec<(u64, Vec<u8>)> = Vec::new();
        for (index, original, previous) in planned {
            let check = &found[index];
            let current_image = image.view();
            let field_end = check.field + width(check) as u64;
            let (Some(current), Some(desired)) = (
                read(&current_image.memory, check.field, field_end).map(<[u8]>::to_vec),
                compute(check, &current_image, project.binary.big_endian),
            ) else {
                continue;
            };
            if current == desired {
                continue;
            }
            // A value written over a range that holds another check's stale value would be wrong as soon as that
            // value is corrected (an inner check not chosen, or chosen but itself blocked): name it, write nothing.
            let big_endian = project.binary.big_endian;
            let stale_inner = found
                .iter()
                .enumerate()
                .filter(|&(other, inner)| other != index && covers(check, inner))
                .find(|(_, inner)| stale(inner, &current_image, big_endian));
            if let Some((other, inner)) = stale_inner {
                let inner = format!("check {other} ({}) at {:#x}", algorithm_name(inner), inner.field);
                notes.push(format!("check {index} at {:#x} was not fixed: its range covers {inner}", check.field));
                writes.push(FixWrite {
                    check: index,
                    address: check.field,
                    current_hex: hex(&current),
                    replacement_hex: hex(&desired),
                    current_value: field_value(&current, check.endian),
                    replacement_value: field_value(&desired, check.endian),
                    action: "blocked",
                    detail: Some(format!(
                        "its range covers {inner}, which no longer matches its own range and is not being corrected; \
                         fix it first (pass its id), or this value would be computed over a stale one"
                    )),
                    device_check: None,
                });
                continue;
            }
            // A dropped match is mostly chance on the covered bytes and has no id to fix it by, so it only warns, and
            // only when the image holds code for its algorithm.
            let credible = |inner: &&Found| {
                inner.algorithm.is_some_and(|algorithm| code.routines.iter().any(|r| r.admits(algorithm)))
            };
            if let Some(inner) = suspects
                .iter()
                .filter(credible)
                .find(|inner| covers(check, inner) && stale(inner, &current_image, big_endian))
            {
                notes.push(format!(
                    "check {index} at {:#x} covers a {} value at {:#x} over {:#x}..{:#x} that matched in the original \
                     image but was not kept as a check and no longer matches; if it is a check, correct it first, then \
                     fix check {index} again",
                    check.field,
                    algorithm_name(inner),
                    inner.field,
                    inner.range.0,
                    inner.range.1
                ));
            }
            // The device's own routine over the range as the earlier writes leave it, run on this (unfixed) image.
            // Not for an image that takes no patches: nothing is written.
            let device =
                (request.emulate && receipt.is_some()).then(|| device_check(self, check, &current_image, &written));
            if let Some(DeviceCheck { status: "disagrees", detail }) = &device {
                notes.push(format!("check {index} at {:#x}: the image's own routine disagrees: {detail}", check.field));
            }
            image.write(check, &desired);
            written.push((check.field, desired.clone()));
            // The original bytes are correct again: remove the record at the value, which covers exactly its bytes
            // (anything else was refused above).
            let revert = desired == original;
            let mut write = FixWrite {
                check: index,
                address: check.field,
                current_hex: hex(&current),
                replacement_hex: hex(&desired),
                current_value: field_value(&current, check.endian),
                replacement_value: field_value(&desired, check.endian),
                action: if revert { "revert" } else { "patch" },
                detail: None,
                device_check: device,
            };
            if receipt.is_none() {
                write.action = "unsupported";
                write.detail = Some("this image does not take byte patches".into());
            }
            if let (Some((source_sha256, _)), Some(expected), true) = (&tokens, &revision, receipt.is_some()) {
                let outcome = if revert {
                    project.revert_patch_reviewed(check.field, source_sha256, expected)
                } else {
                    project.patch_bytes_reviewed(check.field, &original, &desired, true, source_sha256, expected)
                };
                match outcome {
                    Ok(outcome) => {
                        transition = Some(match transition {
                            None => (outcome.before_annotation_revision, outcome.after_annotation_revision),
                            Some((before, _)) => (before, outcome.after_annotation_revision),
                        });
                        revision = Some(outcome.receipt.revision_sha256.clone());
                        project = outcome.project;
                        applied.push((check.field, previous));
                    }
                    Err(error) => {
                        failure = Some(format!("check {index} at {:#x}: {error}", check.field));
                        break;
                    }
                }
            }
            writes.push(write);
        }
        if let Some(failure) = failure {
            // Undo the writes already committed, newest first, restoring each value's previous record.
            let (source_sha256, _) = tokens.as_ref().expect("fix tokens");
            let mut restored = true;
            for (address, previous) in applied.into_iter().rev() {
                let Some(expected) = revision.clone() else { break };
                let outcome = match previous {
                    None => project.revert_patch_reviewed(address, source_sha256, &expected),
                    Some(patch) => project.patch_bytes_reviewed(
                        address,
                        &unhex(&patch.original_hex),
                        &unhex(&patch.replacement_hex),
                        patch.allow_data,
                        source_sha256,
                        &expected,
                    ),
                };
                match outcome {
                    Ok(outcome) => {
                        revision = Some(outcome.receipt.revision_sha256.clone());
                        project = outcome.project;
                    }
                    Err(_) => restored = false,
                }
            }
            let state = if restored { "earlier writes were undone" } else { "earlier writes could not all be undone" };
            return Err(ApiError::Invalid(format!("fix failed at {failure}; {state}")));
        }
        let planned_image = image.view();
        for (index, check) in found.iter().enumerate().filter(|(index, _)| !chosen[*index]) {
            let field_end = check.field + width(check) as u64;
            let (Some(current), Some(desired)) = (
                read(&planned_image.memory, check.field, field_end).map(<[u8]>::to_vec),
                compute(check, &planned_image, project.binary.big_endian),
            ) else {
                continue;
            };
            if current != desired {
                writes.push(FixWrite {
                    check: index,
                    address: check.field,
                    current_hex: hex(&current),
                    replacement_hex: hex(&desired),
                    current_value: field_value(&current, check.endian),
                    replacement_value: field_value(&desired, check.endian),
                    action: "preview_only",
                    detail: Some(
                        "not confirmed by emulation and no code references its value or range; pass its id to fix it"
                            .into(),
                    ),
                    device_check: None,
                });
            }
        }
        if pe_field.is_some() && request.fix && request.ids.contains(&found.len()) {
            notes.push("the PE CheckSum is written by export_image with pe_checksum: true, not as a patch".into());
        }

        // Measure every check on the (possibly fixed) effective image.
        let effective = Draft::new(&project.binary);
        let effective = effective.view();
        let mut checks = Vec::new();
        for (index, check) in found.iter().enumerate() {
            let Some(algorithm) = check.algorithm else { continue };
            let field_end = check.field + algorithm.width() as u64;
            let stored = read(&effective.memory, check.field, field_end).map(<[u8]>::to_vec).unwrap_or_default();
            let computed = compute(check, &effective, project.binary.big_endian).unwrap_or_default();
            let depends_on = (0..found.len())
                .filter(|&other| other != index)
                .filter(|&other| covers(check, &found[other]))
                .collect();
            checks.push(IntegrityCheck {
                id: index,
                algorithm: algorithm.name(),
                parameters: algorithm.parameters(),
                space: if check.load { "load" } else { "memory" },
                stored: StoredField {
                    address: check.field_load.filter(|_| check.load).unwrap_or(check.field),
                    size: algorithm.width(),
                    endian: check.endian.name(),
                },
                ranges: vec![CoveredRange { start: check.range.0, end: check.range.1 }],
                valid: stored == computed,
                stored_hex: hex(&stored),
                computed_hex: hex(&computed),
                stored_value: field_value(&stored, check.endian),
                computed_value: field_value(&computed, check.endian),
                confidence: confidence(check.score),
                score: (check.score * 100.0).round() / 100.0,
                confirmed_by_emulation: check.emulated,
                evidence: check.evidence.clone(),
                depends_on,
                alternatives: check.alternatives,
            });
        }
        if let Some(field) = pe_field {
            let bytes = project.binary.file_bytes();
            let stored = &bytes[field..field + 4];
            let computed = pe_checksum(bytes, field).to_le_bytes();
            checks.push(IntegrityCheck {
                id: found.len(),
                algorithm: "pe_checksum",
                parameters: serde_json::json!({
                    "description": "PE optional-header CheckSum: folded 16-bit sum of the file with the field as \
                                    zero, plus the file length; Windows checks it only for drivers and boot images"
                }),
                space: "file",
                stored: StoredField { address: field as u64, size: 4, endian: "little" },
                ranges: vec![CoveredRange { start: 0, end: bytes.len() as u64 }],
                valid: stored == computed || stored == [0; 4],
                stored_hex: hex(stored),
                computed_hex: hex(&computed),
                stored_value: field_value(stored, Endian::Little),
                computed_value: field_value(&computed, Endian::Little),
                confidence: "high",
                score: 0.95,
                confirmed_by_emulation: false,
                evidence: vec!["PE header field; zero means not set".into()],
                depends_on: Vec::new(),
                alternatives: 0,
            });
        }
        if code.routines.is_empty() && notes.iter().all(|note| !note.starts_with("no code evidence")) {
            notes.push("no CRC tables or polynomial literals referenced by code".into());
        }
        let invalid = checks.iter().filter(|check| !check.valid).count();
        let routines = code
            .routines
            .iter()
            .map(|routine| RoutineRow {
                address: routine.address,
                name: routine.name.clone(),
                algorithms: routine
                    .families
                    .iter()
                    .flat_map(|family| family_algorithms(family).iter().map(|algorithm| algorithm.name()))
                    .collect(),
                evidence: routine.evidence.clone(),
                callers: routine.callers.clone(),
                inferred_range: routine.inferred_end.map(|end| CoveredRange { start: routine.address, end }),
            })
            .collect();
        let container_streams: Vec<ContainerStream> = streams
            .into_iter()
            .map(|stream| {
                let mut report = stream.report;
                report.check = stream.found.and_then(|found| {
                    checks.iter().find(|check| check.stored.address == found.field).map(|check| check.id)
                });
                report
            })
            .collect();
        // The largest decoded image first: the application rather than an updater beside it.
        let decodable: Vec<&ContainerStream> =
            container_streams.iter().filter(|stream| stream.open_as_raw.is_some()).collect();
        let next = decodable.iter().max_by_key(|stream| stream.decoded_size).and_then(|stream| {
            let selector = stream.open_as_raw.as_ref()?;
            let others = match decodable.len() - 1 {
                0 => String::new(),
                more => format!("; container_streams lists {more} more with their selectors"),
            };
            Some(format!(
                "this file holds a compressed image ({} bytes at file offset {:#x}, {} decoded): its checksum routines \
                 are in the decoded code, so run integrity_checks with \"raw\": {selector} (and the same selector for \
                 list_functions, decompile, ...){others}",
                stream.compressed_length, stream.stream_offset, stream.decoded_size
            ))
        });
        let applied = transition.is_some();
        let receipt = if applied { project.patch_receipt().ok() } else { receipt };
        Ok(IntegrityOutcome {
            report: IntegrityReport {
                checks,
                checks_total: checks_total + usize::from(pe_field.is_some()),
                invalid,
                routines,
                search: stats,
                fix: FixReport { applied, writes },
                receipt,
                notes,
                container_streams,
                next,
            },
            project,
            transition,
        })
    }
}
