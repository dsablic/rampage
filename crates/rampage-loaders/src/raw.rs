use std::ops::Range;

use rampage_arch::Arch;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::raw_scatter::VectorTableBytes;
use crate::{LoadError, Perms, Section, SectionKind, Segment};

/// Input cap for Sleigh-decoded profiles (every profile except the natively decoded Cortex-M and MIPS ones).
pub const MAX_RAW_BYTES: usize = 128 * 1024;
/// Input cap for the natively decoded profiles. Cortex-M flash images are typically 256 KiB to 2 MiB, but external
/// flash images (QSPI/FlexSPI, DSP updates) run to tens of MiB; the analyses over the image keep their own work
/// budgets (the base vote reads at most 1 Mi words, pointer-table and discovery caps), so the cap bounds memory.
pub const MAX_RAW_NATIVE_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_RAW_SEEDS: usize = 8192;
/// Regions one Raw project maps, the primary one included.
pub const MAX_RAW_REGIONS: usize = 16;
const IDENTITY_SCHEMA: &str = "rampage-raw-interpretation-v7";

/// Closed set of Raw ordinary-Project profiles, admitted family by family on Project-level evidence.
/// Every row must equal the verified native translator's metadata; the decoder factory checks this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawProfile {
    Msp430,
    Avr8,
    Mos6502,
    I8051,
    Pic16,
    SuperH2,
    V850,
    Tricore,
    Xtensa,
    Z80,
    Hcs12,
    Mc6805,
    Cr16c,
    Ebpf,
    Loongarch64,
    Hexagon,
    /// Little-endian ARMv6-M/ARMv7-M Thumb. Decoded by rampage's native ARM decoder with every byte in Thumb
    /// mode, not by a Sleigh translator; see [`RawProfile::native_decoder`].
    CortexM,
    /// Big-endian MIPS32 (o32), decoded by rampage's native MIPS decoder: boot ROMs, bootloaders and bare-metal
    /// router and camera firmware.
    Mips32Be,
    /// Little-endian MIPS32 (o32), decoded natively, as [`RawProfile::Mips32Be`].
    Mips32Le,
    /// Little-endian A-profile ARM (ARMv7-A and earlier) in A32 (ARM) state, decoded by rampage's native ARM
    /// decoder as ARM ELF code is: bootloaders such as U-Boot and other bare-metal application-processor code.
    /// Code reached through a mode switch (`blx`, a Thumb handler literal) is read as Thumb.
    ArmA32,
    /// Little-endian A/R-profile ARM (ARMv7-A/R, ARMv8 AArch32) starting in Thumb state: Thumb-2 builds of
    /// application-processor and Cortex-R firmware, which use `mrc p15`, `cps` and banked registers and switch to
    /// A32 through `blx` and the exception vectors. Every byte not known to be A32 is read as Thumb; decoded natively.
    ArmT32,
}

/// Which decoder serves a Raw profile's discovery, listing and search.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RawDecoder {
    /// The bundled Sleigh translator of `language_id`, whose metadata must equal the profile's facts.
    Sleigh,
    /// rampage's native decoder for `arch`, with the whole mapped range in Thumb mode.
    NativeThumb,
    /// rampage's native decoder for `arch` (MIPS32, Xtensa), with no mode to choose.
    Native,
}

struct RawProfileFacts {
    profile: RawProfile,
    language_id: &'static str,
    arch: Arch,
    big_endian: bool,
    code_big_endian: bool,
    code_space: RawCodeSpace,
    parallel_helper: Option<&'static str>,
    decoder: RawDecoder,
}

const fn space(
    name: &'static str,
    address_size: u8,
    word_size: u8,
    highest_byte: u64,
    instruction_alignment: u8,
) -> RawCodeSpace {
    RawCodeSpace { name, address_size, word_size, highest_byte, instruction_alignment }
}

const fn facts(
    profile: RawProfile,
    language_id: &'static str,
    arch: Arch,
    big_endian: bool,
    code_space: RawCodeSpace,
) -> RawProfileFacts {
    RawProfileFacts {
        profile,
        language_id,
        arch,
        big_endian,
        code_big_endian: big_endian,
        code_space,
        parallel_helper: None,
        decoder: RawDecoder::Sleigh,
    }
}

const HEXAGON_PARALLEL_HELPER: &str = "ghidra.app.util.viewer.field.HexagonParallelInstructionHelper";

// Indexed by discriminant. Encoded address size and word units are not C-pointer defaults or cross-translator
// space IDs; alignments are the SLA's declared instruction alignment, not the shortest encoding.
// The Cortex-M row's code space is ARM8_le.sla's `ram` space; no Sleigh translator decodes that profile.
const PROFILE_FACTS: [RawProfileFacts; 21] = [
    facts(RawProfile::Msp430, "TI_MSP430:LE:16:default", Arch::Msp430, false, space("RAM", 2, 1, 0xffff, 2)),
    facts(RawProfile::Avr8, "avr8:LE:16:default", Arch::Avr8, false, space("code", 2, 2, 0x1ffff, 2)),
    facts(RawProfile::Mos6502, "6502:LE:16:default", Arch::Mos6502, false, space("RAM", 2, 1, 0xffff, 1)),
    facts(RawProfile::I8051, "8051:BE:16:default", Arch::I8051, true, space("CODE", 2, 1, 0xffff, 1)),
    facts(RawProfile::Pic16, "PIC-16:LE:16:PIC-16", Arch::Pic16, false, space("CODE", 2, 2, 0x1ffff, 2)),
    facts(RawProfile::SuperH2, "SuperH:BE:32:SH-2", Arch::Sh2, true, space("ram", 4, 1, 0xffff_ffff, 1)),
    facts(RawProfile::V850, "V850:LE:32:default", Arch::V850, false, space("ram", 4, 1, 0xffff_ffff, 2)),
    facts(RawProfile::Tricore, "tricore:LE:32:default", Arch::Tricore, false, space("ram", 4, 1, 0xffff_ffff, 2)),
    RawProfileFacts {
        decoder: RawDecoder::Native,
        ..facts(RawProfile::Xtensa, "Xtensa:LE:32:default", Arch::Xtensa, false, space("ram", 4, 1, 0xffff_ffff, 1))
    },
    facts(RawProfile::Z80, "z80:LE:16:default", Arch::Z80, false, space("ram", 2, 1, 0xffff, 1)),
    facts(RawProfile::Hcs12, "HCS-12:BE:24:default", Arch::Hcs12, true, space("RAM", 3, 1, 0xff_ffff, 1)),
    facts(RawProfile::Mc6805, "6805:BE:16:default", Arch::Mc6805, true, space("RAM", 2, 1, 0xffff, 1)),
    facts(RawProfile::Cr16c, "CR16C:LE:16:default", Arch::Cr16c, false, space("ram", 4, 1, 0xffff_ffff, 2)),
    facts(RawProfile::Ebpf, "eBPF:LE:64:default", Arch::Ebpf, false, space("ram", 8, 1, u64::MAX, 1)),
    facts(RawProfile::Loongarch64, "Loongarch:LE:64:lp64d", Arch::Loongarch64, false, space("ram", 8, 1, u64::MAX, 4)),
    RawProfileFacts {
        parallel_helper: Some(HEXAGON_PARALLEL_HELPER),
        ..facts(RawProfile::Hexagon, "Hexagon:LE:32:default", Arch::Hexagon, false, space("ram", 4, 1, 0xffff_ffff, 4))
    },
    RawProfileFacts {
        decoder: RawDecoder::NativeThumb,
        ..facts(RawProfile::CortexM, "ARM:LE:32:Cortex", Arch::Arm, false, space("ram", 4, 1, 0xffff_ffff, 2))
    },
    RawProfileFacts {
        decoder: RawDecoder::Native,
        ..facts(RawProfile::Mips32Be, "MIPS:BE:32:default", Arch::Mips, true, space("ram", 4, 1, 0xffff_ffff, 4))
    },
    RawProfileFacts {
        decoder: RawDecoder::Native,
        ..facts(RawProfile::Mips32Le, "MIPS:LE:32:default", Arch::Mips, false, space("ram", 4, 1, 0xffff_ffff, 4))
    },
    RawProfileFacts {
        decoder: RawDecoder::Native,
        ..facts(RawProfile::ArmA32, "ARM:LE:32:v7", Arch::Arm, false, space("ram", 4, 1, 0xffff_ffff, 4))
    },
    // Ghidra's name for ARMv8 AArch32 with Thumb as the starting state; it decodes ARMv7-A/R Thumb-2 too.
    RawProfileFacts {
        decoder: RawDecoder::Native,
        ..facts(RawProfile::ArmT32, "ARM:LE:32:v8T", Arch::Arm, false, space("ram", 4, 1, 0xffff_ffff, 2))
    },
];

impl RawProfile {
    pub const ALL: [RawProfile; PROFILE_FACTS.len()] = {
        let mut all = [RawProfile::Msp430; PROFILE_FACTS.len()];
        let mut index = 0;
        while index < PROFILE_FACTS.len() {
            all[index] = PROFILE_FACTS[index].profile;
            index += 1;
        }
        all
    };

    fn facts(self) -> &'static RawProfileFacts {
        &PROFILE_FACTS[self as usize]
    }

    pub fn from_language_id(language: &str) -> Result<Self, LoadError> {
        PROFILE_FACTS
            .iter()
            .find(|facts| facts.language_id == language)
            .map(|facts| facts.profile)
            .ok_or_else(|| LoadError::Unsupported(format!("Raw profile {language:?}")))
    }

    pub fn language_id(self) -> &'static str {
        self.facts().language_id
    }

    /// Real identity without a legacy pointer width or native decoder, never an existing-architecture alias.
    pub fn arch(self) -> Arch {
        self.facts().arch
    }

    /// Translator data byte order.
    pub fn big_endian(self) -> bool {
        self.facts().big_endian
    }

    /// Default code-space byte order.
    pub fn code_big_endian(self) -> bool {
        self.facts().code_big_endian
    }

    /// Declared processor-spec parallel helper; helper-gated instructions still serialize unknown flow.
    pub fn parallel_helper(self) -> Option<&'static str> {
        self.facts().parallel_helper
    }

    /// Closed profile facts. The decoder factory must check these against its verified translator.
    pub fn code_space(self) -> RawCodeSpace {
        self.facts().code_space
    }

    /// Whether rampage's native decoder for [`Self::arch`] serves this profile (Cortex-M with the whole mapped range
    /// in Thumb mode, or MIPS32) instead of a Sleigh translator. Such a profile has typed operands, data references
    /// and a pointer width; the others have none of these.
    pub fn native_decoder(self) -> bool {
        self.facts().decoder != RawDecoder::Sleigh
    }

    /// Whether the profile is MIPS32: the entry defaults to the base address (a boot ROM's reset vector).
    pub fn mips(self) -> bool {
        matches!(self, RawProfile::Mips32Be | RawProfile::Mips32Le)
    }

    /// Whether the profile is an ARMv6-M/ARMv7-M(E) processor: all code Thumb, no A32 state, the M-profile
    /// instruction set and a Cortex-M vector table.
    pub fn m_profile(self) -> bool {
        self == RawProfile::CortexM
    }

    /// Whether the profile is A/R-profile 32-bit ARM, A32 and Thumb with interworking: `ARM:LE:32:v7` starts in
    /// A32, `ARM:LE:32:v8T` in Thumb. Its vector table is eight branch instructions.
    pub fn a_profile(self) -> bool {
        matches!(self, RawProfile::ArmA32 | RawProfile::ArmT32)
    }

    /// Whether code not known to be otherwise is Thumb (Cortex-M, `ARM:LE:32:v8T`): an entry or seed with bit 0 set
    /// names the Thumb code at the even address.
    pub fn starts_in_thumb(self) -> bool {
        matches!(self, RawProfile::CortexM | RawProfile::ArmT32)
    }

    /// Largest admitted input: 64 MiB for the natively decoded profiles, 128 KiB for Sleigh-decoded ones.
    pub fn max_bytes(self) -> usize {
        if self.native_decoder() { MAX_RAW_NATIVE_BYTES } else { MAX_RAW_BYTES }
    }
}

impl Serialize for RawProfile {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.language_id())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RawCodeSpace {
    pub name: &'static str,
    pub address_size: u8,
    pub word_size: u8,
    pub highest_byte: u64,
    pub instruction_alignment: u8,
}

#[derive(Debug, Clone)]
pub struct RawCodeOptions {
    pub profile: RawProfile,
    pub base: u64,
    pub entry: Option<u64>,
    pub seeds: Vec<u64>,
    /// Cortex-M only: the code-space byte address of a vector table to read the initial SP and handler words
    /// from. Accepted handlers become the entry (Reset, unless `entry` is given) and seeds.
    pub vector_table: Option<u64>,
    /// With `vector_table` at the base (`"vector_table": true`): when no reset table is there, read an i.MX RT boot
    /// header and search the image's first 64 KiB for one. An address given explicitly is read there only.
    pub vector_table_search: bool,
    /// Cortex-M only: scan the image for tables of Thumb code pointers. Targets of accepted tables become seeds.
    pub pointer_tables: bool,
}

/// Instructions read from the reset path for [`a_profile_hint`].
const A_PROFILE_SCAN_INSTRUCTIONS: usize = 64;

/// A warning when the straight-line code at `start` (up to the first unconditional branch or return, at most 64
/// instructions) holds Thumb instructions only an A/R-profile processor has (MRC/MCR to CP15, CPS with a mode,
/// SRS/RFE, banked-register MRS/MSR, ...): the image is then Cortex-A/R code read with the Cortex-M profile.
fn a_profile_hint(primary: &[u8], base: u64, start: u64) -> Option<String> {
    let mut at = usize::try_from(start.checked_sub(base)?).ok()?;
    let halfword = |at: usize| primary.get(at..at + 2).map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]));
    let mut found: Vec<String> = Vec::new();
    for _ in 0..A_PROFILE_SCAN_INSTRUCTIONS {
        let Some(first) = halfword(at) else { break };
        let wide = rampage_arch::aarch32::is_wide(first);
        let second = if wide { halfword(at + 2) } else { None };
        if let Some(mnemonic) = rampage_arch::aarch32::a_profile_system(first, second)
            && found.len() < 3
        {
            found.push(format!("{mnemonic} at {:#x}", base + at as u64));
        }
        // An unconditional B, BX, POP {..., pc} or B.W ends the straight-line path: literal pools may follow.
        let ends = match second {
            None => first >> 11 == 0b11100 || first & 0xff80 == 0x4700 || first & 0xff00 == 0xbd00,
            Some(second) => first & 0xf800 == 0xf000 && second & 0xd000 == 0x9000,
        };
        if ends {
            break;
        }
        at += if wide { 4 } else { 2 };
    }
    if found.is_empty() {
        return None;
    }
    Some(format!(
        "the code at {start:#x} uses {}, which only A/R-profile (Cortex-A/R) processors have: this looks like \
         Cortex-A/R code, not Cortex-M. Reopen it with the `cortex-a-thumb` profile (ARM:LE:32:v8T), which reads \
         A/R-profile Thumb-2 and follows its switches to A32, or A32 (ARM-state) code with `arm` (ARM:LE:32:v7)",
        found.join(", ")
    ))
}

/// Every code region's range, ascending.
fn code_ranges(regions: &[RawRegionInfo]) -> Vec<Range<u64>> {
    let mut ranges: Vec<Range<u64>> =
        regions.iter().filter(|region| region.kind == RawRegionKind::Code).map(RawRegionInfo::range).collect();
    ranges.sort_by_key(|range| range.start);
    ranges
}

/// The Thumb parts of the code regions when each mark's state (`true` for Thumb) holds from it to the next mark,
/// and `default` before the first in each region: a start known to be Thumb (A32) is read so until another start
/// says otherwise, as ELF function symbols mark a function's state up to the next one.
fn mode_ranges(
    regions: &[RawRegionInfo],
    marks: &std::collections::BTreeMap<u64, bool>,
    default: bool,
) -> Vec<Range<u64>> {
    let mut ranges: Vec<Range<u64>> = Vec::new();
    for code in code_ranges(regions) {
        let mut thumb = marks.get(&code.start).copied().unwrap_or(default);
        let mut from = code.start;
        let push = |ranges: &mut Vec<Range<u64>>, range: Range<u64>| match ranges.last_mut() {
            Some(last) if last.end == range.start => last.end = range.end,
            _ if range.is_empty() => {}
            _ => ranges.push(range),
        };
        for (&at, &mark) in marks.range(code.start + 1..code.end) {
            if mark != thumb {
                if thumb {
                    push(&mut ranges, from..at);
                }
                thumb = mark;
                from = at;
            }
        }
        if thumb {
            push(&mut ranges, from..code.end);
        }
    }
    ranges
}

/// What an additional region holds, which fixes its permissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RawRegionKind {
    /// Executable bytes the program does not write (flash, or a stage copied to RAM and then run): `r-x`.
    /// Discovery seeds may lie here, and on Cortex-M its literal pools fold as constants.
    Code,
    /// Constant bytes: `r--`.
    Data,
    /// Memory the program writes: `rw-`. With bytes they are initial values, never constants; without bytes it
    /// is zero-filled or uninitialised RAM, or memory-mapped I/O.
    Ram,
}

impl RawRegionKind {
    fn name(self) -> &'static str {
        match self {
            RawRegionKind::Code => "code",
            RawRegionKind::Data => "data",
            RawRegionKind::Ram => "ram",
        }
    }

    fn perms(self) -> Perms {
        Perms { read: true, write: self == RawRegionKind::Ram, execute: self == RawRegionKind::Code }
    }
}

/// The ARMv6-M/ARMv7-M architectural SRAM region, 0x20000000 to 0x3fffffff: every M-profile core maps RAM there.
pub const CORTEX_M_SRAM: Range<u64> = 0x2000_0000..0x4000_0000;

/// Why a region's `writable` is what it is, when not simply its kind's: a writable code region is one the program
/// stores into, so the decompiler must not fold its reads into the bytes it held when the image was taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RawWritableReason {
    /// The request said so (`writable`, either way).
    Stated,
    /// Cortex-M: the primary region is mapped in the architectural SRAM region (0x20000000 to 0x3fffffff), so the
    /// image runs from RAM.
    RamAddress,
    /// Cortex-M: the primary region holds decoded bytes and discovered code stores into it through addresses it
    /// loads from its literal pools, so the image was decoded into the memory it runs from.
    Stores,
}

/// Where a region's bytes came from, as the opener states it. Reported with the region and bound by the
/// interpretation identity; the loader itself reads no file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RawRegionSource {
    /// `length` bytes at `offset` of the opened file, mapped as they are.
    FileRange { offset: u64, length: u64 },
    /// The output of a decoder provider over `length` bytes at `offset` of the opened file. `receipt` is the
    /// provider's receipt (codec, parameters, source-range and output hashes); the decoded bytes exist only in
    /// memory.
    Decoded { offset: u64, length: u64, receipt: serde_json::Value },
    /// A contiguous run of data records of an Intel HEX or S-record file or a load stream (at `offset` of the
    /// file); the address comes from the records. Runs merged to fit the region cap hold their gaps zero-filled.
    Records {
        format: crate::raw_records::RawRecordFormat,
        #[serde(skip_serializing_if = "Option::is_none")]
        offset: Option<u64>,
    },
    /// A copy of `length` bytes at `offset` of the earlier backed region named `region` (`raw.code` for the
    /// primary one, decoded bytes included), mapped at this region's base: code or data a program copies to its
    /// run address. The opener passes no bytes; admission copies them.
    Slice { region: String, offset: u64, length: u64 },
    /// Mapped from `scatter_load.copies[copy]`: a copy of `offset` onwards in the region named `region`, or a
    /// zero fill (no region, no bytes) the reset code made.
    ScatterLoad {
        copy: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        region: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        offset: Option<u64>,
    },
    /// No bytes: zero-filled or uninitialised RAM, or memory-mapped I/O.
    Unbacked,
    /// No bytes: SRAM below the accepted vector table's initial SP (the stack, and the variables and heap under
    /// it), from the start of the 16 MiB block holding the SP, where no other region maps it.
    InitialSp {
        #[serde(serialize_with = "rampage_arch::hex::address")]
        initial_sp: u64,
    },
    /// Segment `segment` of the ESP app image at `image_offset` of the opened file, whose `length` bytes lie at
    /// `offset`; the load address comes from the segment header.
    EspSegment { image_offset: u64, segment: usize, offset: u64, length: u64 },
}

/// One additional region of a Raw project: an analyst-stated mapping of `bytes`, or of `size` unbacked bytes.
#[derive(Debug, Clone)]
pub struct RawRegion {
    pub kind: RawRegionKind,
    /// Code-space byte address of the first byte.
    pub base: u64,
    /// Mapped byte count; equal to the byte count when `bytes` is given.
    pub size: u64,
    /// The region's bytes; `None` only for an unbacked [`RawRegionKind::Ram`] region.
    pub bytes: Option<Vec<u8>>,
    pub source: RawRegionSource,
    /// The analyst's statement that the program writes the region (`true`) or does not (`false`); `None` takes the
    /// kind's default (only `ram` is written; Cortex-M code mapped in SRAM too). Only a `code` region may differ from
    /// its kind: a `data` region the program writes is `ram`, and a `ram` region it does not write is `data`.
    pub writable: Option<bool>,
}

/// A record file's facts that are not region bytes.
#[derive(Debug, Clone, Copy)]
pub struct RawRecordFacts {
    pub format: crate::raw_records::RawRecordFormat,
    pub data_records: usize,
    pub start_address: Option<u64>,
    /// Bytes after the end record that are no record, ignored.
    pub trailing_bytes: usize,
    /// For a load stream: the file offset of the next valid stream in the trailing bytes, when there is one.
    pub next_stream_offset: Option<u64>,
    /// Gaps between runs zero-filled to merge them under the region cap, and their bytes.
    pub gaps_filled: usize,
    pub gap_bytes: u64,
}

/// Everything one Raw project maps: the primary code region of `options`, further regions, and record facts.
#[derive(Debug, Clone)]
pub struct RawImage {
    /// The primary code region's bytes, mapped at `options.base`.
    pub bytes: Vec<u8>,
    pub options: RawCodeOptions,
    /// Where the primary region's bytes came from, when the opener states it.
    pub source: Option<RawRegionSource>,
    /// Additional regions; only the natively decoded Cortex-M profile admits any.
    pub regions: Vec<RawRegion>,
    pub records: Option<RawRecordFacts>,
    /// The ESP app image the regions were read from, when the opener read one.
    pub esp: Option<crate::esp::EspImage>,
    /// Cortex-M only: follow the reset code from the entry for scatter-load copies ([`crate::raw_scatter`]).
    /// `Some(true)` also maps each well-evidenced copy at its run address; `Some(false)` reports them only;
    /// `None` does not follow.
    pub scatter_load: Option<bool>,
    /// The analyst's statement that the program writes the primary code region; `None` decides automatically
    /// (writable when mapped in SRAM, [`CORTEX_M_SRAM`]). ARM:LE:32:Cortex only, as is a region's `writable`.
    pub writable: Option<bool>,
}

/// One mapped region as admitted, the primary code region first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RawRegionInfo {
    /// The segment and section name: `raw.code` for the primary region, `raw.<kind>.<index>` for the others.
    pub name: String,
    pub kind: RawRegionKind,
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub base_address: u64,
    /// Mapped bytes.
    pub length: u64,
    /// SHA-256 of the mapped bytes; absent for an unbacked region.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<RawRegionSource>,
    /// Whether the program writes the region: `ram` always, Cortex-M `code` when stated or mapped in SRAM (and a
    /// decoded primary region the code stores into, which binary_info reports after discovery). The decompiler maps
    /// a writable code region `rwx`, so its globals are never folded to the values the image holds; its function
    /// bodies, literal pools and strings stay read-only. Segment permissions, and with them the native analysis,
    /// stay those of the kind.
    pub writable: bool,
    /// Why `writable` is what it is, when stated or found by a Cortex-M rule rather than taken from the kind.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub writable_reason: Option<RawWritableReason>,
    /// Offset of the region's bytes in the project's owned bytes.
    #[serde(skip)]
    data_offset: u64,
}

impl RawRegionInfo {
    pub fn range(&self) -> Range<u64> {
        self.base_address..self.base_address + self.length
    }

    /// Whether the decompiler maps the region executable and writable: code the program also stores into.
    pub fn writable_code(&self) -> bool {
        self.kind == RawRegionKind::Code && self.writable
    }

    /// This region marked writable for `reason`, as a report shows a verdict reached after admission.
    pub fn marked_writable(&self, reason: RawWritableReason) -> Self {
        Self { writable: true, writable_reason: Some(reason), ..self.clone() }
    }

    /// Whether the region has bytes; an unbacked region reads as nothing.
    pub fn backed(&self) -> bool {
        self.sha256.is_some()
    }

    /// The region's bytes in the project's owned bytes; empty for an unbacked region.
    pub fn data_range(&self) -> Range<usize> {
        let start = self.data_offset as usize;
        start..start + if self.backed() { self.length as usize } else { 0 }
    }

    fn segment(&self) -> Segment {
        Segment {
            name: self.name.clone(),
            address: self.base_address,
            size: self.length,
            file_offset: self.data_offset,
            file_size: if self.backed() { self.length } else { 0 },
            perms: self.kind.perms(),
        }
    }

    fn section(&self) -> Section {
        let kind = match (self.kind, self.backed()) {
            (RawRegionKind::Code, _) => SectionKind::Code,
            (RawRegionKind::Data, _) => SectionKind::ReadOnlyData,
            (RawRegionKind::Ram, true) => SectionKind::Data,
            (RawRegionKind::Ram, false) => SectionKind::UninitializedData,
        };
        Section {
            name: self.name.clone(),
            address: self.base_address,
            size: self.length,
            kind,
            file_offset: self.backed().then_some(self.data_offset),
            file_size: if self.backed() { self.length } else { 0 },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RawStartStatus {
    /// Inside a code region: used as the entry, or as a seed when `entry` or the vector table's Reset names
    /// another address.
    Accepted,
    /// Zero with no code mapped there: the record states no start address.
    Empty,
    /// Not used; `refused_reason` says why.
    Refused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RawStartRefusedReason {
    /// Outside every mapped code region.
    OutsideCode,
    /// Violates the profile's instruction alignment.
    Unaligned,
    /// Inside the vector table that was read: table words, not an instruction.
    InVectorTable,
}

/// The start-address record of a record file and the verdict on it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RawStartAddress {
    /// The record's value as written.
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub word: u64,
    pub status: RawStartStatus,
    /// The instruction it names (a Thumb bit cleared), when accepted.
    #[serde(serialize_with = "rampage_arch::hex::optional_address", skip_serializing_if = "Option::is_none")]
    pub target: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused_reason: Option<RawStartRefusedReason>,
}

/// What a record file contributed besides region bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RawRecordsEvidence {
    pub format: crate::raw_records::RawRecordFormat,
    pub data_records: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_address: Option<RawStartAddress>,
    /// Bytes after the end record that are no record (a binary blob appended to the text), ignored; for a load
    /// stream, the bytes after it (further streams).
    #[serde(skip_serializing_if = "is_zero")]
    pub trailing_bytes: usize,
    /// For a load stream: the file offset where the next valid stream in the trailing bytes starts (open it with
    /// `raw.offset` there).
    #[serde(serialize_with = "rampage_arch::hex::optional_address", skip_serializing_if = "Option::is_none")]
    pub next_stream_offset: Option<u64>,
    /// For a load stream with trailing bytes: where the next stream starts, or that none starts there, and that
    /// `file_layout` lists every stream the file holds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trailing_note: Option<String>,
    /// More runs than the region cap admits: this many gaps between the closest runs (each at most 256 KiB) were
    /// zero-filled to merge them, `gap_bytes` in all.
    #[serde(skip_serializing_if = "is_zero")]
    pub gaps_filled: usize,
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub gap_bytes: u64,
}

/// The note a load stream's trailing bytes get: where the next stream starts, and where every stream is listed.
fn trailing_note(facts: &RawRecordFacts) -> Option<String> {
    if facts.format != crate::raw_records::RawRecordFormat::LoadRecords || facts.trailing_bytes == 0 {
        return None;
    }
    Some(match facts.next_stream_offset {
        Some(next) => format!(
            "the next load stream starts at file offset {next:#x}: open it with raw.offset {next:#x} (and drop \
             raw.length or set it to that stream's size); file_layout lists every stream the file holds"
        ),
        None => "no valid load stream starts right after this one; to read past it, adjust raw.offset and raw.length \
             (file_layout lists the streams the file holds)"
            .to_owned(),
    })
}

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RawCodeImage {
    profile: RawProfile,
    base: u64,
    /// The warning [`a_profile_hint`] gave at admission.
    #[serde(skip)]
    a_profile: Option<String>,
    length: u64,
    end: u64,
    entry: Option<u64>,
    seeds: Vec<u64>,
    regions: Vec<RawRegionInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    records: Option<RawRecordsEvidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vector_table: Option<crate::raw_vectors::VectorTable>,
    /// A/R profiles: the eight exception vector slots read when vector-table seeding was requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    exception_vectors: Option<crate::raw_exceptions::ExceptionVectors>,
    /// The ranges read in Thumb state, a function of the profile, the bytes and the starts (see [`mode_ranges`]).
    #[serde(skip)]
    thumb_ranges: Vec<Range<u64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pointer_tables: Option<crate::raw_pointers::PointerTables>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scatter_load: Option<crate::raw_scatter::ScatterLoad>,
    #[serde(skip_serializing_if = "Option::is_none")]
    esp: Option<crate::esp::EspImage>,
    /// Whether scatter-load copies were followed, and mapped.
    #[serde(skip)]
    scatter_load_mode: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RawInterpretationIdentity {
    pub schema: &'static str,
    pub sha256: String,
}

#[cfg(test)]
thread_local! {
    /// Whole-image identity hashes computed on this thread.
    pub(crate) static IDENTITY_HASHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The bytes a reset-table search reads from `base` when other code regions than the primary one start within the
/// searched window (record runs: a boot header first, the table in a later run): every code region in it with the
/// gaps zero-filled, long enough to hold a whole table found at its end. `None` searches the primary region.
fn search_window(primary: &[u8], base: u64, code: &[(u64, &[u8])]) -> Option<Vec<u8>> {
    let limit = base + crate::raw_vectors::TABLE_SEARCH_BYTES + crate::raw_vectors::MAX_TABLE_BYTES;
    let others = code.iter().filter(|&&(start, _)| start > base && start < limit);
    let end = others.map(|&(start, bytes)| (start + bytes.len() as u64).min(limit)).max()?;
    let end = end.max(base + primary.len() as u64);
    let mut window = vec![0; (end - base) as usize];
    for &(start, bytes) in code {
        if start < base || start >= end {
            continue;
        }
        let at = (start - base) as usize;
        let take = bytes.len().min(window.len() - at);
        window[at..at + take].copy_from_slice(&bytes[..take]);
    }
    Some(window)
}

/// Whether a region the opener mapped is written, and why when not by its kind: as stated, or for Cortex-M code
/// mapped in SRAM, by its address (a stage that runs from RAM keeps its globals in its own bytes).
fn code_writable(
    profile: RawProfile,
    kind: RawRegionKind,
    base: u64,
    stated: Option<bool>,
) -> (bool, Option<RawWritableReason>) {
    match stated {
        Some(stated) => (stated, Some(RawWritableReason::Stated)),
        None if kind == RawRegionKind::Code && profile.m_profile() && CORTEX_M_SRAM.contains(&base) => {
            (true, Some(RawWritableReason::RamAddress))
        }
        None => (kind == RawRegionKind::Ram, None),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    rampage_arch::hex::bytes(&Sha256::digest(bytes))
}

impl RawCodeImage {
    /// Admits `image` and returns the retained facts with the project's owned bytes: the primary region's bytes
    /// followed by every other backed region's, in region order.
    pub(crate) fn admit(image: RawImage) -> Result<(Self, Vec<u8>), LoadError> {
        let RawImage {
            bytes,
            mut options,
            source,
            regions: extra,
            records,
            esp,
            scatter_load: scatter_load_mode,
            writable: primary_writable,
        } = image;
        if esp.as_ref().is_some_and(|esp| !esp.chip.xtensa())
            || (esp.is_some() && options.profile != RawProfile::Xtensa)
        {
            return Err(LoadError::Malformed("Raw ESP app images are read only with the Xtensa profile".into()));
        }
        let length = bytes.len();
        let max = options.profile.max_bytes();
        if length == 0 || length > max || options.seeds.len() > MAX_RAW_SEEDS {
            return Err(LoadError::Malformed(format!(
                "Raw {} requires 1..={} KiB and at most 8192 supplied seeds",
                options.profile.language_id(),
                max / 1024
            )));
        }
        let length = u64::try_from(length).map_err(|_| LoadError::Malformed("Raw length overflows".into()))?;
        let space = options.profile.code_space();
        let alignment = u64::from(space.instruction_alignment);
        if !options.base.is_multiple_of(alignment) {
            return Err(LoadError::Malformed("Raw base violates profile instruction alignment".into()));
        }
        let end = checked_code_end(options.base, length, space.highest_byte)?;
        // Only the Cortex-M decompiler keeps a writable code region's literal pools, bodies and strings read-only.
        if !options.profile.m_profile()
            && (primary_writable.is_some() || extra.iter().any(|region| region.writable.is_some()))
        {
            return Err(LoadError::Malformed(format!(
                "Raw writable is defined only for ARM:LE:32:Cortex, not {}",
                options.profile.language_id()
            )));
        }
        let (writable, writable_reason) =
            code_writable(options.profile, RawRegionKind::Code, options.base, primary_writable);
        let mut regions = vec![RawRegionInfo {
            name: "raw.code".into(),
            kind: RawRegionKind::Code,
            base_address: options.base,
            length,
            sha256: Some(sha256_hex(&bytes)),
            source,
            writable,
            writable_reason,
            data_offset: 0,
        }];
        let mut data = bytes;
        if !extra.is_empty() && !options.profile.native_decoder() {
            return Err(LoadError::Malformed(format!(
                "Raw {} maps one code region: additional regions are defined only for the ARM, MIPS and Xtensa \
                 profiles",
                options.profile.language_id()
            )));
        }
        if extra.len() >= MAX_RAW_REGIONS {
            return Err(LoadError::Malformed(format!(
                "Raw maps at most {MAX_RAW_REGIONS} regions, the primary one included"
            )));
        }
        for (index, mut region) in extra.into_iter().enumerate() {
            let name = format!("raw.{}.{}", region.kind.name(), index + 1);
            let refuse = |message: &str| Err(LoadError::Malformed(format!("Raw region {name}: {message}")));
            if matches!(region.source, RawRegionSource::ScatterLoad { .. }) {
                return refuse("scatter-load regions are derived at admission, never stated");
            }
            if let RawRegionSource::Slice { region: from, offset, length } = &region.source {
                if region.bytes.is_some() || region.size != *length {
                    return refuse("a slice takes its bytes from its source region; size must equal its length");
                }
                match slice_bytes(&regions, &data, from, *offset, *length, max - data.len()) {
                    Ok(bytes) => region.bytes = Some(bytes),
                    Err(message) => return refuse(&message),
                }
            }
            match &region.bytes {
                Some(bytes) if bytes.len() as u64 != region.size => {
                    return refuse("size disagrees with its bytes");
                }
                Some(_) if region.source == RawRegionSource::Unbacked => {
                    return refuse("an unbacked source has no bytes");
                }
                None if region.kind != RawRegionKind::Ram || region.source != RawRegionSource::Unbacked => {
                    return refuse("only a ram region may be unbacked; code and data need bytes");
                }
                _ => {}
            }
            if region.kind == RawRegionKind::Code && !region.base.is_multiple_of(alignment) {
                return refuse("base violates profile instruction alignment");
            }
            match (region.kind, region.writable) {
                (RawRegionKind::Data, Some(true)) => {
                    return refuse("a data region is constant; map bytes the program writes as a ram region");
                }
                (RawRegionKind::Ram, Some(false)) => {
                    return refuse("a ram region is written; map constant bytes as a data region");
                }
                _ => {}
            }
            if let Err(error) = checked_code_end(region.base, region.size, space.highest_byte) {
                return refuse(&error.to_string());
            }
            let backed = region.bytes.as_deref().unwrap_or_default();
            if data.len() + backed.len() > max {
                return Err(LoadError::Malformed(format!(
                    "Raw {} regions together hold more than {} KiB of bytes",
                    options.profile.language_id(),
                    max / 1024
                )));
            }
            let (writable, writable_reason) = code_writable(options.profile, region.kind, region.base, region.writable);
            let info = RawRegionInfo {
                name,
                kind: region.kind,
                base_address: region.base,
                length: region.size,
                sha256: region.bytes.as_deref().map(sha256_hex),
                source: Some(region.source),
                writable,
                writable_reason,
                data_offset: data.len() as u64,
            };
            data.extend_from_slice(backed);
            regions.push(info);
        }
        let mut by_address: Vec<&RawRegionInfo> = regions.iter().collect();
        by_address.sort_by_key(|region| region.base_address);
        if let Some(pair) = by_address.windows(2).find(|pair| pair[0].range().end > pair[1].base_address) {
            return Err(LoadError::Malformed(format!(
                "Raw regions overlap: {} {:#x}..{:#x} and {} {:#x}..{:#x}",
                pair[0].name,
                pair[0].base_address,
                pair[0].range().end,
                pair[1].name,
                pair[1].base_address,
                pair[1].range().end
            )));
        }
        let in_code = |address: u64| {
            regions.iter().any(|region| region.kind == RawRegionKind::Code && region.range().contains(&address))
        };
        // Profiles whose code starts in Thumb take an entry or seed with bit 0 set, as code pointers carry it.
        let thumb_start = options.profile.starts_in_thumb();
        if thumb_start {
            // Thumb code pointers carry bit 0; the instruction starts at the even address.
            options.entry = options.entry.map(|entry| entry & !1);
            options.seeds.iter_mut().for_each(|seed| *seed &= !1);
        }
        // A MIPS image mapped without an entry starts at its base, as a boot ROM does at the reset vector
        // (0xbfc00000 on MIPS32).
        let entry_from_base = options.profile.mips() && options.entry.is_none();
        if entry_from_base {
            options.entry = Some(options.base);
        }
        let check_start = |address: u64| {
            if options.profile == RawProfile::ArmA32 && address & 1 == 1 && in_code(address & !1) {
                return Err(LoadError::Malformed(format!(
                    "Raw entry/seed {address:#x} has bit 0 set, a Thumb address: ARM:LE:32:v7 starts in A32 state; \
                     open Thumb-2 code with ARM:LE:32:v8T (alias cortex-a-thumb), which takes it"
                )));
            }
            if !address.is_multiple_of(alignment) || !in_code(address) {
                return Err(LoadError::Malformed("Raw entry/seed must be aligned and backed by code bytes".into()));
            }
            Ok(())
        };
        if let Some(entry) = options.entry {
            check_start(entry).map_err(|error| match entry_from_base {
                true => LoadError::Malformed(format!(
                    "Raw {} takes base_address {:#x} as the entry when none is given: it must be {alignment}-byte \
                     aligned with code bytes there (or give `entry`)",
                    options.profile.language_id(),
                    options.base
                )),
                false => error,
            })?;
        }
        for &seed in &options.seeds {
            check_start(seed)?;
        }
        // The vector table is read from the code region holding it; its handlers may lie in any code region (the
        // runs of Intel HEX or S-record text).
        let primary = &data[..length as usize];
        let code_bytes: Vec<(u64, &[u8])> = regions
            .iter()
            .filter(|region| region.kind == RawRegionKind::Code)
            .filter_map(|region| {
                let start = usize::try_from(region.data_offset).ok()?;
                Some((region.base_address, data.get(start..start.checked_add(usize::try_from(region.length).ok()?)?)?))
            })
            .collect();
        // Instruction-set marks: where a state is known to start, which the Thumb ranges follow up to the next mark.
        let mut marks: std::collections::BTreeMap<u64, bool> = std::collections::BTreeMap::new();
        let mut exception_vectors = None;
        let vector_table = match options.vector_table {
            None => None,
            Some(address) if options.profile.a_profile() => {
                let holding = code_bytes
                    .iter()
                    .copied()
                    .find(|&(base, bytes)| (base..base + bytes.len() as u64).contains(&address));
                let table = holding
                    .and_then(|(base, bytes)| crate::raw_exceptions::read(bytes, base, address, &in_code))
                    .ok_or_else(|| {
                        LoadError::Malformed(format!(
                            "Raw vector table {address:#x}: the eight word-aligned vector slots must lie inside a \
                             mapped code region"
                        ))
                    })?;
                if table.refused_reason.is_none() {
                    // The slots are A32 instructions whatever state the code starts in.
                    marks.insert(table.address, false);
                    for (handler, thumb) in table.handlers() {
                        marks.entry(handler).or_insert(thumb);
                    }
                }
                if let Some((reset, _)) = table.reset() {
                    match options.entry {
                        None => options.entry = Some(reset),
                        Some(entry) if entry != reset => options.seeds.push(reset),
                        Some(_) => {}
                    }
                }
                let entry = options.entry;
                options
                    .seeds
                    .extend(table.handlers().map(|(handler, _)| handler).filter(|&handler| Some(handler) != entry));
                exception_vectors = Some(table);
                None
            }
            Some(_) if !options.profile.m_profile() => {
                return Err(LoadError::Malformed(
                    "Raw vector-table seeding is defined only for the ARM profiles (ARM:LE:32:Cortex, ARM:LE:32:v7, \
                     ARM:LE:32:v8T)"
                        .into(),
                ));
            }
            Some(address) => {
                let ram = |address: u64| {
                    regions.iter().any(|region| region.kind == RawRegionKind::Ram && region.range().contains(&address))
                };
                // `true` asks for the table the core reads at reset: when none is at the base (a boot header
                // first, as on i.MX RT), it is looked for further in.
                let holding = |address: u64| {
                    code_bytes
                        .iter()
                        .copied()
                        .find(|&(base, bytes)| (base..base + bytes.len() as u64).contains(&address))
                };
                let read_at = |address: u64| match holding(address) {
                    Some((base, bytes)) => {
                        crate::raw_vectors::read_reset_table_in(bytes, base, address, &in_code, &ram)
                    }
                    None if code_bytes.len() > 1 => Err(LoadError::Malformed(format!(
                        "Raw vector table {address:#x} must be word aligned and inside a mapped code region ({})",
                        code_bytes
                            .iter()
                            .map(|(base, bytes)| format!("{base:#x}..{:#x}", base + bytes.len() as u64))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ))),
                    None => crate::raw_vectors::read_reset_table(primary, options.base, address, &ram),
                };
                let table = if options.vector_table_search && address == options.base {
                    let window = search_window(primary, options.base, &code_bytes);
                    let (table, boot_entry) = crate::raw_vectors::locate_reset_table(
                        window.as_deref().unwrap_or(primary),
                        options.base,
                        &in_code,
                        &ram,
                        &read_at,
                    )?;
                    options.entry = options.entry.or(boot_entry);
                    table
                } else {
                    read_at(address)?
                };
                if let Some(reset) = table.reset() {
                    match options.entry {
                        None => options.entry = Some(reset),
                        Some(entry) if entry != reset => options.seeds.push(reset),
                        Some(_) => {}
                    }
                }
                let entry = options.entry;
                options.seeds.extend(table.handlers().filter(|&handler| Some(handler) != entry));
                Some(table)
            }
        };
        let table_words = vector_table
            .as_ref()
            .map(|table| table.address..table.address + 4 * table.words_read as u64)
            .or_else(|| exception_vectors.as_ref().map(crate::raw_exceptions::ExceptionVectors::slots));
        let records = records.map(|facts| {
            let start_address = facts.start_address.map(|word| {
                let target = if thumb_start { word & !1 } else { word };
                let refused = if !in_code(target) {
                    Some(RawStartRefusedReason::OutsideCode)
                } else if !target.is_multiple_of(alignment) {
                    Some(RawStartRefusedReason::Unaligned)
                } else if table_words.as_ref().is_some_and(|table| table.contains(&target)) {
                    Some(RawStartRefusedReason::InVectorTable)
                } else {
                    None
                };
                let status = match refused {
                    None => RawStartStatus::Accepted,
                    Some(RawStartRefusedReason::OutsideCode) if word == 0 => RawStartStatus::Empty,
                    Some(_) => RawStartStatus::Refused,
                };
                RawStartAddress {
                    word,
                    status,
                    target: (status == RawStartStatus::Accepted).then_some(target),
                    refused_reason: refused.filter(|_| status == RawStartStatus::Refused),
                }
            });
            RawRecordsEvidence {
                format: facts.format,
                data_records: facts.data_records,
                start_address,
                trailing_bytes: facts.trailing_bytes,
                next_stream_offset: facts.next_stream_offset,
                trailing_note: trailing_note(&facts),
                gaps_filled: facts.gaps_filled,
                gap_bytes: facts.gap_bytes,
            }
        });
        if let Some(start) = records.as_ref().and_then(|records| records.start_address.as_ref()?.target) {
            match options.entry {
                None => options.entry = Some(start),
                Some(entry) if entry != start => options.seeds.push(start),
                Some(_) => {}
            }
        }
        let scatter_load = match (scatter_load_mode, options.entry) {
            (Some(map), Some(entry)) if options.profile.m_profile() => {
                // Code addresses a copy-table entry must hold to map as code: the reset table's Thumb handler words,
                // those outside every region included (the code may run where the table copies it).
                let handlers: Vec<u64> = vector_table
                    .iter()
                    .flat_map(|table| {
                        table.vectors.iter().skip(1).map(|vector| vector.word).chain(table.stopped_outside)
                    })
                    .filter(|word| word & 1 == 1)
                    .map(|word| word & !1)
                    .collect();
                let (mut report, vtor_bytes) = scatter_regions(&mut regions, &mut data, entry, map, max, &handlers);
                let in_code = |address: u64| {
                    regions.iter().any(|region| region.kind == RawRegionKind::Code && region.range().contains(&address))
                };
                // The jump into copied code starts a function there, once that code is mapped.
                if let Some(target) = report.continues_at
                    && target != entry
                    && in_code(target)
                {
                    options.seeds.push(target);
                }
                // The vector table the program installs last: from the mapped region holding it, or else from what
                // the program stored there before (a table it copies or fills in RAM the image has no bytes for).
                if let Some(store) = report.last_vtor_store.clone() {
                    let holder = regions.iter().find(|region| region.backed() && region.range().contains(&store.value));
                    let ram = |address: u64| {
                        regions
                            .iter()
                            .any(|region| region.kind == RawRegionKind::Ram && region.range().contains(&address))
                    };
                    match holder {
                        // A table in mapped bytes is read as the program installs it, without the reset-time rule.
                        Some(region) => match crate::raw_vectors::read_with(
                            &data[region.data_range()],
                            region.base_address,
                            store.value,
                            &in_code,
                        ) {
                            Ok(table) => {
                                options
                                    .seeds
                                    .extend(table.handlers().filter(|&handler| Some(handler) != options.entry));
                                report.vector_table = Some(table);
                                report.vector_table_bytes = Some(VectorTableBytes::Mapped);
                            }
                            Err(error) => report.vector_table_refused = Some(error.to_string()),
                        },
                        // A table read from the program's stores is held to the reset-time rule.
                        None if vtor_bytes.len() >= 8 => {
                            match crate::raw_vectors::read_checked_table(
                                &vtor_bytes,
                                store.value,
                                store.value,
                                &in_code,
                                &ram,
                            ) {
                                Ok(table) => {
                                    if let Some(reason) = &table.refused_reason {
                                        report.vector_table_refused = Some(format!(
                                            "the table at VTOR value {:#x}, read from the program's stores there ({} \
                                             bytes known when VTOR was set), is not a {reason}",
                                            store.value,
                                            vtor_bytes.len()
                                        ));
                                    }
                                    options
                                        .seeds
                                        .extend(table.handlers().filter(|&handler| Some(handler) != options.entry));
                                    report.vector_table = Some(table);
                                    report.vector_table_bytes = Some(VectorTableBytes::Stored);
                                }
                                Err(error) => report.vector_table_refused = Some(error.to_string()),
                            }
                        }
                        None => report.vector_table_refused = Some(unbacked_vtor_reason(store.value, &regions)),
                    }
                }
                Some(report)
            }
            _ => None,
        };
        if let Some(table) = vector_table.as_ref().filter(|table| table.refused_reason.is_none()) {
            initial_sp_ram(&mut regions, &data, table);
        }
        let primary = &data[..length as usize];
        let pointer_tables = if !options.pointer_tables {
            None
        } else if options.profile.arch() != Arch::Arm {
            return Err(LoadError::Malformed(
                "Raw pointer-table seeding is defined only for the ARM profiles (ARM:LE:32:Cortex, ARM:LE:32:v7, \
                 ARM:LE:32:v8T)"
                    .into(),
            ));
        } else {
            let isa = match options.profile {
                RawProfile::ArmT32 => crate::raw_pointers::Isa::ThumbA,
                profile if profile.m_profile() => crate::raw_pointers::Isa::Thumb,
                _ => crate::raw_pointers::Isa::A32,
            };
            let mut tables = crate::raw_pointers::scan(primary, options.base, table_words, isa);
            // Code mapped elsewhere (startup copies, further regions) holds its own tables, such as an init-hook
            // array in code copied to TCM.
            for region in regions.iter().filter(|region| {
                region.kind == RawRegionKind::Code && region.backed() && region.base_address != options.base
            }) {
                tables.merge(crate::raw_pointers::scan(&data[region.data_range()], region.base_address, None, isa));
            }
            let entry = options.entry;
            // Tables repeat targets (a default handler in many slots): dedupe before they meet the seed cap.
            let targets: std::collections::BTreeSet<u64> = tables.targets().collect();
            options.seeds.extend(targets.into_iter().filter(|&target| Some(target) != entry));
            Some(tables)
        };
        options.seeds.sort_unstable();
        options.seeds.dedup();
        if options.seeds.len() > MAX_RAW_SEEDS {
            return Err(LoadError::Malformed(
                "Raw accepts at most 8192 seeds, vector-table handlers and pointer-table targets included".into(),
            ));
        }
        // Without an entry there is no reset path to read: the base may hold data.
        let a_profile = options
            .entry
            .filter(|_| options.profile.m_profile())
            .and_then(|entry| a_profile_hint(primary, options.base, entry));
        // Every other start is in the profile's starting state; a handler's own state was marked above.
        let thumb_ranges = if options.profile.a_profile() {
            let default = options.profile.starts_in_thumb();
            for &start in options.entry.iter().chain(&options.seeds) {
                marks.entry(start).or_insert(default);
            }
            mode_ranges(&regions, &marks, default)
        } else if options.profile.m_profile() {
            code_ranges(&regions)
        } else {
            Vec::new()
        };
        let image = Self {
            profile: options.profile,
            base: options.base,
            a_profile,
            length,
            end,
            entry: options.entry,
            seeds: options.seeds,
            regions,
            records,
            vector_table,
            exception_vectors,
            thumb_ranges,
            pointer_tables,
            scatter_load,
            esp,
            scatter_load_mode,
        };
        Ok((image, data))
    }

    pub fn profile(&self) -> RawProfile {
        self.profile
    }

    /// The warnings a Raw binary carries: what to do about a refused vector table (Cortex-M or A-profile), and
    /// A/R-profile instructions on the Cortex-M profile's reset path.
    pub fn warnings(&self) -> Vec<String> {
        let exceptions = self.exception_vectors.as_ref().and_then(|table| {
            let reason = table.refused_reason.as_deref()?;
            Some(match self.entry {
                Some(entry) => format!("{reason}; the entry, {entry:#x}, is used"),
                None => format!("{reason}; the project has no entry, so discovery starts only from seeds"),
            })
        });
        self.vector_table_hint()
            .into_iter()
            .chain(exceptions)
            .chain(self.a_profile.clone())
            .chain(self.start_outside_code())
            .collect()
    }

    /// Eighth field run: a load stream for a DSP core opened with an ARM profile had its entry outside every run, and
    /// the project came up with no entry, no functions and no warning. Says where the entry and the runs are, and
    /// that such a stream may hold another instruction set.
    fn start_outside_code(&self) -> Option<String> {
        let records = self.records.as_ref()?;
        let start = records.start_address.as_ref()?;
        if start.refused_reason != Some(RawStartRefusedReason::OutsideCode) {
            return None;
        }
        const SHOWN: usize = 6;
        let runs: Vec<String> = self
            .regions
            .iter()
            .filter(|region| region.kind == RawRegionKind::Code)
            .map(|region| format!("{:#x}..{:#x}", region.base_address, region.base_address + region.length))
            .collect();
        let more = if runs.len() > SHOWN { format!(" and {} more", runs.len() - SHOWN) } else { String::new() };
        let entry = match self.entry {
            Some(entry) => format!("the entry is {entry:#x}"),
            None => "the project has no entry, so discovery starts only from seeds".to_owned(),
        };
        // A load stream's entry outside its own runs is what a stream for another core looks like; a HEX or SREC
        // start record may name boot ROM or code the file does not hold.
        let why = if records.format == crate::raw_records::RawRecordFormat::LoadRecords {
            format!(
                "A load stream whose entry lies outside its own runs may be for another processor (a DSP or other \
                 core): check the instruction set before reading this code as {}",
                self.profile.language_id()
            )
        } else {
            "The start address may name boot ROM or code the file does not hold".to_owned()
        };
        let advice = if self.entry.is_none() { "; give \"entry\" to start discovery from the code" } else { "" };
        Some(format!(
            "the {} start address {:#x} lies in none of the mapped code runs ({}{more}), so it is not used; {entry}. \
             {why}{advice}",
            records.format.name(),
            start.word,
            runs.iter().take(SHOWN).cloned().collect::<Vec<_>>().join(", "),
        ))
    }

    /// The ESP app image the project was read from.
    pub fn esp(&self) -> Option<&crate::esp::EspImage> {
        self.esp.as_ref()
    }

    /// Whether the code uses Xtensa's call0 ABI: an ESP8266 app image.
    pub fn xtensa_call0(&self) -> bool {
        self.esp.as_ref().is_some_and(|esp| esp.chip.call0())
    }

    /// Base address of the primary code region.
    pub fn base(&self) -> u64 {
        self.base
    }

    /// Byte count of the primary code region.
    pub fn length(&self) -> u64 {
        self.length
    }

    pub fn entry(&self) -> Option<u64> {
        self.entry
    }

    pub fn seeds(&self) -> &[u64] {
        &self.seeds
    }

    /// Every mapped region, the primary code region first, then the additional ones in the order given.
    pub fn regions(&self) -> &[RawRegionInfo] {
        &self.regions
    }

    /// Bytes all backed regions hold together: the length of the project's owned bytes.
    pub fn backed_bytes(&self) -> u64 {
        self.regions.iter().filter(|region| region.backed()).map(|region| region.length).sum()
    }

    /// What a record file contributed besides region bytes, when the project was opened from one.
    pub fn records(&self) -> Option<&RawRecordsEvidence> {
        self.records.as_ref()
    }

    /// Evidence for every vector read when vector-table seeding was requested.
    pub fn vector_table(&self) -> Option<&crate::raw_vectors::VectorTable> {
        self.vector_table.as_ref()
    }

    /// When `vector_table` was requested and the table was refused, what to do instead: the words at the table
    /// address are usually code (many decoded images start with their reset code), so the project should be opened
    /// with `entry` and without vector seeding. None when no table was requested or it was used.
    pub fn vector_table_hint(&self) -> Option<String> {
        let table = self.vector_table.as_ref()?;
        let reason = table.refused_reason.as_deref()?;
        let reason = reason.strip_suffix(crate::raw_vectors::RESET_TABLE_ADVICE).unwrap_or(reason);
        let address = table.address;
        Some(match self.entry {
            Some(entry) => format!(
                "the vector table at {address:#x} was refused ({reason}); the entry, {entry:#x}, is used: reopen \
                 without \"vector_table\" to drop the refused table"
            ),
            None => {
                let first = if address == self.base {
                    format!("its first instruction; {:#x} when the code starts at the base", self.base)
                } else {
                    "its first instruction".to_owned()
                };
                format!(
                    "the vector table at {address:#x} was refused ({reason}), so the project has no entry: discovery \
                     starts only from seeds, and the reset code and its startup copies are not followed. If the image \
                     starts with code, reopen without \"vector_table\" and give \"entry\" ({first})"
                )
            }
        })
    }

    /// Evidence for every pointer table found when pointer-table seeding was requested.
    /// What following the reset code found, when scatter-load following was requested on a Cortex-M image with an
    /// entry.
    pub fn scatter_load(&self) -> Option<&crate::raw_scatter::ScatterLoad> {
        self.scatter_load.as_ref()
    }

    pub fn pointer_tables(&self) -> Option<&crate::raw_pointers::PointerTables> {
        self.pointer_tables.as_ref()
    }

    /// The Thumb-mode ranges a native decoder reads: every code region for the Cortex-M profile; for the A/R
    /// profiles, each known start's state up to the next start ([`mode_ranges`]). Discovery learns the state of code
    /// it reaches through a mode switch whatever these say.
    pub fn thumb_ranges(&self) -> Vec<Range<u64>> {
        self.thumb_ranges.clone()
    }

    /// A/R profiles: the exception vector slots read when vector-table seeding was requested.
    pub fn exception_vectors(&self) -> Option<&crate::raw_exceptions::ExceptionVectors> {
        self.exception_vectors.as_ref()
    }

    /// The primary code region's range.
    pub fn range(&self) -> Range<u64> {
        self.base..self.end
    }

    /// Every code region's range, ascending.
    pub fn code_ranges(&self) -> Vec<Range<u64>> {
        code_ranges(&self.regions)
    }

    pub(crate) fn segments(&self) -> Vec<Segment> {
        self.regions.iter().map(RawRegionInfo::segment).collect()
    }

    /// The same admission facts over replacement owned bytes of the same length: each backed region's SHA-256 is
    /// recomputed; entry, seeds and vector/pointer-table evidence stay those of the admitted bytes.
    pub(crate) fn with_bytes(&self, data: &[u8]) -> Self {
        let mut image = self.clone();
        for region in image.regions.iter_mut().filter(|region| region.backed()) {
            region.sha256 = Some(sha256_hex(&data[region.data_range()]));
        }
        image
    }

    pub(crate) fn sections(&self) -> Vec<Section> {
        self.regions.iter().map(RawRegionInfo::section).collect()
    }

    pub(crate) fn identity(&self, bytes: &[u8]) -> RawInterpretationIdentity {
        #[cfg(test)]
        IDENTITY_HASHES.with(|count| count.set(count.get() + 1));
        let mut hash = Sha256::new();
        let text = |hash: &mut Sha256, text: &str| {
            hash.update((text.len() as u64).to_be_bytes());
            hash.update(text.as_bytes());
        };
        text(&mut hash, IDENTITY_SCHEMA);
        text(&mut hash, self.profile.language_id());
        let space = self.profile.code_space();
        text(&mut hash, space.name);
        hash.update([space.address_size, space.word_size, space.instruction_alignment]);
        hash.update(space.highest_byte.to_be_bytes());
        hash.update([u8::from(self.profile.big_endian()), u8::from(self.profile.code_big_endian())]);
        // Schema v5 binds every region: kind, mapping, where its bytes lie in `bytes`, and the stated source.
        hash.update((self.regions.len() as u64).to_be_bytes());
        for region in &self.regions {
            // Schema v7 binds whether the program writes each region, which decides what the decompiler folds, and
            // whether that was stated: an unstated verdict on decoded code is reached after admission (`stores`).
            let stated = region.writable_reason == Some(RawWritableReason::Stated);
            hash.update([region.kind as u8, u8::from(region.backed()), u8::from(region.writable), u8::from(stated)]);
            for value in [region.base_address, region.length, region.data_offset] {
                hash.update(value.to_be_bytes());
            }
            match &region.source {
                None => hash.update([0]),
                Some(RawRegionSource::FileRange { offset, length }) => {
                    hash.update([1]);
                    hash.update(offset.to_be_bytes());
                    hash.update(length.to_be_bytes());
                }
                Some(RawRegionSource::Decoded { offset, length, receipt }) => {
                    hash.update([2]);
                    hash.update(offset.to_be_bytes());
                    hash.update(length.to_be_bytes());
                    // The deadline and the whole file's size do not change the decoded bytes.
                    let mut receipt = receipt.clone();
                    if let Some(object) = receipt.as_object_mut() {
                        object.remove("decode_timeout_ms");
                        object.remove("source_size");
                    }
                    text(&mut hash, &receipt.to_string());
                }
                Some(RawRegionSource::Records { format, offset }) => {
                    hash.update([3, *format as u8]);
                    if let Some(offset) = offset {
                        hash.update(offset.to_be_bytes());
                    }
                }
                Some(RawRegionSource::Unbacked) => hash.update([4]),
                // Schema v7 binds the SP the region was sized from.
                Some(RawRegionSource::InitialSp { initial_sp }) => {
                    hash.update([8]);
                    hash.update(initial_sp.to_be_bytes());
                }
                Some(RawRegionSource::EspSegment { image_offset, segment, offset, length }) => {
                    hash.update([7]);
                    for value in [*image_offset, *segment as u64, *offset, *length] {
                        hash.update(value.to_be_bytes());
                    }
                }
                // Schema v6 binds a slice's source region and range.
                Some(RawRegionSource::Slice { region, offset, length }) => {
                    hash.update([5]);
                    text(&mut hash, region);
                    hash.update(offset.to_be_bytes());
                    hash.update(length.to_be_bytes());
                }
                // Schema v6 binds a scatter-load region's copy and source; the copy itself follows from the bytes.
                Some(RawRegionSource::ScatterLoad { copy, region, offset }) => {
                    hash.update([6]);
                    hash.update((*copy as u64).to_be_bytes());
                    text(&mut hash, region.as_deref().unwrap_or(""));
                    hash.update(offset.unwrap_or(u64::MAX).to_be_bytes());
                }
            }
        }
        // Schema v6 binds whether the reset code was followed, and whether its copies were mapped.
        hash.update([match self.scatter_load_mode {
            None => 0,
            Some(false) => 1,
            Some(true) => 2,
        }]);
        // An ESP app image binds its chip, which decides the ABI the code is decompiled with.
        if let Some(esp) = &self.esp {
            hash.update([8, esp.chip as u8]);
        }
        for value in [self.base, self.length, self.end] {
            hash.update(value.to_be_bytes());
        }
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
        hash.update([u8::from(self.entry.is_some())]);
        if let Some(entry) = self.entry {
            hash.update(entry.to_be_bytes());
        }
        hash.update((self.seeds.len() as u64).to_be_bytes());
        for seed in &self.seeds {
            hash.update(seed.to_be_bytes());
        }
        // Schema v3 binds the requested vector-table address; its evidence is a function of bytes and address.
        let table = self
            .vector_table
            .as_ref()
            .map(|table| table.address)
            .or_else(|| self.exception_vectors.as_ref().map(|table| table.address));
        hash.update([u8::from(table.is_some())]);
        hash.update(table.unwrap_or(0).to_be_bytes());
        // Schema v4 binds whether pointer tables were scanned; their evidence is a function of bytes and mapping.
        hash.update([u8::from(self.pointer_tables.is_some())]);
        // Schema v5 binds the record format, record count and start-address word; the verdict follows from them.
        match &self.records {
            None => hash.update([0]),
            Some(records) => {
                hash.update([1, records.format as u8]);
                hash.update((records.data_records as u64).to_be_bytes());
                let word = records.start_address.as_ref().map(|start| start.word);
                hash.update([u8::from(word.is_some())]);
                hash.update(word.unwrap_or(0).to_be_bytes());
            }
        }
        RawInterpretationIdentity { schema: IDENTITY_SCHEMA, sha256: rampage_arch::hex::bytes(&hash.finalize()) }
    }
}

/// Follows the reset code at `entry` over the admitted `regions` and, when `map`, maps each well-evidenced write at
/// its run address as a further region: a complete copy whose source lies in one backed region, or a complete zero
/// fill, whose destination no region maps, within the region and byte caps. Returns the report, every write's
/// mapping or the reason it was not mapped included.
fn scatter_regions(
    regions: &mut Vec<RawRegionInfo>,
    data: &mut Vec<u8>,
    entry: u64,
    map: bool,
    max: usize,
    handlers: &[u64],
) -> (crate::raw_scatter::ScatterLoad, Vec<u8>) {
    use crate::raw_scatter::{CopyKind, CopyStatus, Mapped, NotMappedReason};
    let memory: Vec<Mapped<'_>> = regions
        .iter()
        .map(|region| Mapped {
            range: region.range(),
            bytes: region.backed().then(|| &data[region.data_range()]),
            code: region.kind == RawRegionKind::Code,
        })
        .collect();
    let crate::raw_scatter::Follow { mut report, vtor_bytes, mut complete, mut overwritten } =
        crate::raw_scatter::follow(&memory, entry);
    // A copy table listing a complete copy exactly: the startup loop that made it also makes the table's other
    // copies, which the follow may not have reached (code that has to run first, a bound it hit).
    let observed: Vec<(u64, u64, u64)> = report
        .copies
        .iter()
        .zip(&complete)
        .filter(|(copy, complete)| **complete && copy.kind == CopyKind::Copy)
        .filter_map(|(copy, _)| Some((copy.source?, copy.destination, copy.length)))
        .collect();
    if let Some((table, entries)) = crate::raw_scatter::find_copy_table(&memory, &observed) {
        for entry in entries {
            if observed.contains(&(entry.source, entry.destination, entry.length))
                || report.copies.len() >= crate::raw_scatter::MAX_LISTED_COPIES
            {
                continue;
            }
            report.copies.push(crate::raw_scatter::ScatterCopy {
                kind: CopyKind::Copy,
                destination: entry.destination,
                length: entry.length,
                source: Some(entry.source),
                source_region: None,
                source_offset: None,
                stores: 0,
                store_sites: Vec::new(),
                call_site: None,
                routine: None,
                executed: false,
                written_after_jump: false,
                table_entry: Some(entry.address),
                status: CopyStatus::NotMapped,
                region: None,
                not_mapped_reason: None,
            });
            complete.push(true);
            overwritten.push(false);
        }
        report.copy_table = Some(table);
    }
    drop(memory);
    let report_continues = report.continues_at;
    for (index, copy) in report.copies.iter_mut().enumerate() {
        let range = copy.destination..copy.destination + copy.length;
        let source = copy.source.and_then(|source| {
            let region = regions.iter().position(|region| {
                region.backed() && region.base_address <= source && source + copy.length <= region.range().end
            })?;
            Some((region, source - regions[region].base_address))
        });
        if let Some((region, offset)) = source {
            copy.source_region = Some(regions[region].name.clone());
            copy.source_offset = Some(offset);
        }
        let reason = if !map {
            Some(NotMappedReason::NotRequested)
        } else if !complete[index] {
            Some(NotMappedReason::Incomplete)
        } else if overwritten[index] {
            Some(NotMappedReason::Overwritten)
        } else if copy.kind == CopyKind::Computed {
            Some(NotMappedReason::ComputedBytes)
        } else if copy.kind == CopyKind::Copy && source.is_none() {
            Some(NotMappedReason::SourceNotMapped)
        } else if range.end > 1 << 32 {
            Some(NotMappedReason::OutOfRange)
        } else if regions.iter().any(|region| region.base_address < range.end && range.start < region.range().end) {
            Some(NotMappedReason::DestinationMapped)
        } else if regions.len() >= MAX_RAW_REGIONS {
            Some(NotMappedReason::RegionLimit)
        } else if copy.kind == CopyKind::Copy && data.len() as u64 + copy.length > max as u64 {
            Some(NotMappedReason::ByteLimit)
        } else {
            None
        };
        if let Some(reason) = reason {
            copy.not_mapped_reason = Some(reason);
            continue;
        }
        // Copied code ran where it was copied to and nothing stored into it afterwards; everything else is data the
        // program may change, which the decompiler must not fold as constants.
        // A copy-table entry no store was seen for is code only when a reset-table handler or the jump into copied
        // code lands in it; otherwise it is initialised data the program may change.
        let listed_code = copy.table_entry.is_some()
            && handlers.iter().chain(report_continues.iter()).any(|&address| range.contains(&address));
        let kind = if copy.kind == CopyKind::Copy
            && copy.destination.is_multiple_of(2)
            && ((copy.executed && !copy.written_after_jump) || listed_code)
        {
            RawRegionKind::Code
        } else {
            RawRegionKind::Ram
        };
        let name = format!("raw.{}.{}", kind.name(), regions.len());
        let (bytes, source) = match source {
            Some((region, offset)) if copy.kind == CopyKind::Copy => {
                let start = regions[region].data_range().start + offset as usize;
                (Some(data[start..start + copy.length as usize].to_vec()), Some((regions[region].name.clone(), offset)))
            }
            _ => (None, None),
        };
        let (region, offset) = source.map_or((None, None), |(region, offset)| (Some(region), Some(offset)));
        regions.push(RawRegionInfo {
            name: name.clone(),
            kind,
            base_address: copy.destination,
            length: copy.length,
            sha256: bytes.as_deref().map(sha256_hex),
            source: Some(RawRegionSource::ScatterLoad { copy: index, region, offset }),
            writable: kind == RawRegionKind::Ram,
            writable_reason: None,
            data_offset: data.len() as u64,
        });
        if let Some(bytes) = bytes {
            data.extend_from_slice(&bytes);
        }
        copy.status = CopyStatus::Mapped;
        copy.region = Some(name);
    }
    (report, vtor_bytes)
}

/// The most RAM [`initial_sp_ram`] maps below an initial SP.
const MAX_INITIAL_SP_RAM: u64 = 4 << 20;

/// Maps the SRAM below `table`'s initial SP as unbacked RAM where no region maps it yet: from the start of the
/// 16 MiB block holding the SP (0x20000000 for an STM32's SRAM) up to the SP, the stack and the zero-initialised
/// variables under it, the gap under the SP first. Nothing is added when the opener mapped RAM holding the stack top
/// itself or when the span is larger than [`MAX_INITIAL_SP_RAM`]; gaps past [`MAX_RAW_REGIONS`] stay unmapped.
fn initial_sp_ram(regions: &mut Vec<RawRegionInfo>, data: &[u8], table: &crate::raw_vectors::VectorTable) {
    let Some(sp) = table
        .vectors
        .first()
        .filter(|vector| vector.status == crate::raw_vectors::VectorStatus::StackPointer)
        .map(|vector| vector.word)
    else {
        return;
    };
    let start = sp & !0x00ff_ffff;
    if !CORTEX_M_SRAM.contains(&start) || sp == start || sp - start > MAX_INITIAL_SP_RAM {
        return;
    }
    let stated = |region: &RawRegionInfo| {
        region.kind == RawRegionKind::Ram
            && !matches!(region.source, Some(RawRegionSource::ScatterLoad { .. }))
            && region.range().contains(&(sp - 1))
    };
    if regions.iter().any(stated) {
        return;
    }
    let mut taken: Vec<(u64, u64)> = regions
        .iter()
        .map(|region| (region.base_address, region.base_address + region.length))
        .filter(|&(from, to)| from < sp && start < to)
        .collect();
    taken.sort_unstable();
    let mut gaps = Vec::new();
    let mut at = start;
    for (from, to) in taken.into_iter().chain([(sp, sp)]) {
        if from > at {
            gaps.push((at, from));
        }
        at = at.max(to);
    }
    // The gap under the SP (the stack) first, should the region slots run out.
    for (from, to) in gaps.into_iter().rev() {
        if regions.len() >= MAX_RAW_REGIONS {
            break;
        }
        regions.push(RawRegionInfo {
            name: format!("raw.ram.{}", regions.len()),
            kind: RawRegionKind::Ram,
            base_address: from,
            length: to - from,
            sha256: None,
            source: Some(RawRegionSource::InitialSp { initial_sp: sp }),
            writable: true,
            writable_reason: None,
            data_offset: data.len() as u64,
        });
    }
}

/// Why the table at VTOR value `value` was not read when no backed region holds it and the follow saw no table
/// stored there. A region beginning less than one table above the value is named: the table is memory reserved
/// below it, not its first bytes.
fn unbacked_vtor_reason(value: u64, regions: &[RawRegionInfo]) -> String {
    let reason = format!(
        "VTOR value {value:#x} lies in no region with bytes, and the follow saw no table stored there: the program, or \
         the code that loads it, fills that table at run time, so its interrupt handlers are not seeded; `xrefs` to \
         {value:#x} and the stores after it show the code that fills it"
    );
    let above = regions
        .iter()
        .filter(|region| {
            region.base_address > value && region.base_address - value < crate::raw_vectors::MAX_TABLE_BYTES
        })
        .min_by_key(|region| region.base_address);
    match above {
        Some(region) => {
            let gap = region.base_address - value;
            // A region with bytes starts with its own (code, data); one without is only more unknown memory.
            let own = if region.backed() { ", which starts with its own bytes rather than the table's" } else { "" };
            format!(
                "{reason}. {} begins {gap:#x} bytes above it, room for {} vectors: the table is memory reserved below \
                 that region{own}",
                region.name,
                gap / 4
            )
        }
        None => reason,
    }
}

/// A copy of `length` bytes at `offset` of the admitted region named `from`, whose bytes lie in `data`; refused
/// when that region is unknown or unbacked, the range leaves it, or the copy exceeds `budget` bytes.
fn slice_bytes(
    regions: &[RawRegionInfo],
    data: &[u8],
    from: &str,
    offset: u64,
    length: u64,
    budget: usize,
) -> Result<Vec<u8>, String> {
    let source = regions.iter().find(|earlier| earlier.name == from).ok_or_else(|| {
        let names: Vec<&str> = regions.iter().map(|region| region.name.as_str()).collect();
        format!("slice source {from:?} names no earlier region (earlier: {})", names.join(", "))
    })?;
    if !source.backed() {
        return Err(format!("slice source {from} is unbacked and has no bytes"));
    }
    let end = offset.checked_add(length).filter(|&end| length >= 1 && end <= source.length).ok_or_else(|| {
        format!("slice {offset:#x}+{length:#x} is not inside the {:#x} bytes of {from}", source.length)
    })?;
    if length > budget as u64 {
        return Err(format!("a {length:#x}-byte slice exceeds the {budget:#x} bytes the regions may still hold"));
    }
    let start = source.data_range().start;
    Ok(data[start + offset as usize..start + end as usize].to_vec())
}

fn checked_code_end(base: u64, length: u64, highest: u64) -> Result<u64, LoadError> {
    let last_offset = length.checked_sub(1).ok_or_else(|| LoadError::Malformed("empty Raw range".into()))?;
    let last = base.checked_add(last_offset).ok_or_else(|| LoadError::Malformed("Raw last byte overflows".into()))?;
    let end = base.checked_add(length).ok_or_else(|| LoadError::Malformed("Raw exclusive end overflows".into()))?;
    if last > highest {
        return Err(LoadError::Malformed("Raw last byte exceeds profile code-space highest byte".into()));
    }
    Ok(end)
}

#[cfg(test)]
mod tests {
    use super::{PROFILE_FACTS, RawProfile, checked_code_end};

    #[test]
    fn profile_table_is_indexed_by_discriminant_with_unique_languages_and_arches() {
        for (index, profile) in RawProfile::ALL.into_iter().enumerate() {
            assert_eq!(profile as usize, index);
            assert_eq!(PROFILE_FACTS[index].profile, profile);
            assert_eq!(RawProfile::from_language_id(profile.language_id()).unwrap(), profile);
            assert_eq!(serde_json::to_value(profile).unwrap(), profile.language_id());
            // Sleigh-decoded profiles have no legacy pointer width; the native profiles are 32-bit ARM and MIPS.
            assert_eq!(profile.arch().pointer_size(), profile.native_decoder().then_some(4));
            assert_eq!(profile.arch().native_address_width().is_some(), profile.native_decoder());
            assert_eq!(profile.max_bytes() > super::MAX_RAW_BYTES, profile.native_decoder());
            // The ARM profiles share an architecture and byte order and differ in instruction state.
            let identity = |profile: RawProfile| {
                (profile.arch(), profile.big_endian(), profile.m_profile(), profile.starts_in_thumb())
            };
            assert!(RawProfile::ALL[..index].iter().all(|&other| identity(other) != identity(profile)));
        }
    }

    #[test]
    fn checked_ranges_refuse_both_kinds_of_overflow_and_empty_input() {
        assert!(checked_code_end(u64::MAX, 2, u64::MAX).is_err());
        assert!(checked_code_end(u64::MAX, 1, u64::MAX).is_err());
        assert!(checked_code_end(0, 0, u64::MAX).is_err());
        assert_eq!(checked_code_end(0x1fffe, 2, 0x1ffff).unwrap(), 0x20000);
        assert!(checked_code_end(0x1fffe, 3, 0x1ffff).is_err());
    }
}
