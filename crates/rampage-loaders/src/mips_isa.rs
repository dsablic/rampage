//! What a MIPS ELF says it was compiled for: the ISA revision, ABI, floating point and instruction-set extensions,
//! from the header's `e_flags` and, where a toolchain wrote one, the `.MIPS.abiflags` record. The record's program
//! header stays in a file stripped of its section headers.

use serde::Serialize;

use crate::{Binary, Format};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MipsIsa {
    /// `mips1` to `mips5`, `mips32`, `mips32r2`, `mips64r6`, ... The header alone calls r3 and r5 r2.
    pub isa: String,
    /// `o32`, `n32`, `n64`, `o64`, `eabi32` or `eabi64`, when the file says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub abi: Option<&'static str>,
    /// `soft`, `hard`, `hard-single`, or the model of 64-bit registers (`hard-fp64`, or `hard-fpxx` for code that runs
    /// with either size); only the abiflags record says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub float: Option<&'static str>,
    /// Extensions the code may use: `mips16e`, `micromips`, `dsp`, `msa`, ...
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<&'static str>,
    /// The processor family the header names (`octeon`, `xlr`, ...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processor: Option<&'static str>,
}

const EM_MIPS: u64 = 8;
const PT_MIPS_ABIFLAGS: u64 = 0x7000_0003;
const SHT_MIPS_ABIFLAGS: u64 = 0x7000_002a;
/// The size of an `Elf_MIPS_ABIFlags_v0`.
const ABIFLAGS_SIZE: usize = 24;
const MAX_HEADERS: u64 = 4096;

/// `e_flags >> 28`.
const ARCHES: [&str; 11] =
    ["mips1", "mips2", "mips3", "mips4", "mips5", "mips32", "mips64", "mips32r2", "mips64r2", "mips32r6", "mips64r6"];

/// The `ases` bits of the abiflags record.
const EXTENSIONS: [(u64, &str); 15] = [
    (0x1, "dsp"),
    (0x2, "dspr2"),
    (0x4, "eva"),
    (0x8, "mcu"),
    (0x10, "mdmx"),
    (0x20, "mips3d"),
    (0x40, "mt"),
    (0x80, "smartmips"),
    (0x100, "vz"),
    (0x200, "msa"),
    (0x400, "mips16e"),
    (0x800, "micromips"),
    (0x1000, "xpa"),
    (0x8000, "crc"),
    (0x2_0000, "ginv"),
];

fn processor(flags: u64) -> Option<&'static str> {
    Some(match flags >> 16 & 0xff {
        0x81 => "r3900",
        0x82 => "r4010",
        0x83 => "vr4100",
        0x85 => "r4650",
        0x87 => "vr4120",
        0x88 => "vr4111",
        0x8a => "sb1",
        0x8b => "octeon",
        0x8c => "xlr",
        0x8d => "octeon2",
        0x8e => "octeon3",
        0x91 => "vr5400",
        0x92 => "r5900",
        0x98 => "vr5500",
        0x99 => "rm9000",
        0xa0 => "loongson2e",
        0xa1 => "loongson2f",
        0xa2 => "loongson3a",
        _ => return None,
    })
}

/// An ELF file's numbers, in its class and byte order.
struct Elf<'a> {
    data: &'a [u8],
    wide: bool,
    big_endian: bool,
}

impl Elf<'_> {
    fn number(&self, at: u64, size: usize) -> Option<u64> {
        let at = usize::try_from(at).ok()?;
        let bytes = self.data.get(at..at.checked_add(size)?)?;
        let fold = |value: u64, byte: &u8| value << 8 | u64::from(*byte);
        Some(if self.big_endian { bytes.iter().fold(0, fold) } else { bytes.iter().rev().fold(0, fold) })
    }

    /// A field at `narrow` in the 32-bit form of a structure and at `wide` in the 64-bit form, sized by the class.
    fn word(&self, base: u64, narrow: u64, wide: u64) -> Option<u64> {
        let (offset, size) = if self.wide { (wide, 8) } else { (narrow, 4) };
        self.number(base.checked_add(offset)?, size)
    }

    fn half(&self, narrow: u64, wide: u64) -> Option<u64> {
        self.number(if self.wide { wide } else { narrow }, 2)
    }

    /// The file offset of the abiflags record: its program header's, or its section's in an object file.
    fn abiflags(&self) -> Option<u64> {
        let find = |table: u64, size: u64, count: u64, kind_at: u64, kind: u64, offset: (u64, u64)| {
            (0..count.min(MAX_HEADERS)).filter_map(|index| table.checked_add(index * size)).find_map(|at| {
                (self.number(at.checked_add(kind_at)?, 4)? == kind).then(|| self.word(at, offset.0, offset.1))?
            })
        };
        let segment = || {
            let (table, size, count) = (self.word(0, 28, 32)?, self.half(42, 54)?, self.half(44, 56)?);
            find(table, size, count, 0, PT_MIPS_ABIFLAGS, (4, 8))
        };
        let section = || {
            let (table, size, count) = (self.word(0, 32, 40)?, self.half(46, 58)?, self.half(48, 60)?);
            find(table, size, count, 4, SHT_MIPS_ABIFLAGS, (16, 24))
        };
        segment().or_else(section)
    }
}

fn read(data: &[u8]) -> Option<MipsIsa> {
    if data.get(..4)? != b"\x7fELF" {
        return None;
    }
    let elf = Elf { data, wide: *data.get(4)? == 2, big_endian: *data.get(5)? == 2 };
    if elf.number(18, 2)? != EM_MIPS {
        return None;
    }
    let flags = elf.number(if elf.wide { 48 } else { 36 }, 4)?;
    let mut found = MipsIsa {
        isa: ARCHES.get((flags >> 28) as usize).map_or_else(|| "unknown".to_owned(), |&arch| arch.to_owned()),
        abi: match flags >> 12 & 0xf {
            1 => Some("o32"),
            2 => Some("o64"),
            3 => Some("eabi32"),
            4 => Some("eabi64"),
            _ if flags & 0x20 != 0 => Some("n32"),
            _ if elf.wide => Some("n64"),
            _ => None,
        },
        float: None,
        extensions: Vec::new(),
        processor: processor(flags),
    };
    // EF_MIPS_ARCH_ASE_MDMX, _M16 and EF_MIPS_MICROMIPS, as the record's bits.
    let mut extensions = (flags >> 27 & 1) << 4 | (flags >> 26 & 1) << 10 | (flags >> 25 & 1) << 11;
    let record = elf.abiflags().filter(|&at| elf.number(at, 2) == Some(0));
    if let Some(record) = record.and_then(|at| data.get(usize::try_from(at).ok()?..)?.first_chunk::<ABIFLAGS_SIZE>()) {
        let revision = if record[3] >= 2 { format!("r{}", record[3]) } else { String::new() };
        if matches!(record[2], 1..=5 | 32 | 64) {
            found.isa = format!("mips{}{revision}", record[2]);
        }
        found.float = match record[7] {
            1 => Some("hard"),
            2 => Some("hard-single"),
            3 => Some("soft"),
            4 | 6 | 7 => Some("hard-fp64"),
            5 => Some("hard-fpxx"),
            _ => None,
        };
        let ases = Elf { data: record, ..elf };
        extensions |= ases.number(12, 4)?;
    }
    found.extensions = EXTENSIONS.iter().filter(|(bit, _)| extensions & bit != 0).map(|&(_, name)| name).collect();
    Some(found)
}

impl Binary {
    /// What a MIPS ELF was compiled for; `None` for any other file.
    pub fn mips_isa(&self) -> Option<MipsIsa> {
        if self.format != Format::Elf {
            return None;
        }
        read(self.image_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::{MipsIsa, read};

    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(format!("{}/../../tests/fixtures/bin/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    #[test]
    fn a_mips_elf_says_what_it_was_compiled_for() {
        let isa = |isa: &str, abi, float| MipsIsa {
            isa: isa.into(),
            abi: Some(abi),
            float: Some(float),
            extensions: vec![],
            processor: None,
        };
        // As llvm-readelf -hA prints them.
        assert_eq!(read(&fixture("hello-mips.elf")), Some(isa("mips32r2", "o32", "hard")));
        assert_eq!(read(&fixture("hello-mipsel.elf")), Some(isa("mips32r2", "o32", "hard")));
        assert_eq!(read(&fixture("math-args-mips-soft.elf")), Some(isa("mips32r2", "o32", "soft")));
        assert_eq!(read(&fixture("frame-args-mips64.elf")), Some(isa("mips64r2", "n64", "hard")));
        assert_eq!(read(&fixture("hello-x64.elf")), None);
    }

    #[test]
    fn the_header_alone_gives_the_isa_and_a_damaged_record_nothing() {
        let mut data = fixture("hello-mips.elf");
        // Octeon with MIPS16e, revision 2; no program or section headers.
        data[36..40].copy_from_slice(&0x748b_1007u32.to_be_bytes());
        data[44..46].fill(0);
        data[48..50].fill(0);
        let found = read(&data).unwrap();
        assert_eq!((found.isa.as_str(), found.float), ("mips32r2", None));
        assert_eq!((found.extensions, found.processor), (vec!["mips16e"], Some("octeon")));
        for size in 0..data.len().min(4096) {
            read(&data[..size]);
        }
        let mut hostile = fixture("hello-mips.elf");
        hostile[28..36].fill(0xff);
        assert_eq!(read(&hostile).unwrap().float, None);
    }
}
