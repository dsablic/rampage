use rampage_arch::Arch;
use rampage_loaders::{Binary, Format};

/// The view of a program's address space that analysis needs.
pub trait Memory: Sync {
    /// File-backed bytes from `address` to the end of its code region, or `None` when `address` is not code.
    fn code_from(&self, address: u64) -> Option<&[u8]>;
    fn is_mapped(&self, address: u64) -> bool;
    fn is_executable(&self, address: u64) -> bool;
    /// Whether address-sized immediates may be pointers. Position-independent images based at zero reach code and
    /// data RIP-relatively, and small integers there land inside code, so their immediates are just numbers.
    fn immediates_may_be_addresses(&self) -> bool;
    /// The lowest value an address-sized immediate (or a loaded literal) may point at, `None` when none may: zero
    /// when [`Memory::immediates_may_be_addresses`], higher where only small values are just numbers.
    fn lowest_immediate_address(&self) -> Option<u64> {
        self.immediates_may_be_addresses().then_some(0)
    }
    /// The address of the code a pointer to `address` runs. ARM marks pointers to Thumb code with the low bit.
    fn code_address(&self, address: u64) -> u64 {
        address
    }
    /// Whether a value an instruction forms or loads can be a pointer to code rather than to data in an executable
    /// region. Only images whose code is all Thumb can tell: their code pointers have the low bit set.
    fn may_point_to_code(&self, _address: u64) -> bool {
        true
    }
    /// Whether the instruction at `_address`, in Thumb code or not, calls the kernel of an operating system.
    fn calls_system(&self, _address: u64, _thumb: bool) -> bool {
        false
    }
    /// The instruction-set mode a code pointer to `address` names, when its low bit says (MIPS16e code pointers are
    /// odd); `None` leaves the mode to what discovery otherwise knows.
    fn code_pointer_mode(&self, _address: u64) -> Option<bool> {
        None
    }
    /// Whether `from` and `to` lie in separate, non-adjacent regions of an image whose regions are copies placed
    /// apart, so an unconditional jump from one to the other leaves the function: a veneer (`ldr pc, [pc]`) into code
    /// copied elsewhere is a tail call. A conditional branch never reaches that far in practice and is not asked.
    fn crosses_regions(&self, _from: u64, _to: u64) -> bool {
        false
    }
    /// Whether `address`, though not mapped, lies where the processor keeps data (RAM, memory-mapped I/O), so a
    /// load or store through a base register holding an address there is a reference to it.
    fn holds_unmapped_data(&self, _address: u64) -> bool {
        false
    }
    fn read_pointer(&self, _address: u64, _size: u8) -> Option<u64> {
        None
    }
    /// A 1-, 2-, 4- or 8-byte value from file-backed memory the program cannot write, such as a switch table.
    fn read_constant(&self, _address: u64, _size: u8) -> Option<u64> {
        None
    }
    /// A pointer of `_size` bytes the loader writes at `_address` and nothing changes afterwards.
    fn read_sealed_pointer(&self, _address: u64, _size: u8) -> Option<u64> {
        None
    }
    /// The end of the section that `_address` is in, past which no table that starts there goes on.
    fn section_end(&self, _address: u64) -> Option<u64> {
        None
    }
}

/// The Cortex-M address ranges that hold data rather than code: SRAM (from 0x10000000, where several parts keep
/// tightly coupled RAM), peripherals, external RAM and devices, and the private peripheral bus (SCB, NVIC, SysTick).
const CORTEX_M_DATA: std::ops::Range<u64> = 0x1000_0000..0xe010_0000;

/// Images whose code starts below this are treated as based at zero.
const MIN_IMAGE_BASE_FOR_IMMEDIATES: u64 = 0x10000;

impl Memory for Binary {
    fn read_pointer(&self, address: u64, size: u8) -> Option<u64> {
        if self.is_sleigh_raw() {
            return None;
        }
        Binary::read_pointer(self, address, size)
    }

    fn read_constant(&self, address: u64, size: u8) -> Option<u64> {
        if self.is_sleigh_raw() {
            return None;
        }
        Binary::read_constant(self, address, size)
    }

    fn read_sealed_pointer(&self, address: u64, size: u8) -> Option<u64> {
        Binary::read_sealed_pointer(self, address, size)
    }

    fn section_end(&self, address: u64) -> Option<u64> {
        let ends = self.sections.iter().map(|section| (section.address, section.address.saturating_add(section.size)));
        ends.filter(|&(start, end)| (start..end).contains(&address)).map(|(_, end)| end).min()
    }

    fn code_from(&self, address: u64) -> Option<&[u8]> {
        Binary::code_from(self, address)
    }

    /// A Cortex-M image (Raw, or an ELF whose build attributes say M-profile) maps only its code and initialised
    /// data: RAM beyond that and the peripherals lie outside every region.
    fn holds_unmapped_data(&self, address: u64) -> bool {
        self.m_profile() && CORTEX_M_DATA.contains(&address)
    }

    fn is_mapped(&self, address: u64) -> bool {
        self.segment_containing(address).is_some()
    }

    /// Only a Raw image's regions are separate copies: a headered image's or a snapshot's segments can split one
    /// function. Adjacent regions (record runs that meet) are one stretch of code.
    fn crosses_regions(&self, from: u64, to: u64) -> bool {
        if self.raw_code_image().is_none() {
            return false;
        }
        let region = |address| {
            self.segment_containing(address)
                .map(|segment| (segment.address, segment.address.saturating_add(segment.size)))
        };
        let (Some(from), Some(to)) = (region(from), region(to)) else { return false };
        from != to && from.1 != to.0 && to.1 != from.0
    }

    fn is_executable(&self, address: u64) -> bool {
        self.is_code(address)
    }

    fn code_address(&self, address: u64) -> u64 {
        if self.arch == Arch::Arm || self.mips16() { address & !1 } else { address }
    }

    /// In a MIPS16e image every code pointer names its mode: odd is MIPS16e, 4-byte aligned MIPS32. An odd ARM code
    /// pointer names Thumb code (`ldr r0, =main` for a Thumb main); an even one may still be data, so says nothing.
    fn code_pointer_mode(&self, address: u64) -> Option<bool> {
        if self.arch == Arch::Arm && address & 1 == 1 {
            return Some(true);
        }
        // In A/R-profile Thumb-2 code an even code pointer is ARM interworking's A32 address.
        if a_profile_thumb(self) || !self.m_profile() && even_in_thumb(self, address) {
            return Some(false);
        }
        self.mips16().then_some(address & 1 == 1)
    }

    /// M-profile code (a Cortex-M Raw image or an M-profile ELF) is all Thumb, mixed with constant data. An even
    /// address formed into it (a string, a switch table) is data, since every Thumb code pointer is odd; so is an
    /// odd one whose exact byte starts a printable NUL-terminated run, the usual odd-aligned string literal (`"Bc"` at 0x80000af).
    ///
    /// Xtensa functions are 4-byte aligned, and a windowed-ABI one (ESP32) opens with `entry a1, frame`; ESP firmware
    /// keeps strings and tables in executable flash too, so a literal pointing elsewhere is data.
    ///
    /// 32-bit ARM with `.ARM.exidx`: a range with an `.ARM.extab` entry of its own holds exactly one function
    /// (linkers merge only ranges with equal inline descriptors), so a value pointing strictly inside one is a number
    /// or an interior label (`movw`/`movt` of a constant that happens to land in code), not a function start. So is a
    /// value strictly inside the code of one `.pdata` entry of an x64 or ARM64 PE, such as the address a catch funclet
    /// returns for its parent to resume at.
    fn calls_system(&self, address: u64, thumb: bool) -> bool {
        // `svc` calls the firmware's own handler on a Cortex-M.
        self.format == Format::Elf
            && !self.m_profile()
            && Memory::code_from(self, address).is_some_and(|code| {
                rampage_arch::system_call::calls_system(self.arch, code, self.target().big_endian, thumb)
            })
    }

    fn may_point_to_code(&self, address: u64) -> bool {
        if !rampage_loaders::exidx_allows(&self.arm_exidx_ranges, Memory::code_address(self, address))
            || !rampage_loaders::unwind_allows(&self.unwind_ranges, address)
        {
            return false;
        }
        // The file has no section headers, and its strings and tables lie behind the code.
        if self.code_ends_after().is_some_and(|last| Memory::code_address(self, address) > last) {
            return false;
        }
        // A constant such as 0x01010101 may lie in the code by its value.
        let aligned = match self.arch {
            Arch::Riscv32 | Arch::Riscv64 | Arch::M68k => address.is_multiple_of(2),
            Arch::Sparc | Arch::Sparc64 | Arch::Aarch64 | Arch::Mips64 | Arch::PowerPc | Arch::PowerPc64 => {
                address.is_multiple_of(4)
            }
            _ => true,
        };
        if !aligned {
            return false;
        }
        // MIPS32 functions are 4-byte aligned and MIPS16e code pointers odd. Strings share the executable segment of
        // MIPS userland programs (and MIPS16e literal pools hold their addresses), so a pointer that starts one is
        // the string.
        if self.mips16() {
            return (address & 1 == 1 || address & 3 == 0) && !starts_text(self, address);
        }
        if matches!(self.arch, Arch::Mips | Arch::Mips64 | Arch::PowerPc | Arch::PowerPc64) {
            return !starts_text(self, address);
        }
        // A switch's table among the code: words of SPARC code whose high bits are clear are no instructions, and an
        // m68k table lies behind the `jmp (2, pc, Dn)` through it.
        if matches!(self.arch, Arch::Sparc | Arch::Sparc64) {
            return self.read(address, 4).is_none_or(|word| word[0] != 0 || word[1] & 0xc0 != 0)
                && text_length(self, address).is_none_or(|length| length < 4);
        }
        if self.arch == Arch::M68k {
            let before = address.checked_sub(4).and_then(|before| self.read(before, 4));
            let table = before.is_some_and(|jump| jump[..2] == [0x4e, 0xfb] && jump[2] & 0x87 == 0 && jump[3] == 2);
            // `pea 5.w` reads as the text `Hx`.
            return !table && text_length(self, address).is_none_or(|length| length < 4);
        }
        if self.arch == Arch::Xtensa {
            if !address.is_multiple_of(4) || starts_text(self, address) && crate::xtensa_starts::is_text(self, address)
            {
                return false;
            }
            return crate::xtensa_starts::may_start_function(self, address);
        }
        // A/R-profile Thumb-2 Raw code: an odd pointer is Thumb code unless it starts a string; an even one is A32
        // code only when word aligned and its first two words both open like compiled A32 and decode as A32 (see
        // [`opens_a32`]), which Thumb code, text and fill rarely do twice over.
        if a_profile_thumb(self) {
            if address & 1 == 1 {
                return !starts_text(self, address);
            }
            return address.is_multiple_of(4) && self.read_to_segment_end(address).is_some_and(opens_a32);
        }
        if !self.m_profile() {
            return !even_in_thumb(self, address)
                || address.is_multiple_of(4) && self.read_to_segment_end(address).is_some_and(opens_a32);
        }
        address & 1 == 1 && !starts_text(self, address)
    }

    fn immediates_may_be_addresses(&self) -> bool {
        if self.is_sleigh_raw() {
            return false;
        }
        let lowest_code =
            self.segments.iter().filter(|segment| segment.perms.execute).map(|segment| segment.address).min();
        lowest_code.is_some_and(|address| address >= MIN_IMAGE_BASE_FOR_IMMEDIATES)
    }

    /// A Raw image based high whose startup copies code low (a vector table copied to zero, ITCM code) is no image
    /// based at zero: its literal pools still hold addresses (a string in a copied RAM region), so values above the
    /// low copies may point, while smaller ones, which land in them (a baud rate in a 256 KiB ITCM copy), stay numbers.
    fn lowest_immediate_address(&self) -> Option<u64> {
        if self.immediates_may_be_addresses() {
            return Some(0);
        }
        let based_high = !self.is_sleigh_raw()
            && self.raw_code_image().is_some_and(|raw| raw.base() >= MIN_IMAGE_BASE_FOR_IMMEDIATES);
        let low_code_end = self
            .segments
            .iter()
            .filter(|segment| segment.perms.execute && segment.address < MIN_IMAGE_BASE_FOR_IMMEDIATES)
            .map(|segment| segment.address.saturating_add(segment.size))
            .max()
            .unwrap_or(0);
        based_high.then_some(low_code_end.max(MIN_IMAGE_BASE_FOR_IMMEDIATES))
    }
}

/// Whether an even `address` lies in 32-bit ARM code taken for Thumb. A pointer to Thumb code is odd, so this one is to
/// data (a switch's table), or to an A32 function no symbol tells from the Thumb ones around it.
fn even_in_thumb(binary: &Binary, address: u64) -> bool {
    let index = binary.thumb.partition_point(|range| range.start <= address);
    binary.arch == Arch::Arm && address & 1 == 0 && index > 0 && address < binary.thumb[index - 1].end
}

/// Whether `bytes` open with two A32 instructions as compiled code has them: each unconditional (cond AL, top byte
/// 0xE0-0xEF) or one of the unconditional-space openers a handler starts with (`cps`/`setend` 0xF1, `pld` and
/// barriers 0xF5-0xF7, `srs`/`rfe` 0xF8/0xF9, `blx` 0xFA/0xFB; never 0xFF fill), and each decoding as A32.
fn opens_a32(bytes: &[u8]) -> bool {
    let shaped = |word: u32| matches!(word >> 24, 0xe0..=0xef | 0xf1 | 0xf5..=0xfb);
    let Ok(mut decoder) = rampage_arch::decoder(&rampage_arch::Target::new(Arch::Arm)) else {
        return false;
    };
    (0..2).all(|index| {
        let at = index * 4;
        let Some(word) = bytes.get(at..at + 4) else { return false };
        let word = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
        shaped(word) && decoder.decode(&bytes[at..at + 4], at as u64).flow != rampage_arch::Flow::Invalid
    })
}

/// A Raw project with the A/R-profile Thumb-2 profile (`ARM:LE:32:v8T`), whose code pointers say their state.
fn a_profile_thumb(binary: &Binary) -> bool {
    binary.raw_code_image().is_some_and(|raw| raw.profile() == rampage_loaders::RawProfile::ArmT32)
}

/// Whether `address` holds at least one printable ASCII byte followed, within the run, by a NUL.
pub(crate) fn starts_text(binary: &Binary, address: u64) -> bool {
    text_length(binary, address).is_some()
}

/// The length of the printable ASCII text at `address` that a NUL ends.
fn text_length(binary: &Binary, address: u64) -> Option<usize> {
    const LIMIT: usize = 256;
    let bytes = binary.read_to_segment_end(address)?;
    let printable = |byte: u8| byte.is_ascii_graphic() || matches!(byte, b' ' | b'\t' | b'\n' | b'\r');
    let run = bytes.iter().take(LIMIT).take_while(|&&byte| printable(byte)).count();
    (run > 0 && bytes.get(run) == Some(&0)).then_some(run)
}

/// A single executable region, for tests and raw shellcode.
pub struct FlatMemory {
    pub base: u64,
    pub bytes: Vec<u8>,
}

impl Memory for FlatMemory {
    fn code_from(&self, address: u64) -> Option<&[u8]> {
        let offset = usize::try_from(address.checked_sub(self.base)?).ok()?;
        self.bytes.get(offset..).filter(|rest| !rest.is_empty())
    }

    fn is_mapped(&self, address: u64) -> bool {
        self.code_from(address).is_some()
    }

    fn is_executable(&self, address: u64) -> bool {
        self.is_mapped(address)
    }

    fn immediates_may_be_addresses(&self) -> bool {
        self.base >= MIN_IMAGE_BASE_FOR_IMMEDIATES
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn thumb_a(bytes: Vec<u8>) -> Binary {
        let options = rampage_loaders::RawCodeOptions {
            profile: rampage_loaders::RawProfile::ArmT32,
            base: 0x8000_0000,
            entry: Some(0x8000_0001),
            seeds: vec![],
            vector_table: None,
            pointer_tables: false,
            vector_table_search: false,
        };
        Binary::from_raw_code(bytes, options).unwrap()
    }

    #[test]
    fn a_profile_thumb_pointers_name_their_state_and_strings_stay_data() {
        let words = |words: &[u32]| words.iter().flat_map(|word| word.to_le_bytes()).collect::<Vec<u8>>();
        // 0x00: srsdb sp!, #19; push {r0-r3, lr} (A32). 0x08: Thumb push {r4, lr}; ldrd r2, r3, [r0]; then text.
        let mut bytes = words(&[0xf96d_0513, 0xe92d_400f, 0xe9d0_b510, 0x18d0_2300]);
        bytes.extend(b"Hello\0\0\0");
        bytes.extend(words(&[0xffff_ffff, 0xffff_ffff, 0xe3a0_0001, 0xe12f_ff1e]));
        let binary = thumb_a(bytes);
        assert!(binary.may_point_to_code(0x8000_0000));
        assert_eq!(binary.code_pointer_mode(0x8000_0000), Some(false));
        // A Thumb routine whose first word happens to look conditional-AL is not taken for A32.
        assert!(!binary.may_point_to_code(0x8000_0008));
        assert!(binary.may_point_to_code(0x8000_0009));
        assert_eq!(binary.code_pointer_mode(0x8000_0009), Some(true));
        // An odd pointer at a string is the string; fill is no code; cond-AL A32 code is.
        assert!(!binary.may_point_to_code(0x8000_0011));
        assert!(!binary.may_point_to_code(0x8000_0018));
        assert!(binary.may_point_to_code(0x8000_0020));
        assert!(!binary.may_point_to_code(0x8000_0022));
    }

    /// An even address in code a stripped library's symbols make Thumb is a switch's table, unless A32 opens there.
    #[test]
    fn an_even_address_in_thumb_code_is_data_unless_it_opens_like_a32() {
        let library = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/bin/thumb-between-exports.so");
        let mut binary = Binary::open(library).unwrap();
        let find = |code: &[u8]| {
            let segment = binary.segments.iter().find(|segment| segment.perms.execute).unwrap();
            let bytes = binary.segment_bytes(segment).unwrap();
            segment.address + bytes.windows(code.len()).position(|window| window == code).unwrap() as u64
        };
        // `adr r3, table` stands 12 bytes before the table; the A32 function opens with `push {r4, lr}`.
        let table = find(&[0x02, 0xa3, 0x53, 0xf8, 0x20, 0x20]) + 12;
        let a32 = find(&[0x10, 0x40, 0x2d, 0xe9]);
        assert!(!binary.may_point_to_code(table));
        assert!(binary.may_point_to_code(table + 17));
        assert!(binary.may_point_to_code(a32));
        assert_eq!(binary.code_pointer_mode(a32), Some(false));
        // Where nothing says that the code is Thumb, an even address may be an A32 function's.
        binary.thumb.clear();
        assert!(binary.may_point_to_code(table));
        assert_eq!(binary.code_pointer_mode(a32), None);
    }

    /// A value pointing strictly inside an `.ARM.exidx` range with an entry of its own is no code pointer; the
    /// range start is, and so is any point of a range with an inline descriptor (possibly several functions).
    #[test]
    fn a_pointer_inside_one_functions_unwind_range_is_no_code_pointer() {
        let words = |words: &[u32]| words.iter().flat_map(|word| word.to_le_bytes()).collect::<Vec<u8>>();
        let mut binary =
            thumb_a(words(&[0xe92d_400f, 0xe3a0_0001, 0xe12f_ff1e, 0xe92d_400f, 0xe3a0_0001, 0xe12f_ff1e]));
        assert!(binary.may_point_to_code(0x8000_0004));
        let range = |start, own_entry| rampage_loaders::ExidxRange { start, own_entry, thumb: false };
        binary.arm_exidx_ranges = vec![range(0x8000_0000, true), range(0x8000_000c, false)];
        assert!(binary.may_point_to_code(0x8000_0000));
        assert!(!binary.may_point_to_code(0x8000_0004));
        assert!(!binary.may_point_to_code(0x8000_0005));
        assert!(binary.may_point_to_code(0x8000_000c));
        assert!(binary.may_point_to_code(0x8000_0010));
    }

    #[test]
    fn a_flat_region_has_no_constants_because_nothing_proves_it_read_only() {
        let memory = FlatMemory { base: 0x1000, bytes: vec![1, 0, 0, 0] };
        assert_eq!(memory.read_constant(0x1000, 4), None);
    }
}
