//! The pointer-sized words an image's own relocation records say hold an absolute address once it is loaded: ELF
//! dynamic relocations (`REL`, `RELA` and `RELR`), the MIPS GOT, PE base relocations, Mach-O chained rebases and a
//! relocatable object's relocation sites. A position-independent image lists every such word, so there a word that
//! merely equals an address is a number.

use std::collections::BTreeMap;
use std::ops::Range;

use object::read::pe::{ImageNtHeaders, PeFile};
use rampage_arch::Arch;

use crate::dynsym::{self, Dynamic};
use crate::{Binary, Details, Format, SymbolKind};

/// What an image's relocation records say about its pointer-sized words.
#[derive(Debug, Clone, Default)]
pub struct LoadedPointers {
    /// Each word's address and the value it holds at the image's link base (with a code pointer's ISA bit), sorted
    /// by address, one per address. Words bound to a symbol the image does not define are left out.
    pub words: Vec<(u64, u64)>,
    /// The records cover every absolute pointer the image stores (a shared or position-independent ELF, a PE with
    /// base relocations, chained fixups, a relocatable object): any other word is no pointer.
    pub exhaustive: bool,
    /// Address ranges of loader metadata (headers, dynamic symbol, hash and relocation tables), whose words are
    /// never data the program refers to.
    pub metadata: Vec<Range<u64>>,
    /// Words among them bound by name to a weak definition of the image's own, sorted: the dynamic linker may use
    /// another library's instead (Mach-O).
    pub bound_by_name: Vec<u64>,
    /// Pointers the image's records place that could not be read, and why.
    pub unread: Option<String>,
}

/// How a dynamic relocation type fills its word.
enum Fill {
    /// The image's load bias plus the addend.
    Relative,
    /// A symbol's address plus the addend.
    Symbol,
    /// A symbol's address alone: a GOT or PLT slot, whose stored word is no addend.
    Slot,
}

/// How `kind` fills a pointer-sized word on `arch`; `None` for a type that stores no absolute address.
fn fill(arch: Arch, kind: u32) -> Option<Fill> {
    use Fill::{Relative, Slot, Symbol};
    Some(match (arch, kind) {
        (Arch::X86_64, 1) | (Arch::X86, 1) => Symbol,
        (Arch::X86_64 | Arch::X86, 6 | 7) => Slot,
        (Arch::X86_64 | Arch::X86, 8) | (Arch::X86_64, 37) | (Arch::X86, 42) => Relative,
        (Arch::Arm, 2) => Symbol,
        (Arch::Arm, 21 | 22) => Slot,
        (Arch::Arm, 23 | 160) => Relative,
        (Arch::Aarch64, 257) => Symbol,
        (Arch::Aarch64, 1025 | 1026) => Slot,
        (Arch::Aarch64, 1027 | 1032) => Relative,
        // R_MIPS_32 and R_MIPS_REL32: the symbol's value (none for symbol 0) plus the stored word.
        (Arch::Mips, 2 | 3) => Symbol,
        (Arch::PowerPc, 1) | (Arch::PowerPc64, 38) => Symbol,
        (Arch::PowerPc | Arch::PowerPc64, 20) => Slot,
        (Arch::PowerPc | Arch::PowerPc64, 22) => Relative,
        (Arch::Riscv32, 1) | (Arch::Riscv64, 2) => Symbol,
        (Arch::Riscv32 | Arch::Riscv64, 5) => Slot,
        (Arch::Riscv32 | Arch::Riscv64, 3 | 58) => Relative,
        (Arch::M68k, 1) | (Arch::Sparc | Arch::Sparc64, 3 | 23) | (Arch::Sparc64, 32 | 54) => Symbol,
        // A SPARC import's stub is its slot, whose code the dynamic linker writes.
        (Arch::M68k, 20 | 21) | (Arch::Sparc | Arch::Sparc64, 20) => Slot,
        (Arch::M68k | Arch::Sparc | Arch::Sparc64, 22) => Relative,
        (Arch::S390x, 22) => Symbol,
        (Arch::S390x, 10 | 11) => Slot,
        (Arch::S390x, 12 | 61) => Relative,
        _ => return None,
    })
}

impl Binary {
    /// The width of this image's pointers: the ELF class where there is one (an N32 or x32 program keeps 4-byte
    /// pointers on a 64-bit processor), else the architecture's. `None` where no width is known.
    pub fn stored_pointer_size(&self) -> Option<u8> {
        let width = self.arch.default_pointer_size().filter(|width| matches!(width, 4 | 8))?;
        match (self.format, self.image_bytes().get(4)) {
            (Format::Elf, Some(1)) => Some(4),
            _ => Some(width),
        }
    }

    /// The word of `width` bytes at `address` as stored, writable memory included, in the image's byte order.
    pub fn stored_word(&self, address: u64, width: u8) -> Option<u64> {
        let bytes = self.read(address, u64::from(width))?;
        let fold = |value: u64, &byte: &u8| value << 8 | u64::from(byte);
        Some(if self.big_endian { bytes.iter().fold(0, fold) } else { bytes.iter().rev().fold(0, fold) })
    }

    /// Whether `address` lies in a global offset table: a section named as one, or the GOT a MIPS dynamic section
    /// describes.
    pub fn in_global_offset_table(&self, address: u64) -> bool {
        let within = |start: u64, size: u64| address.checked_sub(start).is_some_and(|offset| offset < size);
        let width = u64::from(self.stored_pointer_size().unwrap_or(8));
        self.mips_got_layout().is_some_and(|got| within(got.address, got.entries().saturating_mul(width)))
            || self.sections.iter().any(|section| {
                (section.name.starts_with(".got") || section.name.contains("_got"))
                    && within(section.address, section.size)
            })
    }

    /// The addresses of an ELF image that the dynamic linker makes read-only once it has relocated them
    /// (`PT_GNU_RELRO`), which a file without section headers says too.
    pub fn sealed_range(&self) -> Option<Range<u64>> {
        if self.format == Format::Elf { dynsym::sealed_range(self.image_bytes()) } else { None }
    }

    /// Where the read-only data of an ELF image without section headers starts, at the earliest, if its dynamic section
    /// says: linkers put it behind the code, whose last part is the destructor `DT_FINI` names. `None` where that lies
    /// in no segment with code.
    pub fn code_ends_after(&self) -> Option<u64> {
        if self.format != Format::Elf || !self.sections.is_empty() {
            return None;
        }
        let last = dynsym::Image::parse(self.image_bytes())?.fini()?;
        self.segment_containing(last).filter(|segment| segment.perms.execute).map(|_| last)
    }

    /// The words of an ELF image's global offset table that the dynamic linker fills with an address the file gives,
    /// and nothing else then writes, by address. Slots of imports are not among them.
    pub fn offset_table_words(&self) -> Vec<(u64, u64)> {
        if self.format != Format::Elf || self.relocated().is_some() {
            return Vec::new();
        }
        let sealed = self.sealed_range().filter(|_| self.sections.is_empty()).unwrap_or_default();
        let imports: std::collections::BTreeSet<u64> = self.import_slots.iter().map(|slot| slot.address).collect();
        let mut words = self.loaded_pointers().words;
        words.retain(|(address, _)| {
            (self.in_global_offset_table(*address) || sealed.contains(address)) && !imports.contains(address)
        });
        words
    }

    /// Whether this is an ELF file with a dynamic section, which names every symbol the image imports.
    pub fn has_dynamic_section(&self) -> bool {
        self.format == Format::Elf && dynsym::Image::parse(self.image_bytes()).is_some()
    }

    /// The words this image's relocation records fill with absolute addresses; parsed anew on each call.
    pub fn loaded_pointers(&self) -> LoadedPointers {
        let mut found = if let Some(relocated) = self.relocated() {
            let width = self.stored_pointer_size().unwrap_or(8);
            let words = relocated
                .sites
                .iter()
                .filter(|site| site.field == width)
                .filter_map(|site| Some((site.address, self.stored_word(site.address, width)?)))
                .collect();
            let complete = relocated.sites_total == relocated.sites.len();
            let unread = (!complete).then(|| {
                format!(
                    "{} of its {} relocations were not kept",
                    relocated.sites_total - relocated.sites.len(),
                    relocated.sites_total
                )
            });
            LoadedPointers { words, exhaustive: complete, unread, ..LoadedPointers::default() }
        } else {
            match self.format {
                Format::Elf => self.elf_pointers(),
                Format::Pe => match object::File::parse(self.image_bytes()) {
                    Ok(object::File::Pe32(file)) => self.pe_pointers(&file),
                    Ok(object::File::Pe64(file)) => self.pe_pointers(&file),
                    _ => LoadedPointers::default(),
                },
                Format::MachO => self.chained_pointers(),
                _ => LoadedPointers::default(),
            }
        };
        found.words.sort_by_key(|&(address, _)| address);
        found.words.dedup_by_key(|&mut (address, _)| address);
        found
    }

    /// The `width`-byte pointer the dynamic linker writes at `address` of an ELF image before it makes the memory
    /// read-only (`.data.rel.ro` under `PT_GNU_RELRO`): what a constant table of addresses holds in
    /// position-independent code. `None` where no relocation fills the word.
    pub fn read_sealed_pointer(&self, address: u64, width: u8) -> Option<u64> {
        let sealed = self.sealed_pointers.get_or_init(|| {
            if !matches!(&self.details, Details::Elf(elf) if elf.relro != "none") {
                return Vec::new();
            }
            let ranges: Vec<Range<u64>> = self
                .sections
                .iter()
                .filter(|section| section.name.starts_with(".data.rel.ro"))
                .map(|section| section.address..section.address.saturating_add(section.size))
                .collect();
            if ranges.is_empty() {
                return Vec::new();
            }
            let mut words = self.loaded_pointers().words;
            words.retain(|(at, _)| ranges.iter().any(|range| range.contains(at)));
            words
        });
        if sealed.is_empty() || self.stored_pointer_size() != Some(width) {
            return None;
        }
        sealed.binary_search_by_key(&address, |&(at, _)| at).ok().map(|index| sealed[index].1)
    }

    /// The file's bytes of the segment at `address` with every word the loader fills holding the address it gets, where
    /// the file has something else there: the addend of an ELF `RELA` relocation is in the record, and LLVM's linker
    /// leaves the word itself 0. `None` for a segment whose bytes are right as they are.
    pub fn relocated_segment(&self, address: u64) -> Option<&[u8]> {
        let segments = self.relocated_segments.get_or_init(|| {
            let Some(width) = self.stored_pointer_size() else { return Vec::new() };
            let mut segments: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
            for (at, value) in self.loaded_pointers().words {
                if self.stored_word(at, width).is_none_or(|stored| stored == value) {
                    continue;
                }
                let Some(segment) = self.segment_containing(at) else { continue };
                let Some(stored) = self.segment_bytes(segment) else { continue };
                let bytes = segments.entry(segment.address).or_insert_with(|| stored.to_vec());
                let start = usize::try_from(at - segment.address).unwrap_or(usize::MAX);
                let word = start.checked_add(usize::from(width)).and_then(|end| bytes.get_mut(start..end));
                let Some(word) = word else { continue };
                if self.big_endian {
                    word.copy_from_slice(&value.to_be_bytes()[8 - usize::from(width)..]);
                } else {
                    word.copy_from_slice(&value.to_le_bytes()[..usize::from(width)]);
                }
            }
            segments.into_iter().collect()
        });
        let index = segments.binary_search_by_key(&address, |&(start, _)| start).ok()?;
        Some(&segments[index].1)
    }

    /// The rebases of a Mach-O image's chained fixups, and its binds to symbols the image itself defines (a weak C++
    /// function every image using it carries, bound so that all share one copy).
    fn chained_pointers(&self) -> LoadedPointers {
        let mut words = self.rebases().to_vec();
        let (mut unread, mut bound_by_name) = (None, Vec::new());
        let mut chained = self.has_chained_fixups();
        if let Ok(parsed) = object::File::parse(self.image_bytes()) {
            let mut warnings = Vec::new();
            crate::slots::chained_rebases(&parsed, self.image_bytes(), &mut warnings);
            match crate::slots::own_binds(&parsed, self.image_bytes()) {
                Ok(Some(binds)) => {
                    chained = true;
                    let mut wanted: BTreeMap<&str, u64> = BTreeMap::new();
                    if !binds.is_empty() {
                        let symbols = self.symbols.iter().filter(|symbol| symbol.kind != SymbolKind::Other);
                        wanted.extend(symbols.map(|symbol| (symbol.name.as_str(), symbol.address)));
                        wanted.extend(self.exports.iter().map(|export| (export.name.as_str(), export.address)));
                    }
                    for bind in binds {
                        if let Some(&address) = wanted.get(bind.name.as_str()) {
                            words.push((bind.address, address.wrapping_add(bind.addend as u64)));
                            bound_by_name.push(bind.address);
                        }
                    }
                }
                Ok(None) => {}
                Err(error) => warnings.push(format!("chained fixup binds unreadable: {error}")),
            }
            unread = warnings.into_iter().next();
        }
        bound_by_name.sort_unstable();
        LoadedPointers { words, exhaustive: chained && unread.is_none(), metadata: Vec::new(), bound_by_name, unread }
    }

    fn elf_pointers(&self) -> LoadedPointers {
        let mut found = LoadedPointers::default();
        let data = self.image_bytes();
        let dynamic = dynsym::read(data, true);
        let headers_end = match &dynamic {
            Some(dynamic) => Some(dynamic.headers_end),
            None => dynsym::program_headers_end(data),
        };
        if let Some(segment) = self.segments.iter().find(|segment| segment.file_offset == 0 && segment.file_size > 0) {
            let end = headers_end.unwrap_or(0).min(segment.file_size);
            found.metadata.push(segment.address..segment.address.saturating_add(end));
        }
        let Some(dynamic) = dynamic else { return found };
        found.metadata.extend(dynamic.tables.iter().chain(&dynamic.versions).cloned());
        let width = self.stored_pointer_size().unwrap_or(8);
        let mask = if width == 4 { u64::from(u32::MAX) } else { u64::MAX };
        let mut words: BTreeMap<u64, u64> = BTreeMap::new();
        for relocation in &dynamic.relocations {
            let Some(fill) = fill(self.arch, relocation.kind) else { continue };
            // A `REL` entry's addend is the stored word.
            let addend = || match relocation.addend {
                Some(addend) => Some(addend as u64),
                None => self.stored_word(relocation.offset, width),
            };
            let symbol = || defined(&dynamic, relocation.symbol);
            let value = match fill {
                Fill::Relative => addend(),
                Fill::Symbol => symbol().zip(addend()).map(|(symbol, addend)| symbol.wrapping_add(addend)),
                Fill::Slot => symbol(),
            };
            if let Some(value) = value {
                words.insert(relocation.offset, value & mask);
            }
        }
        let relr = dynsym::relr(data);
        for &address in &relr.addresses {
            if let Some(value) = self.stored_word(address, width) {
                words.entry(address).or_insert(value);
            }
        }
        // The dynamic linker adds the load bias to a MIPS GOT's local entries, and fills the global ones from their
        // symbols, with no relocation for either. The first two local entries are its own.
        if let Some(got) = self.mips_got_layout() {
            for index in 2..got.local.min(dynsym::MAX_SYMBOLS as u64) {
                let Some(address) = index.checked_mul(u64::from(width)).and_then(|at| got.address.checked_add(at))
                else {
                    break;
                };
                if let Some(value) = self.stored_word(address, width) {
                    words.entry(address).or_insert(value);
                }
            }
        }
        for entry in &self.got_functions {
            words.insert(entry.slot, entry.address);
        }
        found.words = words.into_iter().collect();
        let shared = matches!(&self.details, Details::Elf(details) if details.kind == "shared");
        found.unread = if !relr.complete {
            Some(relr.reason)
        } else if self.arch == Arch::Mips64 {
            Some("64-bit MIPS relocations are not read".into())
        } else {
            dynamic.warnings.first().cloned()
        };
        found.exhaustive = shared && found.unread.is_none();
        found
    }

    fn pe_pointers<Pe: ImageNtHeaders>(&self, file: &PeFile<Pe>) -> LoadedPointers {
        let mut found = LoadedPointers::default();
        let base = self.pe_layout().map_or(0, |layout| layout.image_base);
        let blocks = file.data_directories().relocation_blocks(file.data(), &file.section_table());
        let mut blocks = match blocks {
            Ok(Some(blocks)) => blocks,
            Ok(None) => return found,
            Err(error) => {
                found.unread = Some(format!("base relocations unreadable: {error}"));
                return found;
            }
        };
        loop {
            match blocks.next() {
                Ok(Some(block)) => {
                    for relocation in block {
                        let width = match relocation.typ {
                            object::pe::IMAGE_REL_BASED_HIGHLOW => 4,
                            object::pe::IMAGE_REL_BASED_DIR64 => 8,
                            _ => continue,
                        };
                        let address = base.wrapping_add(u64::from(relocation.virtual_address));
                        if self.stored_pointer_size() == Some(width)
                            && let Some(value) = self.stored_word(address, width)
                        {
                            found.words.push((address, value));
                        }
                    }
                }
                Ok(None) => break,
                // A table cut short lists only some of the pointers.
                Err(error) => {
                    found.unread =
                        Some(format!("base relocations unreadable past the first {}: {error}", found.words.len()));
                    return found;
                }
            }
        }
        found.exhaustive = !found.words.is_empty();
        found
    }
}

/// The value of dynamic symbol `index` when the image defines it; 0 for the null symbol, as relocations use it.
fn defined(dynamic: &Dynamic, index: u32) -> Option<u64> {
    if index == 0 {
        return Some(0);
    }
    let symbol = dynamic.symbols.get(usize::try_from(index).ok()?)?;
    (!symbol.is_undefined()).then_some(symbol.value)
}

#[cfg(test)]
mod tests {
    use crate::Binary;

    /// A program that exports nothing has an empty GNU hash table, which leaves the length of its symbol table open;
    /// its relocations still list every pointer.
    #[test]
    fn an_unrecorded_symbol_count_leaves_the_relocations_complete() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");
        let loaded = Binary::open(root.join("bin/startup-init-x64-pie.elf")).unwrap().loaded_pointers();
        assert!(loaded.exhaustive && loaded.unread.is_none(), "{:?}", loaded.unread);
    }

    /// LLVM's linker leaves a word with a `RELA` relocation 0, GNU's writes the addend there too.
    #[test]
    fn a_segment_has_the_addresses_the_loader_fills_in() {
        let open = |name: &str| {
            let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin");
            Binary::open(root.join(name)).unwrap()
        };
        let binary = open("computed-goto-x64.so");
        let words = binary.loaded_pointers().words;
        assert!(words.len() > 200, "{}", words.len());
        for (address, value) in words {
            let segment = binary.segment_containing(address).unwrap();
            let bytes = binary.relocated_segment(segment.address).unwrap();
            assert_eq!(bytes.len() as u64, segment.file_size);
            let word = &bytes[usize::try_from(address - segment.address).unwrap()..][..8];
            assert_eq!(word, value.to_le_bytes(), "{address:#x}");
            assert_eq!(binary.stored_word(address, 8), Some(0), "{address:#x}");
        }
        // The addends of a 32-bit image (`REL`) are in the file.
        let binary = open("computed-goto-i386.so");
        assert!(binary.segments.iter().all(|segment| binary.relocated_segment(segment.address).is_none()));
    }
}
