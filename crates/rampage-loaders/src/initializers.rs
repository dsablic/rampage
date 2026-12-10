//! The functions a loader runs before the program's entry logic, in run order: an ELF's preinit array, `DT_INIT`
//! (which runs `.ctors` through the toolchain's startup files), `.ctors` and the init array; a Mach-O image's
//! `__mod_init_func` pointers and `__init_offsets` offsets. Finalizers are left out.

use serde::Serialize;

use crate::dynsym::Dynamic;
use crate::{Binary, Format};

/// Entries read from one table; the rest are counted in [`Initializers::cut`].
const MAX_ENTRIES: usize = 4096;

/// One function a loader runs before the entry logic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Initializer {
    /// The table it comes from: `preinit_array`, `DT_INIT`, `.ctors`, `init_array`, `__mod_init_func` or
    /// `__init_offsets`.
    pub table: &'static str,
    /// Its position in that table, counting from 0 in run order.
    pub index: usize,
    /// The stored code pointer (a Thumb function's has bit 0 set).
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
}

/// Every initializer in run order, and how many table entries past the per-table cap were not read.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Initializers {
    pub entries: Vec<Initializer>,
    pub cut: usize,
}

impl Initializers {
    fn table(&mut self, table: &'static str, values: impl IntoIterator<Item = u64>) {
        let mut index = 0;
        for value in values {
            if index == MAX_ENTRIES {
                self.cut += 1;
                continue;
            }
            self.entries.push(Initializer { table, index, address: value });
            index += 1;
        }
    }
}

/// The pointer-sized words of the section named `name`, a zero word taking what a relative relocation stores there
/// (`addends`) or what a Mach-O chained rebase points it at.
fn section_words(binary: &Binary, name: &str, addends: Option<&std::collections::BTreeMap<u64, u64>>) -> Vec<u64> {
    let Some(width) = binary.arch.pointer_size().map(u64::from).filter(|width| matches!(width, 4 | 8)) else {
        return Vec::new();
    };
    let mut words = Vec::new();
    for section in binary.sections.iter().filter(|section| section.name == name) {
        let Some(bytes) = binary.read(section.address, section.size) else { continue };
        for (index, chunk) in bytes.chunks_exact(width as usize).enumerate() {
            let slot = section.address + index as u64 * width;
            let stored = rampage_arch::bytes::read_uint(chunk, 0, width as usize, binary.big_endian).unwrap_or(0);
            let value = match binary.rebase_target(slot) {
                Some(target) => target,
                None if stored == 0 => addends.and_then(|addends| addends.get(&slot).copied()).unwrap_or(0),
                None => stored,
            };
            words.push(value);
        }
    }
    words
}

/// The initializers of `binary` (see the module comment); `dynamic` is an ELF's dynamic section, whose tags give
/// the arrays without section headers and whose relative relocations fill a position-independent image's slots.
pub(crate) fn read(binary: &Binary, dynamic: Option<&Dynamic>) -> Initializers {
    let mut found = Initializers::default();
    let all_ones = if binary.arch.pointer_size() == Some(8) { u64::MAX } else { u64::from(u32::MAX) };
    let real = |value: &u64| *value != 0 && *value != all_ones;
    match binary.format {
        Format::Elf => {
            let addends = dynamic.map(|dynamic| &dynamic.relative_addends);
            let tags = dynamic.map(|dynamic| &dynamic.initializers);
            let preinit = tags.and_then(|tags| tags.preinit_array.clone());
            found.table(
                "preinit_array",
                preinit.unwrap_or_else(|| section_words(binary, ".preinit_array", addends)).into_iter().filter(real),
            );
            found.table("DT_INIT", tags.and_then(|tags| tags.init));
            // `.ctors` runs from its end back, between a leading -1 and a trailing 0.
            let mut ctors = section_words(binary, ".ctors", addends);
            ctors.reverse();
            found.table(".ctors", ctors.into_iter().filter(real));
            let init = tags.and_then(|tags| tags.init_array.clone());
            found.table(
                "init_array",
                init.unwrap_or_else(|| section_words(binary, ".init_array", addends)).into_iter().filter(real),
            );
        }
        Format::MachO => {
            found.table("__mod_init_func", section_words(binary, "__mod_init_func", None).into_iter().filter(real));
            // 32-bit offsets from the image's Mach header, the start of `__TEXT`.
            let base = binary.segments.iter().find(|segment| segment.name == "__TEXT").map(|segment| segment.address);
            let offsets =
                binary.sections.iter().filter(|section| section.name == "__init_offsets").flat_map(|section| {
                    let bytes = binary.read(section.address, section.size).unwrap_or_default();
                    bytes
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .map(|chunk| {
                            u64::from(if binary.big_endian {
                                u32::from_be_bytes(*chunk)
                            } else {
                                u32::from_le_bytes(*chunk)
                            })
                        })
                        .collect::<Vec<_>>()
                });
            if let Some(base) = base {
                found.table("__init_offsets", offsets.map(|offset| base + offset));
            }
        }
        _ => {}
    }
    found
}
