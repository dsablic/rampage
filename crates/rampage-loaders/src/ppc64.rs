//! PowerPC64 functions with two entries (the ELFv2 ABI). A function that uses the table of contents starts with two
//! instructions that compute its address, r2, from the function's own in r12 (`addis r2, r12, …; addi r2, r2, …`), or
//! load it where the linker knew it (`lis r2, …; addi r2, r2, …`). Calls within the image, whose r2 holds it already,
//! enter behind them.

use std::collections::BTreeMap;

use rampage_arch::Arch;

use crate::{Binary, Format};

#[derive(Debug, Clone, Default)]
pub(crate) struct Entries {
    /// The functions' first entries, in order.
    pub(crate) starts: std::sync::Arc<[u64]>,
    /// What the instructions there compute.
    pub(crate) table: Option<u64>,
}

/// The function descriptors of an ELFv1 image, by address, with the code each stands for. There a pointer to a function
/// (an exported symbol, the entry point, a callback) is the address of three words: the code's, the table of contents'
/// and an environment pointer. A linker keeps them in `.opd`; the dynamic linker relocates the first two.
pub(crate) fn descriptors(binary: &Binary) -> BTreeMap<u64, u64> {
    let Some(table) = binary.target().global_pointer.filter(|_| binary.arch == Arch::PowerPc64) else {
        return BTreeMap::new();
    };
    if binary.format != Format::Elf || binary.relocated().is_some() || !binary.big_endian {
        return BTreeMap::new();
    }
    let mut words: BTreeMap<u64, u64> = BTreeMap::new();
    for section in binary.sections.iter().filter(|section| section.name == ".opd") {
        let bytes = binary.read(section.address, section.size).unwrap_or_default();
        let stored = bytes.as_chunks::<8>().0.iter().map(|&word| u64::from_be_bytes(word));
        words.extend((section.address..).step_by(8).zip(stored));
    }
    words.extend(binary.loaded_pointers().words);
    let code = |address: u64| address.is_multiple_of(4) && binary.is_code(address);
    let described = |(&at, &value): (&u64, &u64)| {
        (code(value) && at.checked_add(8).and_then(|next| words.get(&next)) == Some(&table)).then_some((at, value))
    };
    words.iter().filter_map(described).collect()
}

/// Finds them in `binary`, whose table of contents is at `binary.global_pointer` if that is known.
pub(crate) fn find(binary: &Binary) -> Entries {
    if binary.arch != Arch::PowerPc64 || binary.format != Format::Elf {
        return Entries::default();
    }
    let target = binary.target();
    let word = |bytes: &[u8]| {
        let bytes = bytes.try_into().unwrap_or_default();
        if target.big_endian { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) }
    };
    let mut found: Vec<(u64, u64)> = Vec::new();
    for range in binary.code_ranges() {
        let start = range.start.next_multiple_of(4);
        let Some(code) = range.end.checked_sub(start).and_then(|size| binary.read(start, size)) else { continue };
        for (index, pair) in code.windows(8).step_by(4).enumerate() {
            let (high, low) = (word(&pair[..4]), word(&pair[4..]));
            if low >> 16 != 0x3842 {
                continue;
            }
            let at = start + index as u64 * 4;
            let base = match high >> 16 {
                0x3c4c => at,
                0x3c40 => 0,
                _ => continue,
            };
            let part = |word: u32| i64::from(word as u16 as i16);
            found.push((at, base.wrapping_add_signed((part(high) << 16) + part(low))));
        }
    }
    let mut votes: BTreeMap<u64, usize> = BTreeMap::new();
    for &(_, table) in &found {
        *votes.entry(table).or_default() += 1;
    }
    let table = target.global_pointer.filter(|table| votes.contains_key(table));
    let table = table.or_else(|| votes.into_iter().max_by_key(|&(_, count)| count).map(|(table, _)| table));
    let starts = found.into_iter().filter(|&(_, value)| Some(value) == table).map(|(at, _)| at).collect();
    Entries { starts, table }
}
