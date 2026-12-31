//! The stubs through which 32-bit PowerPC code calls imports, which the linker places among the code, in no section of
//! their own: `lis r11, hi; lwz r11, lo(r11); mtctr r11; bctr` in a program at a fixed address. Position-independent
//! code reaches the slot from r30 instead, which the caller has set to a place its own object file chose, so what a
//! stub jumps through is told by the code that calls it.

use std::collections::BTreeMap;

use rampage_arch::Arch;
use rampage_loaders::{Binary, Format};

/// `mtctr r11; bctr`.
const JUMP: [u32; 2] = [0x7D69_03A6, 0x4E80_0420];
/// `bcl 20, 31, $+4`, and `bl $+4`: both leave their own address, plus 4, in the link register.
const OWN_ADDRESS: [u32; 2] = [0x429F_0005, 0x4800_0005];
/// How many instructions after one of these are followed for what r30 becomes.
const WINDOW: usize = 64;

fn displacement(word: u32) -> u32 {
    i32::from(word as u16 as i16) as u32
}

/// Where the stub that starts with `words` has its slot: its address, or the distance from r30.
enum Slot {
    At(u32),
    FromR30(u32),
}

fn slot(words: &[u32]) -> Option<Slot> {
    let (slot, rest) = match *words {
        [high, low, ref rest @ ..] if low >> 16 == 0x816B && matches!(high >> 16, 0x3D60 | 0x3D7E) => {
            let offset = (high << 16).wrapping_add(displacement(low));
            (if high >> 16 == 0x3D60 { Slot::At(offset) } else { Slot::FromR30(offset) }, rest)
        }
        [low, ref rest @ ..] if low >> 16 == 0x817E => (Slot::FromR30(displacement(low)), rest),
        _ => return None,
    };
    rest.starts_with(&JUMP).then_some(slot)
}

/// The registers that code sets from its own address.
struct Registers {
    known: [Option<u32>; 32],
    link: u32,
    left: usize,
}

impl Registers {
    /// Follows one instruction. What a function's end restores from the stack is not followed: the code behind it still
    /// has the value from before.
    fn step(&mut self, binary: &Binary, word: u32) {
        let field = |shift: u32| (word >> shift & 31) as usize;
        let (to, from) = (field(21), field(16));
        let base = self.known[from];
        match word >> 26 {
            14 if from != 0 => self.known[to] = base.map(|base| base.wrapping_add(displacement(word))), // addi
            15 if from != 0 => self.known[to] = base.map(|base| base.wrapping_add(word << 16)),         // addis
            14 | 15 => self.known[to] = None,
            32 if from != 1 => {
                self.known[to] = base.and_then(|base| {
                    let address = u64::from(base.wrapping_add(displacement(word)));
                    binary.segment_containing(address).filter(|segment| !segment.perms.write)?;
                    binary.stored_word(address, 4).map(|value| value as u32)
                });
            }
            31 if word & 0x001F_FFFF == 0x0008_02A6 => self.known[to] = Some(self.link), // mflr
            31 if word & 0x7FF == 0x214 => {
                self.known[to] = base.zip(self.known[field(11)]).map(|(left, right)| left.wrapping_add(right)); // add
            }
            31 if word & 0x7FF == 0x378 && to == field(11) => self.known[from] = self.known[to], // mr
            _ => {}
        }
    }
}

/// The stubs and the names of what they call, by address.
pub(crate) fn names(binary: &Binary) -> Vec<(u64, String)> {
    if binary.arch != Arch::PowerPc || binary.format != Format::Elf || binary.import_slots.is_empty() {
        return Vec::new();
    }
    let word = |&bytes: &[u8; 4]| {
        if binary.big_endian { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) }
    };
    let ranges: Vec<(u64, Vec<u32>)> = binary
        .code_ranges()
        .iter()
        .filter_map(|range| {
            let start = range.start.next_multiple_of(4);
            let code = binary.read(start, range.end.checked_sub(start)?)?;
            Some((start, code.as_chunks::<4>().0.iter().map(word).collect()))
        })
        .collect();
    let name = |slot: u32| binary.import_slot(u64::from(slot)).map(|slot| slot.name.as_str());
    let mut names: BTreeMap<u64, Option<&str>> = BTreeMap::new();
    let mut relative: BTreeMap<u64, u32> = BTreeMap::new();
    for (start, words) in &ranges {
        for index in 0..words.len() {
            let address = start + index as u64 * 4;
            match slot(&words[index..words.len().min(index + 4)]) {
                Some(Slot::At(at)) => names.extend(name(at).map(|name| (address, Some(name)))),
                Some(Slot::FromR30(offset)) => _ = relative.insert(address, offset),
                None => {}
            }
        }
    }
    if !relative.is_empty() {
        for (start, words) in &ranges {
            // What r30 holds from the last place on that set it, in the order of the code.
            let mut registers = Registers { known: [None; 32], link: 0, left: 0 };
            for (index, &word) in words.iter().enumerate() {
                let address = start + index as u64 * 4;
                if OWN_ADDRESS.contains(&word) {
                    registers = Registers { known: [None; 32], link: address as u32 + 4, left: WINDOW };
                } else if word & 0xFC00_0003 == 0x4800_0001 {
                    let distance = ((word & 0x03FF_FFFC) << 6) as i32 >> 6;
                    let target = u64::from((address as u32).wrapping_add_signed(distance));
                    let Some((offset, base)) = relative.get(&target).zip(registers.known[30]) else { continue };
                    let Some(name) = name(base.wrapping_add(*offset)) else { continue };
                    // Callers that disagree leave it without a name.
                    let known = names.entry(target).or_insert(Some(name));
                    if *known != Some(name) {
                        *known = None;
                    }
                } else if registers.left > 0 {
                    registers.left -= 1;
                    registers.step(binary, word);
                }
            }
        }
    }
    names.into_iter().filter_map(|(address, name)| Some((address, format!("{}@plt", name?)))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stubs_among_the_code_take_the_name_of_the_slot_their_callers_reach() {
        for file in ["import-stubs-ppc.elf", "import-stubs-ppc-pic.elf"] {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin").join(file);
            let binary = Binary::open(path).unwrap();
            let found = names(&binary);
            let expected = ["printf", "snprintf", "fprintf", "sscanf", "__snprintf_chk", "input"];
            let start = found.first().unwrap_or_else(|| panic!("{file}: none")).0;
            let expected = expected.iter().zip(0..).map(|(name, index)| (start + index * 16, format!("{name}@plt")));
            assert_eq!(found, expected.collect::<Vec<_>>(), "{file}");
        }
    }

    #[test]
    fn a_slot_is_read_from_the_shapes_linkers_write() {
        let at = |words: &[u32]| match slot(words) {
            Some(Slot::At(at)) => Some((false, at)),
            Some(Slot::FromR30(at)) => Some((true, at)),
            None => None,
        };
        let [mtctr, bctr] = JUMP;
        assert_eq!(at(&[0x3D60_100A, 0x816B_FFF0, mtctr, bctr]), Some((false, 0x1009_FFF0)));
        assert_eq!(at(&[0x3D7E_0001, 0x816B_0018, mtctr, bctr]), Some((true, 0x1_0018)));
        assert_eq!(at(&[0x817E_82E8, mtctr, bctr]), Some((true, 0xFFFF_82E8)));
        assert_eq!(at(&[0x817E_82E8, mtctr, 0x4E80_0421]), None); // bctrl: a call in a function
    }
}
