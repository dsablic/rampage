//! What m68k instructions refer to, read from their effective addresses: Capstone decodes and renders them, but gives
//! no absolute address as an operand and garbles the 68020's long forms (`([bd, pc])`).

use crate::switches::{Base, Bound, NOT_HIGHER, NOT_LOWER, Op, and};

/// What an instruction does with the address it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reference {
    /// It calls or jumps there.
    Target(u64),
    /// It loads or stores there; a call or jump goes where the word there says.
    Access(u64),
    /// It forms the address, in address register `into` (0 to 7) if any.
    Forms { address: u64, into: Option<u8> },
    /// It moves a constant that may be an address.
    Constant(u64),
}

/// An operand's place, as far as the instruction itself says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// A register, or memory that only registers lead to.
    Unknown,
    /// At an address.
    At(u32),
    /// At the address that the word at one holds.
    Behind(u32),
    Immediate(u32),
}

struct Reader<'a> {
    code: &'a [u8],
    /// Where the next extension word is.
    at: usize,
    address: u32,
}

impl Reader<'_> {
    fn word(&mut self) -> Option<u16> {
        let bytes = self.code.get(self.at..self.at + 2)?;
        self.at += 2;
        Some(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn long(&mut self) -> Option<u32> {
        Some(u32::from(self.word()?) << 16 | u32::from(self.word()?))
    }

    /// The place that the six bits of an effective address name. `size` is the operand's, in bytes; `base` gives the
    /// values of address registers.
    fn place(&mut self, bits: u16, size: u8, base: &impl Fn(u8) -> Option<u32>) -> Option<Place> {
        let (mode, register) = (bits >> 3 & 7, bits & 7);
        let here = self.address.wrapping_add(self.at as u32);
        let signed = |word: u16| word as i16 as u32;
        let based = |base: Option<u32>, by: u32| base.map_or(Place::Unknown, |base| Place::At(base.wrapping_add(by)));
        Some(match (mode, register) {
            (2, _) => based(base(register as u8), 0),
            (0..=4, _) => Place::Unknown,
            (5, _) => {
                let by = signed(self.word()?);
                based(base(register as u8), by)
            }
            (6, _) => self.indexed(base(register as u8))?,
            (7, 0) => Place::At(signed(self.word()?)),
            (7, 1) => Place::At(self.long()?),
            (7, 2) => {
                let by = signed(self.word()?);
                based(Some(here), by)
            }
            (7, 3) => self.indexed(Some(here))?,
            (7, 4) if size == 4 => Place::Immediate(self.long()?),
            (7, 4) if size < 4 => {
                self.word()?;
                Place::Unknown
            }
            _ => return None,
        })
    }

    /// The forms with an extension word that says which of base, index, displacements and indirection there are.
    fn indexed(&mut self, base: Option<u32>) -> Option<Place> {
        let extension = self.word()?;
        if extension & 0x100 == 0 {
            return Some(Place::Unknown); // With an index
        }
        let (no_base, no_index) = (extension & 0x80 != 0, extension & 0x40 != 0);
        let mut displacement = |size: u16| {
            Some(match size {
                1 => 0,
                2 => self.word()? as i16 as u32,
                3 => self.long()?,
                _ => return None,
            })
        };
        let by = displacement(extension >> 4 & 3)?;
        let outer = match extension & 7 {
            0 => None,
            kind => Some(displacement(kind & 3)?),
        };
        let start = if no_base { Some(0) } else { base };
        Some(match (start.filter(|_| no_index), outer) {
            (Some(start), None) => Place::At(start.wrapping_add(by)),
            (Some(start), Some(0)) => Place::Behind(start.wrapping_add(by)),
            _ => Place::Unknown,
        })
    }
}

/// What the instruction `code` starts with, at `address`, refers to. `value` gives what address registers hold, and
/// whether that is certainly an address: only a call or jump takes another constant for one.
pub(crate) fn reference(code: &[u8], address: u64, value: impl Fn(u8) -> Option<(u32, bool)>) -> Option<Reference> {
    let mut reader = Reader { code, at: 0, address: address as u32 };
    let opcode = reader.word()?;
    let bits = opcode & 0x3f;
    let accessed = |place: Place| match place {
        Place::At(at) | Place::Behind(at) => Some(Reference::Access(u64::from(at))),
        _ => None,
    };
    // `jsr`, `jmp`; `lea`, `pea`.
    let jumps = matches!(opcode & 0xffc0, 0x4e80 | 0x4ec0);
    let loads = opcode & 0xf1c0 == 0x41c0;
    let base = |register| value(register).filter(|&(_, address)| address || jumps).map(|(value, _)| value);
    if jumps || loads || opcode & 0xffc0 == 0x4840 {
        let place = reader.place(bits, 0, &base)?;
        return match place {
            Place::At(at) if jumps => Some(Reference::Target(u64::from(at))),
            Place::At(at) => {
                Some(Reference::Forms { address: u64::from(at), into: loads.then_some((opcode >> 9 & 7) as u8) })
            }
            place => accessed(place),
        };
    }
    let size = match opcode >> 6 & 3 {
        0 => 1,
        1 => 2,
        _ => 4,
    };
    match opcode >> 12 {
        // `move`: the source, then the destination, whose mode and register are the other way round.
        kind @ 1..=3 => {
            let size = [1, 4, 2][usize::from(kind) - 1];
            let source = reader.place(bits, size, &base)?;
            let to = reader.place((opcode >> 6 & 7) << 3 | opcode >> 9 & 7, size, &base)?;
            match source {
                Place::Immediate(value) => Some(Reference::Constant(u64::from(value))),
                _ => accessed(source).or_else(|| accessed(to)),
            }
        }
        // `ori` to `cmpi` have an immediate operand first; bit operations by a number, too.
        0 if opcode & 0x100 == 0 => {
            if size == 4 && opcode >> 9 & 7 != 4 { reader.long().map(|_| ()) } else { reader.word().map(|_| ()) }?;
            accessed(reader.place(bits, size, &base)?)
        }
        // `movem` has its register list first.
        4 if opcode & 0xfb80 == 0x4880 && bits >> 3 != 0 => {
            reader.word()?;
            accessed(reader.place(bits, 4, &base)?)
        }
        // `negx`, `clr`, `neg`, `not`, `tst`.
        4 if matches!(opcode & 0xff00, 0x4000 | 0x4200 | 0x4400 | 0x4600 | 0x4a00) && opcode >> 6 & 3 != 3 => {
            accessed(reader.place(bits, size, &base)?)
        }
        // `addq`, `subq` and `scc`; `or`, `sub`, `cmp`, `and` and `add`.
        5 | 8 | 9 | 0xb | 0xc | 0xd => {
            let size = match (opcode >> 12, opcode >> 6 & 7) {
                (5, _) => size,
                (_, 3) => 2,
                (_, 7) => 4,
                _ => size,
            };
            accessed(reader.place(bits, size, &base)?)
        }
        _ => None,
    }
}

/// The number of data register `number` for [`switch_op`]; address registers follow.
const DATA: u16 = 0;
const ADDRESS: u16 = 8;
/// The numbers for the bytes that the address registers point at, each until memory or its register may have changed.
const BYTE_AT: u16 = 16;

/// Whether a call leaves the register of this number for [`switch_op`] alone: d2 to d7 and a2 to a6.
pub(crate) fn outlives_calls(register: u16) -> bool {
    matches!(register, 2..=7 | 10..=14)
}

/// The number for [`switch_op`] of the data register that a `move.l` from memory loads.
pub(crate) fn loaded_data_register(code: &[u8]) -> Option<u16> {
    let opcode = u16::from_be_bytes(*code.first_chunk::<2>()?);
    (opcode & 0xf1c0 == 0x2000 && opcode >> 3 & 7 >= 2).then_some(DATA + (opcode >> 9 & 7))
}

/// The number of address register `number` for [`switch_op`].
pub(crate) fn address_register(number: u8) -> u16 {
    ADDRESS + u16::from(number & 7)
}

impl Reader<'_> {
    /// An indexed place, `(disp, base, index * scale)`: its base, index and scale (as a shift).
    fn scaled(&mut self, bits: u16) -> Option<(Base, u16, u8)> {
        let here = self.address.wrapping_add(self.at as u32);
        let from_code = match (bits >> 3, bits & 7) {
            (6, _) => false,
            (7, 3) => true,
            _ => return None,
        };
        let extension = self.word()?;
        let (index, shift) = (extension >> 12, (extension >> 9 & 3) as u8);
        let mut no_base = false;
        let by = if extension & 0x100 == 0 {
            extension as u8 as i8 as i32
        } else {
            // With an index, and no indirection.
            if extension & 0x47 != 0 {
                return None;
            }
            no_base = extension & 0x80 != 0;
            match extension >> 4 & 3 {
                1 => 0,
                2 => i32::from(self.word()? as i16),
                3 => self.long()? as i32,
                _ => return None,
            }
        };
        let base = match (no_base, from_code) {
            (true, _) => Base::Address(u64::from(by as u32)),
            (false, true) => Base::Address(u64::from(here.wrapping_add_signed(by))),
            (false, false) => Base::Register { register: ADDRESS + (bits & 7), disp: i64::from(by) },
        };
        Some((base, index, shift))
    }
}

/// Whether the instruction `opcode` certainly leaves memory alone. Others may write it, or nothing says that they do not.
fn leaves_memory(opcode: u16) -> bool {
    let (mode, kind) = (opcode >> 3 & 7, opcode >> 6 & 7);
    match opcode >> 12 {
        0 => matches!(opcode & 0xff00, 0x0c00) && kind != 3 || mode == 0 && opcode & 0x100 == 0,
        1..=3 => kind <= 1,
        4 => opcode & 0xf1c0 == 0x41c0 || opcode & 0xff00 == 0x4a00 && kind != 3 || opcode & 0xfff8 == 0x4280,
        5 => mode <= 1 && kind & 3 != 3,
        6 => opcode >> 8 != 0x61,
        7 => true,
        8 | 9 | 0xb..=0xd => kind <= 3 || kind == 7,
        0xe => opcode & 0xc0 != 0xc0,
        _ => false,
    }
}

/// What an instruction does towards a switch dispatch, and the registers it changes: see [`dispatch_op`]. The bytes
/// that address registers point at are among them.
pub(crate) fn switch_op(code: &[u8], address: u64, constant: impl Fn(u16) -> Option<u64>) -> (Op, Option<Vec<u16>>) {
    let (op, mut changed) = dispatch_op(code, address, constant);
    if let (Some(changed), Some(opcode)) = (&mut changed, code.first_chunk::<2>()) {
        let kept = leaves_memory(u16::from_be_bytes(*opcode));
        let bytes =
            (0..8).filter(|number| !kept || changed.contains(&(ADDRESS + number))).map(|number| BYTE_AT + number);
        changed.extend(bytes.collect::<Vec<_>>());
    }
    (op, changed)
}

/// What an instruction does towards a switch dispatch, and the registers it changes (`None`: any). `cmp.l idx, last;
/// bcs default` or `cmpi.l #last, idx; bhi default`, then `move.w (table, pc, idx.l * 2), e; jmp (2, pc, e.w)`.
fn dispatch_op(code: &[u8], address: u64, constant: impl Fn(u16) -> Option<u64>) -> (Op, Option<Vec<u16>>) {
    let flags = [NOT_HIGHER, NOT_LOWER];
    let mut reader = Reader { code, at: 0, address: address as u32 };
    let Some(opcode) = reader.word() else { return (Op::Other, None) };
    let (mode, register, into) = (opcode >> 3 & 7, opcode & 7, opcode >> 9 & 7);
    // The register that an effective address names, if one.
    let direct = match mode {
        0 => Some(DATA + register),
        1 => Some(ADDRESS + register),
        _ => None,
    };
    // The register changed is the one its effective address names, and one that it may move on over memory.
    let own = || match mode {
        0 | 1 => direct,
        3 | 4 => Some(ADDRESS + register),
        _ => None,
    };
    let mut changed: Vec<u16> = flags.into_iter().chain(own().filter(|_| mode >= 3)).collect();
    let op = match opcode >> 12 {
        kind @ 1..=3 => {
            let size = [1u8, 4, 2][usize::from(kind) - 1];
            let to = match opcode >> 6 & 7 {
                0 => DATA + into,
                1 => ADDRESS + into,
                to => {
                    changed.extend(matches!(to, 3 | 4).then_some(ADDRESS + into));
                    return (Op::Other, Some(changed));
                }
            };
            changed.push(to);
            match direct {
                Some(from) if size == 4 => Op::Move { to, from },
                // `move.b (a2), d0` into a register that is zero.
                None if size == 1 && mode == 2 && constant(to) == Some(0) => {
                    Op::LowBits { to, from: BYTE_AT + register, bits: 8, shift: 0 }
                }
                None if size >= 2 && matches!((mode, register), (6, _) | (7, 3)) => {
                    match reader.scaled(opcode & 0x3f) {
                        // The address of the table may lie in the index register, and the index in the base.
                        Some((Base::Register { register, disp }, table, 0)) if constant(table).is_some() => {
                            let base = Base::Register { register: table, disp };
                            Op::LoadIndexed { to, base, index: register, shift: 0, size, signed: true }
                        }
                        Some((base, index, shift)) => Op::LoadIndexed { to, base, index, shift, size, signed: true },
                        None => Op::Other,
                    }
                }
                _ if size == 4 && opcode & 0x3f == 0x3c => {
                    reader.long().map_or(Op::Other, |value| Op::Constant { to, value: u64::from(value) })
                }
                _ => Op::Other,
            }
        }
        7 => {
            changed.push(DATA + into);
            Op::Constant { to: DATA + into, value: u64::from(opcode as u8 as i8 as u32) }
        }
        // `cmpi.l`, and the other instructions with an immediate operand or on a bit.
        0 if opcode & 0xfff8 == 0x0c80 => reader.long().map_or(Op::Other, |last| Op::SetBelow {
            to: NOT_HIGHER,
            index: DATA + register,
            bound: Bound::Immediate(u64::from(last) + 1),
        }),
        // `cmpi.b`, also with a byte in memory, and `andi.l #255`.
        0 if matches!(opcode & 0xfff8, 0x0c00 | 0x0c10) => {
            reader.word().map_or(Op::Other, |last| Op::SetLowByteBelow {
                to: NOT_HIGHER,
                index: if mode == 0 { DATA } else { BYTE_AT } + register,
                entries: u64::from(last & 0xff) + 1,
            })
        }
        0 if opcode & 0xfff8 == 0x0280 => {
            changed.push(DATA + register);
            reader.long().map_or(Op::Other, |mask| and(DATA + register, DATA + register, mask.into()))
        }
        0 => {
            // `movep` loads its register.
            changed.extend(own().filter(|_| mode == 0));
            changed.extend((mode == 1).then_some(DATA + into));
            Op::Other
        }
        4 => match opcode {
            0x4e80..=0x4ebf => return (Op::Other, Some(changed)),
            0x4ec0..=0x4eff => match (mode, reader.scaled(opcode & 0x3f)) {
                (2, _) => Op::Jump { register: ADDRESS + register },
                (_, Some((base, register, 0))) => Op::JumpFrom { base, register },
                _ => Op::Other,
            },
            _ if opcode & 0xf1c0 == 0x41c0 => {
                // `lea` leaves the condition codes alone.
                return (Op::Other, Some(vec![ADDRESS + into]));
            }
            // `clr.l d0`.
            _ if opcode & 0xfff8 == 0x4280 => {
                changed.push(DATA + register);
                Op::Constant { to: DATA + register, value: 0 }
            }
            // `negx`, `clr`, `neg`, `not`, `tst`, `ext` and `swap`; `pea`.
            _ if matches!(opcode & 0xff00, 0x4000 | 0x4200 | 0x4400 | 0x4600 | 0x4a00)
                || matches!(opcode & 0xfff8, 0x4840 | 0x4880 | 0x48c0 | 0x49c0) =>
            {
                changed.extend(own());
                Op::Other
            }
            _ if opcode & 0xffc0 == 0x4840 => Op::Other,
            _ => return (Op::Other, None),
        },
        5 => {
            changed.extend(own());
            Op::Other
        }
        6 => {
            let branch = |flag, taken_if_zero| Op::Branch { flag, taken_if_zero };
            let op = match opcode >> 8 & 0xf {
                2 => branch(NOT_HIGHER, true),
                3 => branch(NOT_HIGHER, false),
                4 => branch(NOT_LOWER, false),
                5 => branch(NOT_LOWER, true),
                _ => Op::Other,
            };
            return (op, Some(Vec::new()));
        }
        0xb => match (opcode >> 6 & 7, direct) {
            // `cmp.l` between registers; either may be the index.
            (2, Some(index)) if constant(DATA + into).is_some() => {
                Op::SetBelow { to: NOT_LOWER, index, bound: Bound::Through(DATA + into) }
            }
            (2, Some(last)) => Op::SetBelow { to: NOT_HIGHER, index: DATA + into, bound: Bound::Through(last) },
            (compared @ (2 | 3 | 7), None) if opcode & 0x3f == 0x3c => {
                let index = if compared == 2 { DATA } else { ADDRESS } + into;
                let last = if compared == 3 { reader.word().map(|word| word as i16 as u32) } else { reader.long() };
                last.map_or(Op::Other, |last| Op::SetBelow {
                    to: NOT_HIGHER,
                    index,
                    bound: Bound::Immediate(u64::from(last) + 1),
                })
            }
            (0..=3 | 7, _) => Op::Other,
            // `eor`, and `cmpm`, which moves both its registers on.
            _ => {
                changed.extend(own());
                changed.push(ADDRESS + register);
                changed.push(ADDRESS + into);
                Op::Other
            }
        },
        kind @ (8 | 9 | 0xc | 0xd) => {
            let to = match opcode >> 6 & 7 {
                3 | 7 if matches!(kind, 9 | 0xd) => ADDRESS + into,
                _ => DATA + into,
            };
            // `exg` changes both.
            changed.push(to);
            changed.extend(own());
            changed.extend((kind == 0xc).then_some(ADDRESS + into));
            // `add.l d0, d0`.
            if opcode & 0xf1f8 == 0xd080 && into == register {
                Op::ShiftLeft { to, from: to, amount: 1 }
            } else {
                Op::Other
            }
        }
        0xe if opcode & 0xc0 != 0xc0 => {
            changed.push(DATA + register);
            // `lsl.l #n, d0`.
            if opcode & 0xf1f8 == 0xe188 {
                Op::ShiftLeft {
                    to: DATA + register,
                    from: DATA + register,
                    amount: if into == 0 { 8 } else { into as u8 },
                }
            } else {
                Op::Other
            }
        }
        _ => return (Op::Other, None),
    };
    (op, Some(changed))
}

/// The address registers an instruction changes, as far as it is known here: also those it moves on over memory, and
/// any that `movem` loads.
pub(crate) fn changed_address_registers(code: &[u8], address: u64) -> impl Iterator<Item = u8> {
    let loads_list = code.first_chunk::<2>().is_some_and(|&code| u16::from_be_bytes(code) & 0xff80 == 0x4c80);
    let (_, changed) = switch_op(code, address, |_| None);
    let changed = changed.unwrap_or_default();
    let set = written_address_register(code);
    (0..8).filter(move |&number| loads_list || set == Some(number) || changed.contains(&address_register(number)))
}

/// The address register an instruction sets, but for the lists of `movem`.
pub(crate) fn written_address_register(code: &[u8]) -> Option<u8> {
    let opcode = u16::from_be_bytes(*code.first_chunk::<2>()?);
    let into = (opcode >> 9 & 7) as u8;
    match opcode >> 12 {
        2 | 3 if opcode >> 6 & 7 == 1 => Some(into),               // movea
        4 if opcode & 0xf1c0 == 0x41c0 => Some(into),              // lea
        9 | 0xd if matches!(opcode >> 6 & 7, 3 | 7) => Some(into), // suba, adda
        5 if opcode >> 3 & 7 == 1 => Some((opcode & 7) as u8),     // addq, subq
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(hex: &str, a5: Option<u32>) -> Option<Reference> {
        let code: Vec<u8> =
            (0..hex.len()).step_by(2).map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap()).collect();
        reference(&code, 0x8000_1000, |register| a5.filter(|_| register == 5).map(|a5| (a5, true)))
    }

    #[test]
    fn effective_addresses_name_targets_data_and_slots() {
        use Reference::*;
        let cases = [
            ("4eb98000a49a", None, Some(Target(0x8000_a49a))), // jsr 0x8000a49a.l
            ("4eb81234", None, Some(Target(0x1234))),          // jsr 0x1234.w
            ("4eba0010", None, Some(Target(0x8000_1012))),     // jsr 16(pc)
            ("4e90", None, None),                              // jsr (a0)
            ("4efb017100010c62", None, Some(Access(0x8001_1c64))), // jmp ([0x10c62, pc])
            ("4efb0a02", None, None),                          // jmp 2(pc, d0.l)
            ("4bfb017000010008", None, Some(Forms { address: 0x8001_100a, into: Some(5) })), // lea (0x10008, pc), a5
            ("48798000d120", None, Some(Forms { address: 0x8000_d120, into: None })), // pea 0x8000d120.l
            ("486efff4", None, None),                          // pea -12(a6)
            ("2d7980013004fffc", None, Some(Access(0x8001_3004))), // move.l 0x80013004.l, -4(a6)
            ("23c880014848", None, Some(Access(0x8001_4848))), // move.l a0, 0x80014848.l
            ("23fc8000ce39800d694a", None, Some(Constant(0x8000_ce39))), // move.l #0x8000ce39, 0x800d694a.l
            ("2f350170 0000012c", None, None),
            ("206d012c", Some(0x8001_1ecc), Some(Access(0x8001_1ff8))), // movea.l 0x12c(a5), a0
            ("206d012c", None, None),
            ("4ab980013014", None, Some(Access(0x8001_3014))), // tst.l 0x80013014.l
            ("0cb90000000580013014", None, Some(Access(0x8001_3014))), // cmpi.l #5, 0x80013014.l
            ("0c80800122f4", None, None),                      // cmpi.l #0x800122f4, d0
            ("48e73030", None, None),                          // movem.l d2-d3/a2-a3, -(a7)
            ("4e75", None, None),
        ];
        for (hex, a5, expected) in cases {
            assert_eq!(read(&hex.replace(' ', ""), a5), expected, "{hex}");
        }
    }
}
