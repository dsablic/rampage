//! What an x86-64 or AArch64 instruction loads, stores and copies between whole registers and memory, for analyses
//! that follow values through a stack frame or an object's fields.

use iced_x86::{Decoder, DecoderOptions, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register};

/// Register numbers are those of [`crate::registers`]: x86-64 hardware numbers (RSP 4), AArch64 X0 to X30 and SP 31.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Address {
    /// `None` for an address without a base this module names (absolute, RIP-relative, a segment).
    pub base: Option<usize>,
    /// An index register, unscaled.
    pub index: Option<usize>,
    /// Whether the index is scaled, or extended from part of a register.
    pub scaled: bool,
    pub displacement: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The whole of a register.
    Register(usize),
    Zero,
    /// Part of a register, a vector, an immediate, or a computed value.
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Move {
    /// The register gets the 64 bits at the address.
    Load { register: usize, address: Address },
    /// `size` bytes at the address are written.
    Store { source: Source, address: Address, size: u64 },
    /// The register gets the address itself (`lea`, `add x0, sp, #16`).
    Form { register: usize, address: Address },
    /// The register becomes zero.
    Zero { register: usize },
}

/// An instruction's moves. Addresses use the register values before it, except that x86's pushes name RSP as it is
/// before the push and its pops as before the pop. Registers it writes in any other way are not listed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Moves {
    pub list: Vec<Move>,
    /// The instruction may write memory this module does not describe.
    pub writes_elsewhere: bool,
    /// The registers it uses as values, one bit each, not only to address memory. What a move copies is not listed.
    pub operands: u64,
}

/// Decodes x86-64 instructions for their [`Moves`].
pub struct X86Moves {
    info: InstructionInfoFactory,
}

impl Default for X86Moves {
    fn default() -> Self {
        Self { info: InstructionInfoFactory::new() }
    }
}

fn number(register: Register) -> Option<usize> {
    register.is_gpr64().then(|| register.number())
}

impl X86Moves {
    /// The moves of the instruction at the start of `bytes`; calls and jumps, and invalid bytes, have none.
    pub fn moves(&mut self, bytes: &[u8], ip: u64) -> Moves {
        let instruction = Decoder::with_ip(64, bytes, ip, DecoderOptions::NONE).decode();
        let mut moves = Moves::default();
        if instruction.is_invalid() || instruction.flow_control() != iced_x86::FlowControl::Next {
            return moves;
        }
        const RSP: usize = 4;
        const RBP: usize = 5;
        let stack = |base, displacement| Address { base: Some(base), index: None, scaled: false, displacement };
        let register = |operand| {
            (instruction.op_kind(operand) == OpKind::Register).then(|| number(instruction.op_register(operand)))?
        };
        if let Some(register) = zeroed(&instruction) {
            moves.list.push(Move::Zero { register });
            return moves;
        }
        match instruction.mnemonic() {
            Mnemonic::Push => {
                let source = register(0).map_or(Source::Other, Source::Register);
                moves.list.push(Move::Store { source, address: stack(RSP, -8), size: 8 });
                moves.list.push(Move::Form { register: RSP, address: stack(RSP, -8) });
                return moves;
            }
            Mnemonic::Pop => {
                if let Some(register) = register(0) {
                    moves.list.push(Move::Load { register, address: stack(RSP, 0) });
                    if register != RSP {
                        moves.list.push(Move::Form { register: RSP, address: stack(RSP, 8) });
                    }
                    return moves;
                }
            }
            Mnemonic::Leave => {
                moves.list.push(Move::Load { register: RBP, address: stack(RBP, 0) });
                moves.list.push(Move::Form { register: RSP, address: stack(RBP, 8) });
                return moves;
            }
            Mnemonic::Mov => match (register(0), register(1)) {
                (Some(destination), Some(source)) => {
                    moves.list.push(Move::Form { register: destination, address: stack(source, 0) });
                    return moves;
                }
                (Some(register), None) if instruction.op1_kind() == OpKind::Memory => {
                    moves.list.push(Move::Load { register, address: memory(&instruction) });
                    return moves;
                }
                (None, Some(source)) if instruction.op0_kind() == OpKind::Memory => {
                    let address = memory(&instruction);
                    moves.list.push(Move::Store { source: Source::Register(source), address, size: 8 });
                    return moves;
                }
                _ => {}
            },
            Mnemonic::Lea => {
                if let Some(register) = register(0) {
                    moves.list.push(Move::Form { register, address: memory(&instruction) });
                }
                return moves;
            }
            Mnemonic::Add | Mnemonic::Sub => {
                if let Some(register) = register(0)
                    && is_immediate(instruction.op1_kind())
                {
                    let value = instruction.immediate(1) as i64;
                    let value = if instruction.mnemonic() == Mnemonic::Sub { value.wrapping_neg() } else { value };
                    moves.list.push(Move::Form { register, address: stack(register, value) });
                    return moves;
                }
                if instruction.mnemonic() == Mnemonic::Add
                    && let (Some(register), Some(index)) = (register(0), register(1))
                {
                    let address = Address { base: Some(register), index: Some(index), scaled: false, displacement: 0 };
                    moves.list.push(Move::Form { register, address });
                    return moves;
                }
            }
            _ => {}
        }
        for operand in 0..instruction.op_count() {
            if instruction.op_kind(operand) == OpKind::Register
                && let Some(register) = number(instruction.op_register(operand).full_register())
            {
                moves.operands |= 1 << register;
            }
        }
        for used in self.info.info(&instruction).used_memory() {
            if matches!(used.access(), OpAccess::Read | OpAccess::CondRead | OpAccess::NoMemAccess | OpAccess::None) {
                continue;
            }
            let size = used.memory_size().size() as u64;
            if size == 0 || instruction.has_rep_prefix() || instruction.has_repne_prefix() {
                moves.writes_elsewhere = true;
                continue;
            }
            let address = Address {
                base: number(used.base()),
                index: number(used.index()),
                scaled: used.scale() != 1,
                displacement: used.displacement() as i64,
            };
            let zero = instruction.mnemonic() == Mnemonic::Mov
                && !matches!(instruction.op1_kind(), OpKind::Register | OpKind::Memory)
                && instruction.immediate(1) == 0;
            moves.list.push(Move::Store { source: if zero { Source::Zero } else { Source::Other }, address, size });
        }
        moves
    }
}

/// The register `xor eax, eax` or `mov eax, 0` clears; writing the lower half clears the upper one.
fn zeroed(instruction: &Instruction) -> Option<usize> {
    let register = (instruction.op0_kind() == OpKind::Register).then(|| instruction.op0_register())?;
    let whole = register.is_gpr32() || register.is_gpr64();
    let zero = match instruction.mnemonic() {
        Mnemonic::Xor => instruction.op1_kind() == OpKind::Register && instruction.op1_register() == register,
        Mnemonic::Mov => {
            !matches!(instruction.op1_kind(), OpKind::Register | OpKind::Memory) && instruction.immediate(1) == 0
        }
        _ => false,
    };
    (whole && zero).then(|| number(register.full_register())).flatten()
}

fn is_immediate(kind: OpKind) -> bool {
    matches!(kind, OpKind::Immediate8to64 | OpKind::Immediate32to64 | OpKind::Immediate64)
}

fn memory(instruction: &Instruction) -> Address {
    let plain = instruction.segment_prefix() == Register::None && !instruction.is_ip_rel_memory_operand();
    Address {
        base: number(instruction.memory_base()).filter(|_| plain),
        index: number(instruction.memory_index()),
        scaled: instruction.memory_index_scale() != 1,
        displacement: instruction.memory_displacement64() as i64,
    }
}

fn signed(value: u32, bits: u32) -> i64 {
    i64::from((value << (32 - bits)) as i32 >> (32 - bits))
}

/// The moves of an AArch64 instruction word.
pub fn a64_moves(word: u32) -> Moves {
    let mut moves = Moves::default();
    let field = |low: u32, bits: u32| (word >> low) & ((1 << bits) - 1);
    let (rt, rn, rt2) = (field(0, 5) as usize, field(5, 5) as usize, field(10, 5) as usize);
    let at = |displacement| Address { base: Some(rn), index: None, scaled: false, displacement };
    // ADD and SUB (immediate), 64-bit, without flags: register 31 is SP on both sides.
    if word & 0xbf80_0000 == 0x9100_0000 {
        let value = i64::from(field(10, 12)) << (12 * field(22, 1));
        let value = if field(30, 1) == 1 { -value } else { value };
        moves.list.push(Move::Form { register: rt, address: at(value) });
        return moves;
    }
    // MOV Rd, #0 (MOVZ) and MOV Rd, XZR, 32- or 64-bit.
    if matches!(word & 0x7fff_ffe0, 0x5280_0000 | 0x2a1f_03e0) && rt != 31 {
        moves.list.push(Move::Zero { register: rt });
        return moves;
    }
    // Signing a pointer (PACIA to PACDB and their zero-modifier forms) leaves it the same pointer.
    if word & 0xffff_c000 == 0xdac1_0000 && field(10, 3) < 4 && rt != 31 {
        let address = Address { base: Some(rt), index: None, scaled: false, displacement: 0 };
        moves.list.push(Move::Form { register: rt, address });
        return moves;
    }
    // MOV (register): ORR Xd, XZR, Xm.
    if word & 0xffe0_ffe0 == 0xaa00_03e0 && rt != 31 && field(16, 5) != 31 {
        let address = Address { base: Some(field(16, 5) as usize), index: None, scaled: false, displacement: 0 };
        moves.list.push(Move::Form { register: rt, address });
        return moves;
    }
    // ADD (shifted register), 64-bit, unshifted.
    if word & 0xffe0_fc00 == 0x8b00_0000 && rt != 31 && rn != 31 && field(16, 5) != 31 {
        let address = Address { index: Some(field(16, 5) as usize), ..at(0) };
        moves.list.push(Move::Form { register: rt, address });
        return moves;
    }
    // Loads and stores: bit 27 set, bit 25 clear.
    if word & 0x0a00_0000 != 0x0800_0000 {
        moves.operands = crate::registers::a64_access(word).map_or(0, |access| access.reads & 0xffff_ffff);
        return moves;
    }
    let vector = field(26, 1) == 1;
    // Register 31 is the zero register as data.
    let whole = |register: usize, size: u64| (!vector && size == 8 && register != 31).then_some(register);
    let mut transfer = |load: bool, register: usize, address: Address, size: u64, plain: bool| {
        if !load {
            let source = match whole(register, size) {
                Some(register) if plain => Source::Register(register),
                None if plain && !vector && register == 31 => Source::Zero,
                _ => Source::Other,
            };
            moves.list.push(Move::Store { source, address, size });
        } else if let Some(register) = whole(register, size).filter(|_| plain) {
            moves.list.push(Move::Load { register, address });
        }
    };
    let mut writeback = None;
    if word & 0x3a00_0000 == 0x2800_0000 {
        // Pairs: no-allocate 00, post-index 01, offset 10, pre-index 11.
        let opc = field(30, 2);
        let size: u64 = match (vector, opc) {
            (true, _) => 4 << opc,
            (false, 2) => 8,
            _ => 4,
        };
        let offset = signed(field(15, 7), 7) * size as i64;
        let mode = field(23, 2);
        let start = if mode == 1 { 0 } else { offset };
        // STGP (opc 01 of a store) writes 16 bytes with tags; its registers are still whole ones.
        let size = if !vector && opc == 1 { 8 } else { size };
        for (index, register) in [rt, rt2].into_iter().enumerate() {
            transfer(field(22, 1) == 1, register, at(start + index as i64 * size as i64), size, !(opc == 1 && !vector));
        }
        writeback = (mode & 1 == 1).then_some(offset);
    } else if word & 0x3a00_0000 == 0x3800_0000 {
        let (opc, scale) = (field(22, 2), field(30, 2));
        let size: u64 = if vector && opc & 2 != 0 { 16 } else { 1 << scale };
        let load = if vector { opc & 1 == 1 } else { opc != 0 };
        // PRFM is size 11, opc 10.
        if !vector && scale == 3 && opc >= 2 {
            return moves;
        }
        if field(24, 1) == 1 {
            transfer(load, rt, at(i64::from(field(10, 12)) * size as i64), size, true);
        } else if field(21, 1) == 0 {
            let offset = signed(field(12, 9), 9);
            // Unscaled 00, post-index 01, unprivileged 10, pre-index 11.
            let mode = field(10, 2);
            transfer(load, rt, at(if mode == 1 { 0 } else { offset }), size, true);
            writeback = (mode & 1 == 1).then_some(offset);
        } else if field(10, 2) == 2 {
            // Register offset; LSL (or none) of a whole register is option 011.
            let shift = if field(12, 1) == 1 { size.trailing_zeros() } else { 0 };
            let address = Address {
                base: Some(rn),
                index: (field(16, 5) != 31).then_some(field(16, 5) as usize),
                scaled: shift != 0 || field(13, 3) != 3,
                displacement: 0,
            };
            transfer(load, rt, address, size, true);
        } else {
            // Atomics and pointer-authenticated loads.
            moves.writes_elsewhere = true;
        }
    } else if word & 0x3b00_0000 != 0x1800_0000 {
        // Literal loads write nothing; exclusives, structure loads and stores and the rest may.
        moves.writes_elsewhere = true;
    }
    if let Some(offset) = writeback {
        moves.list.push(Move::Form { register: rn, address: at(offset) });
    }
    moves
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(base: usize, displacement: i64) -> Address {
        Address { base: Some(base), index: None, scaled: false, displacement }
    }

    #[test]
    fn x86_moves() {
        let moves = |bytes: &[u8]| X86Moves::default().moves(bytes, 0x1000).list;
        // push rbx; pop rbx; mov rbp, rsp; sub rsp, 0xe8; leave
        assert_eq!(
            moves(&[0x53]),
            [
                Move::Store { source: Source::Register(3), address: at(4, -8), size: 8 },
                Move::Form { register: 4, address: at(4, -8) }
            ]
        );
        assert_eq!(
            moves(&[0x5b]),
            [Move::Load { register: 3, address: at(4, 0) }, Move::Form { register: 4, address: at(4, 8) }]
        );
        assert_eq!(moves(&[0x48, 0x89, 0xe5]), [Move::Form { register: 5, address: at(4, 0) }]);
        assert_eq!(moves(&[0x48, 0x81, 0xec, 0xe8, 0, 0, 0]), [Move::Form { register: 4, address: at(4, -0xe8) }]);
        // mov [rbp-0x30], r14; mov rdi, [rbp-0x30]; lea r12, [rbp-0x100]; mov rdi, [rbx+rax]
        assert_eq!(
            moves(&[0x4c, 0x89, 0x75, 0xd0]),
            [Move::Store { source: Source::Register(14), address: at(5, -0x30), size: 8 }]
        );
        assert_eq!(moves(&[0x48, 0x8b, 0x7d, 0xd0]), [Move::Load { register: 7, address: at(5, -0x30) }]);
        assert_eq!(
            moves(&[0x4c, 0x8d, 0xa5, 0, 0xff, 0xff, 0xff]),
            [Move::Form { register: 12, address: at(5, -0x100) }]
        );
        assert_eq!(
            moves(&[0x48, 0x8b, 0x3c, 0x03]),
            [Move::Load {
                register: 7,
                address: Address { base: Some(3), index: Some(0), scaled: false, displacement: 0 }
            }]
        );
        // movaps [r12+0x30], xmm0 and mov dword [rbp-4], 0 write without a register's value.
        assert_eq!(
            moves(&[0x41, 0x0f, 0x29, 0x44, 0x24, 0x30]),
            [Move::Store { source: Source::Other, address: at(12, 0x30), size: 16 }]
        );
        assert_eq!(
            moves(&[0xc7, 0x45, 0xfc, 0, 0, 0, 0]),
            [Move::Store { source: Source::Zero, address: at(5, -4), size: 4 }]
        );
        // add rax, rbx forms an address of two registers; and rsp, -32 one that is no longer known.
        assert_eq!(
            moves(&[0x48, 0x01, 0xd8]),
            [Move::Form {
                register: 0,
                address: Address { base: Some(0), index: Some(3), scaled: false, displacement: 0 }
            }]
        );
        assert_eq!(X86Moves::default().moves(&[0x48, 0x83, 0xe4, 0xe0], 0x1000).operands, 1 << 4);
        // mov edi, [rbp-0x30] loads half a register; rep stosq writes who knows how much.
        assert_eq!(moves(&[0x8b, 0x7d, 0xd0]), []);
        assert!(X86Moves::default().moves(&[0xf3, 0x48, 0xab], 0x1000).writes_elsewhere);
        // xor eax, eax; mov edi, 0; xor eax, ecx computes something else.
        assert_eq!(moves(&[0x31, 0xc0]), [Move::Zero { register: 0 }]);
        assert_eq!(moves(&[0xbf, 0, 0, 0, 0]), [Move::Zero { register: 7 }]);
        assert_eq!(moves(&[0x31, 0xc8]), []);
        // mov rax, [rip+0x10] has no base.
        assert!(matches!(
            moves(&[0x48, 0x8b, 0x05, 0x10, 0, 0, 0])[..],
            [Move::Load { register: 0, address: Address { base: None, .. } }]
        ));
    }

    #[test]
    fn a64_moves_of_registers_and_memory() {
        let moves = |word| a64_moves(word).list;
        // sub sp, sp, #0x40; add x29, sp, #0x30; mov x19, x0
        assert_eq!(moves(0xd101_03ff), [Move::Form { register: 31, address: at(31, -0x40) }]);
        assert_eq!(moves(0x9100_c3fd), [Move::Form { register: 29, address: at(31, 0x30) }]);
        assert_eq!(moves(0xaa00_03f3), [Move::Form { register: 19, address: at(0, 0) }]);
        // stp x29, x30, [sp, #-0x20]!; ldp x29, x30, [sp], #0x20
        assert_eq!(
            moves(0xa9be_7bfd),
            [
                Move::Store { source: Source::Register(29), address: at(31, -0x20), size: 8 },
                Move::Store { source: Source::Register(30), address: at(31, -0x18), size: 8 },
                Move::Form { register: 31, address: at(31, -0x20) },
            ]
        );
        assert_eq!(
            moves(0xa8c2_7bfd),
            [
                Move::Load { register: 29, address: at(31, 0) },
                Move::Load { register: 30, address: at(31, 8) },
                Move::Form { register: 31, address: at(31, 0x20) },
            ]
        );
        // str x0, [sp, #8]; ldur x0, [x29, #-8]; ldr x0, [x19, x8]
        assert_eq!(moves(0xf900_07e0), [Move::Store { source: Source::Register(0), address: at(31, 8), size: 8 }]);
        assert_eq!(moves(0xf85f_83a0), [Move::Load { register: 0, address: at(29, -8) }]);
        assert_eq!(
            moves(0xf868_6a60),
            [Move::Load {
                register: 0,
                address: Address { base: Some(19), index: Some(8), scaled: false, displacement: 0 }
            }]
        );
        // add x0, x19, x8; and x9, sp-derived x8
        assert_eq!(
            moves(0x8b08_0260),
            [Move::Form {
                register: 0,
                address: Address { base: Some(19), index: Some(8), scaled: false, displacement: 0 }
            }]
        );
        assert_eq!(a64_moves(0x927c_ed09).operands, 1 << 8);
        // stp q0, q1, [sp]; str xzr, [sp]; ldr w0, [sp]
        assert_eq!(
            moves(0xad00_07e0),
            [
                Move::Store { source: Source::Other, address: at(31, 0), size: 16 },
                Move::Store { source: Source::Other, address: at(31, 16), size: 16 },
            ]
        );
        assert_eq!(moves(0xf900_03ff), [Move::Store { source: Source::Zero, address: at(31, 0), size: 8 }]);
        assert_eq!(moves(0xb940_03e0), []);
        // mov x0, #0; mov x0, xzr; mov w1, wzr; pacia x16, x17; paciza x16; autia x16, x17 may fault
        for (word, register) in [(0xd280_0000, 0), (0xaa1f_03e0, 0), (0x2a1f_03e1, 1)] {
            assert_eq!(moves(word), [Move::Zero { register }]);
        }
        for word in [0xdac1_0230, 0xdac1_23f0] {
            assert_eq!(moves(word), [Move::Form { register: 16, address: at(16, 0) }]);
        }
        assert_eq!(moves(0xdac1_1230), []);
        // ldadd x0, x1, [x2] and st1 {v0.16b}, [x0] write where this module does not say.
        assert!(a64_moves(0xf820_0041).writes_elsewhere && a64_moves(0x4c00_7000).writes_elsewhere);
    }
}
