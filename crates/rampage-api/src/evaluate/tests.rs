use serde_json::json;

use super::convention::{PairRule, assign, result_pair};
use super::machine::op;
use super::*;

// ----------------------------------------------------------------------------------------------------------------
// Interpreter operations, on hand-built p-code.

const CONSTANT: u32 = 0;
const REGISTER: u32 = 1;
const UNIQUE: u32 = 2;
const RAM: u32 = 3;

struct TestRam {
    base: u64,
    bytes: Vec<u8>,
}

impl Ram for TestRam {
    fn read(&mut self, address: u64, out: &mut [u8]) -> Result<(), Fault> {
        let offset = address.checked_sub(self.base).filter(|offset| offset + out.len() as u64 <= 256);
        let offset = offset.ok_or(Fault::UnmappedRead { address, size: out.len() as u32 })? as usize;
        out.copy_from_slice(&self.bytes[offset..offset + out.len()]);
        Ok(())
    }

    fn write(&mut self, address: u64, bytes: &[u8]) -> Result<(), Fault> {
        let offset = address.checked_sub(self.base).filter(|offset| offset + bytes.len() as u64 <= 256);
        let offset = offset.ok_or(Fault::UnmappedWrite { address, size: bytes.len() as u32 })? as usize;
        self.bytes[offset..offset + bytes.len()].copy_from_slice(bytes);
        Ok(())
    }
}

fn machine(big_endian: bool) -> Machine<TestRam> {
    let ids = SpaceIds { constant: CONSTANT, unique: UNIQUE, register: REGISTER, ram: RAM, address_bytes: 4 };
    Machine::new(ids, big_endian, TestRam { base: 0x1000, bytes: vec![0; 256] })
}

fn node(space: u32, offset: u64, size: u32) -> Varnode {
    Varnode { space, size, address_size: 4, word_size: 1, offset: Some(offset), selected_space: None }
}

fn constant(value: u64, size: u32) -> Varnode {
    node(CONSTANT, value, size)
}

fn register(offset: u64, size: u32) -> Varnode {
    node(REGISTER, offset, size)
}

fn selector(space: u32) -> Varnode {
    Varnode { space: CONSTANT, size: 8, address_size: 8, word_size: 1, offset: None, selected_space: Some(space) }
}

fn pcode(opcode: u32, output: Option<Varnode>, inputs: Vec<Varnode>) -> PcodeOp {
    let name = machine::opcode_name(opcode).unwrap_or("UNKNOWN").to_owned();
    PcodeOp { opcode, name, address: 0, output, inputs }
}

/// Runs `opcode` on constant inputs of `size` bytes and returns its `out_size`-byte output.
fn evaluate(opcode: u32, inputs: &[(u64, u32)], out_size: u32) -> Result<u128, Fault> {
    let mut machine = machine(false);
    let output = register(0x100, out_size);
    let inputs = inputs.iter().map(|&(value, size)| constant(value, size)).collect();
    machine.execute(&[pcode(opcode, Some(output.clone()), inputs)])?;
    machine.read_int(&output)
}

fn value(opcode: u32, inputs: &[(u64, u32)], out_size: u32) -> u128 {
    evaluate(opcode, inputs, out_size).unwrap()
}

#[test]
fn integer_arithmetic_wraps_at_the_operand_width() {
    assert_eq!(value(op::INT_ADD, &[(0xffff_ffff, 4), (2, 4)], 4), 1);
    assert_eq!(value(op::INT_SUB, &[(1, 4), (2, 4)], 4), 0xffff_ffff);
    assert_eq!(value(op::INT_MULT, &[(0x1_0000, 4), (0x1_0001, 4)], 4), 0x1_0000);
    assert_eq!(value(op::INT_MULT, &[(0xffff_ffff, 8), (0xffff_ffff, 8)], 8), 0xffff_fffe_0000_0001);
    assert_eq!(value(op::INT_2COMP, &[(5, 1)], 1), 0xfb);
    assert_eq!(value(op::INT_NEGATE, &[(0x0f, 2)], 2), 0xfff0);
    assert_eq!(value(op::INT_XOR, &[(0xff00, 2), (0x0ff0, 2)], 2), 0xf0f0);
    assert_eq!(value(op::INT_AND, &[(0xff00, 2), (0x0ff0, 2)], 2), 0x0f00);
    assert_eq!(value(op::INT_OR, &[(0xff00, 2), (0x0ff0, 2)], 2), 0xfff0);
}

#[test]
fn carry_and_signed_overflow_flags() {
    assert_eq!(value(op::INT_CARRY, &[(0xffff_ffff, 4), (1, 4)], 1), 1);
    assert_eq!(value(op::INT_CARRY, &[(0xffff_fffe, 4), (1, 4)], 1), 0);
    assert_eq!(value(op::INT_SCARRY, &[(0x7fff_ffff, 4), (1, 4)], 1), 1);
    assert_eq!(value(op::INT_SCARRY, &[(0xffff_ffff, 4), (1, 4)], 1), 0);
    assert_eq!(value(op::INT_SBORROW, &[(0x8000_0000, 4), (1, 4)], 1), 1);
    assert_eq!(value(op::INT_SBORROW, &[(0, 4), (1, 4)], 1), 0);
    assert_eq!(value(op::INT_CARRY, &[(u64::MAX, 8), (1, 8)], 1), 1);
}

#[test]
fn shifts_saturate_past_the_width() {
    assert_eq!(value(op::INT_LEFT, &[(1, 4), (31, 4)], 4), 0x8000_0000);
    assert_eq!(value(op::INT_LEFT, &[(1, 4), (32, 4)], 4), 0);
    assert_eq!(value(op::INT_RIGHT, &[(0x8000_0000, 4), (31, 1)], 4), 1);
    assert_eq!(value(op::INT_RIGHT, &[(0x8000_0000, 4), (40, 1)], 4), 0);
    assert_eq!(value(op::INT_SRIGHT, &[(0x8000_0000, 4), (4, 1)], 4), 0xf800_0000);
    assert_eq!(value(op::INT_SRIGHT, &[(0x8000_0000, 4), (99, 1)], 4), 0xffff_ffff);
    assert_eq!(value(op::INT_SRIGHT, &[(0x4000_0000, 4), (99, 1)], 4), 0);
}

#[test]
fn division_signed_and_unsigned() {
    assert_eq!(value(op::INT_DIV, &[(100, 4), (7, 4)], 4), 14);
    assert_eq!(value(op::INT_REM, &[(100, 4), (7, 4)], 4), 2);
    let minus_100 = (-100i32) as u32 as u64;
    assert_eq!(value(op::INT_SDIV, &[(minus_100, 4), (7, 4)], 4), (-14i32) as u32 as u128);
    assert_eq!(value(op::INT_SREM, &[(minus_100, 4), (7, 4)], 4), (-2i32) as u32 as u128);
    assert_eq!(value(op::INT_SDIV, &[(0x8000_0000, 4), (0xffff_ffff, 4)], 4), 0x8000_0000);
    assert_eq!(evaluate(op::INT_DIV, &[(1, 4), (0, 4)], 4), Err(Fault::DivisionByZero));
    assert_eq!(evaluate(op::INT_SREM, &[(1, 4), (0, 4)], 4), Err(Fault::DivisionByZero));
}

#[test]
fn comparisons_and_booleans() {
    assert_eq!(value(op::INT_LESS, &[(1, 4), (0xffff_ffff, 4)], 1), 1);
    assert_eq!(value(op::INT_SLESS, &[(1, 4), (0xffff_ffff, 4)], 1), 0);
    assert_eq!(value(op::INT_SLESSEQUAL, &[(0xffff_ffff, 4), (0xffff_ffff, 4)], 1), 1);
    assert_eq!(value(op::INT_LESSEQUAL, &[(2, 4), (1, 4)], 1), 0);
    assert_eq!(value(op::INT_EQUAL, &[(2, 2), (2, 2)], 1), 1);
    assert_eq!(value(op::INT_NOTEQUAL, &[(2, 2), (2, 2)], 1), 0);
    assert_eq!(value(op::BOOL_NEGATE, &[(1, 1)], 1), 0);
    assert_eq!(value(op::BOOL_XOR, &[(1, 1), (1, 1)], 1), 0);
    assert_eq!(value(op::BOOL_AND, &[(1, 1), (0, 1)], 1), 0);
    assert_eq!(value(op::BOOL_OR, &[(1, 1), (0, 1)], 1), 1);
}

#[test]
fn extension_pieces_and_bit_counts() {
    assert_eq!(value(op::INT_ZEXT, &[(0x80, 1)], 4), 0x80);
    assert_eq!(value(op::INT_SEXT, &[(0x80, 1)], 4), 0xffff_ff80);
    assert_eq!(value(op::INT_SEXT, &[(0x7f, 1)], 8), 0x7f);
    assert_eq!(value(op::PIECE, &[(0x1234, 2), (0x5678_9abc, 4)], 6), 0x1234_5678_9abc);
    assert_eq!(value(op::SUBPIECE, &[(0x1122_3344_5566_7788, 8), (4, 4)], 4), 0x1122_3344);
    assert_eq!(value(op::SUBPIECE, &[(0x1122_3344_5566_7788, 8), (0, 4)], 2), 0x7788);
    assert_eq!(value(op::POPCOUNT, &[(0xf0f0, 2)], 1), 8);
    assert_eq!(value(op::LZCOUNT, &[(0x0001, 2)], 1), 15);
    assert_eq!(value(op::LZCOUNT, &[(0, 4)], 1), 32);
}

#[test]
fn sixteen_byte_values_multiply_exactly() {
    let mut machine = machine(false);
    let wide = register(0x40, 16);
    let a = register(0x10, 16);
    let b = register(0x20, 16);
    machine.write_int(&a, u128::from(u64::MAX)).unwrap();
    machine.write_int(&b, u128::from(u64::MAX)).unwrap();
    machine.execute(&[pcode(op::INT_MULT, Some(wide.clone()), vec![a, b])]).unwrap();
    assert_eq!(machine.read_int(&wide).unwrap(), u128::from(u64::MAX) * u128::from(u64::MAX));
}

#[test]
fn floats_follow_ieee_semantics() {
    let one_half = 0.5f64.to_bits();
    let two = 2.0f64.to_bits();
    let single = |value: f32| u64::from(value.to_bits());
    assert_eq!(value(op::FLOAT_ADD, &[(one_half, 8), (two, 8)], 8), u128::from(2.5f64.to_bits()));
    assert_eq!(value(op::FLOAT_MULT, &[(single(1.5), 4), (single(2.0), 4)], 4), u128::from(single(3.0)));
    assert_eq!(value(op::FLOAT_LESS, &[(one_half, 8), (two, 8)], 1), 1);
    assert_eq!(value(op::FLOAT_INT2FLOAT, &[((-3i32) as u32 as u64, 4)], 8), u128::from((-3.0f64).to_bits()));
    assert_eq!(value(op::FLOAT_TRUNC, &[((-2.75f64).to_bits(), 8)], 4), (-2i32) as u32 as u128);
    assert_eq!(value(op::FLOAT_FLOAT2FLOAT, &[(single(1.25), 4)], 8), u128::from(1.25f64.to_bits()));
    assert_eq!(value(op::FLOAT_NAN, &[(f64::NAN.to_bits(), 8)], 1), 1);
    // Out of range: the integer indefinite on x86 (set by the evaluator), saturation elsewhere.
    assert_eq!(value(op::FLOAT_TRUNC, &[(3e9f64.to_bits(), 8)], 4), 0x7fff_ffff);
    assert_eq!(value(op::FLOAT_TRUNC, &[(f64::NAN.to_bits(), 8)], 4), 0);
    // i64 to f32 rounds once, to nearest even (not through f64).
    let wide = (1u64 << 53) + (1 << 29) + 1;
    assert_eq!(value(op::FLOAT_INT2FLOAT, &[(wide, 8)], 4), u128::from(single(wide as f32)));
    assert_eq!(value(op::FLOAT_ROUND, &[(2.5f64.to_bits(), 8)], 8), u128::from(2.0f64.to_bits()));
    assert_eq!(value(op::FLOAT_NEG, &[(f64::NAN.to_bits(), 8)], 8), u128::from(f64::NAN.to_bits() ^ (1 << 63)));
    assert!(matches!(evaluate(op::FLOAT_ADD, &[(0, 2), (0, 2)], 2), Err(Fault::Unsupported(_))));
}

/// x87 80-bit values: 1.0 is 0x3fff_8000000000000000.
fn extended(value: f64) -> u128 {
    super::float::from_f64(value, super::float::EXTENDED)
}

#[test]
fn x87_extended_floats_convert_exactly() {
    use super::float::{self as fp, DOUBLE, EXTENDED, Rounding, SINGLE};
    assert_eq!(extended(1.0), 0x3fff_8000_0000_0000_0000);
    assert_eq!(extended(-2.5), 0xc000_a000_0000_0000_0000);
    assert_eq!(extended(f64::INFINITY), 0x7fff_8000_0000_0000_0000);
    for value in [0.1, -1e300, 5e-324, f64::MIN_POSITIVE, 123_456.789, -0.0] {
        assert_eq!(fp::to_f64(extended(value), EXTENDED).to_bits(), value.to_bits(), "{value}");
        let single = fp::convert(extended(value), EXTENDED, SINGLE) as u32;
        assert_eq!(single, (value as f32).to_bits(), "{value} as f32");
    }
    assert!(fp::to_f64(fp::from_f64(f64::NAN, EXTENDED), EXTENDED).is_nan());
    // Integers beyond 2^53 are exact in extended precision.
    let big = (1i128 << 62) + 3;
    assert_eq!(fp::to_integer(fp::from_integer(big, EXTENDED), EXTENDED), Some(big));
    assert_eq!(fp::from_integer(-7, DOUBLE) as u64, (-7.0f64).to_bits());
    // Narrowing rounds to nearest even: 1 + 2^-53 is a tie between 1 and 1 + 2^-52.
    let tie = fp::from_integer((1i128 << 63) + (1 << 10), EXTENDED);
    assert_eq!(fp::to_f64(tie, EXTENDED), 9_223_372_036_854_775_808.0);
    assert_eq!(fp::to_f64(fp::round_integral(extended(-2.5), EXTENDED, Rounding::Down), EXTENDED), -3.0);
    assert_eq!(fp::to_f64(fp::round_integral(extended(0.75), EXTENDED, Rounding::Toward0), EXTENDED), 0.0);
    assert_eq!(fp::compare(extended(-3.0), extended(-2.0), EXTENDED), Some(std::cmp::Ordering::Less));
    assert_eq!(fp::compare(extended(f64::NAN), extended(1.0), EXTENDED), None);
    // FLOAT_ADD and FLOAT_TRUNC on ST registers.
    let mut machine = machine(false);
    let (a, b, sum) = (register(0x10, 10), register(0x20, 10), register(0x30, 10));
    machine.write_int(&a, extended(1.5)).unwrap();
    machine.write_int(&b, extended(2.25)).unwrap();
    machine.execute(&[pcode(op::FLOAT_ADD, Some(sum.clone()), vec![a, b])]).unwrap();
    assert_eq!(machine.read_int(&sum).unwrap(), extended(3.75));
    let truncated = register(0x40, 8);
    machine.write_int(&sum, fp::from_integer(-(1i128 << 60) - 1, EXTENDED)).unwrap();
    machine.execute(&[pcode(op::FLOAT_TRUNC, Some(truncated.clone()), vec![sum])]).unwrap();
    assert_eq!(machine.read_int(&truncated).unwrap(), (-(1i64 << 60) - 1) as u64 as u128);
}

#[test]
fn loads_and_stores_honour_byte_order() {
    for big_endian in [false, true] {
        let mut machine = machine(big_endian);
        let value = register(0, 4);
        let address = register(8, 4);
        machine.write_int(&value, 0x1122_3344).unwrap();
        machine.write_int(&address, 0x1010).unwrap();
        machine.execute(&[pcode(op::STORE, None, vec![selector(RAM), address.clone(), value])]).unwrap();
        let expected = if big_endian { [0x11, 0x22, 0x33, 0x44] } else { [0x44, 0x33, 0x22, 0x11] };
        assert_eq!(machine.ram.bytes[0x10..0x14], expected);
        let half = register(16, 2);
        machine.write_int(&address, 0x1012).unwrap();
        machine.execute(&[pcode(op::LOAD, Some(half.clone()), vec![selector(RAM), address])]).unwrap();
        assert_eq!(machine.read_int(&half).unwrap(), if big_endian { 0x3344 } else { 0x1122 });
        assert_eq!(machine.read_memory(0x1010, 4).unwrap(), 0x1122_3344);
    }
}

#[test]
fn register_aliases_overlap_in_target_byte_order() {
    // A little-endian 32-bit register's low byte is at its offset; a big-endian one's is at offset + 3.
    let mut little = machine(false);
    little.write_int(&register(0, 4), 0xaabb_ccdd).unwrap();
    assert_eq!(little.read_int(&register(0, 1)).unwrap(), 0xdd);
    let mut big = machine(true);
    big.write_int(&register(0, 4), 0xaabb_ccdd).unwrap();
    assert_eq!(big.read_int(&register(3, 1)).unwrap(), 0xdd);
}

#[test]
fn unmapped_memory_faults_name_the_address() {
    let mut machine = machine(false);
    let address = register(8, 4);
    machine.write_int(&address, 0x9000).unwrap();
    let load = pcode(op::LOAD, Some(register(0, 4)), vec![selector(RAM), address.clone()]);
    assert_eq!(machine.execute(&[load]), Err(Fault::UnmappedRead { address: 0x9000, size: 4 }));
    let store = pcode(op::STORE, None, vec![selector(RAM), address, constant(1, 2)]);
    assert_eq!(machine.execute(&[store]), Err(Fault::UnmappedWrite { address: 0x9000, size: 2 }));
}

#[test]
fn branches_relative_absolute_and_indirect() {
    let mut machine = machine(false);
    let flag = node(UNIQUE, 0, 1);
    let out = register(0, 4);
    // A taken relative CBRANCH skips the next op; falling off the end continues with the next instruction.
    let ops = [
        pcode(op::COPY, Some(flag.clone()), vec![constant(1, 1)]),
        pcode(op::CBRANCH, None, vec![constant(2, 4), flag.clone()]),
        pcode(op::COPY, Some(out.clone()), vec![constant(7, 4)]),
        pcode(op::COPY, Some(register(4, 4)), vec![constant(9, 4)]),
    ];
    assert_eq!(machine.execute(&ops).unwrap(), Flow::Next);
    assert_eq!(machine.read_int(&out).unwrap(), 0);
    assert_eq!(machine.read_int(&register(4, 4)).unwrap(), 9);
    let call = pcode(op::CALL, None, vec![node(RAM, 0x4000, 4)]);
    assert_eq!(machine.execute(&[call]).unwrap(), Flow::Jump { target: 0x4000, call: true });
    machine.write_int(&out, 0x5000).unwrap();
    let ret = pcode(op::RETURN, None, vec![out]);
    assert_eq!(machine.execute(&[ret]).unwrap(), Flow::Jump { target: 0x5000, call: false });
    let not_taken = [
        pcode(op::CBRANCH, None, vec![node(RAM, 0x6000, 4), constant(0, 1)]),
        pcode(op::BRANCH, None, vec![node(RAM, 0x7000, 4)]),
    ];
    assert_eq!(machine.execute(&not_taken).unwrap(), Flow::Jump { target: 0x7000, call: false });
    let backwards_forever = [pcode(op::BRANCH, None, vec![constant(0, 4)])];
    assert!(matches!(machine.execute(&backwards_forever), Err(Fault::Malformed(_))));
}

#[test]
fn user_operations_stop_unless_implemented() {
    let mut machine = machine(false);
    machine.set_user_op(0, UserOp::Other("syscall".into()));
    machine.set_user_op(1, UserOp::Nop("LOCK".into()));
    machine.set_user_op(2, UserOp::Segment { thread_selectors: vec![(REGISTER, 0x80)], thread_base: 0x1000 });
    let call = |index| pcode(op::CALLOTHER, None, vec![constant(index, 4)]);
    assert_eq!(machine.execute(&[call(0)]), Err(Fault::UserOp("syscall".into())));
    assert_eq!(machine.execute(&[call(1)]), Ok(Flow::Next));
    assert_eq!(machine.execute(&[call(3)]), Err(Fault::UserOp("user operation 3".into())));
    let out = register(0, 4);
    let segment = |selector| {
        pcode(op::CALLOTHER, Some(out.clone()), vec![constant(2, 4), register(selector, 2), constant(0x10, 4)])
    };
    machine.execute(&[segment(0x80)]).unwrap();
    assert_eq!(machine.read_int(&out).unwrap(), 0x1010);
    machine.execute(&[segment(0x82)]).unwrap();
    assert_eq!(machine.read_int(&out).unwrap(), 0x10);
}

#[test]
fn unknown_opcodes_are_named() {
    let mut machine = machine(false);
    let mut unknown = pcode(op::INT_ADD, Some(register(0, 4)), vec![constant(1, 4), constant(1, 4)]);
    unknown.opcode = 60;
    unknown.name = "MULTIEQUAL".into();
    let Err(Fault::Unsupported(message)) = machine.execute(&[unknown]) else { panic!("expected unsupported") };
    assert!(message.contains("MULTIEQUAL"), "{message}");
}

// ----------------------------------------------------------------------------------------------------------------
// Calling conventions.

fn abi(arch: Arch, format: rampage_loaders::Format, big_endian: bool, convention: Convention) -> Abi {
    Abi::select(arch, format, big_endian, convention).unwrap()
}

#[test]
fn x86_conventions_place_arguments_on_the_stack_or_in_ecx_edx() {
    use rampage_loaders::Format::{Elf, Pe};
    let cdecl = abi(Arch::X86, Elf, false, Convention::Default);
    assert_eq!(cdecl.convention, Convention::Cdecl);
    assert_eq!(assign(&cdecl, &[4, 8, 4], false), [Place::Stack(0), Place::Stack(4), Place::Stack(12)]);
    let fastcall = abi(Arch::X86, Pe, false, Convention::Fastcall);
    assert_eq!(
        assign(&fastcall, &[8, 4, 4, 4], false),
        [Place::Stack(0), Place::Register("ECX"), Place::Register("EDX"), Place::Stack(8)]
    );
    let thiscall = abi(Arch::X86, Pe, false, Convention::Thiscall);
    assert_eq!(assign(&thiscall, &[4, 4], false), [Place::Register("ECX"), Place::Stack(0)]);
    assert_eq!(result_pair(&cdecl, false), ("EAX", "EDX"));
    assert!(Abi::select(Arch::X86, Elf, false, Convention::Sysv).is_err());
}

#[test]
fn x86_64_picks_sysv_or_win64_from_the_format() {
    use rampage_loaders::Format::{Elf, Pe};
    let sysv = abi(Arch::X86_64, Elf, false, Convention::Default);
    assert_eq!(sysv.convention, Convention::Sysv);
    let places = assign(&sysv, &[8; 7], false);
    assert_eq!(places[5], Place::Register("R9"));
    assert_eq!(places[6], Place::Stack(0));
    let win64 = abi(Arch::X86_64, Pe, false, Convention::Default);
    assert_eq!(win64.convention, Convention::Win64);
    assert_eq!(win64.stack_arguments, 0x20);
    assert_eq!(assign(&win64, &[8; 5], false)[4], Place::Stack(0));
    assert_eq!(abi(Arch::X86_64, Elf, false, Convention::Win64).convention, Convention::Win64);
}

#[test]
fn aapcs_aligns_register_pairs_and_spills_whole_pairs() {
    let arm = abi(Arch::Arm, rampage_loaders::Format::Elf, false, Convention::Default);
    assert_eq!(arm.pair, PairRule::Even);
    assert_eq!(assign(&arm, &[8, 4], false), [Place::Pair("r0", "r1"), Place::Register("r2")]);
    assert_eq!(assign(&arm, &[4, 8], false), [Place::Register("r0"), Place::Pair("r2", "r3")]);
    assert_eq!(
        assign(&arm, &[4, 4, 4, 8, 4], false),
        [Place::Register("r0"), Place::Register("r1"), Place::Register("r2"), Place::Stack(0), Place::Stack(8)]
    );
    // Big-endian AAPCS keeps the high word in the lower-numbered register, for arguments and results.
    assert_eq!(assign(&arm, &[8], true), [Place::Pair("r1", "r0")]);
    assert_eq!(result_pair(&arm, true), ("r1", "r0"));
    assert_eq!(result_pair(&arm, false), ("r0", "r1"));
}

#[test]
fn mips_o32_uses_positional_slots() {
    let o32 = abi(Arch::Mips, rampage_loaders::Format::Elf, true, Convention::Default);
    assert_eq!(assign(&o32, &[4, 8, 4], true), [Place::Register("a0"), Place::Pair("a3", "a2"), Place::Stack(16)]);
    assert_eq!(assign(&o32, &[4, 4, 4, 4, 4], false)[4], Place::Stack(16));
    assert_eq!(o32.entry_registers, ["t9"]);
}

#[test]
fn other_conventions_use_their_register_lists() {
    use rampage_loaders::Format::Elf;
    let n64 = abi(Arch::Mips64, Elf, true, Convention::Default);
    assert_eq!(assign(&n64, &[8; 5], true)[4], Place::Register("t0"));
    let rv32 = abi(Arch::Riscv32, Elf, false, Convention::Default);
    assert_eq!(assign(&rv32, &[4, 8], false), [Place::Register("a0"), Place::Pair("a1", "a2")]);
    let ppc = abi(Arch::PowerPc, Elf, true, Convention::Default);
    assert_eq!(assign(&ppc, &[4, 8], true), [Place::Register("r3"), Place::Pair("r6", "r5")]);
    assert_eq!(result_pair(&ppc, true), ("r4", "r3"));
    let aarch64 = abi(Arch::Aarch64, Elf, false, Convention::Default);
    assert_eq!(assign(&aarch64, &[8; 9], false)[8], Place::Stack(0));
    assert!(Abi::select(Arch::Msp430, Elf, false, Convention::Default).is_err());
}

#[test]
fn arguments_parse_widths_and_buffers() {
    let parse = |value: serde_json::Value, width| prepare(&serde_json::from_value(value).unwrap(), width);
    let integer = |value: serde_json::Value, width| match parse(value, width).unwrap() {
        Prepared::Integer { value, bytes, .. } => (value, bytes),
        Prepared::Float { bits, bytes } => (bits, bytes + 100),
        Prepared::Buffer(_) => panic!("buffer"),
    };
    // Floats: a double by default, a float with bits 32, special values and raw bits.
    assert_eq!(integer(json!({"float": 1.5}), 4), (1.5f64.to_bits(), 108));
    assert_eq!(integer(json!({"float": "0.1", "bits": 32}), 8), (u64::from(0.1f32.to_bits()), 104));
    assert_eq!(integer(json!({"float": "-inf"}), 8), (f64::NEG_INFINITY.to_bits(), 108));
    assert_eq!(integer(json!({"float": "0x7fc00001", "bits": 32}), 8), (0x7fc0_0001, 104));
    assert!(parse(json!({"float": "0x1ffffffff", "bits": 32}), 8).is_err());
    assert!(parse(json!({"float": 1.0, "bits": 16}), 8).is_err());
    assert!(parse(json!({"float": 1.0, "value": 1}), 8).is_err());
    assert!(parse(json!({"float": "one"}), 8).is_err());
    assert_eq!(integer(json!(3), 4), (3, 4));
    assert_eq!(integer(json!("0x00F0A500"), 4), (0x00f0_a500, 4));
    assert_eq!(integer(json!("0x0000000100000003"), 4), (0x1_0000_0003, 8));
    assert_eq!(integer(json!("-1"), 4), (u64::MAX, 4));
    assert_eq!(integer(json!({"value": 5, "bits": 64}), 4), (5, 8));
    assert_eq!(integer(json!(5_000_000_000u64), 4), (5_000_000_000, 8));
    assert!(parse(json!({"value": 300, "bits": 8}), 4).is_err());
    assert!(parse(json!("12abc"), 4).is_err());
    let Prepared::Buffer(bytes) = parse(json!({"buffer": {"text": "ab", "size": 4}}), 4).unwrap() else {
        panic!("buffer")
    };
    assert_eq!(bytes, b"ab\0\0");
    let Prepared::Buffer(bytes) = parse(json!({"buffer": {"hex": "0102"}}), 4).unwrap() else { panic!("buffer") };
    assert_eq!(bytes, [1, 2]);
    // A size short of the content takes the content's length (text with its NUL); 0 and past the cap still fail.
    let Prepared::Buffer(bytes) = parse(json!({"buffer": {"hex": "010203", "size": 2}}), 4).unwrap() else {
        panic!("buffer")
    };
    assert_eq!(bytes, [1, 2, 3]);
    let Prepared::Buffer(bytes) = parse(json!({"buffer": {"text": "abcdefgh", "size": 8}}), 4).unwrap() else {
        panic!("buffer")
    };
    assert_eq!(bytes, b"abcdefgh\0");
    assert!(parse(json!({"buffer": {"size": 0}}), 4).is_err());
    assert!(parse(json!({"buffer": {"text": "a", "size": 2 << 20}}), 4).is_err());
    assert!(parse(json!({"value": 1, "buffer": {}}), 4).is_err());
}

#[test]
fn results_report_hex_and_both_signs() {
    let result = result_value(0xffff_fffe, 32, vec!["EAX".into()]);
    assert_eq!(result.hex, "0xfffffffe");
    assert_eq!(result.unsigned, json!(4294967294u64));
    assert_eq!(result.signed, json!(-2));
    let wide = result_value(u128::MAX, 128, vec![]);
    assert_eq!(wide.signed, json!(-1));
    assert_eq!(wide.unsigned, json!(u128::MAX.to_string()));
}

// ----------------------------------------------------------------------------------------------------------------
// Whole functions of committed fixtures, against reference implementations of their C source.

fn fixture(path: &str) -> Project {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures").join(path);
    Project::new(Binary::open(path).unwrap())
}

/// A fixture of this crate's tests/fixtures.
pub(super) fn fixture_api(name: &str) -> Project {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name);
    Project::new(Binary::open(path).unwrap())
}

pub(super) fn try_run_api(
    project: &Project,
    at: &str,
    args: serde_json::Value,
    extra: serde_json::Value,
) -> Result<EvaluateReport, ApiError> {
    try_run(project, at, args, extra)
}

fn try_run(
    project: &Project,
    at: &str,
    args: serde_json::Value,
    extra: serde_json::Value,
) -> Result<EvaluateReport, ApiError> {
    let mut request = json!({ "at": at, "args": args });
    request.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
    project.evaluate_function(&serde_json::from_value(request).unwrap())
}

pub(super) fn run(project: &Project, at: &str, args: serde_json::Value, extra: serde_json::Value) -> EvaluateReport {
    try_run(project, at, args, extra).unwrap_or_else(|error| panic!("{at}: {error}"))
}

pub(super) fn returned(report: &EvaluateReport) -> u64 {
    assert_eq!(report.stop, StopReason::Returned, "{}", report.detail);
    report.result.as_ref().unwrap().unsigned.as_u64().unwrap()
}

/// `fold_bytes` of tests/fixtures/bench-v3/src/semantics.c.
fn fold_bytes(mut value: u32, mut rounds: u32) -> u32 {
    let mut acc = 0x85eb_ca6bu32;
    while rounds != 0 && value != 0 {
        acc = acc.rotate_left(7).wrapping_add(value & 0xff);
        value >>= 8;
        rounds -= 1;
    }
    acc ^ (acc >> 13)
}

/// `scale64` of semantics.c.
fn scale64(a: u32, b: u32) -> u64 {
    let mut wide = u64::from(a) * u64::from(b);
    wide = wide.wrapping_add(u64::from(a) << 21);
    wide ^= wide >> 29;
    wide.wrapping_sub(0x1_0000_0001u64.wrapping_mul(u64::from(b & 7)))
}

/// `mix64` of semantics.c.
fn mix64(x: u64, k: u32) -> u64 {
    let k = (k & 31) + 1;
    let y = x.rotate_left(k).wrapping_add(u64::from(k) * 0xffff_ffff);
    y / 7 + ((y % 7) << 40)
}

#[test]
fn x86_cdecl_functions_return_in_eax_and_edx_eax() {
    let project = fixture("bench-v3/twins/semantics-x86.elf");
    for (value, rounds) in [(0x1234_5678u32, 4u32), (0xdead_beef, 2), (0, 9)] {
        let report = run(&project, "fold_bytes", json!([format!("{value:#x}"), rounds]), json!({}));
        assert_eq!(returned(&report), u64::from(fold_bytes(value, rounds)));
        assert_eq!(report.arguments[1].location, "stack+0x8");
    }
    let report = run(&project, "scale64", json!(["0xfffffff1", 13]), json!({"return_bits": 64}));
    assert_eq!(returned(&report), scale64(0xffff_fff1, 13));
    assert_eq!(report.result.as_ref().unwrap().registers, ["EDX", "EAX"]);
}

#[test]
fn arm32_follows_helper_calls_and_returns_register_pairs() {
    let project = fixture("bench-v3/twins/semantics-arm32.elf");
    let report = run(&project, "fold_bytes", json!([0x00c0_ffee, 3]), json!({}));
    assert_eq!(returned(&report), u64::from(fold_bytes(0x00c0_ffee, 3)));
    // The 64-bit division calls the compiler runtime's __aeabi_uldivmod, which the run follows.
    let report = run(&project, "mix64", json!(["0x8000000000000005", 9]), json!({"return_bits": 64}));
    assert_eq!(returned(&report), mix64(0x8000_0000_0000_0005, 9));
    assert_eq!(report.arguments[0].location, "r1:r0");
    assert_eq!(report.result.as_ref().unwrap().registers, ["r1", "r0"]);
    assert!(report.calls.iter().any(|call| call.name.as_deref() == Some("__aeabi_uldivmod")), "{:?}", report.calls);
}

/// The suite v3 semantics tasks (crates/rampage-eval/tasks/v3/semantics-*.toml): each task's stripped fixture,
/// address and arguments, called as an agent would through the tool registry, against the task's exact truth.
#[test]
fn suite_v3_semantics_tasks_return_their_truth() {
    let tasks = [
        // (fixture, at, args, return_bits, truth)
        ("bench-v3/bin/semantics-x86.elf", "0x12830", json!(["0x00F0A500", 3]), None, 957_007_382u64),
        ("bench-v3/bin/semantics-x86.elf", "0x128c0", json!(["0x00012345", "0x0003000D"]), Some(64), 149_560_347_578),
        ("bench-v3/bin/semantics-arm32.elf", "0x2113c", json!([7, 20]), None, 13_328),
        ("bench-v3/bin/semantics-arm32.elf", "0x210e0", json!(["0x0000000100000003", 4]), Some(64), 1_122_213_597_782),
    ];
    let registry = crate::tools::tools();
    for (path, at, args, return_bits, truth) in tasks {
        let project = fixture(path);
        let mut input = json!({ "at": at, "args": args });
        if let Some(bits) = return_bits {
            input["return_bits"] = json!(bits);
        }
        let (text, failed) = crate::tools::call(&registry, &project, "evaluate_function", input);
        assert!(!failed, "{at}: {text}");
        let report: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(report["stop"], "returned", "{at}: {text}");
        assert_eq!(report["result"]["unsigned"], json!(truth), "{at}: {text}");
    }
}

#[test]
fn add_runs_on_every_supported_architecture() {
    for name in [
        "hello-x64.elf",
        "hello-x64.exe",
        "hello-arm64.elf",
        "hello-arm.elf",
        "hello-thumb.elf",
        "hello-mips.elf",
        "hello-mipsel.elf",
        "hello-ppc.elf",
        "hello-ppc64le.elf",
        "hello-riscv64.elf",
    ] {
        let project = fixture(&format!("bin/{name}"));
        let report = run(&project, "add", json!([40, -2]), json!({}));
        assert_eq!(returned(&report), 38, "{name}");
        assert_eq!(report.result.as_ref().unwrap().signed, json!(38), "{name}");
        // `int` is 32 bits on every target: return_bits keeps a 64-bit register's undefined upper half out.
        let report = run(&project, "add", json!([1, -3]), json!({"return_bits": 32}));
        assert_eq!(report.result.as_ref().unwrap().signed, json!(-2), "{name}");
    }
}

#[test]
fn buffers_are_passed_by_pointer_and_returned() {
    // strlen and memset of the statically linked runtime, in Thumb-2 (with IT blocks) and big-endian PowerPC.
    for (name, strlen, memset) in [("hello-thumb.elf", "0x20e8c", "0x20e9e"), ("hello-ppc.elf", "0x21da0", "0x21dd4")] {
        let project = fixture(&format!("bin/{name}"));
        let report = run(&project, strlen, json!([{"buffer": {"text": "evaluate me"}}]), json!({}));
        assert_eq!(returned(&report), 11, "{name}");
        let report = run(&project, memset, json!([{"buffer": {"size": 40}}, 0x41, 33]), json!({}));
        assert_eq!(report.stop, StopReason::Returned, "{name}: {}", report.detail);
        let buffer = &report.buffers[0];
        assert_eq!(buffer.hex, format!("{}{}", "41".repeat(33), "00".repeat(7)), "{name}");
        assert_eq!(buffer.text.as_deref(), Some("A".repeat(33).as_str()));
        assert_eq!(report.arguments[0].buffer, Some(0));
    }
}

#[test]
fn runs_stop_with_named_reasons() {
    let dynamic = fixture("bin/hello-x64-dyn.elf");
    let report = run(&dynamic, "main", json!([]), json!({}));
    assert_eq!(report.stop, StopReason::ExternalCall);
    assert!(report.detail.contains("puts"), "{}", report.detail);
    let report = run(&dynamic, "main", json!([]), json!({"max_steps": 2}));
    assert_eq!((report.stop, report.steps), (StopReason::StepLimit, 2));

    let static_x64 = fixture("bin/hello-x64.elf");
    let report = run(&static_x64, "main", json!([]), json!({}));
    assert_eq!(report.stop, StopReason::UserOp);
    assert!(report.detail.contains("syscall"), "{}", report.detail);
    let stopped = report.stopped_at.as_ref().unwrap();
    assert_eq!(stopped.instruction.as_deref(), Some("SYSCALL"));
    assert!(report.calls.iter().any(|call| call.name.as_deref() == Some("puts")), "{:?}", report.calls);

    let thumb = fixture("bin/hello-thumb.elf");
    let report = run(&thumb, "0x20e8c", json!(["0x10"]), json!({}));
    assert_eq!(report.stop, StopReason::UnmappedRead);
    assert!(report.detail.contains("0x10"), "{}", report.detail);
}

#[test]
fn memory_writes_and_requests_are_validated() {
    let project = fixture("bin/hello-thumb.elf");
    // Copy-on-write: a string written into the image is seen by the function, never by the file.
    let address = project.binary.segments.iter().find(|segment| segment.perms.write).unwrap().address;
    let report = run(
        &project,
        "0x20e8c",
        json!([format!("{address:#x}")]),
        json!({"memory": [{"address": format!("{address:#x}"), "hex": "6162636400"}]}),
    );
    assert_eq!(returned(&report), 4);
    assert!(try_run(&project, "add", json!([]), json!({"convention": "sysv"})).is_err());
    assert!(try_run(&project, "add", json!([]), json!({"max_steps": 0})).is_err());
    assert!(try_run(&project, "add", json!([]), json!({"return_bits": 96})).is_err());
    assert!(try_run(&project, "add", json!([]), json!({"memory": [{"address": "0x10", "hex": "00"}]})).is_err());
    let unsupported = fixture("bin/hello-s390x.elf");
    assert!(try_run(&unsupported, "add", json!([1, 2]), json!({})).is_err());
}

// ----------------------------------------------------------------------------------------------------------------
// Review regressions.

#[test]
fn no_permission_segments_and_the_null_page_are_unmapped() {
    // Mach-O __PAGEZERO covers 4 GiB at 0 with no permissions: a null dereference must stop, not read zero.
    let macho = fixture("bin/hello-x64.macho");
    assert!(macho.binary.segments.iter().any(|segment| segment.address == 0 && segment.size > 0));
    let mut ram = ImageRam::new(&macho.binary, 8);
    let mut word = [0u8; 8];
    assert!(matches!(ram.read(0x10, &mut word), Err(Fault::UnmappedRead { address: 0x10, .. })));
    assert!(matches!(ram.write(0x1_0000, &word), Err(Fault::UnmappedWrite { .. })));
    let elf = fixture("bin/hello-x64.elf");
    let mut ram = ImageRam::new(&elf.binary, 8);
    assert!(matches!(ram.read(0x8, &mut word), Err(Fault::UnmappedRead { .. })));
    // strlen(NULL) stops with unmapped_read.
    let report = run(&fixture("bin/hello-thumb.elf"), "0x20e8c", json!([0]), json!({}));
    assert_eq!(report.stop, StopReason::UnmappedRead, "{}", report.detail);
}

#[test]
fn images_linked_at_page_zero_map_it() {
    // Cortex-M firmware linked at 0: the vector table and code live in page 0, so they read and run.
    let firmware = fixture("firmware/cortex-m3.elf");
    let tick = firmware.binary.symbols.iter().find(|symbol| symbol.name == "tick").unwrap().address;
    assert!(tick < NULL_GUARD, "{tick:#x}");
    let mut ram = ImageRam::new(&firmware.binary, 4);
    let mut word = [0u8; 4];
    ram.read(0, &mut word).unwrap();
    assert_eq!(u32::from_le_bytes(word) & 0xfff0_0000, 0x2000_0000, "initial stack pointer");
    let report = run(&firmware, "tick", json!([]), json!({}));
    assert_eq!(report.stop, StopReason::Returned, "{}", report.detail);
    // A shared object's page 0 holds its headers, relocated away at run time: still a null page.
    let shared = fixture("bin/libhelper-x64.so");
    assert!(shared.binary.segments.iter().any(|segment| segment.address == 0 && segment.perms.read));
    let mut ram = ImageRam::new(&shared.binary, 8);
    let mut word = [0u8; 8];
    assert!(matches!(ram.read(0x10, &mut word), Err(Fault::UnmappedRead { .. })));
}

#[test]
fn written_pages_are_capped() {
    let project = fixture("bench-v3/bin/semantics-x86.elf");
    let mut ram = ImageRam::new(&project.binary, 4);
    ram.page_limit = 1;
    let data = project.binary.segments.iter().find(|segment| segment.size > 2 * PAGE).unwrap();
    ram.write(data.address, &[1]).unwrap();
    ram.write(data.address + 1, &[2]).unwrap();
    let next_page = (data.address / PAGE + 1) * PAGE;
    assert_eq!(ram.write(next_page, &[3]), Err(Fault::MemoryLimit { pages: 1 }));
    // A written page that extends past its segment does not map the bytes beyond it.
    let end = data.address + data.size;
    if end % PAGE != 0 && project.binary.segments.iter().all(|segment| !segment.contains(end)) {
        let mut ram = ImageRam::new(&project.binary, 4);
        ram.write(end - 1, &[9]).unwrap();
        assert!(matches!(ram.read(end, &mut [0u8]), Err(Fault::UnmappedRead { .. })));
    }
}

#[test]
fn writes_near_an_import_slot_keep_its_stand_in() {
    let project = fixture("bin/hello-x64-dyn.elf");
    let mut ram = ImageRam::new(&project.binary, 8);
    let slot = project.binary.import_slots[0].address;
    ram.slots.insert(slot, 0x7000_0000);
    ram.stand_ins.insert(0x7000_0000, "puts".into());
    let neighbour = if slot % PAGE >= 8 { slot - 8 } else { slot + 8 };
    ram.write(neighbour, &[0xaa; 8]).unwrap();
    let mut word = [0u8; 8];
    ram.read(slot, &mut word).unwrap();
    assert_eq!(u64::from_le_bytes(word), 0x7000_0000, "a write on the slot's page leaves the stand-in");
    ram.write(slot + 4, &[0x11; 4]).unwrap();
    ram.read(slot, &mut word).unwrap();
    assert_ne!(u64::from_le_bytes(word), 0x7000_0000, "a write to the slot itself is read back");
}

#[test]
fn rv32_splits_a_pair_across_the_last_register_and_the_stack() {
    let rv32 = abi(Arch::Riscv32, rampage_loaders::Format::Elf, false, Convention::Default);
    let places = assign(&rv32, &[4, 4, 4, 4, 4, 4, 4, 8, 4], false);
    assert_eq!(places[6], Place::Register("a6"));
    assert_eq!(places[7], Place::Split("a7", 0));
    assert_eq!(places[8], Place::Stack(4));
}

#[test]
fn apple_arm64_packs_stack_arguments_at_their_size() {
    let darwin = abi(Arch::Aarch64, rampage_loaders::Format::MachO, false, Convention::Default);
    assert_eq!(darwin.name(), "aapcs64_darwin");
    let places = assign(&darwin, &[8, 8, 8, 8, 8, 8, 8, 8, 4, 1, 8, 4], false);
    assert_eq!(places[8..], [Place::Stack(0), Place::Stack(4), Place::Stack(8), Place::Stack(16)]);
    let linux = abi(Arch::Aarch64, rampage_loaders::Format::Elf, false, Convention::Default);
    assert_eq!(assign(&linux, &[8, 8, 8, 8, 8, 8, 8, 8, 4, 1], false)[8..], [Place::Stack(0), Place::Stack(8)]);
}

#[test]
fn int_results_on_64_bit_targets_have_a_low_32_view() {
    let project = fixture("bin/hello-x64.elf");
    let report = run(&project, "add", json!([1, -3]), json!({}));
    let result = report.result.as_ref().unwrap();
    let low = result.low_32.as_ref().unwrap();
    assert_eq!((low.signed.clone(), low.hex.as_str()), (json!(-2), "0xfffffffe"));
    let report = run(&project, "add", json!([1, -3]), json!({"return_bits": 32}));
    assert!(report.result.unwrap().low_32.is_none());
    let report = run(&fixture("bin/hello-arm.elf"), "add", json!([1, 2]), json!({}));
    assert!(report.result.unwrap().low_32.is_none());
}

#[test]
fn negative_arguments_out_of_range_are_refused() {
    let parse = |value: serde_json::Value, width| prepare(&serde_json::from_value(value).unwrap(), width);
    assert!(parse(json!("-18446744073709551615"), 8).is_err());
    assert!(parse(json!({"value": "-18446744073709551615", "bits": 64}), 4).is_err());
    assert!(parse(json!({"value": "-9223372036854775809", "bits": 64}), 8).is_err());
    assert!(parse(json!({"value": "-9223372036854775808", "bits": 64}), 8).is_ok());
    assert!(parse(json!({"value": "-129", "bits": 8}), 4).is_err());
    assert!(parse(json!({"value": "-128", "bits": 8}), 4).is_ok());
}

#[test]
fn scratch_writes_straddling_the_dense_limit_read_back() {
    let mut machine = machine(false);
    let straddling = register(machine::DENSE_LIMIT - 2, 4);
    machine.write_int(&straddling, 0x1122_3344).unwrap();
    assert_eq!(machine.read_int(&straddling).unwrap(), 0x1122_3344);
    assert_eq!(machine.read_int(&register(machine::DENSE_LIMIT, 2)).unwrap(), 0x1122);
}

// ----------------------------------------------------------------------------------------------------------------
// Library stand-ins.

#[test]
fn library_names_map_to_stand_ins_across_platforms() {
    use stubs::{Stub, lookup};
    for (name, stub) in [
        ("memcpy", Stub::Memcpy),
        ("_memcpy", Stub::Memcpy),
        ("__memcpy_chk", Stub::Memcpy),
        ("___memcpy_chk", Stub::Memcpy),
        ("memcpy@GLIBC_2.14", Stub::Memcpy),
        ("__memmove_chk", Stub::Memmove),
        ("__memset_chk", Stub::Memset),
        ("__strcpy_chk", Stub::Strcpy),
        ("__strncpy_chk", Stub::Strncpy),
        ("__strcat_chk", Stub::Strcat),
        ("_strlen", Stub::Strlen),
        ("strnlen", Stub::Strnlen),
        ("_toupper", Stub::Toupper),
        ("___tolower", Stub::Tolower),
        ("abs", Stub::Abs),
        ("_malloc", Stub::Malloc),
        ("calloc", Stub::Calloc),
        ("realloc", Stub::Realloc),
        ("_free", Stub::Free),
        ("_strdup", Stub::Strdup),
    ] {
        assert_eq!(lookup(name), Some(stub), "{name}");
    }
    for name in ["puts", "__stack_chk_fail", "strlen_chk", "memcpy_s", "#12", ""] {
        assert_eq!(lookup(name), None, "{name}");
    }
}

/// An image's memory with a 4 KiB scratch region at 0x7000_0000 and a heap at 0x7100_0000.
fn stub_ram(project: &Project) -> ImageRam<'_> {
    let mut ram = ImageRam::new(&project.binary, 8);
    ram.map(0x7000_0000, vec![0; 4096]);
    ram.heap = Some(stubs::Heap::new(0x7100_0000));
    ram
}

fn put(ram: &mut ImageRam<'_>, address: u64, bytes: &[u8]) {
    ram.write(address, bytes).unwrap();
}

fn get(ram: &mut ImageRam<'_>, address: u64, length: usize) -> Vec<u8> {
    let mut out = vec![0; length];
    ram.read(address, &mut out).unwrap();
    out
}

fn limits(bytes: u64, name: &str) -> stubs::Limits<'_> {
    stubs::Limits { bytes, deadline: Instant::now() + Duration::from_secs(60), name, even_pairs: false }
}

#[test]
fn long_stand_ins_stream_and_stop_at_memory_and_time_limits() {
    use stubs::Stub;
    let project = fixture("bin/hello-x64.elf");
    let mut ram = stub_ram(&project);
    // A 300 MB memset is refused before it writes: memory cannot take it, whatever the step budget.
    let error =
        stubs::call(Stub::Memset, &[0x7000_0000, 0, 300 << 20], 8, &mut ram, &limits(u64::MAX, "memset")).unwrap_err();
    assert_eq!(error.0, StopReason::MemoryLimit, "{}", error.1);
    // A past deadline stops a long stand-in.
    let mut ram = stub_ram(&project);
    ram.map(0x7200_0000, vec![b'x'; 2 << 20]);
    let late = stubs::Limits { bytes: u64::MAX, deadline: Instant::now(), name: "strlen", even_pairs: false };
    let error = stubs::call(Stub::Strlen, &[0x7200_0000], 8, &mut ram, &late).unwrap_err();
    assert_eq!(error.0, StopReason::Timeout, "{}", error.1);
    // Copies stream in chunks, across chunk boundaries and through an overlap in both directions.
    let pattern: Vec<u8> = (0..10_000u32).map(|index| (index % 251) as u8 + 1).collect();
    put(&mut ram, 0x7200_0000, &pattern);
    stub(&mut ram, Stub::Memmove, &[0x7200_0000 + 3000, 0x7200_0000, 10_000]);
    assert_eq!(get(&mut ram, 0x7200_0000 + 3000, 10_000), pattern);
    put(&mut ram, 0x7200_0000 + 3000, &pattern);
    stub(&mut ram, Stub::Memmove, &[0x7200_0000, 0x7200_0000 + 3000, 10_000]);
    assert_eq!(get(&mut ram, 0x7200_0000, 10_000), pattern);
    // A string ending just before unmapped memory: the 4 KiB region's last byte is its NUL.
    let mut ram = stub_ram(&project);
    put(&mut ram, 0x7000_0000 + 4090, b"tail\0");
    assert_eq!(stub(&mut ram, Stub::Strlen, &[0x7000_0000 + 4090]), 4);
    put(&mut ram, 0x7000_0000 + 4091, b"ail\0\0");
    assert_eq!(stub(&mut ram, Stub::Strcmp, &[0x7000_0000 + 4091, 0x7000_0000 + 4091]), 0);
    // calloc touches nothing.
    let outcome = stubs::call(Stub::Calloc, &[1 << 20, 1], 8, &mut ram, &limits(64, "calloc")).unwrap();
    assert_eq!(outcome.bytes, 0);
}

fn stub(ram: &mut ImageRam<'_>, which: stubs::Stub, args: &[u64]) -> u64 {
    stubs::call(which, args, 8, ram, &limits(1 << 20, "test")).unwrap().value
}

#[test]
fn memory_stand_ins_copy_fill_and_compare() {
    use stubs::Stub;
    let project = fixture("bin/hello-x64.elf");
    let mut ram = stub_ram(&project);
    let (a, b) = (0x7000_0000u64, 0x7000_0100u64);
    put(&mut ram, a, b"abcdef\0");
    assert_eq!(stub(&mut ram, Stub::Memcpy, &[b, a, 7]), b);
    assert_eq!(get(&mut ram, b, 7), b"abcdef\0");
    // memmove through an overlap.
    assert_eq!(stub(&mut ram, Stub::Memmove, &[a + 1, a, 3]), a + 1);
    assert_eq!(get(&mut ram, a, 6), b"aabcef");
    assert_eq!(stub(&mut ram, Stub::Memset, &[a, 0x1_2a, 3]), a);
    assert_eq!(get(&mut ram, a, 4), b"***c");
    assert_eq!(stub(&mut ram, Stub::Memcmp, &[a, b, 3]) as i64, i64::from(b'*') - i64::from(b'a'));
    assert_eq!(stub(&mut ram, Stub::Memcmp, &[b, b, 7]), 0);
    // A copy from unmapped memory stops with the first unreadable byte.
    let error = stubs::call(Stub::Memcpy, &[a, 0x10, 4], 8, &mut ram, &limits(1 << 20, "memcpy")).unwrap_err();
    assert_eq!(error.0, StopReason::UnmappedRead, "{}", error.1);
    assert!(error.1.contains("0x10"), "{}", error.1);
    // A length past the step budget stops instead of running on.
    let error = stubs::call(Stub::Memset, &[a, 0, 64], 8, &mut ram, &limits(16, "memset")).unwrap_err();
    assert_eq!(error.0, StopReason::StepLimit);
}

#[test]
fn string_stand_ins_follow_the_c_library() {
    use stubs::Stub;
    let project = fixture("bin/hello-x64.elf");
    let mut ram = stub_ram(&project);
    let (a, b, c) = (0x7000_0000u64, 0x7000_0100u64, 0x7000_0200u64);
    put(&mut ram, a, b"hello, world\0");
    put(&mut ram, c, b"hellp\0");
    assert_eq!(stub(&mut ram, Stub::Strlen, &[a]), 12);
    assert_eq!(stub(&mut ram, Stub::Strnlen, &[a, 5]), 5);
    assert_eq!(stub(&mut ram, Stub::Strnlen, &[a, 50]), 12);
    assert_eq!(stub(&mut ram, Stub::Strcpy, &[b, a]), b);
    assert_eq!(get(&mut ram, b, 13), b"hello, world\0");
    put(&mut ram, b, &[0xff; 8]);
    assert_eq!(stub(&mut ram, Stub::Strncpy, &[b, c, 8]), b);
    assert_eq!(get(&mut ram, b, 8), b"hellp\0\0\0");
    assert_eq!(stub(&mut ram, Stub::Strncpy, &[b, a, 3]), b);
    assert_eq!(get(&mut ram, b, 4), b"hell", "strncpy adds no NUL when the source is longer");
    assert!((stub(&mut ram, Stub::Strcmp, &[a, c]) as i64) < 0);
    assert!((stub(&mut ram, Stub::Strcmp, &[c, a]) as i64) > 0);
    assert_eq!(stub(&mut ram, Stub::Strncmp, &[a, c, 4]), 0);
    assert_eq!(stub(&mut ram, Stub::Strcmp, &[a, a]), 0);
    assert_eq!(stub(&mut ram, Stub::Strchr, &[a, u64::from(b'o')]), a + 4);
    assert_eq!(stub(&mut ram, Stub::Strrchr, &[a, u64::from(b'o')]), a + 8);
    assert_eq!(stub(&mut ram, Stub::Strchr, &[a, u64::from(b'z')]), 0);
    assert_eq!(stub(&mut ram, Stub::Strchr, &[a, 0]), a + 12);
    put(&mut ram, b, b"ab\0");
    assert_eq!(stub(&mut ram, Stub::Strcat, &[b, c]), b);
    assert_eq!(get(&mut ram, b, 8), b"abhellp\0");
    assert_eq!(stub(&mut ram, Stub::Toupper, &[u64::from(b'q')]), u64::from(b'Q'));
    assert_eq!(stub(&mut ram, Stub::Tolower, &[u64::from(b'Q')]), u64::from(b'q'));
    assert_eq!(stub(&mut ram, Stub::Toupper, &[u64::MAX]), u64::MAX, "EOF passes through");
    assert_eq!(stub(&mut ram, Stub::Abs, &[(-7i64) as u64]), 7);
    // An int argument is its low 32 bits.
    assert_eq!(stub(&mut ram, Stub::Abs, &[0x1_ffff_fff9]), 7);
    // 32-bit targets: arguments and results are masked to the register width.
    assert_eq!(stubs::call(Stub::Abs, &[0xffff_fffe], 4, &mut ram, &limits(64, "abs")).unwrap().value, 2);
    assert_eq!(
        stubs::call(Stub::Tolower, &[u64::MAX], 4, &mut ram, &limits(64, "tolower")).unwrap().value,
        0xffff_ffff
    );
}

#[test]
fn heap_stand_ins_allocate_zeroed_blocks_within_the_cap() {
    use stubs::Stub;
    let project = fixture("bin/hello-x64.elf");
    let mut ram = stub_ram(&project);
    let first = stub(&mut ram, Stub::Malloc, &[10]);
    let second = stub(&mut ram, Stub::Calloc, &[4, 4]);
    assert_eq!((first, second), (0x7100_0000, 0x7100_0010));
    assert_eq!(get(&mut ram, second, 16), [0; 16]);
    put(&mut ram, first, b"0123456789");
    let moved = stub(&mut ram, Stub::Realloc, &[first, 32]);
    assert_eq!(get(&mut ram, moved, 10), b"0123456789");
    assert_eq!(stub(&mut ram, Stub::Free, &[moved]), 0);
    assert_eq!(stub(&mut ram, Stub::Calloc, &[u64::MAX, 2]), 0, "an overflowing calloc returns NULL");
    let error = stubs::call(Stub::Realloc, &[0x7000_0000, 8], 8, &mut ram, &limits(64, "realloc")).unwrap_err();
    assert_eq!(error.0, StopReason::UnsupportedOp, "{}", error.1);
    // Heap pages count against the run's page cap, together with written image pages.
    ram.page_limit = ram.heap.as_ref().unwrap().pages() + 1;
    let error = stubs::call(Stub::Malloc, &[2 * PAGE], 8, &mut ram, &limits(64, "malloc")).unwrap_err();
    assert_eq!(error.0, StopReason::MemoryLimit, "{}", error.1);
    assert!(error.1.contains("malloc(8192)"), "{}", error.1);
    stub(&mut ram, Stub::Malloc, &[PAGE]);
    let data = project.binary.segments.iter().find(|segment| segment.perms.write).unwrap().address;
    assert_eq!(ram.write(data, &[1]), Err(Fault::MemoryLimit { pages: ram.page_limit }));
    // And the heap never grows past its reserve.
    let mut ram = stub_ram(&project);
    let error = stubs::call(Stub::Malloc, &[stubs::HEAP_BYTES + 1], 8, &mut ram, &limits(64, "malloc")).unwrap_err();
    assert_eq!(error.0, StopReason::MemoryLimit, "{}", error.1);
}

#[test]
fn imported_library_calls_run_as_stand_ins() {
    // `reveal` copies its input to the heap with strlen, malloc and memcpy, then decodes the copy.
    for name in ["decode-alloc-x64.elf", "decode-alloc-arm64.elf"] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name);
        let project = Project::new(Binary::open(path).unwrap());
        let blob = project.resolve("door").unwrap();
        let request = json!({"at": "reveal", "args": [format!("{blob:#x}")]});
        let request: EvaluateRequest = serde_json::from_value(request).unwrap();
        let (report, probed) = project.evaluate_probed(&request, Some(Probe::default())).unwrap();
        assert_eq!(report.stop, StopReason::Returned, "{name}: {}", report.detail);
        let names: Vec<(&str, u64)> = report.stubbed.iter().map(|row| (row.name.as_str(), row.count)).collect();
        assert_eq!(names, [("strlen", 1), ("malloc", 1), ("memcpy", 1)], "{name}");
        assert_eq!(probed.texts[0].text, "open sesame", "{name}");
        assert_eq!(probed.texts[0].source, "result", "{name}");
        // With stand-ins off, the first import stops the run as before.
        let off = run(&project, "reveal", json!([format!("{blob:#x}")]), json!({"stubs": false}));
        assert_eq!(off.stop, StopReason::ExternalCall, "{name}");
        assert!(off.detail.contains("strlen") && off.stubbed.is_empty(), "{name}: {}", off.detail);
    }
}

fn probed(project: &Project, request: serde_json::Value, probe: Probe) -> (EvaluateReport, Probed) {
    let request: EvaluateRequest = serde_json::from_value(request).unwrap();
    project.evaluate_probed(&request, Some(probe)).unwrap()
}

#[test]
fn probed_text_must_differ_from_the_input_and_from_before_the_run() {
    let project = fixture("bin/hello-x64.elf");
    let mut ram = stub_ram(&project);
    let (blob, copy) = (0x7000_0000u64, 0x7000_0100u64);
    put(&mut ram, blob, b"aGVsbG8sIHdvcmxkIQ==\0");
    let snapshots = vec![(blob, super::snapshot(&mut ram, blob))];
    // A printable blob copied unchanged, or cut short, into a fresh buffer is not decoded text.
    put(&mut ram, copy, b"aGVsbG8sIHdvcmxkIQ==\0");
    assert_eq!(project.probed_text(&mut ram, copy, &snapshots), None);
    put(&mut ram, copy, b"aGVsbG8s\0");
    assert_eq!(project.probed_text(&mut ram, copy, &snapshots), None);
    put(&mut ram, copy, b"hello, world!\0");
    assert_eq!(project.probed_text(&mut ram, copy, &snapshots).as_deref(), Some("hello, world!"));
    // A direct run that leaves a printable buffer argument as it was decodes nothing: memset(buffer, 'A', 0).
    let thumb = fixture("bin/hello-thumb.elf");
    let buffer = json!({"buffer": {"text": "QUJDREVGRw=="}});
    let request = json!({"at": "0x20e9e", "args": [buffer, 0x41, 0]});
    let (report, found) = probed(&thumb, request, Probe::default());
    assert_eq!(report.stop, StopReason::Returned, "{}", report.detail);
    assert!(found.texts.is_empty(), "{:?}", found.texts);
    let request = json!({"at": "0x20e9e", "args": [buffer, 0x41, 4]});
    let (_, found) = probed(&thumb, request, Probe::default());
    assert_eq!(found.texts[0].text, "AAAAREVGRw==");
}

#[test]
fn a_replay_that_never_reaches_its_call_probes_nothing() {
    // main, patched to return its last `reveal` result instead of freeing it: `call free` becomes `mov rax, rbx`
    // and `xor eax, eax` two NOPs.
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/decode-alloc-x64.elf");
    let project = Project::new(Binary::open(path).unwrap());
    let main = project.resolve("main").unwrap();
    let main_code = project.binary.read_to_segment_end(main).unwrap();
    assert_eq!(main_code[0x5e..0x65], [0xe8, 0x3d, 0x01, 0x00, 0x00, 0x31, 0xc0], "the fixture's main changed");
    let patch = json!([
        {"address": format!("{:#x}", main + 0x5e), "hex": "4889d89090"},
        {"address": format!("{:#x}", main + 0x63), "hex": "9090"},
    ]);
    let request = json!({"at": "main", "memory": patch});
    // Reached: the third `reveal` call returns the decoded text.
    let (report, found) = probed(&project, request.clone(), Probe { replay: Some((main, main + 0x4b)), input: None });
    assert_eq!(report.stop, StopReason::Returned, "{}", report.detail);
    assert_eq!(found.texts[0].text, "connect: ok");
    // Not reached: main returns the same pointer, but nothing is probed.
    let (report, found) = probed(&project, request, Probe { replay: Some((main, main + 0x6c)), input: None });
    assert_eq!((report.stop, report.detail.as_str()), (StopReason::Returned, "the function returned"));
    assert!(found.arguments.is_none() && found.texts.is_empty(), "{found:?}");
}

#[test]
fn replays_on_32_bit_pe_stop_at_imports_they_cannot_skip() {
    // A replay of `call [slot]` to an import without a model: x86 PE imports may pop their own arguments.
    let project = fixture("bin/pe-metadata-x86.exe");
    let slot = project.binary.import_slots.iter().find(|slot| stubs::lookup(&slot.name).is_none()).unwrap();
    let code = 0x0040_1000u64;
    let call = format!("ff15{}", rampage_arch::hex::bytes(&(slot.address as u32).to_le_bytes()));
    let request = json!({"at": format!("{code:#x}"), "memory": [{"address": format!("{code:#x}"), "hex": call}]});
    let (report, found) = probed(&project, request, Probe { replay: Some((code, code + 0x40)), input: None });
    assert_eq!(report.stop, StopReason::ExternalCall, "{}", report.detail);
    assert!(report.detail.contains("32-bit PE"), "{}", report.detail);
    assert!(found.skipped.is_empty());
}

/// Survey: processor operations (CALLOTHER) in the instructions of x86 fixtures' functions, by frequency.
/// `cargo nextest run -p rampage-api --run-ignored only --no-capture -E 'test(/survey_user_ops/)'`.
#[test]
#[ignore = "survey, run on demand"]
fn survey_user_ops() {
    let mut counts: BTreeMap<String, (u64, String)> = BTreeMap::new();
    let paths = std::env::var("SURVEY").unwrap_or_default();
    for path in paths.split(':').filter(|path| !path.is_empty()) {
        let Ok(binary) = Binary::open_with(path, Some(Arch::X86_64)).or_else(|_| Binary::open(path)) else { continue };
        let project = Project::new(binary);
        let Ok(mut decoder) = SleighDecoder::for_emulation(&project.binary.target()) else { continue };
        let query = crate::FunctionsQuery { limit: Some(1 << 20), ..Default::default() };
        let Ok(page) = project.functions(&query) else { continue };
        for function in page.items {
            let Ok(listing) = project.function_listing(function.address) else { continue };
            for line in listing.blocks.iter().flatten() {
                let Some(bytes) =
                    project.binary.read(line.address, 16).or_else(|| project.binary.read_to_segment_end(line.address))
                else {
                    continue;
                };
                let decoded = decoder.decode_instruction(bytes, line.address);
                for op in decoded.pcode.iter().filter(|op| op.opcode == op::CALLOTHER) {
                    let index = op.inputs.first().and_then(|input| input.offset).unwrap_or(u64::MAX);
                    let name = decoder.user_op_name(index as u32).unwrap_or_else(|| format!("#{index}"));
                    let shape = format!(
                        "{} {} -> {:?} ({:?})",
                        decoded.mnemonic,
                        decoded.operand_text,
                        op.output.as_ref().map(|output| output.size),
                        op.inputs.iter().skip(1).map(|input| (input.space, input.size)).collect::<Vec<_>>()
                    );
                    let entry = counts.entry(name).or_insert((0, shape));
                    entry.0 += 1;
                }
            }
        }
    }
    let mut rows: Vec<_> = counts.into_iter().collect();
    rows.sort_by_key(|(_, (count, _))| std::cmp::Reverse(*count));
    for (name, (count, mnemonic)) in rows {
        println!("{count:8} {name} ({mnemonic})");
    }
}

/// Survey: every processor operation the decoder for `SURVEY` (one image) names.
#[test]
#[ignore = "survey, run on demand"]
fn survey_user_op_names() {
    let path = std::env::var("SURVEY").unwrap_or_default();
    let Ok(binary) = Binary::open(&path) else { return };
    let decoder = SleighDecoder::for_emulation(&binary.target()).unwrap();
    let names: Vec<String> = (0..4096u32).map_while(|index| decoder.user_op_name(index)).collect();
    println!("{}", names.join(" "));
}

#[test]
fn formatting_duplicating_and_cpp_allocation_imports_run_as_models() {
    let project = fixture_api("evaluate-models-x64.elf");
    let describe = |name: &str, value: i64, size: usize| {
        let args = json!([{"buffer": {"size": 128}}, size, {"buffer": {"text": name}}, value]);
        let report = run(&project, "describe", args, json!({"return_bits": 32}));
        (returned(&report), report.buffers[0].text.clone().unwrap_or_default())
    };
    let full = "dev=00042/2a/Q%|ab    |      42|2A  |-42|126|360777252864";
    assert_eq!(describe("dev", 42, 128), (full.len() as u64, full.to_owned()));
    let negative = "x=-0007/fffffff9/:%|ab    |4294967289|FFFFFFF9|+7|-21|-60129542144";
    assert_eq!(describe("x", -7, 128), (negative.len() as u64, negative.to_owned()));
    // snprintf keeps size - 1 characters and returns the full length.
    assert_eq!(describe("dev", 42, 10), (full.len() as u64, full[..9].to_owned()));
    let report = run(&project, "label", json!([{"buffer": {"size": 32}}, 5]), json!({"return_bits": 32}));
    assert_eq!((returned(&report), report.buffers[0].text.as_deref()), (13, Some("[  5:id :005]")));

    let text = "Hello, models!";
    let report = run(&project, "shout", json!([{"buffer": {"text": text}}]), json!({"return_bits": 32}));
    let hash = text
        .to_ascii_uppercase()
        .bytes()
        .fold(2_166_136_261u32, |hash, byte| (hash ^ u32::from(byte)).wrapping_mul(16_777_619));
    assert_eq!(returned(&report), u64::from(hash));
    assert_eq!(report.buffers[0].text.as_deref(), Some(text), "the copy is changed, not the argument");

    for (count, sum) in [(5u64, 30u64), (4, 18), (1, 0)] {
        let report = run(&project, "list_sum", json!([count]), json!({"return_bits": 32}));
        assert_eq!(returned(&report), sum, "{count}");
        let names: Vec<&str> = report.stubbed.iter().map(|row| row.name.as_str()).collect();
        for import in ["_Znwm", "_Znam", "_ZdlPv", "_ZdaPv"] {
            assert!(names.iter().any(|name| name.starts_with(import)), "{import} in {names:?}");
        }
    }
}

#[test]
fn model_names_and_32_bit_variadic_pairs() {
    for (name, stub) in [
        ("??2@YAPEAX_K@Z", Some(Stub::New)),
        ("??_U@YAPAXI@Z", Some(Stub::New)),
        ("??3@YAXPEAX_K@Z", Some(Stub::Delete)),
        ("_Znwj", Some(Stub::New)),
        ("__ZnamRKSt9nothrow_t", Some(Stub::New)),
        ("_ZdlPvm", Some(Stub::Delete)),
        ("_ZnwmSt11align_val_t", None),
        ("_ZnwmPv", None),
        ("_ZnamPv", None),
        ("??2@YAPEAX_KPEAX@Z", None),
        ("??2@YAPEAX_KW4align_val_t@std@@@Z", None),
        ("__sprintf_chk", Some(Stub::SprintfChk)),
        ("___snprintf_chk", Some(Stub::SnprintfChk)),
        ("snprintf@GLIBC_2.2.5", Some(Stub::Snprintf)),
        ("_sprintf", Some(Stub::Sprintf)),
        ("strndup", Some(Stub::Strndup)),
        ("__strdup", Some(Stub::Strdup)),
        ("vsprintf", None),
    ] {
        assert_eq!(stubs::lookup(name), stub, "{name}");
    }
    let project = fixture("bin/hello-x64.elf");
    let mut ram = stub_ram(&project);
    put(&mut ram, 0x7000_0100, b"%d|%lld|%s|%5.2s|%-3c|%#x|%p|%hhd|%.0d\0");
    put(&mut ram, 0x7000_0200, b"words\0");
    // A 32-bit AAPCS call: format in r1, so r2 holds 7 and the 64-bit value starts at the next even word (r3 is
    // skipped); the words are (out, format, 7, pad, low, high, ...).
    let args = [
        0x7000_0000,
        0x7000_0100,
        7,
        0xdead,
        0x0000_0002,
        0x0000_0001,
        0x7000_0200,
        0x7000_0200,
        0x41,
        255,
        0,
        0x1ff,
        0,
    ];
    let mut even = limits(1 << 20, "sprintf");
    even.even_pairs = true;
    let outcome = stubs::call(Stub::Sprintf, &args, 4, &mut ram, &even).unwrap();
    let expected = "7|4294967298|words|   wo|A  |0xff|(nil)|-1|";
    assert_eq!(get(&mut ram, 0x7000_0000, expected.len() + 1), [expected.as_bytes(), &[0]].concat());
    assert_eq!(outcome.value, expected.len() as u64);
    // Floating-point conversions stop the run.
    put(&mut ram, 0x7000_0300, b"%f\0");
    let error = stubs::call(Stub::Sprintf, &[0x7000_0000, 0x7000_0300, 0], 8, &mut ram, &limits(1 << 20, "sprintf"));
    assert_eq!(error.unwrap_err().0, StopReason::UnsupportedOp);
    // strndup copies at most n bytes and terminates the copy.
    let copy = stub(&mut ram, Stub::Strndup, &[0x7000_0200, 3]);
    assert_eq!(get(&mut ram, copy, 4), b"wor\0");
}

#[test]
fn traces_keep_the_first_and_last_instructions_with_their_writes() {
    let project = fixture("bench-v3/twins/semantics-x86.elf");
    let report = run(&project, "fold_bits", json!(["0x00F0A500", 3]), json!({"trace": 6}));
    let trace = report.trace.as_ref().unwrap();
    assert_eq!((trace.first.len(), trace.last.len()), (6, 6));
    assert_eq!(trace.omitted, report.steps - 12);
    assert_eq!(trace.first[0].step, 0);
    assert_eq!(trace.first[0].address, report.function);
    assert!(trace.first[0].writes.contains("ESP="), "{:?}", trace.first[0]);
    let last = trace.last.last().unwrap();
    assert_eq!((last.step, last.instruction.as_str()), (report.steps - 1, "RET"));
    // The result register's last write shows the returned value.
    let hex = report.result.as_ref().unwrap().hex.trim_start_matches("0x").trim_start_matches('0').to_owned();
    assert!(trace.last.iter().any(|row| row.writes.contains(&format!("EAX=0x{hex}"))), "{:?}", trace.last);
    // A short run fits in `first`; the default report has no trace.
    let report = run(&fixture("bin/hello-x64.elf"), "add", json!([1, 2]), json!({"trace": 32}));
    let trace = report.trace.as_ref().unwrap();
    assert_eq!((trace.first.len() as u64, trace.last.len(), trace.omitted), (report.steps, 0, 0));
    assert!(trace.first.iter().any(|row| row.writes.contains("RAX=3") || row.writes.contains("EAX=3")), "{trace:?}");
    let plain = serde_json::to_value(run(&fixture("bin/hello-x64.elf"), "add", json!([1, 2]), json!({}))).unwrap();
    assert!(plain.get("trace").is_none());
    for bad in [0, 33] {
        assert!(try_run(&fixture("bin/hello-x64.elf"), "add", json!([1, 2]), json!({"trace": bad})).is_err());
    }
    // Imports run as models are rows of their own.
    let project = fixture_api("decode-alloc-x64.elf");
    let report = run(&project, "reveal", json!([{"buffer": {"text": "abc"}}]), json!({"trace": 32}));
    let rows: Vec<&TraceRow> = report.trace.as_ref().unwrap().first.iter().collect();
    assert!(
        rows.iter().any(|row| row.instruction.starts_with("strlen") && row.instruction.ends_with("(model)")),
        "{rows:?}"
    );
}

/// decompile points at evaluate_function for small functions that take arguments and return a value.
#[test]
fn decompile_points_small_value_functions_at_evaluate_function() {
    let registry = crate::tools::tools();
    let project = fixture("bench-v3/bin/semantics-x86.elf");
    for (at, hinted) in [("0x12830", true), ("0x128c0", true)] {
        let (text, failed) = crate::tools::call(&registry, &project, "decompile", json!({"at": at, "view": "code"}));
        assert!(!failed, "{text}");
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        let next = value["next"].as_str().unwrap_or_default();
        assert_eq!(next.contains(&format!("evaluate_function {{\"at\": \"{at}\"")), hinted, "{at}: {next}");
    }
    assert!(crate::tools::evaluate_hint("void f(int a)\n{\n}\n", 0x10).is_none());
    // A leading warning comment holds parentheses; the signature comes after it.
    let warned = "/* WARNING: Removing unreachable block (ram,0x1010) */\n\nvoid f(int a)\n{\n}\n";
    assert!(crate::tools::evaluate_hint(warned, 0x10).is_none());
    let multiline = "/* WARNING: one (ram,0x1)\n   two */\nint f(int a)\n{\n  return a;\n}\n";
    assert!(crate::tools::evaluate_hint(multiline, 0x10).is_some());
    assert!(crate::tools::evaluate_hint("\nint f(void)\n{\n  return 1;\n}\n", 0x10).is_none());
    assert!(crate::tools::evaluate_hint("\nuint4 f(uint4 param_1)\n{\n  return param_1;\n}\n", 0x10).is_some());
    let long = format!("int f(int a)\n{{\n{}}}\n", "  a = a + 1;\n".repeat(400));
    assert!(crate::tools::evaluate_hint(&long, 0x10).is_none());
    // Review: the last page of a paged function is small C that looks like a whole function; it gets no hint.
    let small = "
uint4 f(uint4 param_1)
{
  return param_1;
}
";
    let page = |pages: u64| json!({"code": small, "code_page": {"page": 0, "pages": pages}});
    assert!(crate::tools::decompilation_hint(&page(3), 0x10).is_none());
    assert!(crate::tools::decompilation_hint(&page(1), 0x10).is_some());
    assert!(crate::tools::decompilation_hint(&json!({"code": small}), 0x10).is_some());
}

#[test]
fn formatting_copies_bytes_and_aligns_pairs_from_the_first_argument_word() {
    // Bytes of 0x80 and above are copied, not re-encoded.
    let project = fixture_api("evaluate-models-x64.elf");
    let args = json!([{"buffer": {"size": 200}}, 200, {"buffer": {"hex": "c3a900"}}, 1]);
    let report = run(&project, "describe", args, json!({"return_bits": 32}));
    let expected = b"\xc3\xa9=00001/1/B%|ab    |       1|1   |-1|3|8589934592";
    assert_eq!(returned(&report), expected.len() as u64);
    let hex: String = expected.iter().chain([&0u8]).map(|byte| format!("{byte:02x}")).collect();
    assert!(report.buffers[0].hex.starts_with(&hex), "{}", report.buffers[0].hex);

    // 32-bit ARM: snprintf's %lld after three fixed words starts at word 4 (r3 is skipped), __snprintf_chk's after
    // five at word 6; sprintf's after two at word 2.
    let project = fixture("bin/hello-x64.elf");
    let mut ram = stub_ram(&project);
    put(&mut ram, 0x7000_0100, b"%lld|%d\0");
    let mut even = limits(1 << 20, "snprintf");
    even.even_pairs = true;
    let text = |ram: &mut ImageRam<'_>| get(ram, 0x7000_0000, 15);
    let (low, high) = (0x2345_6789u64, 0x1u64);
    stubs::call(Stub::Snprintf, &[0x7000_0000, 64, 0x7000_0100, 0xdead, low, high, 7], 4, &mut ram, &even).unwrap();
    assert_eq!(text(&mut ram), b"4886718345|7\0\0\0");
    stubs::call(Stub::SnprintfChk, &[0x7000_0000, 64, 1, 64, 0x7000_0100, 0xdead, low, high, 8], 4, &mut ram, &even)
        .unwrap();
    assert_eq!(text(&mut ram), b"4886718345|8\0\0\0");
    stubs::call(Stub::Sprintf, &[0x7000_0000, 0x7000_0100, low, high, 9], 4, &mut ram, &even).unwrap();
    assert_eq!(text(&mut ram), b"4886718345|9\0\0\0");

    // End to end: the 64-bit value on the ARM stack, and Apple arm64's variadic arguments all on the stack.
    for (name, wide, label) in
        [("evaluate-variadic-armhf.elf", "wide", "label"), ("evaluate-variadic-arm64.macho", "_wide", "_label")]
    {
        let project = fixture_api(name);
        let args = json!([{"buffer": {"size": 64}}, 64, {"value": "0x123456789", "bits": 64}]);
        let report = run(&project, wide, args, json!({"return_bits": 32}));
        assert_eq!((returned(&report), report.buffers[0].text.as_deref()), (12, Some("4886718345|7")), "{name}");
        let report = run(&project, label, json!([{"buffer": {"size": 64}}, 5]), json!({"return_bits": 32}));
        assert_eq!(report.buffers[0].text.as_deref(), Some("5|42949672960|ok"), "{name}");
        assert_eq!(returned(&report), 16, "{name}");
    }
}

#[test]
fn x86_fastcall_floats_go_on_the_stack() {
    use super::convention::{FloatAbi, assign_with_floats};
    let fastcall = abi(Arch::X86, rampage_loaders::Format::Pe, false, Convention::Fastcall);
    assert_eq!(fastcall.float, FloatAbi::Integer);
    // (int, double, int, float, int): ECX, stack+0, EDX, stack+8, stack+12.
    let places = assign_with_floats(&fastcall, &[4, 8, 4, 4, 4], &[None, Some(8), None, Some(4), None], false).unwrap();
    assert_eq!(
        places,
        [Place::Register("ECX"), Place::Stack(0), Place::Register("EDX"), Place::Stack(8), Place::Stack(12)]
    );
}

#[test]
fn signalling_nans_come_back_quiet_from_rounding() {
    use super::float::{DOUBLE, Rounding, round_integral};
    let signalling = 0x7ff0_0000_0000_0001u128;
    let rounded = round_integral(signalling, DOUBLE, Rounding::Nearest);
    assert!(f64::from_bits(rounded as u64).is_nan());
    assert_ne!(rounded & (1 << 51), 0, "quiet bit set: {rounded:#x}");
    assert_eq!(round_integral(2.5f64.to_bits() as u128, DOUBLE, Rounding::TiesAway), 3.0f64.to_bits() as u128);
}

#[test]
fn trace_writes_keep_outermost_ranges() {
    assert_eq!(
        super::outermost(&[(8, 4), (0, 8), (0, 4), (0, 8), (12, 1), (16, 2)]),
        [(0, 8), (8, 4), (12, 1), (16, 2)]
    );
    assert_eq!(super::outermost(&[(4, 1), (0, 16)]), [(0, 16)]);
}

#[test]
fn operator_new_is_recognised_mangled_and_demangled() {
    for (name, allocates) in [
        ("_Znwm", true),
        ("??2@YAPEAX_K@Z", true),
        ("operator new(unsigned long)", true),
        ("operator new[](unsigned int)", false),
        ("_Znam", false),
        ("??_U@YAPEAX_K@Z", false),
        ("operator new(unsigned __int64)", true),
        ("operator new(unsigned long, std::nothrow_t const&)", true),
        ("operator new(unsigned long, void*)", false),
        ("operator new(unsigned long, std::align_val_t)", false),
        ("operator delete(void*)", false),
        ("malloc", false),
    ] {
        assert_eq!(super::allocates_object(name), allocates, "{name}");
    }
}
