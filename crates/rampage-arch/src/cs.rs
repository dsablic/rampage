//! Capstone-based decoding for the architectures that have no native decoder yet: MIPS, PowerPC, RISC-V,
//! SPARC, z/Architecture and m68k. Capstone decodes and renders instructions; control flow
//! comes from per-architecture mnemonic rules, because Capstone's instruction groups miss many calls and returns
//! and do not say whether a branch is conditional.

use capstone::arch::{self, ArchOperand, BuildsCapstone, BuildsCapstoneEndian, BuildsCapstoneExtraMode};
use capstone::{Capstone, Endian, Insn, InsnGroupType};

use crate::switches::{self, Switches};
use crate::track::{self, Tracker};
use crate::{Arch, Disassembler, Flow, Insn as Decoded, Target, UnsupportedArch};

pub struct CapstoneDisassembler {
    pub(crate) target: Target,
    pub(crate) engine: Capstone,
    /// Register values known within a straight-line run.
    pub(crate) tracker: Tracker,
    /// 32-bit MIPS, SPARC, m68k: the switch tables the run's register-indirect jumps dispatch through.
    pub(crate) switches: Option<Switches>,
    /// m68k: `a0` to `a7`.
    address_registers: [Option<u16>; 8],
    /// PowerPC: Capstone's numbers for `cr0` to `cr7`, and for `ctr`.
    condition_fields: [Option<u16>; 8],
    count_register: Option<u16>,
    /// SPARC: the next instruction is a delay slot that only runs where the branch before it is taken.
    annulled: bool,
}

fn engine(arch: Arch, big_endian: bool) -> Option<Capstone> {
    let endian = if big_endian { Endian::Big } else { Endian::Little };
    let built = match arch {
        Arch::Mips | Arch::Mips64 => {
            let mode = if arch == Arch::Mips { arch::mips::ArchMode::Mips32 } else { arch::mips::ArchMode::Mips64 };
            Capstone::new().mips().mode(mode).endian(endian).detail(true).build()
        }
        Arch::PowerPc | Arch::PowerPc64 => {
            let mode = if arch == Arch::PowerPc { arch::ppc::ArchMode::Mode32 } else { arch::ppc::ArchMode::Mode64 };
            Capstone::new().ppc().mode(mode).endian(endian).detail(true).build()
        }
        Arch::Riscv32 | Arch::Riscv64 => {
            let mode =
                if arch == Arch::Riscv32 { arch::riscv::ArchMode::RiscV32 } else { arch::riscv::ArchMode::RiscV64 };
            let compressed = [arch::riscv::ArchExtraMode::RiscVC];
            Capstone::new().riscv().mode(mode).extra_mode(compressed.into_iter()).detail(true).build()
        }
        Arch::Sparc => Capstone::new().sparc().mode(arch::sparc::ArchMode::Default).detail(true).build(),
        Arch::Sparc64 => Capstone::new().sparc().mode(arch::sparc::ArchMode::V9).detail(true).build(),
        Arch::S390x => Capstone::new().sysz().mode(arch::sysz::ArchMode::Default).detail(true).build(),
        Arch::M68k => Capstone::new().m68k().mode(arch::m68k::ArchMode::M68k040).detail(true).build(),
        Arch::X86
        | Arch::X86_64
        | Arch::Aarch64
        | Arch::Arm
        | Arch::Msp430
        | Arch::Avr8
        | Arch::Mos6502
        | Arch::Mc6805
        | Arch::I8051
        | Arch::Pic16
        | Arch::Sh2
        | Arch::V850
        | Arch::Tricore
        | Arch::Xtensa
        | Arch::Z80
        | Arch::Hcs12
        | Arch::Cr16c
        | Arch::Ebpf
        | Arch::Loongarch64
        | Arch::Hexagon => {
            return None;
        }
    };
    built.ok()
}

impl CapstoneDisassembler {
    pub fn new(target: &Target) -> Result<Self, UnsupportedArch> {
        let engine = engine(target.arch, target.big_endian).ok_or(UnsupportedArch(target.arch))?;
        let tracker = Tracker::new(target.arch, &engine, target.global_pointer, target.got.clone());
        let switches = match target.arch {
            Arch::Mips => track::register_named(&engine, "zero").map(Switches::new),
            Arch::Mips64 => track::register_named(&engine, "zero").map(|zero| Switches::new(zero).wide()),
            Arch::Sparc | Arch::Sparc64 => track::register_named(&engine, "g0").map(Switches::new),
            Arch::Riscv32 | Arch::Riscv64 => track::register_named(&engine, "zero").map(Switches::new),
            Arch::M68k | Arch::PowerPc | Arch::PowerPc64 | Arch::S390x => Some(Switches::new(switches::NO_ZERO)),
            _ => None,
        };
        let address_registers = std::array::from_fn(|number| {
            (target.arch == Arch::M68k).then(|| track::register_named(&engine, &format!("a{number}"))).flatten()
        });
        let powerpc = matches!(target.arch, Arch::PowerPc | Arch::PowerPc64);
        let condition_fields = std::array::from_fn(|number| {
            powerpc.then(|| track::register_named(&engine, &format!("cr{number}"))).flatten()
        });
        let count_register = if powerpc { track::register_named(&engine, "ctr") } else { None };
        Ok(Self {
            target: target.clone(),
            engine,
            tracker,
            switches,
            address_registers,
            condition_fields,
            count_register,
            annulled: false,
        })
    }

    /// The smallest instruction, which is how far an undecodable one is skipped.
    fn minimum_length(&self) -> u8 {
        match self.target.arch {
            Arch::Riscv32 | Arch::Riscv64 | Arch::S390x | Arch::M68k => 2,
            _ => 4,
        }
    }

    /// Whether the instruction at `address`, `offset` bytes into `bytes`, takes the return address as a value.
    fn takes_link_first(&self, bytes: &[u8], address: u64, offset: usize) -> bool {
        let Some(code) = bytes.get(offset..) else { return false };
        let Ok(instructions) = self.engine.disasm_count(code, address, 1) else { return false };
        instructions.iter().next().is_some_and(|insn| {
            let (mnemonic, operands) = (insn.mnemonic().unwrap_or(""), insn.op_str().unwrap_or(""));
            link_use(self.target.arch, mnemonic, operands) == LinkUse::Read
        })
    }

    /// Whether the code after the call at `address` (whose bytes start `bytes`, and which links to the instruction
    /// after it and its delay slot) takes the return address as a value: the get-PC idioms `bal 1f; nop; 1: addu
    /// $gp, $gp, $ra`, `bl 1f; 1: mflr r30` and `call 1f; nop; 1: add %o7, %l7, %l7`. The delay slot counts, as
    /// it runs with the link register already set. A callee saves it instead, or returns through it.
    fn reads_link(&self, bytes: &[u8], address: u64, length: usize) -> bool {
        let mut at = address.wrapping_add(length as u64);
        let window = if self.target.arch == Arch::PowerPc { LATE_LINK_READ_WINDOW } else { LINK_READ_WINDOW };
        for _ in 0..window {
            let offset = at.checked_sub(address).and_then(|offset| usize::try_from(offset).ok());
            let Some(code) = offset.and_then(|offset| bytes.get(offset..)) else { return false };
            let Ok(instructions) = self.engine.disasm_count(code, at, 1) else { return false };
            let Some(insn) = instructions.iter().next() else { return false };
            let Ok(detail) = self.engine.insn_detail(insn) else { return false };
            if classify(self.target.arch, insn, &detail) != (Flow::Next, false) {
                return false;
            }
            match link_use(self.target.arch, insn.mnemonic().unwrap_or(""), insn.op_str().unwrap_or("")) {
                LinkUse::Read => return true,
                LinkUse::Clobber => return false,
                LinkUse::Neither => at = at.wrapping_add(insn.len() as u64),
            }
        }
        false
    }
}

/// What a control-flow instruction does, before its target is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A call; `direct` ones name their target as an operand.
    Call {
        direct: bool,
    },
    Jump {
        direct: bool,
    },
    Return,
    Halt,
}

/// An instruction's effect on control flow: `None` for one that falls through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Branch {
    kind: Kind,
    conditional: bool,
}

const fn branch(kind: Kind, conditional: bool) -> Option<Branch> {
    Some(Branch { kind, conditional })
}

const CALL: Kind = Kind::Call { direct: true };
const INDIRECT_CALL: Kind = Kind::Call { direct: false };
const JUMP: Kind = Kind::Jump { direct: true };
const INDIRECT_JUMP: Kind = Kind::Jump { direct: false };

fn mips(mnemonic: &str, operands: &str, is_branch: bool) -> Option<Branch> {
    let kind = match mnemonic {
        "jr" | "jr.hb" | "jrc" if operands == "$ra" => Kind::Return,
        "jal" | "bal" | "balc" => CALL,
        // jalx switches to the other instruction set (MIPS16e or microMIPS), which is not decoded: the call is kept,
        // its target is not followed, so its bytes are never read as MIPS32 code.
        "jalx" => INDIRECT_CALL,
        "bgezal" | "bltzal" | "bgezall" | "bltzall" => return branch(CALL, true),
        "jalr" | "jalr.hb" | "jalrc" | "jialc" => INDIRECT_CALL,
        "j" | "b" | "bc" => JUMP,
        "jr" | "jr.hb" | "jrc" | "jic" => INDIRECT_JUMP,
        // Zero equals zero: GCC's `__builtin_trap`.
        "teq" if operands.starts_with("$zero, $zero") => Kind::Halt,
        _ if is_branch => return branch(JUMP, true),
        _ => return None,
    };
    branch(kind, false)
}

/// What a MIPS instruction does towards a switch dispatch ([`crate::switches`]).
fn mips_switch_op(mnemonic: &str, operands: &[track::Operand], flow: Flow, zero: u16) -> switches::Op {
    use switches::{Bound, Op};
    use track::Operand::{Immediate as I, Memory as M, Register as R};
    let load = |size, signed| match *operands {
        [R(to), M { base, index: 0, disp }] => Op::Load { to, base, disp, size, signed },
        _ => Op::Other,
    };
    let shift = |to, from, amount| u8::try_from(amount).map_or(Op::Other, |amount| Op::ShiftLeft { to, from, amount });
    let right = |to, from, amount| u8::try_from(amount).map_or(Op::Other, |amount| Op::ShiftRight { to, from, amount });
    match (mnemonic, operands) {
        ("li", &[R(to), I(value)]) => Op::Constant { to, value: value as u64 },
        ("sltiu", &[R(to), R(index), I(bound)]) => Op::SetBelow { to, index, bound: Bound::Immediate(bound as u64) },
        ("sltu", &[R(to), R(index), R(bound)]) => Op::SetBelow { to, index, bound: Bound::Register(bound) },
        // Branch-likely `beqzl`/`bnezl`/`beql`/`bnel` stay `Op::Other`, so they bound nothing: their delay slot runs
        // only where the branch is taken, and the facts here apply a delay slot to both paths.
        ("beqz" | "bnez", &[R(flag), ..]) if matches!(flow, Flow::ConditionalJump(_)) => {
            Op::Branch { flag, taken_if_zero: mnemonic == "beqz" }
        }
        ("beq" | "bne", &[R(left), R(right), ..])
            if matches!(flow, Flow::ConditionalJump(_)) && (left == zero || right == zero) =>
        {
            Op::Branch { flag: if left == zero { right } else { left }, taken_if_zero: mnemonic == "beq" }
        }
        ("sll", &[R(to), R(from), I(0)]) | ("dext", &[R(to), R(from), I(0), I(32)]) => Op::Move { to, from },
        ("dext" | "ext", &[R(to), R(from), I(0), I(bits)]) => low_bits(to, from, bits, 0),
        ("andi", &[R(to), R(from), I(mask)]) => switches::and(to, from, mask),
        ("sll" | "dsll", &[R(to), R(from), I(amount)]) => shift(to, from, amount),
        ("dsll32", &[R(to), R(from), I(amount)]) => shift(to, from, amount + 32),
        ("dsrl", &[R(to), R(from), I(amount)]) => right(to, from, amount),
        ("dsrl32", &[R(to), R(from), I(amount)]) => right(to, from, amount + 32),
        ("addu" | "daddu", &[R(to), R(left), R(right)]) => Op::Add { to, left, right },
        // `addiu`/`ori` from `$zero` is how MIPS32 spells `li`.
        ("addiu" | "daddiu" | "ori", &[R(to), R(from), I(value)]) if from == zero => {
            Op::Constant { to, value: value as u64 }
        }
        ("move", &[R(to), R(from)]) => Op::Move { to, from },
        ("lbu", &[R(to), ..]) => Op::LoadByte { to },
        ("lb", &[R(to), ..]) => Op::LoadSignedByte { to },
        ("ld", _) => load(8, false),
        ("lw", _) => load(4, true),
        ("lwu", _) => load(4, false),
        ("lh", _) => load(2, true),
        ("lhu", _) => load(2, false),
        ("jr", &[R(register)]) if flow == Flow::IndirectJump => Op::Jump { register },
        _ => Op::Other,
    }
}

/// What a load or store of a word in the stack frame does towards a switch dispatch, through which of the `stack`
/// registers, and where the low bytes of the words lie that it changes.
fn stack_access(
    mnemonic: &str,
    operands: &[track::Operand],
    stack: &[u16],
    big_endian: bool,
) -> Option<(switches::Op, usize, std::ops::Range<i64>)> {
    let &[track::Operand::Register(register), track::Operand::Memory { base, index: 0, disp }] = operands else {
        return None;
    };
    let which = stack.iter().position(|&register| register == base)?;
    let (stores, size) = match mnemonic {
        "ld" => (false, 8),
        "lw" | "lwu" | "lwz" | "lwa" => (false, 4),
        "sd" | "sdc1" | "std" | "stdu" | "stfd" => (true, 8),
        "sw" | "swc1" | "stw" | "stwu" | "stfs" => (true, 4),
        "sh" | "sth" => (true, 2),
        "sb" | "stb" => (true, 1),
        // Vectors, and `stmw` of up to 32 registers.
        _ if mnemonic.starts_with('s') => (true, 128),
        _ => return None,
    };
    let slot = switches::stack_slot(which, if big_endian { disp.checked_add(size - 1)? } else { disp });
    let copies = matches!(mnemonic, "sd" | "std" | "sw" | "stw");
    let op = match slot {
        Some(slot) if !stores => switches::Op::Move { to: register, from: slot },
        Some(slot) if copies => switches::Op::Move { to: slot, from: register },
        _ => switches::Op::Other,
    };
    // A word has up to 8 bytes.
    let changed = match (stores, big_endian) {
        (false, _) => 0..0,
        (true, false) => disp.saturating_sub(7)..disp.saturating_add(size),
        (true, true) => disp..disp.saturating_add(size + 7),
    };
    Some((op, which, changed))
}

/// Whether the known values of `arch`'s registers are kept across joins and calls: compilers keep a table's address in
/// a register for as long as a loop runs.
fn carries_constants(arch: Arch) -> bool {
    use Arch::{Mips, Mips64, PowerPc, PowerPc64, Riscv32, Riscv64, S390x, Sparc, Sparc64};
    matches!(arch, Mips | Mips64 | PowerPc | PowerPc64 | Riscv32 | Riscv64 | S390x | Sparc | Sparc64)
}

/// The operation of `to = (from & ((1 << bits) - 1)) << shift` for operands of an instruction that masks and shifts.
fn low_bits(to: u16, from: u16, bits: i64, shift: i64) -> switches::Op {
    match (u8::try_from(bits), u8::try_from(shift)) {
        (Ok(bits @ 1..=8), Ok(shift)) => switches::Op::LowBits { to, from, bits, shift },
        _ => switches::Op::Other,
    }
}

/// What a SPARC instruction does towards a switch dispatch: `cmp idx, N; bgu default; srl idx, 0, i; sllx i, 2, i; ldsw
/// [table + i], e; jmp table + e`.
fn sparc_switch_op(mnemonic: &str, operands: &[track::Operand], flow: Flow) -> switches::Op {
    use switches::{Base, Bound, NOT_HIGHER, Op};
    use track::Operand::{Immediate as I, Memory as M, Register as R};
    let load = |size, signed| match *operands {
        [M { base, index, disp: 0 }, R(to)] if index != 0 => {
            // Either register may hold the table's address.
            Op::LoadIndexed { to, base: Base::Register { register: base, disp: 0 }, index, shift: 0, size, signed }
        }
        [M { base, index: 0, disp }, R(to)] => Op::Load { to, base, disp, size, signed },
        _ => Op::Other,
    };
    match (mnemonic, operands) {
        ("cmp", &[R(index), I(last)]) if last >= 0 => {
            Op::SetBelow { to: NOT_HIGHER, index, bound: Bound::Immediate(last as u64 + 1) }
        }
        ("cmp", &[R(index), R(last)]) => Op::SetBelow { to: NOT_HIGHER, index, bound: Bound::Through(last) },
        // Where the slot is annulled it does not run on both paths.
        _ if matches!(flow, Flow::ConditionalJump(_)) && !mnemonic.contains(",a") => match mnemonic.split(',').next() {
            Some("bgu") => Op::Branch { flag: NOT_HIGHER, taken_if_zero: true },
            Some("bleu") => Op::Branch { flag: NOT_HIGHER, taken_if_zero: false },
            _ => Op::Other,
        },
        ("srl" | "sra", &[R(from), I(0), R(to)]) | ("mov", &[R(from), R(to)]) => Op::Move { to, from },
        ("and", &[R(from), I(mask), R(to)]) => switches::and(to, from, mask),
        ("mov", &[I(value), R(to)]) => Op::Constant { to, value: value as u64 },
        ("sll" | "sllx", &[R(from), I(amount), R(to)]) => {
            u8::try_from(amount).map_or(Op::Other, |amount| Op::ShiftLeft { to, from, amount })
        }
        ("add", &[R(left), R(right), R(to)]) => Op::Add { to, left, right },
        ("ldsw" | "ld" | "lduw", _) => load(4, mnemonic == "ldsw"),
        ("ldx", _) => load(8, false),
        ("ldsh", _) => load(2, true),
        ("lduh", _) => load(2, false),
        ("jmp", &[M { base, index, disp: 0 }]) if index != 0 => {
            Op::JumpFrom { base: Base::Register { register: base, disp: 0 }, register: index }
        }
        ("jmp", &[M { base: register, index: 0, disp: 0 }] | &[R(register)]) => Op::Jump { register },
        _ => Op::Other,
    }
}

/// What a PowerPC instruction does towards a switch dispatch: `cmplwi idx, N; bgt default; slwi i, idx, 2; lwzx o,
/// table, i; add o, o, table; mtctr o; bctr`. The comparison's outcome is in one of the condition register's fields, of
/// which `field` tells the number.
fn powerpc_switch_op(
    mnemonic: &str,
    operands: &[track::Operand],
    flow: Flow,
    count: u16,
    field: impl Fn(u16) -> Option<u16>,
) -> switches::Op {
    use switches::{Base, Bound, Op, condition_field};
    use track::Operand::{Immediate as I, Memory as M, Register as R};
    let (condition, rest) = match *operands {
        [R(first), ref rest @ ..] if field(first).is_some() => (condition_field(field(first).unwrap_or(0)), rest),
        _ => (condition_field(0), operands),
    };
    let load = |size, signed| match *operands {
        [R(to), M { base, index: 0, disp }] => Op::Load { to, base, disp, size, signed },
        [R(to), R(base), R(index)] => {
            Op::LoadIndexed { to, base: Base::Register { register: base, disp: 0 }, index, shift: 0, size, signed }
        }
        _ => Op::Other,
    };
    let shift = |to, from, amount| u8::try_from(amount).map_or(Op::Other, |amount| Op::ShiftLeft { to, from, amount });
    match (mnemonic, operands) {
        ("cmplwi" | "cmpldi", _) => match *rest {
            [R(index), I(last)] => {
                Op::SetBelow { to: condition, index, bound: Bound::Immediate((last as u64 & 0xffff) + 1) }
            }
            _ => Op::Other,
        },
        ("cmplw" | "cmpld", _) => match *rest {
            [R(index), R(last)] => Op::SetBelow { to: condition, index, bound: Bound::Through(last) },
            _ => Op::Other,
        },
        _ if matches!(flow, Flow::ConditionalJump(_)) => match mnemonic.trim_end_matches(['+', '-']) {
            "bgt" => Op::Branch { flag: condition, taken_if_zero: true },
            "ble" => Op::Branch { flag: condition, taken_if_zero: false },
            _ => Op::Other,
        },
        // `if (x > 8) return;`
        _ if mnemonic.trim_end_matches(['+', '-']) == "bgtlr" => Op::Branch { flag: condition, taken_if_zero: true },
        ("li", &[R(to), I(value)]) => Op::Constant { to, value: value as u64 },
        ("mr" | "extsw", &[R(to), R(from)]) | ("clrldi", &[R(to), R(from), I(32)]) => Op::Move { to, from },
        ("clrlwi", &[R(to), R(from), I(first)]) if first >= 24 => low_bits(to, from, 32 - first, 0),
        ("clrldi", &[R(to), R(from), I(first)]) if first >= 56 => low_bits(to, from, 64 - first, 0),
        ("rldic", &[R(to), R(from), I(amount), I(first)]) if first + amount >= 56 => {
            low_bits(to, from, 64 - first - amount, amount)
        }
        ("rlwinm", &[R(to), R(from), I(amount), I(first), I(last)]) if last == 31 - amount && first + amount >= 24 => {
            low_bits(to, from, 32 - first - amount, amount)
        }
        ("slwi" | "sldi", &[R(to), R(from), I(amount)]) => shift(to, from, amount),
        // The bits kept are all of an index in range.
        ("rldic", &[R(to), R(from), I(amount), I(_)]) => shift(to, from, amount),
        ("rlwinm", &[R(to), R(from), I(amount), I(_), I(last)]) if last == 31 - amount => shift(to, from, amount),
        ("add", &[R(to), R(left), R(right)]) => Op::Add { to, left, right },
        ("lbz" | "lbzx", &[R(to), ..]) => Op::LoadByte { to },
        ("lwz" | "lwzx", _) => load(4, false),
        ("lwa" | "lwax", _) => load(4, true),
        ("ld" | "ldx", _) => load(8, false),
        ("lha" | "lhax", _) => load(2, true),
        ("lhz" | "lhzx", _) => load(2, false),
        ("mtctr", &[R(from)]) => Op::Move { to: count, from },
        ("bctr", _) if flow == Flow::IndirectJump => Op::Jump { register: count },
        _ => Op::Other,
    }
}

/// What a RISC-V instruction does towards a switch dispatch: `li n, N; bltu n, idx, default; slli i, idx, 2; add i, i,
/// table; lw o, 0(i); add o, o, table; jr o`.
fn riscv_switch_op(mnemonic: &str, operands: &[track::Operand], flow: Flow, zero: u16) -> switches::Op {
    use switches::Op;
    use track::Operand::{Immediate as I, Memory as M, Register as R};
    let load = |size, signed| match *operands {
        [R(to), M { base, index: 0, disp }] => Op::Load { to, base, disp, size, signed },
        [R(to), I(disp), R(base)] => Op::Load { to, base, disp, size, signed },
        _ => Op::Other,
    };
    let amount = |amount: i64| u8::try_from(amount).ok();
    match (mnemonic.strip_prefix("c.").unwrap_or(mnemonic), operands) {
        ("li", &[R(to), I(value)]) => Op::Constant { to, value: value as u64 },
        ("addi", &[R(to), R(from), I(value)]) if from == zero => Op::Constant { to, value: value as u64 },
        ("bltu" | "bgeu", &[R(left), R(right), ..]) if matches!(flow, Flow::ConditionalJump(_)) => {
            Op::BranchBelow { left, right, unless: mnemonic == "bgeu" }
        }
        ("mv" | "sext.w" | "zext.w", &[R(to), R(from)]) | ("addiw", &[R(to), R(from), I(0)]) => Op::Move { to, from },
        ("andi", &[R(to), R(from), I(mask)]) => switches::and(to, from, mask),
        ("slli", &[R(to), R(from), I(by)]) => amount(by).map_or(Op::Other, |amount| Op::ShiftLeft { to, from, amount }),
        ("slli", &[R(to), I(by)]) => amount(by).map_or(Op::Other, |amount| Op::ShiftLeft { to, from: to, amount }),
        ("srli", &[R(to), R(from), I(by)]) => {
            amount(by).map_or(Op::Other, |amount| Op::ShiftRight { to, from, amount })
        }
        ("srli", &[R(to), I(by)]) => amount(by).map_or(Op::Other, |amount| Op::ShiftRight { to, from: to, amount }),
        ("add", &[R(to), R(left), R(right)]) => Op::Add { to, left, right },
        ("add", &[R(to), R(right)]) => Op::Add { to, left: to, right },
        ("lbu", &[R(to), ..]) => Op::LoadByte { to },
        ("lb", &[R(to), ..]) => Op::LoadSignedByte { to },
        ("lw", _) => load(4, true),
        ("lwu", _) => load(4, false),
        ("ld", _) => load(8, false),
        ("lh", _) => load(2, true),
        ("lhu", _) => load(2, false),
        ("jr", &[R(register)]) if flow == Flow::IndirectJump => Op::Jump { register },
        _ => Op::Other,
    }
}

/// What a z/Architecture instruction does towards a switch dispatch: `clfi idx, N; jh default; risbg i, idx, 29, 188,
/// 3; larl table; lg o, 0(i, table); b 0(o, table)`. The second operation is the branch of a compare-and-branch, or the
/// addition of an entry read from memory.
fn s390x_switch_op(mnemonic: &str, operands: &[track::Operand], flow: Flow) -> (switches::Op, Option<switches::Op>) {
    use switches::{Base, Bound, LOADED, NOT_HIGHER, Op};
    use track::Operand::{Immediate as I, Memory as M, Register as R};
    let load = |size, signed| match *operands {
        [R(to), M { base, index: 0, disp }] => Op::Load { to, base, disp, size, signed },
        [R(to), M { base, index, disp }] => {
            Op::LoadIndexed { to, base: Base::Register { register: base, disp }, index, shift: 0, size, signed }
        }
        _ => Op::Other,
    };
    let below = |index, last: i64| {
        let bound = Bound::Immediate((last as u64 & 0xffff_ffff) + 1);
        Op::SetBelow { to: NOT_HIGHER, index, bound }
    };
    let branch = |taken_if_zero| Op::Branch { flag: NOT_HIGHER, taken_if_zero };
    let shift = |to, from, amount| u8::try_from(amount).map_or(Op::Other, |amount| Op::ShiftLeft { to, from, amount });
    let op = match (mnemonic, operands) {
        ("clfi" | "clgfi", &[R(index), I(last)]) => below(index, last),
        ("clijh" | "clgijh", &[R(index), I(last), ..]) => return (below(index, last), Some(branch(true))),
        ("clijle" | "clgijle" | "clijnh" | "clgijnh", &[R(index), I(last), ..]) => {
            return (below(index, last), Some(branch(false)));
        }
        ("jh" | "jgh", _) if matches!(flow, Flow::ConditionalJump(_)) => branch(true),
        ("jle" | "jgle" | "jnh" | "jgnh", _) if matches!(flow, Flow::ConditionalJump(_)) => branch(false),
        // A conditional return.
        ("bhr", _) => branch(true),
        ("lgr" | "lr" | "llgfr" | "lgfr", &[R(to), R(from)]) => Op::Move { to, from },
        ("llgcr" | "llcr", &[R(to), R(from)]) => low_bits(to, from, 8, 0),
        ("risbg" | "risbgn", &[R(to), R(from), I(first), I(last), I(amount)])
            if last == 128 + 63 - amount && first + amount >= 56 =>
        {
            low_bits(to, from, 64 - first - amount, amount)
        }
        ("sllg", &[R(to), R(from), I(amount) | M { base: 0, index: 0, disp: amount }]) => shift(to, from, amount),
        // The low 32 bits shifted, zero elsewhere.
        ("risbg" | "risbgn", &[R(to), R(from), I(_), I(last), I(amount)]) if last == 128 + 63 - amount => {
            shift(to, from, amount)
        }
        ("lg", _) => load(8, false),
        ("lgf", _) => load(4, true),
        ("llgf", _) => load(4, false),
        ("agr", &[R(to), R(right)]) => Op::Add { to, left: to, right },
        ("agrk", &[R(to), R(left), R(right)]) => Op::Add { to, left, right },
        ("agf" | "ag", &[R(to), M { base, index, disp }]) if index != 0 => {
            let size = if mnemonic == "ag" { 8 } else { 4 };
            let base = Base::Register { register: base, disp };
            let entry = Op::LoadIndexed { to: LOADED, base, index, shift: 0, size, signed: true };
            return (entry, Some(Op::Add { to, left: LOADED, right: to }));
        }
        ("lmg" | "lm", _) => Op::Call,
        ("b", &[M { base, index, disp: 0 }]) if index != 0 => {
            Op::JumpFrom { base: Base::Register { register: base, disp: 0 }, register: index }
        }
        ("br", &[R(register)]) if flow == Flow::IndirectJump => Op::Jump { register },
        _ => Op::Other,
    };
    (op, None)
}

/// Whether a z/Architecture instruction leaves the condition code alone.
fn s390x_keeps_condition(mnemonic: &str) -> bool {
    let load = mnemonic.starts_with('l') && !["lt", "lc", "ln", "lp"].iter().any(|start| mnemonic.starts_with(start));
    let compares = mnemonic.starts_with('c') && mnemonic.contains('j');
    load || compares
        || matches!(mnemonic, "sllg" | "srlg" | "sll" | "srl" | "risbgn")
        || mnemonic.starts_with("st")
        || mnemonic.starts_with("mv")
        || mnemonic.starts_with(['j', 'b'])
}

/// Typed MIPS operands: registers, semantic immediates (`lui`'s shifted into place, others as the instruction
/// extends them, at the register width) and base-plus-displacement memory with the size a load or store moves.
/// A branch or jump target is not an immediate, so it is unsupported evidence.
fn mips_operands(
    engine: &Capstone,
    arch: Arch,
    insn: &Insn,
    detail: &capstone::InsnDetail,
) -> Option<Vec<crate::OperandEvidence>> {
    use crate::{MemoryOperand, OperandEvidence, OperandKind};
    let mnemonic = insn.mnemonic().unwrap_or("");
    let transfer = classify(arch, insn, detail).0 != Flow::Next;
    let width: u16 = if arch == Arch::Mips64 { 64 } else { 32 };
    let access = match mnemonic {
        "lb" | "lbu" | "sb" => Some(1),
        "lh" | "lhu" | "sh" => Some(2),
        "lw" | "lwu" | "sw" | "lwl" | "lwr" | "swl" | "swr" | "ll" | "sc" | "lwc1" | "swc1" => Some(4),
        "ld" | "sd" | "ldl" | "ldr" | "sdl" | "sdr" | "lld" | "scd" | "ldc1" | "sdc1" => Some(8),
        _ => None,
    };
    let operands = detail.arch_detail().operands();
    let evidence = operands
        .into_iter()
        .enumerate()
        .map(|(index, operand)| {
            let index = u8::try_from(index).unwrap_or(u8::MAX);
            match operand {
                ArchOperand::MipsOperand(arch::mips::MipsOperand::Reg(_)) => OperandEvidence {
                    kind: OperandKind::Register,
                    width_bits: Some(width),
                    ..OperandEvidence::unsupported(index)
                },
                ArchOperand::MipsOperand(arch::mips::MipsOperand::Imm(_)) if transfer => {
                    OperandEvidence::unsupported(index)
                }
                ArchOperand::MipsOperand(arch::mips::MipsOperand::Imm(value)) => {
                    let value = if mnemonic == "lui" { ((value as i32) << 16) as i64 } else { value };
                    OperandEvidence::immediate(index, value as u64, width)
                }
                ArchOperand::MipsOperand(arch::mips::MipsOperand::Mem(memory)) => OperandEvidence {
                    kind: OperandKind::Memory,
                    width_bits: access.map(|bytes| bytes * 8),
                    memory: Some(MemoryOperand {
                        base: engine.reg_name(memory.base()),
                        index: None,
                        displacement: memory.disp(),
                        scale: 1,
                        access_size: access,
                        relative: false,
                    }),
                    ..OperandEvidence::unsupported(index)
                },
                _ => OperandEvidence::unsupported(index),
            }
        })
        .collect();
    Some(evidence)
}

/// PowerPC encodes the link (`l`), the count-register target (`ctr`) and the link-register target (`lr`) in the
/// mnemonic, after the condition: `bnelr`, `bdnzl`, `bctrl`.
fn powerpc(mnemonic: &str, is_branch: bool) -> Option<Branch> {
    let mnemonic = mnemonic.trim_end_matches(['+', '-']);
    let unconditional = |plain: &str| mnemonic == plain;
    let kind = match mnemonic {
        "trap" => return branch(Kind::Halt, false),
        _ if !mnemonic.starts_with('b') || !is_branch => return None,
        _ if mnemonic.ends_with("lrl") || mnemonic.ends_with("ctrl") => {
            return branch(INDIRECT_CALL, !unconditional("blrl") && !unconditional("bctrl"));
        }
        _ if mnemonic.ends_with("lr") => return branch(Kind::Return, !unconditional("blr")),
        _ if mnemonic.ends_with("ctr") => return branch(INDIRECT_JUMP, !unconditional("bctr")),
        "bl" | "bla" => CALL,
        "b" | "ba" => JUMP,
        _ if mnemonic.ends_with('l') || mnemonic.ends_with("la") => return branch(CALL, true),
        _ => return branch(JUMP, true),
    };
    branch(kind, false)
}

/// RISC-V: `jal` and `jalr` call when they link through `ra` or `t0`, the ABI's link registers (the one-operand
/// forms link `ra`), and jump otherwise: `j`, `jr`, and PLT stubs' `jalr t1`, which passes a value in `t1`.
fn riscv(mnemonic: &str, operands: &str) -> Option<Branch> {
    let implicit_link = !operands.contains(',') && mnemonic.trim_start_matches("c.").starts_with("jal");
    let links = implicit_link || matches!(operands.split(',').next(), Some("ra" | "t0"));
    let kind = match mnemonic {
        "ret" => Kind::Return,
        "jr" | "c.jr" if operands == "ra" => Kind::Return,
        "j" | "c.j" => JUMP,
        "jr" | "c.jr" => INDIRECT_JUMP,
        "jal" | "c.jal" if links => CALL,
        "jal" | "c.jal" => JUMP,
        "jalr" | "c.jalr" if links => INDIRECT_CALL,
        "jalr" | "c.jalr" => INDIRECT_JUMP,
        // `ebreak` (like MIPS `break` and `sdbbp`) is a breakpoint a debugger resumes from.
        "unimp" | "c.unimp" => Kind::Halt,
        _ if mnemonic.starts_with('b') || mnemonic.starts_with("c.b") => return branch(JUMP, true),
        _ => return None,
    };
    branch(kind, false)
}

/// SPARC branches carry annul and prediction suffixes (`ba,a`, `bne,pt`), stripped from `mnemonic` here.
fn sparc(mnemonic: &str, operands: &str, is_branch: bool) -> Option<Branch> {
    let base = mnemonic.split(',').next().unwrap_or(mnemonic);
    let kind = match base {
        "ret" | "retl" | "rett" | "return" => Kind::Return,
        "call" if operands.starts_with('%') => INDIRECT_CALL,
        "call" => CALL,
        "jmpl" if operands.ends_with("%o7") => INDIRECT_CALL,
        "jmp" | "jmpl" => INDIRECT_JUMP,
        "b" | "ba" | "fba" | "cba" => JUMP,
        "bn" | "fbn" | "cbn" => return None,
        "unimp" | "illtrap" => Kind::Halt,
        _ if is_branch => return branch(JUMP, true),
        _ => return None,
    };
    branch(kind, false)
}

/// z/Architecture: `j`-mnemonics are relative branches, `b`-mnemonics branch to a register (`br`, `ber`) or to
/// memory (`b`, `be`); a condition sits between the prefix and the form letter.
fn s390x(mnemonic: &str, operands: &str, is_branch: bool) -> Option<Branch> {
    let kind = match mnemonic {
        "br" if operands == "%r14" => Kind::Return,
        "brasl" | "bras" => CALL,
        "basr" | "bas" | "balr" | "bal" => INDIRECT_CALL,
        "j" | "jg" => JUMP,
        "br" | "b" => INDIRECT_JUMP,
        "jnop" | "jgnop" | "nop" | "nopr" | "bc" | "bcr" => return None,
        // Compare and branch to a register-based address (`cib`, `crb`; the relative forms end in `j`, `crj`), and a
        // conditional branch to a register or memory (`ber`, `be`): a conditional return through %r14, or a
        // computed branch.
        _ if mnemonic.starts_with('c') && !mnemonic.contains('j')
            || mnemonic.starts_with('b') && !mnemonic.starts_with("br") =>
        {
            return is_branch.then(|| {
                let returns = operands == "%r14" || operands.ends_with(" 0(%r14)");
                Branch { kind: if returns { Kind::Return } else { INDIRECT_JUMP }, conditional: true }
            });
        }
        _ if is_branch => return branch(JUMP, true),
        _ => return None,
    };
    branch(kind, false)
}

/// m68k, with the size suffix (`.b`, `.w`, `.l`) stripped from `mnemonic`.
fn m68k(mnemonic: &str) -> Option<Branch> {
    let kind = match mnemonic {
        "bsr" => CALL,
        "jsr" => INDIRECT_CALL,
        "bra" => JUMP,
        "jmp" => INDIRECT_JUMP,
        "rts" | "rte" | "rtr" | "rtd" => Kind::Return,
        "illegal" => Kind::Halt,
        _ if mnemonic.starts_with("db") || mnemonic.starts_with('b') && mnemonic.len() == 3 => {
            return branch(JUMP, true);
        }
        _ => return None,
    };
    branch(kind, false)
}

/// Classifies `insn`'s control flow, and whether it is a conditional transfer ([`Decoded::conditional`]).
fn classify(arch: Arch, insn: &Insn, detail: &capstone::InsnDetail) -> (Flow, bool) {
    {
        let address = insn.address();
        let mnemonic = insn.mnemonic().unwrap_or("");
        let operands_text = insn.op_str().unwrap_or("");
        let is_branch = detail
            .groups()
            .iter()
            .any(|id| matches!(u32::from(id.0), InsnGroupType::CS_GRP_JUMP | InsnGroupType::CS_GRP_BRANCH_RELATIVE));
        let arch_detail = detail.arch_detail();
        let operands = arch_detail.operands();

        let branch = match arch {
            Arch::Mips | Arch::Mips64 => mips(mnemonic, operands_text, is_branch),
            Arch::PowerPc | Arch::PowerPc64 => powerpc(mnemonic, is_branch),
            Arch::Riscv32 | Arch::Riscv64 => riscv(mnemonic, operands_text),
            Arch::Sparc | Arch::Sparc64 => sparc(mnemonic, operands_text, is_branch),
            Arch::S390x => s390x(mnemonic, operands_text, is_branch),
            Arch::M68k => m68k(mnemonic.split('.').next().unwrap_or(mnemonic)),
            _ => None,
        };

        // A direct branch's target is its last immediate or displacement operand.
        let target = operands.iter().rev().find_map(|operand| match operand {
            ArchOperand::MipsOperand(arch::mips::MipsOperand::Imm(value))
            | ArchOperand::PpcOperand(arch::ppc::PpcOperand::Imm(value))
            | ArchOperand::SparcOperand(arch::sparc::SparcOperand::Imm(value))
            | ArchOperand::SysZOperand(arch::sysz::SysZOperand::Imm(value)) => Some(*value as u64),
            // RISC-V immediates are offsets from the branch.
            ArchOperand::RiscVOperand(arch::riscv::RiscVOperand::Imm(value)) => {
                Some(address.wrapping_add(*value as u64))
            }
            // m68k displacements count from the end of the opcode word.
            ArchOperand::M68kOperand(arch::m68k::M68kOperand::Displacement(displacement)) => {
                Some(address.wrapping_add(2).wrapping_add(i64::from(displacement.disp) as u64))
            }
            _ => None,
        });

        match branch {
            None => (Flow::Next, false),
            Some(Branch { kind, conditional }) => {
                let kind = match kind {
                    Kind::Halt => crate::flow::Kind::Halt,
                    Kind::Return => crate::flow::Kind::Return,
                    Kind::Call { direct } => crate::flow::Kind::Call(target.filter(|_| direct)),
                    Kind::Jump { direct } => crate::flow::Kind::Jump(target.filter(|_| direct)),
                };
                (kind.flow(conditional), kind.is_conditional_transfer(conditional))
            }
        }
    }
}

/// How many instructions at a call's target are searched for a read of the return address.
const LINK_READ_WINDOW: usize = 4;
/// The same on 32-bit PowerPC, where compilers move other instructions in between: 24 in musl's `printf_core`.
const LATE_LINK_READ_WINDOW: usize = 32;

/// What one instruction does with the return address in the link register, judged by its text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinkUse {
    /// Takes it as a value: the code is reading the PC.
    Read,
    /// Saves or overwrites it, as a callee's prologue does.
    Clobber,
    Neither,
}

fn link_use(arch: Arch, mnemonic: &str, operands: &str) -> LinkUse {
    let operands: Vec<&str> = operands.split(", ").collect();
    let (link, destination_last) = match arch {
        Arch::Mips | Arch::Mips64 => ("$ra", false),
        Arch::Sparc | Arch::Sparc64 => ("%o7", true),
        Arch::PowerPc | Arch::PowerPc64 => {
            // A prologue saves the link register through r0, which cannot serve as a base register.
            return match mnemonic {
                "mflr" if operands != ["r0"] => LinkUse::Read,
                "mflr" | "mtlr" => LinkUse::Clobber,
                _ => LinkUse::Neither,
            };
        }
        _ => return LinkUse::Neither,
    };
    if mnemonic == "save" {
        return LinkUse::Clobber;
    }
    // A memory operand based on the link register reads it as an address: `lw $gp, 0($ra)`, `ld [%o7 + 8], %l0`.
    let based = |operand: &&str| operand.contains(&format!("({link})")) || operand.contains(&format!("[{link}"));
    let Some(position) = operands.iter().position(|operand| *operand == link) else {
        return if operands.iter().any(based) { LinkUse::Read } else { LinkUse::Neither };
    };
    let is_store = mnemonic.starts_with('s') && operands.iter().any(|operand| operand.contains(['(', '[']));
    let destination = if destination_last { operands.len() - 1 } else { 0 };
    if is_store || position == destination { LinkUse::Clobber } else { LinkUse::Read }
}

/// Follows an m68k instruction: what its effective addresses name, some through a register that holds the address of
/// the offset table for the whole function (`lea (GOT, pc), a5`). An epilogue gives such a register its caller's
/// value back, which only the rest of the run sees.
fn step_m68k(
    tracker: &mut Tracker,
    registers: [Option<u16>; 8],
    bytes: &[u8],
    address: u64,
    mnemonic: &str,
    is_call: bool,
) -> track::Found {
    use crate::m68k::Reference;
    let register = |number: u8| registers[usize::from(number & 7)];
    let value = |number| register(number).and_then(|id| tracker.value(id)).map(|(value, sure)| (value as u32, sure));
    let moves = bytes.first().is_some_and(|opcode| opcode >> 4 == 2);
    // A base from an earlier block is no certain address, but one that leads to a filled entry of the table is.
    let through_table = || {
        let sure = |number| value(number).map(|(value, _)| (value, true));
        crate::m68k::reference(bytes, address, sure)
            .filter(|found| moves && matches!(found, Reference::Access(at) if tracker.table_entry(*at).is_some()))
    };
    let reference = crate::m68k::reference(bytes, address, value).or_else(through_table);
    let written = crate::m68k::written_address_register(bytes).and_then(register);
    let changed: Vec<u16> = crate::m68k::changed_address_registers(bytes, address).filter_map(register).collect();
    let mut found = tracker.step_epilogue(mnemonic, &[], &changed, address, is_call);
    match reference {
        Some(Reference::Target(target)) => found.branch_target = Some(target),
        Some(Reference::Access(at)) => {
            // An entry of the offset table that the linker filled is the address that the code takes.
            let entry = tracker.table_entry(at).filter(|_| moves);
            (found.data_ref, found.accesses) = (entry.or(Some(at)), entry.is_none());
            if let (Some(register), Some(entry)) = (written, entry) {
                tracker.assign(register, entry, true);
            }
        }
        Some(Reference::Forms { address, into }) => {
            found.data_ref = Some(address);
            if let Some(register) = into.and_then(register) {
                tracker.assign(register, address, true);
            }
        }
        Some(Reference::Constant(value)) => {
            found.immediate = Some(value);
            if let Some(register) = written {
                tracker.assign(register, value, false);
            }
        }
        None => {}
    }
    found
}

/// Tells the switch tracker the constants that the instruction the address tracker last stepped left in `writes`, and
/// what a call it ended leaves alone.
pub(crate) fn learn_constants(switches: &mut Switches, tracker: &Tracker, writes: &[u16]) {
    let value = |register| tracker.value(register).map(|(value, _)| value);
    switches.learn(writes, &value);
    let (kept, returned) = tracker.after_call();
    if returned == Some(true) {
        switches.retain(|register| kept.contains(&register) || switches::is_stack_slot(register));
    }
    if returned.is_some() {
        switches.learn(kept, &value);
    }
}

impl Disassembler for CapstoneDisassembler {
    fn decode(&mut self, bytes: &[u8], address: u64) -> Decoded {
        self.switches.iter_mut().for_each(Switches::clear_table);
        let invalid = Decoded {
            address,
            len: self.minimum_length(),
            flow: Flow::Invalid,
            data_ref: None,
            accesses: false,
            immediate: None,
            conditional: false,
        };
        let Ok(instructions) = self.engine.disasm_count(bytes, address, 1) else { return invalid };
        let Some(insn) = instructions.iter().next() else { return invalid };
        let Ok(detail) = self.engine.insn_detail(insn) else { return invalid };
        let arch = self.target.arch;
        let mnemonic = insn.mnemonic().unwrap_or("");
        // Execution continues after the delay slot, whose instruction is as long as the branch's (MIPS, SPARC).
        let next = address.wrapping_add(insn.len() as u64 * (1 + u64::from(arch.delay_slots())));
        let (classified, conditional) = classify(arch, insn, &detail);
        let flow = match classified {
            // `bcl 20, 31, .+4` is the form the ISA reserves for reading the PC (Capstone may print it as a
            // conditional `bdnzl`); no call to a function is a conditional branch to the next instruction.
            Flow::Call(target)
                if target == next && matches!(arch, Arch::PowerPc | Arch::PowerPc64) && mnemonic != "bl" =>
            {
                Flow::Next
            }
            Flow::Call(target) if target == next && self.reads_link(bytes, address, insn.len()) => Flow::Next,
            // `bl 1f; .long _DYNAMIC - .; 1: mflr r4` jumps over a word that it takes the address of.
            Flow::Call(target)
                if matches!(arch, Arch::PowerPc | Arch::PowerPc64)
                    && target == next.wrapping_add(4)
                    && self.takes_link_first(bytes, target, 8) =>
            {
                Flow::Jump(target)
            }
            flow => flow,
        };
        let operands = track::operands(&detail);
        let writes = track::written_registers(arch, mnemonic, &detail, &operands);
        let is_call = matches!(flow, Flow::Call(_) | Flow::IndirectCall);
        let annulled = std::mem::take(&mut self.annulled);
        let carries_constants = carries_constants(arch);
        if let Some(switches) = self.switches.as_mut().filter(|_| matches!(arch, Arch::Sparc | Arch::Sparc64)) {
            let mut changed = writes.clone();
            if mnemonic == "cmp" || mnemonic == "tst" || mnemonic == "btst" || mnemonic.ends_with("cc") {
                changed.push(switches::NOT_HIGHER);
            }
            let op = if annulled { switches::Op::Other } else { sparc_switch_op(mnemonic, &operands, flow) };
            self.annulled = flow != Flow::Next && mnemonic.contains(",a");
            let value = |register| self.tracker.value(register).map(|(value, _)| value);
            let value = |register| value(register).filter(|&value| value <= u64::from(u32::MAX));
            switches.step(op, &changed, address, &value, false, 4, arch.delay_slots());
        } else if let Some(switches) = self.switches.as_mut().filter(|_| arch == Arch::M68k) {
            let (op, changed) = crate::m68k::switch_op(bytes, address, |register| switches.constant(register));
            let registers = self.address_registers;
            let value = |register: u16| {
                let id = register.checked_sub(8).and_then(|number| *registers.get(usize::from(number))?)?;
                self.tracker.value(id).map(|(value, _)| value)
            };
            match changed {
                Some(changed) => switches.step(op, &changed, address, &value, false, 2, 0),
                None => switches.reset(),
            }
        } else if let Some(switches) = self.switches.as_mut().filter(|_| carries_constants) {
            let mut changed = writes.clone();
            let mut second = None;
            let op = if matches!(arch, Arch::Riscv32 | Arch::Riscv64) {
                riscv_switch_op(mnemonic, &operands, flow, switches.zero())
            } else if arch == Arch::S390x {
                if !s390x_keeps_condition(mnemonic) {
                    changed.push(switches::NOT_HIGHER);
                }
                let first;
                (first, second) = s390x_switch_op(mnemonic, &operands, flow);
                first
            } else if matches!(arch, Arch::Mips | Arch::Mips64) {
                mips_switch_op(mnemonic, &operands, flow, switches.zero())
            } else {
                if mnemonic.starts_with("cmp")
                    || mnemonic.starts_with("cr")
                    || mnemonic.starts_with("mtcr")
                    || mnemonic.starts_with("mtocr")
                    || mnemonic.starts_with("fcmp")
                    || mnemonic.ends_with('.')
                {
                    let fields = self.condition_fields;
                    let field = |register| fields.iter().position(|&field| field == Some(register));
                    match operands.first() {
                        Some(&track::Operand::Register(first)) if field(first).is_some() => {
                            changed.extend(field(first).map(|field| switches::condition_field(field as u16)));
                        }
                        _ if mnemonic.starts_with("cmp") || mnemonic.ends_with('.') => {
                            changed.push(switches::condition_field(0));
                        }
                        _ => changed.extend((0..8).map(switches::condition_field)),
                    }
                }
                let fields = self.condition_fields;
                let field = |register| fields.iter().position(|&field| field == Some(register)).map(|at| at as u16);
                self.count_register
                    .map_or(switches::Op::Other, |count| powerpc_switch_op(mnemonic, &operands, flow, count, field))
            };
            let highest = switches.highest();
            let value = |register| self.tracker.value(register).map(|(value, _)| value);
            let value = |register| value(register).filter(|&value| value <= highest);
            // An index or a table's address kept in the stack frame.
            let stack = self.tracker.stack_registers();
            for (which, _) in stack.iter().enumerate().filter(|(_, register)| writes.contains(register)) {
                changed.extend(switches.stack_slots(which, i64::MIN..i64::MAX));
            }
            if op == switches::Op::Other && !matches!(mnemonic, "beq" | "bne" | "beqz" | "bnez") {
                switches.forget_bytes(operands.iter().filter_map(|operand| match *operand {
                    track::Operand::Register(register) => Some(register),
                    _ => None,
                }));
            }
            let op = match stack_access(mnemonic, &operands, stack, self.target.big_endian) {
                Some((op, which, stored)) => {
                    changed.extend(switches.stack_slots(which, stored));
                    op
                }
                None => op,
            };
            // In an image that also holds MIPS16e code, an odd target enters it.
            let isa_bit = arch == Arch::Mips && self.target.mips16;
            let words = matches!(arch, Arch::Mips | Arch::Mips64 | Arch::PowerPc | Arch::PowerPc64);
            let alignment = if words && !isa_bit { 4 } else { 2 };
            let slots = arch.delay_slots();
            if let Some(second) = second {
                switches.step(op, &[], address, &value, isa_bit, alignment, 0);
                switches.step(second, &changed, address, &value, isa_bit, alignment, 0);
            } else {
                switches.step(op, &changed, address, &value, isa_bit, alignment, slots);
            }
        }
        let own_address = matches!(classified, Flow::Call(_)) && !is_call;
        if own_address && matches!(arch, Arch::PowerPc | Arch::PowerPc64) {
            self.tracker.takes_own_address(next);
        }
        let found = if arch == Arch::M68k {
            step_m68k(&mut self.tracker, self.address_registers, bytes, address, mnemonic, is_call)
        } else if self.tracker.restores_table_base(&operands) && mnemonic == "lwz" {
            self.tracker.step_epilogue(mnemonic, &operands, &writes, address, is_call)
        } else {
            self.tracker.step(mnemonic, &operands, &writes, address, is_call)
        };
        let flow = match (flow, found.branch_target) {
            (Flow::IndirectCall, Some(target)) => Flow::Call(target),
            (Flow::IndirectJump, Some(target)) => Flow::Jump(target),
            (flow, _) => flow,
        };
        if let Some(switches) = self.switches.as_mut().filter(|_| carries_constants) {
            if annulled {
                self.tracker.forget(&writes);
            }
            learn_constants(switches, &self.tracker, &writes);
        }
        if let Some(switches) = self.switches.as_mut().filter(|_| arch == Arch::M68k) {
            // The switch tracker has numbers of its own for the registers there.
            let written = crate::m68k::written_address_register(bytes);
            let (kept, returned) = self.tracker.after_call();
            if returned == Some(true) {
                switches.retain(crate::m68k::outlives_calls);
            }
            for (number, register) in (0u8..).zip(self.address_registers) {
                let Some(register) = register else { continue };
                if written != Some(number) && !(returned.is_some() && kept.contains(&register)) {
                    continue;
                }
                let value = self.tracker.value(register).map(|(value, _)| value);
                switches.learn(&[crate::m68k::address_register(number)], &|_| value);
            }
            // An entry of the offset table is no access: a data register may hold the address it gives.
            if let Some(register) = crate::m68k::loaded_data_register(bytes)
                && let Some(entry) = found.data_ref.filter(|_| !found.accesses)
            {
                switches.learn(&[register], &|_| Some(entry));
            }
        }
        let first = |target| self.target.first_entry(target);
        let flow = match flow {
            Flow::Call(target) => Flow::Call(first(target)),
            Flow::Jump(target) => Flow::Jump(first(target)),
            Flow::ConditionalJump(target) => Flow::ConditionalJump(first(target)),
            flow => flow,
        };
        Decoded {
            address,
            len: insn.len() as u8,
            flow,
            data_ref: found.data_ref,
            accesses: found.accesses,
            immediate: found.immediate,
            // A get-PC call is no call at all.
            conditional: conditional && (classified == Flow::Next || flow != Flow::Next),
        }
    }

    fn format(&mut self, bytes: &[u8], address: u64) -> String {
        let Ok(instructions) = self.engine.disasm_count(bytes, address, 1) else { return "(bad)".to_owned() };
        let Some(insn) = instructions.iter().next() else { return "(bad)".to_owned() };
        let mnemonic = insn.mnemonic().unwrap_or("");
        let mut operands = insn.op_str().unwrap_or("").to_owned();
        // Capstone prints a RISC-V branch's target as its offset from the branch; show the address, as elsewhere.
        if matches!(self.target.arch, Arch::Riscv32 | Arch::Riscv64)
            && let Ok(detail) = self.engine.insn_detail(insn)
            && let (Flow::Call(target) | Flow::Jump(target) | Flow::ConditionalJump(target), _) =
                classify(self.target.arch, insn, &detail)
        {
            let kept = operands.rfind(", ").map_or("", |at| &operands[..at + 2]);
            operands = format!("{kept}{target:#x}");
        }
        if operands.is_empty() { mnemonic.to_owned() } else { format!("{mnemonic} {operands}") }
    }

    fn operands(&self, bytes: &[u8], address: u64) -> Option<Vec<crate::OperandEvidence>> {
        if !matches!(self.target.arch, Arch::Mips | Arch::Mips64) {
            return None;
        }
        let instructions = self.engine.disasm_count(bytes, address, 1).ok()?;
        let insn = instructions.iter().next()?;
        if insn.len() != bytes.len() {
            return None;
        }
        let detail = self.engine.insn_detail(insn).ok()?;
        mips_operands(&self.engine, self.target.arch, insn, &detail)
    }

    fn base_access(&self) -> Option<crate::BaseAccess> {
        self.tracker.base_access()
    }

    fn offset_site(&self) -> Option<u64> {
        self.tracker.offset_site()
    }

    fn reset(&mut self) {
        self.annulled = false;
        self.tracker.reset();
        self.switches.iter_mut().for_each(Switches::reset);
    }

    fn begin_run(&mut self) {
        self.tracker.begin_run();
        self.switches.iter_mut().for_each(Switches::reset);
    }

    fn begin_function(&mut self, entry: u64) {
        self.tracker.begin_function(entry);
        self.switches.iter_mut().for_each(Switches::reset);
    }

    fn jump_table(&self) -> Option<crate::JumpTable> {
        self.switches.as_ref().and_then(Switches::table)
    }

    fn saves_stack_pointer(&self, bytes: &[u8], _address: u64) -> bool {
        // sw $sp, off($rN) and sd
        matches!(self.target.arch, Arch::Mips | Arch::Mips64)
            && crate::bytes::read_uint(bytes, 0, 4, self.target.big_endian)
                .is_some_and(|word| matches!(word >> 26, 0x2b | 0x3f) && word >> 16 & 31 == 29)
    }

    fn facts(&self) -> Option<crate::RegisterFacts> {
        self.switches.as_ref().map(|switches| crate::RegisterFacts::switches(switches.facts()))
    }

    fn taken_facts(&self) -> Option<crate::RegisterFacts> {
        self.switches.as_ref().map(|switches| crate::RegisterFacts::switches(switches.taken_facts()))
    }

    fn assume(&mut self, facts: &crate::RegisterFacts) {
        if let Some(switches) = &mut self.switches {
            switches.assume(facts.switch_registers().cloned().unwrap_or_default());
            // Addresses are formed from the constants of earlier blocks too.
            if carries_constants(self.target.arch) {
                switches.constants().for_each(|(register, value)| self.tracker.assign(register, value, false));
            } else if self.target.arch == Arch::M68k {
                for (number, register) in (0u8..).zip(self.address_registers) {
                    let known = switches.constants().find(|&(at, _)| at == crate::m68k::address_register(number));
                    if let Some((register, (_, value))) = register.zip(known) {
                        self.tracker.assign(register, value, false);
                    }
                }
            }
        }
    }

    fn calls_through_registers(&self) -> bool {
        matches!(self.target.arch, Arch::Mips | Arch::Mips64 | Arch::M68k)
    }

    fn delay_slots(&self) -> u8 {
        self.target.arch.delay_slots()
    }
}
