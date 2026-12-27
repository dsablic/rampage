//! Switch jump tables behind x86 indirect jumps.
//!
//! Along a straight-line run this follows which general-purpose registers hold a known address (`lea r,
//! [rip+table]`), an index bounded by `cmp r, imm` and `ja`/`jae` (or masked by `and r, imm`), and a table entry
//! loaded with such an index, possibly added to a known address. A jump through such an entry, or through memory
//! indexed by a bounded register, dispatches through a [`JumpTable`]. The comparison may be of a byte or word that
//! `movzx` then extends (`cmp al, 7; ja; movzx eax, al`), or of memory that is read again after it.
//!
//! It also follows which registers hold equal values (`mov r13d, esi` after `mov r12d, esi`), so a bound proven on
//! one register holds for its copies, and the PC that `call __x86.get_pc_thunk.bx` or `call 1f; 1: pop ebx` puts in a
//! register. A call keeps the registers every x86 calling convention preserves. A known address stays known in the
//! stack slot it is spilled to: GCC's i386 code keeps the offset table's address there in large functions, as it is
//! short of registers. The facts can be carried across joins with [`Registers::meet`], which keeps only what holds on
//! every incoming path.

use iced_x86::{
    ConditionCode, Instruction, InstructionInfo, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register,
};

use crate::{JumpTable, MAX_JUMP_TABLE_ENTRIES, TargetWidth};

const REGISTERS: usize = 16;

/// Most spilled addresses followed at a time.
const MAX_SPILLS: usize = 64;

/// A known address in a stack slot, `offset` bytes from the stack pointer as it is now or from the frame pointer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Spill {
    frame: bool,
    offset: i64,
    address: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Bound {
    max: u64,
    /// How many of the register's low bits the bound covers.
    bits: u8,
    guard: u64,
    /// Only what a mask or the width of a zero-extended byte leaves, not what a comparison allows.
    open_ended: bool,
}

impl Bound {
    /// The bound of a register that holds the low `bits` of the bounded one and nothing above them.
    fn truncated(self, bits: u8) -> Option<Self> {
        let bits = self.bits.min(bits);
        (bits >= 64 || self.max >> bits == 0).then_some(Self { bits, ..self })
    }
}

/// A memory operand of `size` bytes. It stays the same memory while its registers do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MemoryOperand {
    segment: Register,
    base: Register,
    index: Register,
    scale: u32,
    displacement: u64,
    size: usize,
}

impl MemoryOperand {
    fn of(instruction: &Instruction) -> Self {
        Self {
            segment: instruction.memory_segment(),
            base: instruction.memory_base(),
            index: instruction.memory_index(),
            scale: instruction.memory_index_scale(),
            displacement: instruction.memory_displacement64(),
            size: instruction.memory_size().size(),
        }
    }

    fn uses(&self, index: usize) -> bool {
        [self.base, self.index].into_iter().any(|register| gpr(register) == Some(index))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Compared {
    Register(usize),
    Memory(MemoryOperand),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Compare {
    operand: Compared,
    limit: u64,
    bits: u8,
    address: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Registers {
    /// How many of each register's upper bits are zero: 32 after a write to its 32-bit view, 56 after a `movzx` of a
    /// byte.
    upper_zeros: [u8; REGISTERS],
    known: [Option<u64>; REGISTERS],
    bounds: [Option<Bound>; REGISTERS],
    /// Registers holding a switch-table entry, or a target formed by adding one to a known address.
    entries: [Option<JumpTable>; REGISTERS],
    /// The comparison with an immediate that the flags are from.
    compare: Option<Compare>,
    /// Memory a comparison bounded, until something is stored.
    memory_bound: Option<(MemoryOperand, Bound)>,
    /// For each register, the other registers holding the same 64-bit value.
    same: [u16; REGISTERS],
    /// For each register, the registers holding its low 32 bits zero-extended.
    zero_extended: [u16; REGISTERS],
    /// The return address that the previous instruction, a call to the next instruction, pushed.
    pushed_pc: Option<u64>,
    /// Registers whose bound the conditional branch just stepped proved on its fall-through path only.
    fall_through_bounds: u16,
    /// Whether it proved `memory_bound` so.
    fall_through_memory: bool,
    /// What it proved where it is taken.
    taken_bound: Option<(Compared, Bound)>,
    spills: Vec<Spill>,
}

/// Registers that every x86 calling convention keeps across a call: rbx, rbp, r12-r15 (System V and Windows x64),
/// ebx, ebp, esi and edi (i386).
fn preserved(bitness: u32) -> u16 {
    if bitness == 64 { 1 << 3 | 1 << 5 | 0xf000 } else { 1 << 3 | 1 << 5 | 1 << 6 | 1 << 7 }
}

/// The register a get-PC thunk loads with its return address: `mov reg, [esp]; ret`.
fn get_pc_thunk(read: &dyn Fn(u64, u8) -> Option<u64>, target: u64) -> Option<usize> {
    let [opcode, modrm, sib, ret] = u32::try_from(read(target, 4)?).ok()?.to_le_bytes();
    (opcode == 0x8b && modrm & 0xc7 == 0x04 && sib == 0x24 && ret == 0xc3).then_some(usize::from(modrm >> 3 & 7))
}

/// `address + offset` in a register `bitness` bits wide.
fn wrap(address: u64, offset: u64, bitness: u32) -> u64 {
    let sum = address.wrapping_add(offset);
    if bitness == 32 { sum & 0xffff_ffff } else { sum }
}

/// An immediate or displacement `bitness` bits wide as a signed number.
fn signed(value: u64, bitness: u32) -> i64 {
    if bitness == 32 { i64::from(value as i32) } else { value as i64 }
}

/// The stack slot a memory operand is, by whether the frame pointer addresses it and its offset.
fn stack_slot(base: Register, index: Register, displacement: u64, bitness: u32) -> Option<(bool, i64)> {
    let frame = match (base, bitness) {
        (Register::ESP, 32) | (Register::RSP, 64) => false,
        (Register::EBP, 32) | (Register::RBP, 64) => true,
        _ => return None,
    };
    (index == Register::None).then(|| (frame, signed(displacement, bitness)))
}

fn bits(mask: u16) -> impl Iterator<Item = usize> {
    (0..REGISTERS).filter(move |&index| mask & (1 << index) != 0)
}

/// The index of the general-purpose register `register` is part of.
fn gpr(register: Register) -> Option<usize> {
    let full = register.full_register();
    full.is_gpr64().then(|| full.number())
}

/// The immediate second operand of an arithmetic instruction, sign-extended from a shorter encoding.
fn immediate(instruction: &Instruction) -> Option<u64> {
    matches!(
        instruction.op1_kind(),
        OpKind::Immediate8
            | OpKind::Immediate16
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64
    )
    .then(|| instruction.immediate(1))
}

/// The low `bits` of `value`.
fn low_bits(value: u64, bits: u8) -> u64 {
    value & u64::MAX.checked_shr(64 - u32::from(bits)).unwrap_or(0)
}

/// Whether `register` starts at its full register's lowest bit, which `ah` does not.
fn is_low(register: Register) -> bool {
    !matches!(register, Register::AH | Register::BH | Register::CH | Register::DH)
}

fn writes(access: OpAccess) -> bool {
    matches!(access, OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite)
}

impl Registers {
    /// Tracks `instruction` and returns the bounded table it jumps through, if it is such an indirect jump. `read`
    /// reads immutable memory, such as the code a call goes to.
    pub fn step(
        &mut self,
        instruction: &Instruction,
        bitness: u32,
        info: &mut InstructionInfoFactory,
        read: Option<&dyn Fn(u64, u8) -> Option<u64>>,
    ) -> Option<JumpTable> {
        let pointer = if bitness == 64 { 8 } else { 4 };
        let compare = self.compare;
        let pushed_pc = self.pushed_pc.take();
        self.fall_through_bounds = 0;
        self.fall_through_memory = false;
        self.taken_bound = None;
        let jump_table = (instruction.mnemonic() == Mnemonic::Jmp)
            .then(|| match instruction.op0_kind() {
                OpKind::Register if instruction.op0_register().size() == usize::from(pointer) => self
                    .entries
                    .get(gpr(instruction.op0_register())?)
                    .copied()
                    .flatten()
                    .filter(|table| table.base.is_some() || table.entry_size == pointer),
                OpKind::Memory => self.table_load(instruction, pointer, false),
                _ => None,
            })
            .flatten();

        let mut bound = None;
        let mut memory_bound = None;
        // The upper bits of the destination that are zero.
        let mut zeros = None;
        let mut known = None;
        let mut entry = None;
        // A register copy: the destination, the source, and whether it holds only the source's low 32 bits
        // zero-extended.
        let mut copy = None;
        let destination = (instruction.op_count() > 0 && instruction.op0_kind() == OpKind::Register)
            .then(|| instruction.op0_register());
        let source = (instruction.op_count() > 1 && instruction.op1_kind() == OpKind::Register)
            .then(|| instruction.op1_register());
        let size = |register: Register| register.size() as u32 * 8;
        match (instruction.mnemonic(), destination, source) {
            (Mnemonic::Ja | Mnemonic::Jae | Mnemonic::Jbe | Mnemonic::Jb, ..) => {
                // After `cmp r, limit`, r is within the limit where a `ja` or `jae` falls through and where a `jbe` or
                // `jb` is taken.
                let within = compare.and_then(|compare| {
                    let max = match instruction.condition_code() {
                        ConditionCode::a | ConditionCode::be => compare.limit,
                        ConditionCode::ae | ConditionCode::b => compare.limit.checked_sub(1)?,
                        _ => return None,
                    };
                    Some((
                        compare.operand,
                        Bound { max, bits: compare.bits, guard: compare.address, open_ended: false },
                    ))
                });
                match within.filter(|(_, bound)| bound.max < MAX_JUMP_TABLE_ENTRIES) {
                    within if matches!(instruction.mnemonic(), Mnemonic::Jbe | Mnemonic::Jb) => {
                        self.taken_bound = within;
                    }
                    Some((Compared::Register(index), within)) => bound = Some((index, within)),
                    Some((Compared::Memory(operand), within)) => memory_bound = Some((operand, within)),
                    None => {}
                }
            }
            (Mnemonic::And, Some(register), None) if is_low(register) => {
                // Only a mask of low bits selects every index up to it; any other leaves gaps that are not table
                // entries.
                bound = immediate(instruction).zip(gpr(register)).and_then(|(mask, index)| {
                    let bits = size(register) as u8;
                    let max = low_bits(mask, bits);
                    (max & max.wrapping_add(1) == 0)
                        .then(|| (index, Bound { max, bits, guard: instruction.ip(), open_ended: true }))
                });
            }
            (Mnemonic::Movzx, Some(to), _) if matches!(size(to), 32 | 64) => {
                let bits = match source {
                    Some(from) => size(from) as u8,
                    None => instruction.memory_size().size() as u8 * 8,
                };
                let value = match source {
                    Some(from) => gpr(from).filter(|_| is_low(from)).and_then(|from| self.bounds[from]),
                    None => self.memory_bound(instruction),
                };
                if let Some(to) = gpr(to) {
                    zeros = Some((to, 64 - bits));
                    let guard = instruction.ip();
                    let width = Bound { max: low_bits(u64::MAX, bits), bits, guard, open_ended: true };
                    bound = Some((to, value.and_then(|bound| bound.truncated(bits)).unwrap_or(width)));
                }
            }
            (Mnemonic::Mov, Some(to_register), Some(from_register))
                if size(to_register) == size(from_register) && matches!(size(to_register), 32 | 64) =>
            {
                if let (Some(to), Some(from)) = (gpr(to_register), gpr(from_register)) {
                    // A 32-bit copy zero-extends the bounded 32-bit view into the whole register.
                    let zero_extends = size(to_register) == 32;
                    let whole = !zero_extends || bitness == 32 || self.upper_zeros[from] >= 32;
                    copy = (to != from).then_some((to, from, !whole));
                    zeros = Some((to, self.upper_zeros[from].max(if zero_extends { 32 } else { 0 })));
                    let bits = size(to_register) as u8;
                    bound = self.bounds[from].and_then(|bound| bound.truncated(bits)).map(|bound| (to, bound));
                    if size(to_register) == bitness {
                        known = self.known[from].map(|address| (to, address));
                        entry = self.entries[from].map(|table| (to, table));
                    }
                }
            }
            (Mnemonic::Movsxd, Some(to), Some(from)) if matches!(size(to), 32 | 64) && size(from) == 32 => {
                bound = gpr(from).zip(gpr(to)).and_then(|(from, to)| {
                    let bound = self.bounds[from].filter(|bound| bound.max < 1 << 31)?;
                    self.covers(bound, from, 32).then_some((to, Bound { bits: 64, ..bound }))
                });
            }
            (Mnemonic::Lea, Some(to), _) if size(to) == bitness && instruction.is_ip_rel_memory_operand() => {
                known = gpr(to).map(|to| (to, instruction.ip_rel_memory_address()));
            }
            (Mnemonic::Lea, Some(to), _) if size(to) == bitness && instruction.memory_index() == Register::None => {
                let base = gpr(instruction.memory_base()).and_then(|base| self.known[base]);
                let displacement = instruction.memory_displacement64();
                known = base.zip(gpr(to)).map(|(base, to)| (to, wrap(base, displacement, bitness)));
            }
            (Mnemonic::Add, Some(to), None)
                if bitness == 32 && size(to) == 32 && instruction.op1_kind() == OpKind::Memory =>
            {
                entry = gpr(to).and_then(|to| {
                    let base = self.known[to]?;
                    let table = self.table_load(instruction, pointer, true).filter(|table| !Self::any_byte(table))?;
                    Some((to, JumpTable { base: Some(base), ..table }))
                });
            }
            (Mnemonic::Add | Mnemonic::Sub, Some(to), None) if size(to) == bitness => {
                // PIC i386 code adds the GOT's offset to the PC a get-PC thunk returned.
                let address = gpr(to).and_then(|index| self.known[index]);
                known = address.zip(immediate(instruction)).zip(gpr(to)).map(|((address, offset), to)| {
                    let offset = if instruction.mnemonic() == Mnemonic::Sub { offset.wrapping_neg() } else { offset };
                    (to, wrap(address, offset, bitness))
                });
            }
            (Mnemonic::Movsxd | Mnemonic::Mov, Some(to), None) if instruction.op1_kind() == OpKind::Memory => {
                if instruction.mnemonic() == Mnemonic::Mov && size(to) == bitness {
                    known = gpr(to).zip(self.spilled(instruction, bitness));
                }
                let signed = instruction.mnemonic() == Mnemonic::Movsxd;
                bound = self.memory_bound(instruction).zip(gpr(to)).and_then(|(bound, to)| {
                    if signed {
                        return (bound.max < 1 << 31).then_some((to, Bound { bits: 64, ..bound }));
                    }
                    Some((to, bound))
                });
                entry = self.table_load(instruction, pointer, signed).and_then(|table| {
                    let entry_size = u32::from(table.entry_size) * 8;
                    let fits = if signed { size(to) == 64 } else { size(to) == entry_size.max(32) };
                    fits.then_some((gpr(to)?, table))
                });
            }
            (Mnemonic::Add, Some(to), Some(from)) if size(to) == bitness && size(from) == bitness => {
                if let (Some(to), Some(from)) = (gpr(to), gpr(from)) {
                    let relative = |entry: Option<JumpTable>, base: Option<u64>| {
                        let table =
                            entry.filter(|table| table.base.is_none() && (bitness == 64 || !Self::any_byte(table)))?;
                        Some(JumpTable { base: Some(base?), signed: table.signed || bitness == 32, ..table })
                    };
                    entry = relative(self.entries[to], self.known[from])
                        .or_else(|| relative(self.entries[from], self.known[to]))
                        .map(|table| (to, table));
                }
            }
            _ => {}
        }
        let bound = bound.filter(|(_, bound)| bound.max < MAX_JUMP_TABLE_ENTRIES);
        // `call 1f; 1: pop reg` and `mov reg, [esp]` there take the PC the call pushed.
        let takes_pc = instruction.mnemonic() == Mnemonic::Pop
            || instruction.mnemonic() == Mnemonic::Mov
                && instruction.op1_kind() == OpKind::Memory
                && matches!(instruction.memory_base(), Register::ESP | Register::RSP)
                && instruction.memory_index() == Register::None
                && instruction.memory_displacement64() == 0;
        if let Some(pc) = pushed_pc.filter(|_| takes_pc)
            && let Some(to) = destination.filter(|&register| size(register) == bitness).and_then(gpr)
        {
            known = Some((to, pc));
        }

        if matches!(instruction.mnemonic(), Mnemonic::Syscall | Mnemonic::Sysenter) {
            *self = Self::default();
        } else if instruction.mnemonic() == Mnemonic::Call {
            self.compare = None;
            self.memory_bound = None;
            let kept = preserved(bitness);
            for index in (0..REGISTERS).filter(|index| kept & (1 << index) == 0) {
                self.clear(index);
            }
            let direct = matches!(instruction.op0_kind(), OpKind::NearBranch32 | OpKind::NearBranch64)
                .then(|| instruction.near_branch_target());
            if direct == Some(instruction.next_ip()) {
                self.pushed_pc = direct;
                self.move_stack_pointer(Some(-i64::from(pointer)));
            } else if let Some(thunk) = direct.zip(read).and_then(|(target, read)| get_pc_thunk(read, target)) {
                self.clear(thunk);
                known = Some((thunk, instruction.next_ip()));
            }
        } else {
            let info = info.info(instruction);
            self.follow_spills(instruction, bitness, info);
            let compared = match self.compare {
                Some(Compare { operand: Compared::Memory(operand), .. }) => Some(operand),
                _ => None,
            };
            if self.memory_bound.is_some() || compared.is_some() {
                let stores = info.used_memory().iter().filter(|memory| writes(memory.access()));
                // Neither a spill to the stack nor a store beside it changes what another register points at.
                let on_stack = |register: Register| gpr(register) == Some(4);
                let changes = |operand: MemoryOperand| {
                    stores.clone().any(|store| {
                        let same = (store.base(), store.index(), store.scale())
                            == (operand.base, operand.index, operand.scale)
                            && store.segment() == operand.segment;
                        let distance = store.displacement().wrapping_sub(operand.displacement) as i64;
                        let beside = same
                            && (distance >= operand.size as i64
                                || distance.saturating_add(store.memory_size().size() as i64) <= 0);
                        !beside && (!on_stack(store.base()) || on_stack(operand.base))
                    })
                };
                self.memory_bound = self.memory_bound.filter(|&(operand, _)| !changes(operand));
                if compared.is_some_and(changes) {
                    self.compare = None;
                }
            }
            if self.compare.is_some() && instruction.rflags_modified() != 0 {
                self.compare = None;
            }
            for used in info.used_registers() {
                if let Some(index) = gpr(used.register()).filter(|_| writes(used.access())) {
                    self.clear(index);
                }
            }
            let narrow = destination.filter(|&register| bitness == 64 && register.is_gpr32());
            if let Some(index) = narrow.and_then(gpr).filter(|_| writes(info.op0_access())) {
                self.upper_zeros[index] = 32;
            }
        }
        if let Some((index, zeros)) = zeros {
            self.upper_zeros[index] = zeros;
        }
        if let Some((to, from, zero_extended)) = copy {
            self.copy(to, from, zero_extended);
        }
        if let Some((index, bound)) = bound {
            let bounded = self.bound(index, bound);
            if matches!(instruction.mnemonic(), Mnemonic::Ja | Mnemonic::Jae) {
                self.fall_through_bounds = bounded;
            }
        }
        if let Some((operand, bound)) = memory_bound.filter(|(_, bound)| bound.max < MAX_JUMP_TABLE_ENTRIES) {
            self.memory_bound = Some((operand, bound));
            self.fall_through_memory = true;
        }
        if let Some((index, address)) = known {
            self.known[index] = Some(address);
        }
        if let Some((index, table)) = entry {
            self.entries[index] = Some(table);
        }

        if instruction.mnemonic() == Mnemonic::Cmp
            && let Some(limit) = immediate(instruction)
        {
            let compared = match destination {
                Some(register) => gpr(register)
                    .filter(|_| is_low(register))
                    .map(|index| (Compared::Register(index), size(register) as u8)),
                None if matches!(instruction.memory_segment(), Register::FS | Register::GS) => None,
                None => {
                    let operand = MemoryOperand::of(instruction);
                    Some((Compared::Memory(operand), operand.size as u8 * 8))
                }
            };
            self.compare = compared.map(|(operand, bits)| Compare {
                operand,
                limit: low_bits(limit, bits),
                bits,
                address: instruction.ip(),
            });
        }
        jump_table
    }

    /// Whether a bound of the register `index` covers all of its low `bits` that may be set.
    fn covers(&self, bound: Bound, index: usize, bits: u8) -> bool {
        bound.bits >= bits.min(64 - self.upper_zeros[index])
    }

    /// The bound of the memory `instruction` reads.
    fn memory_bound(&self, instruction: &Instruction) -> Option<Bound> {
        self.memory_bound.filter(|&(operand, _)| operand == MemoryOperand::of(instruction)).map(|(_, bound)| bound)
    }

    /// The known address in the stack slot `instruction` reads.
    fn spilled(&self, instruction: &Instruction, bitness: u32) -> Option<u64> {
        let (base, index) = (instruction.memory_base(), instruction.memory_index());
        let slot = stack_slot(base, index, instruction.memory_displacement64(), bitness)?;
        self.spills.iter().find(|spill| (spill.frame, spill.offset) == slot).map(|spill| spill.address)
    }

    /// Follows the spilled addresses over `instruction`, which is no call. A write through another register is taken
    /// not to reach them: the compiler gives nobody the address of a slot it spills to.
    fn follow_spills(&mut self, instruction: &Instruction, bitness: u32, info: &InstructionInfo) {
        let mnemonic = instruction.mnemonic();
        let stores = mnemonic == Mnemonic::Mov
            && instruction.op0_kind() == OpKind::Memory
            && instruction.op1_kind() == OpKind::Register
            && instruction.op1_register().size() as u32 * 8 == bitness;
        let stored = stores.then(|| gpr(instruction.op1_register())).flatten().and_then(|from| self.known[from]);
        if self.spills.is_empty() && stored.is_none() {
            return;
        }
        for memory in info.used_memory().iter().filter(|memory| writes(memory.access())) {
            if let Some((frame, offset)) = stack_slot(memory.base(), memory.index(), memory.displacement(), bitness) {
                let (size, width) = (memory.memory_size().size() as i64, i64::from(bitness / 8));
                self.spills.retain(|spill| {
                    spill.frame != frame || spill.offset >= offset + size || spill.offset + width <= offset
                });
            }
        }
        if let Some(address) = stored.filter(|_| self.spills.len() < MAX_SPILLS)
            && let Some((frame, offset)) = stack_slot(
                instruction.memory_base(),
                instruction.memory_index(),
                instruction.memory_displacement64(),
                bitness,
            )
        {
            let after = self.spills.partition_point(|spill| (spill.frame, spill.offset) < (frame, offset));
            self.spills.insert(after, Spill { frame, offset, address });
        }
        let written = |index: usize| {
            info.used_registers().iter().any(|used| writes(used.access()) && gpr(used.register()) == Some(index))
        };
        if written(4) {
            let to_stack_pointer =
                instruction.op0_kind() == OpKind::Register && gpr(instruction.op0_register()) == Some(4);
            let distance = match mnemonic {
                Mnemonic::Add if to_stack_pointer => immediate(instruction).map(|value| signed(value, bitness)),
                Mnemonic::Sub if to_stack_pointer => immediate(instruction).map(|value| -signed(value, bitness)),
                Mnemonic::Lea if to_stack_pointer => stack_slot(
                    instruction.memory_base(),
                    instruction.memory_index(),
                    instruction.memory_displacement64(),
                    bitness,
                )
                .and_then(|(frame, offset)| (!frame).then_some(offset)),
                Mnemonic::Leave | Mnemonic::Enter => None,
                _ if to_stack_pointer => None,
                _ => Some(i64::from(instruction.stack_pointer_increment())),
            };
            self.move_stack_pointer(distance);
        }
        if written(5) {
            self.spills.retain(|spill| !spill.frame);
        }
    }

    /// The stack pointer moves by `distance` bytes, or to an unknown place. What lies below it is lost.
    fn move_stack_pointer(&mut self, distance: Option<i64>) {
        self.spills.retain_mut(|spill| {
            if !spill.frame {
                let Some(offset) = distance.and_then(|distance| spill.offset.checked_sub(distance)) else {
                    return false;
                };
                spill.offset = offset;
            }
            spill.frame || spill.offset >= 0
        });
    }

    /// Bounds the register `index` and those that hold its value, which it returns.
    fn bound(&mut self, index: usize, bound: Bound) -> u16 {
        // Copies hold the bounded value too, and zero-extended copies of its low half hold it whole.
        let copies = 1 << index | self.same[index];
        let zero_extended = self.zero_extended[index] & !copies;
        for copy in bits(copies) {
            self.bounds[copy] = Some(bound);
        }
        for copy in bits(zero_extended) {
            self.bounds[copy] = bound.truncated(32);
        }
        copies | zero_extended
    }

    fn clear(&mut self, index: usize) {
        self.upper_zeros[index] = 0;
        self.memory_bound = self.memory_bound.filter(|(operand, _)| !operand.uses(index));
        self.compare = self.compare.filter(|compare| match compare.operand {
            Compared::Register(register) => register != index,
            Compared::Memory(operand) => !operand.uses(index),
        });
        self.known[index] = None;
        self.bounds[index] = None;
        self.entries[index] = None;
        self.same[index] = 0;
        self.zero_extended[index] = 0;
        for other in 0..REGISTERS {
            self.same[other] &= !(1 << index);
            self.zero_extended[other] &= !(1 << index);
        }
    }

    /// Records that `to` now holds `from`'s value, or only its low 32 bits zero-extended.
    fn copy(&mut self, to: usize, from: usize, zero_extended: bool) {
        if zero_extended {
            if let Some(other) = bits(self.zero_extended[from]).next() {
                self.alias(to, other);
            }
            self.zero_extended[from] |= 1 << to;
        } else {
            self.alias(to, from);
        }
    }

    /// Makes `to`, which no relation mentions, one more register holding `from`'s value.
    fn alias(&mut self, to: usize, from: usize) {
        let copies = self.same[from] | 1 << from;
        for copy in bits(copies) {
            self.same[copy] |= 1 << to;
        }
        self.same[to] = copies;
        self.zero_extended[to] = self.zero_extended[from];
        for extended in &mut self.zero_extended {
            if *extended & (1 << from) != 0 {
                *extended |= 1 << to;
            }
        }
    }

    /// The facts on the fall-through path of the instruction just stepped.
    pub fn fall_through(&self) -> Self {
        Self { fall_through_bounds: 0, fall_through_memory: false, taken_bound: None, ..self.clone() }
    }

    /// The facts where the conditional branch just stepped is taken: its bound holds only when it is not.
    pub fn taken(&self) -> Self {
        let mut taken = self.fall_through();
        for index in bits(self.fall_through_bounds) {
            taken.bounds[index] = None;
        }
        if self.fall_through_memory {
            taken.memory_bound = None;
        }
        match self.taken_bound {
            Some((Compared::Register(index), bound)) => _ = taken.bound(index, bound),
            Some((Compared::Memory(operand), bound)) => taken.memory_bound = Some((operand, bound)),
            None => {}
        }
        taken
    }

    /// What holds on both of two paths that join.
    pub fn meet(&self, other: &Self) -> Self {
        fn equal<T: PartialEq>(a: Option<T>, b: Option<T>) -> Option<T> {
            if a == b { a } else { None }
        }
        // A bound survives from the one comparison that guards every path, or from copies of it: GCC repeats a switch's
        // comparison at the end of the loop around it.
        let bound = |a: Option<Bound>, b: Option<Bound>| {
            let (a, b) = a.zip(b).filter(|(a, b)| a.guard == b.guard || (a.max, a.bits) == (b.max, b.bits))?;
            let open_ended = a.open_ended || b.open_ended;
            Bound { max: a.max.max(b.max), guard: a.guard.min(b.guard), open_ended, ..a }.truncated(b.bits)
        };
        Self {
            upper_zeros: std::array::from_fn(|index| self.upper_zeros[index].min(other.upper_zeros[index])),
            known: std::array::from_fn(|index| equal(self.known[index], other.known[index])),
            bounds: std::array::from_fn(|index| bound(self.bounds[index], other.bounds[index])),
            entries: std::array::from_fn(|index| equal(self.entries[index], other.entries[index])),
            compare: equal(self.compare, other.compare),
            memory_bound: self
                .memory_bound
                .zip(other.memory_bound)
                .filter(|(a, b)| a.0 == b.0)
                .and_then(|(a, b)| bound(Some(a.1), Some(b.1)).map(|bound| (a.0, bound))),
            same: std::array::from_fn(|index| self.same[index] & other.same[index]),
            zero_extended: std::array::from_fn(|index| self.zero_extended[index] & other.zero_extended[index]),
            pushed_pc: equal(self.pushed_pc, other.pushed_pc),
            fall_through_bounds: 0,
            fall_through_memory: false,
            taken_bound: None,
            spills: self.spills.iter().filter(|spill| other.spills.contains(spill)).copied().collect(),
        }
    }

    /// Whether nothing is known of the index but that it is a byte. 32-bit offsets do not show where such a table ends,
    /// as there are too many bases they can be from.
    fn any_byte(table: &JumpTable) -> bool {
        table.open_ended && table.entries == 1 << 8
    }

    /// The table a memory operand reads entries from: pointer-sized for a jump or `mov`, 4 bytes for `movsxd` or a
    /// 32-bit `mov` in 64-bit code. The index must be bounded over its whole register and scaled by the entry size,
    /// and the base, if any, must hold a known address.
    fn table_load(&self, instruction: &Instruction, pointer: u8, signed: bool) -> Option<JumpTable> {
        let entry_size = u8::try_from(instruction.memory_size().size()).ok()?;
        if signed && entry_size != 4 || !matches!(entry_size, 4 | 8) || entry_size > pointer {
            return None;
        }
        if matches!(instruction.memory_segment(), Register::FS | Register::GS) || instruction.is_ip_rel_memory_operand()
        {
            return None;
        }
        let index = instruction.memory_index();
        if index.size() != usize::from(pointer) || instruction.memory_index_scale() != u32::from(entry_size) {
            return None;
        }
        let index = gpr(index)?;
        // Rust leaves out the comparison where an enum has no other values: a table of offsets it is all the same.
        let any = || Bound { max: MAX_JUMP_TABLE_ENTRIES - 1, bits: 64, guard: instruction.ip(), open_ended: true };
        let bound = self.bounds[index]
            .filter(|&bound| self.covers(bound, index, pointer * 8))
            .or_else(|| (signed && pointer == 8).then(any))?;
        let base = match instruction.memory_base() {
            Register::None => 0,
            base => self.known[gpr(base)?]?,
        };
        Some(JumpTable {
            guard: bound.guard,
            table: wrap(base, instruction.memory_displacement64(), u32::from(pointer) * 8),
            entry_size,
            entries: bound.max + 1,
            signed,
            base: None,
            shift: 0,
            alignment: 1,
            target_width: if pointer == 4 { TargetWidth::Bits32 } else { TargetWidth::Bits64 },
            isa_bit: false,
            open_ended: bound.open_ended,
        })
    }
}
