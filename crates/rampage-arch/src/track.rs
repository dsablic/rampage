//! Addresses that RISC architectures decoded through Capstone build from instruction pairs, followed through
//! registers within a straight-line run: MIPS `lui`/`addiu`, RISC-V `auipc`/`addi`, PowerPC `lis`/`addi`, SPARC
//! `sethi`/`or`, and s390x `larl`. Loads and stores through a known
//! base yield their address, and the ABI's global-pointer register reads as the image's global pointer, so GOT
//! accesses resolve too.
//!
//! MIPS position-independent code computes its global pointer from `$t9`, which holds the function's own address
//! on entry (`lui $v0, %hi(_gp_disp); addiu $v0, $v0, %lo(_gp_disp); addu $s0, $v0, $t9`), and keeps it in a
//! callee-saved register for the whole function. A run that starts at a function entry ([`Tracker::begin_run`])
//! knows `$t9`, and a register found to hold the global pointer stays known across blocks and calls until written.

use capstone::arch::{self, ArchOperand};
use capstone::{Capstone, InsnDetail, RegId};

use crate::{Arch, BaseAccess, Got, TargetWidth};

/// An operand, reduced to what tracking needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Operand {
    Register(u16),
    Immediate(i64),
    Memory { base: u16, index: u16, disp: i64 },
    Other,
}

/// A register's known value. `address` marks values formed relative to the program counter or the global
/// pointer, which are certainly addresses; other constants only may be.
#[derive(Debug, Clone, Copy)]
struct Value {
    value: u64,
    address: bool,
    /// The instruction that finished forming the value as a whole address (`addiu` after `lui`, a GOT load), from
    /// which a load or store through it reaches a field. `None` for halves, constants and the global pointer.
    site: Option<u64>,
}

/// What tracking learned from one instruction.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Found {
    /// An address the instruction reads, writes or forms.
    pub data_ref: Option<u64>,
    /// The instruction loads from or stores to `data_ref` rather than forming it.
    pub accesses: bool,
    /// A constant it forms that may be an address.
    pub immediate: Option<u64>,
    /// The target of an indirect branch through a known register (RISC-V `auipc`/`jalr`).
    pub branch_target: Option<u64>,
    /// The instruction that formed the constant this one adds to an address: an offset.
    pub offset_site: Option<u64>,
}

pub(crate) struct Tracker {
    arch: Arch,
    register_width: Option<TargetWidth>,
    known: Vec<(u16, Value)>,
    /// The global-pointer register ([`NO_REGISTER`] where each function picks one) and its value, when the image has
    /// one.
    global_pointer: Option<(u16, u64)>,
    /// The instruction that formed the constant the last one added to an address.
    offset_site: Option<u64>,
    got: Option<Got>,
    /// Instructions left before a call made in a delay slot's shadow forgets every register.
    forget_after: Option<u8>,
    /// SPARC: the call whose delay slot has not run yet.
    called_at: Option<u64>,
    /// PowerPC: the address a branch to the next instruction left in the link register, until a call changes it.
    link: Option<u64>,
    /// PowerPC: the count register, through which code calls and jumps.
    count_register: Option<u16>,
    /// 32-bit PowerPC: `r30`, which holds a place in the address table throughout a position-independent function.
    table_base: Option<u16>,
    /// Whether a function that may change registers has run after the instruction last stepped, a call's delay slot;
    /// not one that only adds the code's own address to a register.
    returned: Option<bool>,
    /// MIPS: `$t9`, which holds a function's address on entry under the PIC calling convention.
    entry_register: Option<u16>,
    /// MIPS: the registers a callee preserves (`$s0`-`$s7`, `$fp`).
    callee_saved: Vec<u16>,
    /// MIPS: `$sp` and `$fp`, through which a function's stack slots are addressed.
    stack_registers: Vec<u16>,
    /// Values that hold for the rest of the function, whatever block is decoded: the entry `$t9` and registers
    /// holding the global pointer. Each is dropped once written, and a call drops the caller-saved ones.
    sticky: Vec<(u16, Value)>,
    /// The entry of the function being decoded ([`Tracker::begin_function`]), until its first instruction is.
    at_entry: Option<u64>,
    /// Registers loaded from a GOT entry that the dynamic linker fills (an import's), with the entry's address.
    slots: Vec<(u16, u64)>,
    /// The base-relative access the instruction last stepped made, if any.
    base_access: Option<BaseAccess>,
    /// The address of the instruction last stepped.
    stepped: u64,
    /// MIPS: stack slots (base register and displacement) the function saved its global pointer to, as
    /// unoptimised code does before each call and reloads after it.
    gp_slots: Vec<(u16, i64)>,
    /// Slots this straight-line run can no longer trust: their base register was written, or a store through the
    /// other of `$sp` and `$fp` may have overwritten them. Another block's run trusts them again, since the
    /// function keeps its frame registers fixed between prologue and epilogue.
    run_killed: Vec<(u16, i64)>,
    /// A function-wide value whose register a load through it just replaced, kept again if the next read of the
    /// register is a call or jump through it (see [`Tracker::step`]); dropped at the end of the run.
    pending_last_use: Option<(u16, Value)>,
}

fn native_register_width(arch: Arch) -> Option<TargetWidth> {
    match arch {
        Arch::X86 | Arch::Arm | Arch::Mips | Arch::PowerPc | Arch::Riscv32 | Arch::Sparc | Arch::M68k => {
            Some(TargetWidth::Bits32)
        }
        Arch::X86_64 | Arch::Aarch64 | Arch::Mips64 | Arch::PowerPc64 | Arch::Riscv64 | Arch::Sparc64 | Arch::S390x => {
            Some(TargetWidth::Bits64)
        }
        Arch::Msp430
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
        | Arch::Hexagon => None,
    }
}

fn wrap_native(value: u64, width: Option<TargetWidth>) -> Option<u64> {
    match width? {
        TargetWidth::Bits32 => Some(value & 0xffff_ffff),
        TargetWidth::Bits64 => Some(value),
    }
}

pub(crate) fn register_named(engine: &Capstone, name: &str) -> Option<u16> {
    (1..1024u16).find(|&id| engine.reg_name(RegId(id)).as_deref() == Some(name))
}

/// No register's number.
const NO_REGISTER: u16 = u16::MAX;

/// Where a PowerPC64 function's frame keeps r2, in the ELFv2 and in the ELFv1 ABI.
const PPC64_TABLE_SLOTS: [i64; 2] = [24, 40];

impl Tracker {
    pub(crate) fn new(arch: Arch, engine: &Capstone, global_pointer: Option<u64>, got: Option<Got>) -> Self {
        let register = match arch {
            Arch::Mips | Arch::Mips64 | Arch::Riscv32 | Arch::Riscv64 => register_named(engine, "gp"),
            Arch::PowerPc64 => register_named(engine, "r2"),
            Arch::M68k | Arch::Sparc | Arch::Sparc64 => Some(NO_REGISTER),
            _ => None,
        };
        let mips = matches!(arch, Arch::Mips | Arch::Mips64);
        let entry_register = if mips { register_named(engine, "t9") } else { None };
        let callee_saved: &[&str] = match arch {
            _ if mips => &["s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "fp"],
            Arch::PowerPc | Arch::PowerPc64 => &[
                "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r26", "r27",
                "r28", "r29", "r30", "r31",
            ],
            Arch::Riscv32 | Arch::Riscv64 => {
                &["s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11"]
            }
            Arch::M68k => &["a2", "a3", "a4", "a5"],
            Arch::S390x => &["r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13"],
            Arch::Sparc | Arch::Sparc64 => {
                &["l0", "l1", "l2", "l3", "l4", "l5", "l6", "l7", "i0", "i1", "i2", "i3", "i4", "i5"]
            }
            _ => &[],
        };
        let callee_saved = callee_saved.iter().filter_map(|name| register_named(engine, name)).collect();
        let stack_registers: &[&str] = match arch {
            _ if mips => &["sp", "fp"],
            Arch::PowerPc | Arch::PowerPc64 => &["r1"],
            _ => &[],
        };
        let stack_registers = stack_registers.iter().filter_map(|name| register_named(engine, name)).collect();
        let powerpc = matches!(arch, Arch::PowerPc | Arch::PowerPc64);
        Self {
            arch,
            link: None,
            count_register: if powerpc { register_named(engine, "ctr") } else { None },
            table_base: if arch == Arch::PowerPc { register_named(engine, "r30") } else { None },
            register_width: native_register_width(arch),
            known: Vec::new(),
            global_pointer: register.zip(global_pointer),
            got,
            forget_after: None,
            called_at: None,
            returned: None,
            entry_register,
            callee_saved,
            stack_registers,
            sticky: Vec::new(),
            at_entry: None,
            slots: Vec::new(),
            base_access: None,
            offset_site: None,
            stepped: 0,
            gp_slots: Vec::new(),
            run_killed: Vec::new(),
            pending_last_use: None,
        }
    }

    /// Forgets what the straight-line run proved; values that hold for the whole function stay.
    pub(crate) fn reset(&mut self) {
        self.pending_last_use = None;
        self.run_killed.clear();
        self.known.clear();
        self.slots.clear();
        self.forget_after = None;
        self.called_at = None;
        self.link = None;
        self.known.extend(self.sticky.iter().copied());
    }

    /// Starts an independent run: nothing carries over from another one, and no register is assumed.
    pub(crate) fn begin_run(&mut self) {
        self.sticky.clear();
        self.gp_slots.clear();
        self.reset();
        self.at_entry = None;
    }

    /// Starts decoding the function at `entry`: as [`Tracker::begin_run`], and when the first instruction decoded is
    /// the entry itself, MIPS `$t9` holds its address (the PIC calling convention). A run that starts at a block
    /// inside a function assumes nothing.
    pub(crate) fn begin_function(&mut self, entry: u64) {
        self.begin_run();
        self.at_entry = self.entry_register.map(|_| entry);
    }

    /// The base-relative access the instruction last stepped made: through a register holding a whole address
    /// formed earlier in the run, never the global pointer or a stack register.
    pub(crate) fn base_access(&self) -> Option<BaseAccess> {
        self.base_access
    }

    pub(crate) fn offset_site(&self) -> Option<u64> {
        self.offset_site
    }

    /// The value a register is known to hold, and whether it is certainly an address.
    pub(crate) fn value(&self, register: u16) -> Option<(u64, bool)> {
        self.get(register).map(|value| (value.value, value.address))
    }

    /// Records that `register` now holds `value` (an address formed or loaded by an instruction the caller
    /// decoded itself, such as a MIPS16e PC-relative one), after [`Tracker::step`] has forgotten its old value.
    /// A register found to hold the global pointer keeps it for the rest of the function, as in [`Tracker::step`].
    pub(crate) fn assign(&mut self, register: u16, value: u64, address: bool) {
        let value = Value { value, address, site: address.then_some(self.stepped) };
        self.set(register, value);
        if let Some(wrapped) = self.wrap(value.value) {
            let value = Value { value: wrapped, address, site: None };
            if self.is_global_pointer(value) {
                self.sticky.push((register, value));
            }
        }
    }

    /// Records that the instruction about to be stepped leaves `address`, its own next one's, in the link register.
    pub(crate) fn takes_own_address(&mut self, address: u64) {
        self.link = Some(address);
    }

    /// Whether the instruction reads a register back from the stack that holds a function-wide value: the end of a
    /// PowerPC function, which other blocks may follow.
    pub(crate) fn restores_table_base(&self, operands: &[Operand]) -> bool {
        matches!(operands, [Operand::Register(register), Operand::Memory { base, .. }]
            if Some(*register) == self.table_base && self.stack_registers.contains(base))
    }

    /// Whether `register` holds the function's place in the address table.
    fn is_table_base(&self, register: u16) -> bool {
        Some(register) == self.table_base && self.sticky.iter().any(|(sticky, _)| *sticky == register)
    }

    /// [`Tracker::step`] for an epilogue that reloads callee-saved registers with the caller's values (MIPS16e
    /// `restore`). The rest of this run sees them changed, but discovery may decode an epilogue before the blocks it
    /// ends (a fall-through is followed first), and those still hold the function's own values: the function-wide
    /// ones stay for later runs.
    pub(crate) fn step_epilogue(
        &mut self,
        mnemonic: &str,
        operands: &[Operand],
        writes: &[u16],
        address: u64,
        is_call: bool,
    ) -> Found {
        let kept: Vec<(u16, Value)> =
            self.sticky.iter().filter(|(register, _)| writes.contains(register)).copied().collect();
        let found = self.step(mnemonic, operands, writes, address, is_call);
        self.sticky.extend(kept);
        found
    }

    /// The registers through which a function's stack slots are addressed.
    pub(crate) fn stack_registers(&self) -> &[u16] {
        &self.stack_registers
    }

    /// The registers a call leaves alone, and whether the instruction last stepped ends one that may change the others.
    pub(crate) fn after_call(&self) -> (&[u16], Option<bool>) {
        (&self.callee_saved, self.returned)
    }

    /// Forgets `registers`, which an instruction that did not run would have set.
    pub(crate) fn forget(&mut self, registers: &[u16]) {
        registers.iter().for_each(|&register| self.clear(register));
        self.sticky.retain(|(register, _)| !registers.contains(register));
    }

    /// A call without a delay slot (MIPS16e `jalrc`) has returned: caller-saved registers have changed already.
    pub(crate) fn call_returned(&mut self) {
        self.forget_after = None;
        self.forget_call();
        self.returned = Some(true);
    }

    /// A call: caller-saved registers change, so only the callee-saved registers' values stay.
    fn forget_call(&mut self) {
        let callee_saved = &self.callee_saved;
        self.sticky.retain(|(register, _)| callee_saved.contains(register));
        self.known.retain(|(register, _)| callee_saved.contains(register));
        self.slots.clear();
    }

    /// Whether `value` is the global pointer, which a register keeps for the rest of the function.
    fn is_global_pointer(&self, value: Value) -> bool {
        value.address
            && (self.entry_register.is_some() || matches!(self.arch, Arch::M68k | Arch::Sparc | Arch::Sparc64))
            && self.global_pointer.is_some_and(|(_, global)| self.wrap(global) == Some(value.value))
    }

    fn get(&self, register: u16) -> Option<Value> {
        self.register_width?;
        if let Some((gp, value)) = self.global_pointer
            && gp == register
        {
            return Some(Value { value, address: true, site: None });
        }
        self.known.iter().find(|(known, _)| *known == register).map(|&(_, value)| value)
    }

    fn set(&mut self, register: u16, value: Value) {
        self.clear(register);
        if let Some(wrapped) = self.wrap(value.value) {
            self.known.push((register, Value { value: wrapped, ..value }));
        }
    }

    fn clear(&mut self, register: u16) {
        self.known.retain(|(known, _)| *known != register);
    }

    /// Registers are 32 bits wide on 32-bit architectures.
    fn wrap(&self, value: u64) -> Option<u64> {
        wrap_native(value, self.register_width)
    }

    /// Sign-extends a 32-bit result, as 64-bit MIPS, RISC-V and PowerPC do for `lui`, `lis` and `addiw`.
    fn extend32(&self, value: u64) -> Option<u64> {
        self.wrap(value as u32 as i32 as i64 as u64)
    }

    /// Follows the instruction at `address`. `operands` are its reduced operands and `writes` the registers it
    /// changes.
    pub(crate) fn step(
        &mut self,
        mnemonic: &str,
        operands: &[Operand],
        writes: &[u16],
        address: u64,
        is_call: bool,
    ) -> Found {
        if self.register_width.is_none() {
            self.reset();
            return Found::default();
        }
        if self.at_entry.take() == Some(address)
            && let Some(register) = self.entry_register
            && let Some(value) = self.wrap(address)
        {
            let entry = Value { value, address: true, site: None };
            self.set(register, entry);
            self.sticky.push((register, entry));
        }
        let mut found = Found::default();
        self.stepped = address;
        self.returned = None;
        self.base_access = None;
        self.offset_site = None;
        // A load or store through a known base: its address.
        let mut access = None;
        for operand in operands {
            // SPARC code adds a register that holds the offset of a table's entry.
            let index = match *operand {
                Operand::Memory { index, .. } if index != 0 && matches!(self.arch, Arch::Sparc | Arch::Sparc64) => {
                    let Some(index) = self.get(index) else { continue };
                    index.value
                }
                Operand::Memory { index: 0, .. } => 0,
                _ => continue,
            };
            if let Operand::Memory { base, disp, .. } = *operand
                && let Some(base) = self.get(base)
            {
                found.data_ref = self.wrap(base.value.wrapping_add(disp as u64).wrapping_add(index));
                found.accesses = found.data_ref.is_some();
                access = base.site.zip(memory_access(self.arch, mnemonic)).map(|(site, (write, width))| {
                    (found.data_ref, BaseAccess { site, base: base.value, write, width })
                });
            }
        }
        let slot_load = self.filled_at_run_time(mnemonic, operands, found.data_ref);
        let result = match self.global_pointer_spill(mnemonic, operands) {
            Some(reload) => Some(reload),
            None => self.result(mnemonic, operands, address, &mut found),
        };
        self.offset_site = found.offset_site;
        // A function-wide value whose register a load replaced through itself (`lw $s0, %call16(f)($s0)`) stays
        // function-wide only if the next read of that register is the call or jump through it: then the load was the
        // value's last use on this path (MIPS16e code ends a path so), and other paths, which discovery may decode
        // later, still hold it. Any other read first (a loop's `lw $a0, 4($s0)` after `lw $s0, %got(x)($s0)`) means
        // the register now holds data, so it is dropped.
        if let Some((register, value)) = self.pending_last_use {
            let read = operands.iter().any(|operand| match *operand {
                Operand::Register(read) => read == register,
                Operand::Memory { base, index, .. } => base == register || index == register,
                _ => false,
            });
            let through = matches!(mnemonic, "jalr" | "jr" | "jalrc" | "jrc")
                && operands.first() == Some(&Operand::Register(register));
            if through {
                self.sticky.push((register, value));
            }
            if through || read || writes.contains(&register) {
                self.pending_last_use = None;
            }
        }
        let last_use = LOADS
            .contains(&mnemonic)
            .then(|| {
                operands.iter().find_map(|operand| match *operand {
                    Operand::Memory { base, .. } => Some(base),
                    _ => None,
                })
            })
            .flatten()
            .filter(|base| operands.first() == Some(&Operand::Register(*base)));
        for &register in writes {
            self.clear(register);
            if last_use == Some(register)
                && let Some(&kept) = self.sticky.iter().find(|(sticky, _)| *sticky == register)
            {
                self.pending_last_use = Some(kept);
            }
            self.sticky.retain(|(sticky, _)| *sticky != register);
            self.slots.retain(|(slot, _)| *slot != register);
            // A slot is addressed from its base register: once that changes, the offset means another place.
            let moved = self.gp_slots.iter().filter(|(base, _)| *base == register).copied();
            self.run_killed.extend(moved.collect::<Vec<_>>());
        }
        self.slots.extend(slot_load);
        // A whole address formed here is a base whose loads and stores reach fields. A copy keeps its origin, and a
        // load (from the GOT) says itself whether it loaded a whole address or a page.
        let formed = !matches!(mnemonic, "move" | "mv" | "c.mv" | "mr") && !LOADS.contains(&mnemonic);
        let result = result.map(|(register, mut value)| {
            if !self.complete(mnemonic) || self.is_global_pointer(value) {
                value.site = None;
            } else if formed {
                value.site = Some(address);
            }
            (register, value)
        });
        if let Some((register, value)) = result {
            self.set(register, value);
            // `mflr r30; addis r30, r30, hi; addi r30, r30, lo`.
            let table_base = value.address && mnemonic == "addi" && Some(register) == self.table_base;
            if self.is_global_pointer(value) || table_base {
                self.sticky.push((register, value));
            }
            // Halves of an address (`lui` and its kin) are not reported, nor is a MIPS function's own global
            // pointer, which it computes or reloads and which references nothing.
            if self.complete(mnemonic) && !self.is_global_pointer(value) && !table_base {
                let value_found = self.wrap(value.value);
                if value.address {
                    found.data_ref = found.data_ref.or(value_found);
                } else {
                    found.immediate = value_found;
                }
            }
        }
        if let Some((at, access)) = access
            && found.accesses
            && found.data_ref == at
        {
            self.base_access = Some(access);
        }
        // A call changes registers; with a delay slot, only after the slot's instruction.
        match self.forget_after.take() {
            Some(0) => {
                let called_at = self.called_at.take();
                let table = called_at.and_then(|at| self.table_register(at));
                self.returned = Some(table.is_none());
                self.forget_call();
                if called_at.is_some() && table.is_none() {
                    // What `retl; add %o7, %l7, %l7` added to is the register the delay slot has just set.
                    self.known.retain(|(register, _)| !writes.contains(register));
                }
                if let (Some(register), Some((_, table))) = (table, self.global_pointer) {
                    self.assign(register, table, true);
                    found.immediate = None;
                }
            }
            Some(left) => self.forget_after = Some(left - 1),
            None => {}
        }
        if is_call {
            self.link = None;
            match self.arch.delay_slots() {
                0 => {
                    self.forget_call();
                    self.returned = Some(true);
                }
                slots => self.forget_after = Some(slots - 1),
            }
            self.called_at = matches!(self.arch, Arch::Sparc | Arch::Sparc64).then_some(address);
        }
        found
    }

    /// The address that the offset table's entry at `slot` holds in the file.
    pub(crate) fn table_entry(&self, slot: u64) -> Option<u64> {
        self.got.as_ref()?.value(slot, self.arch.default_pointer_size()?)
    }

    /// The register that holds the offset table's address after a call from `called_at`, if it held the distance from
    /// the call to there: SPARC code calls a `retl; add %o7, %l7, %l7`.
    fn table_register(&self, called_at: u64) -> Option<u16> {
        let (_, table) = self.global_pointer?;
        let distance = self.wrap(table.wrapping_sub(called_at))?;
        self.callee_saved
            .iter()
            .copied()
            .find(|&register| self.get(register).is_some_and(|value| !value.address && value.value == distance))
    }

    /// Follows the global pointer through the stack in a MIPS function: a pointer-sized store of it records its
    /// slot, and a pointer-sized load from a recorded slot reloads it. A store through the same base that overlaps a
    /// slot forgets it; one through the other of `$sp` and `$fp`, which may alias it, does for the rest of the run.
    /// PowerPC64 code reloads it from the place its ABI sets aside for it after every call that may have changed it.
    fn global_pointer_spill(&mut self, mnemonic: &str, operands: &[Operand]) -> Option<(u16, Value)> {
        let &[Operand::Register(register), Operand::Memory { base, index: 0, disp }] = operands else { return None };
        if self.arch == Arch::PowerPc64 {
            let (pointer, value) = self.global_pointer?;
            let reloads = mnemonic == "ld"
                && register == pointer
                && self.stack_registers.contains(&base)
                && PPC64_TABLE_SLOTS.contains(&disp);
            return reloads.then_some((register, Value { value: self.wrap(value)?, address: true, site: None }));
        }
        self.entry_register?;
        let pointer = i64::from(self.arch.default_pointer_size()?);
        if let Some(size) = mips_store_size(mnemonic) {
            let stack = &self.stack_registers;
            self.gp_slots.retain(|&(slot_base, slot_disp)| {
                !(slot_base == base && disp < slot_disp + pointer && slot_disp < disp + size)
            });
            let aliased: Vec<(u16, i64)> = self
                .gp_slots
                .iter()
                .filter(|(slot_base, _)| *slot_base != base && stack.contains(slot_base) && stack.contains(&base))
                .copied()
                .collect();
            self.run_killed.extend(aliased);
            let saved = self.get(register).filter(|&value| self.is_global_pointer(value));
            if size == pointer && saved.is_some() {
                self.gp_slots.push((base, disp));
                self.run_killed.retain(|&killed| killed != (base, disp));
            }
            return None;
        }
        match mnemonic {
            "lw" | "ld" if self.gp_slots.contains(&(base, disp)) && !self.run_killed.contains(&(base, disp)) => {
                let (_, global) = self.global_pointer?;
                Some((register, Value { value: self.wrap(global)?, address: true, site: None }))
            }
            _ => None,
        }
    }

    /// For a MIPS load from a GOT entry the dynamic linker fills (an import's, zero in the file), the register
    /// loaded and the entry's address: a call through that register calls the import.
    fn filled_at_run_time(&self, mnemonic: &str, operands: &[Operand], slot: Option<u64>) -> Option<(u16, u64)> {
        let powerpc = self.arch == Arch::PowerPc;
        // A call moves the entry it loaded to the count register.
        if let ("mtctr", [Operand::Register(from)], true) = (mnemonic, operands, powerpc) {
            let &(_, slot) = self.slots.iter().find(|(register, _)| register == from)?;
            return Some((self.count_register?, slot));
        }
        let got = self.got.as_ref().filter(|_| self.entry_register.is_some() || powerpc)?;
        let slot = slot.filter(|_| LOADS.contains(&mnemonic))?;
        let width = self.arch.default_pointer_size().filter(|width| matches!(width, 4 | 8))?;
        got.entry(slot, width)?;
        if got.value(slot, width).is_some() {
            return None;
        }
        Some((operands.iter().find_map(register)?, slot))
    }

    /// Whether `mnemonic` finishes forming a constant (rather than starting one, as `lui` does; PowerPC64's
    /// `addis` adds the high half of a TOC offset).
    fn complete(&self, mnemonic: &str) -> bool {
        !matches!(mnemonic, "lui" | "c.lui" | "lis" | "addis" | "sethi" | "auipc" | "mflr" | "mtctr")
            && !(mnemonic == "xor" && matches!(self.arch, Arch::Sparc | Arch::Sparc64))
    }

    /// The register the instruction sets to a known value, and that value.
    fn result(&self, mnemonic: &str, operands: &[Operand], address: u64, found: &mut Found) -> Option<(u16, Value)> {
        use Operand::{Immediate as I, Memory as M, Register as R};
        let constant = |value: u64| Value { value, address: false, site: None };
        let offset = |base: Value, delta: i64| Value { value: base.value.wrapping_add(delta as u64), ..base };
        let or = |register, value| {
            let base = self.get(register)?;
            Some(Value { value: base.value | value as u64, ..base })
        };
        // A load from the GOT: the address stored there.
        if let Some(got) = &self.got
            && let Some(slot) = found.data_ref
            && LOADS.contains(&mnemonic)
            && let Some(width) = self.arch.default_pointer_size().filter(|width| matches!(width, 4 | 8))
            && let Some(entry) = got.value(slot, width)
            // Among 32-bit PowerPC's entries are variables, but none that code reads from the table's own register.
            && (self.arch != Arch::PowerPc
                || operands.iter().any(|operand| matches!(operand, M { base, .. } if self.is_table_base(*base))))
        {
            let destination = match self.arch {
                Arch::Sparc | Arch::Sparc64 => operands.iter().rev().find_map(register),
                _ => operands.iter().find_map(register),
            };
            // A MIPS local entry holds a 64 KiB page that `%lo` offsets complete, or the address of a local
            // symbol itself (`lw $a0, %got(main)($gp)`): the latter is the address the code takes, as an x86
            // `lea` forms one, so it is what the instruction references.
            if self.arch == Arch::PowerPc || got.is_local(slot, width) && entry % 0x1_0000 != 0 {
                found.data_ref = Some(entry);
                found.accesses = false;
            }
            let page = got.is_local(slot, width) && entry % 0x1_0000 == 0;
            let site = (!page).then_some(address);
            return Some((destination?, Value { value: entry, address: true, site }));
        }
        match (self.arch, mnemonic, operands) {
            (Arch::Mips | Arch::Mips64, "lui", &[R(rt), I(value)]) => {
                Some((rt, constant(self.extend32((value as u64) << 16)?)))
            }
            (Arch::Mips | Arch::Mips64, "addiu" | "daddiu" | "addi" | "daddi", &[R(rt), R(rs), I(value)]) => {
                Some((rt, offset(self.get(rs)?, value)))
            }
            (Arch::Mips | Arch::Mips64, "ori", &[R(rt), R(rs), I(value)]) => Some((rt, or(rs, value)?)),
            (Arch::Mips | Arch::Mips64, "move", &[R(rd), R(rs)]) => Some((rd, self.get(rs)?)),
            // PIC prologues add `$t9` to the distance to the global pointer (`_gp_disp`), which is no address even
            // where `$t9` is unknown: in code that seems to run on into the function.
            (Arch::Mips | Arch::Mips64, "addu" | "daddu", &[R(rd), R(rs), R(rt)]) => {
                let (left, right) = (self.get(rs), self.get(rt));
                let based = |register: u16, value: Option<Value>| {
                    Some(register) == self.entry_register || value.is_some_and(|value| value.address)
                };
                let offset = |value: Option<Value>| value.filter(|value| !value.address).and_then(|value| value.site);
                found.offset_site = match (based(rs, left), based(rt, right)) {
                    (true, false) => offset(right),
                    (false, true) => offset(left),
                    _ => None,
                };
                let (left, right) = (left?, right?);
                let sum = left.value.wrapping_add(right.value);
                let value = if mnemonic == "addu" { self.extend32(sum)? } else { sum };
                Some((rd, Value { value, address: left.address || right.address, site: None }))
            }

            (Arch::Riscv32 | Arch::Riscv64, "auipc", &[R(rd), I(value)]) => Some((
                rd,
                Value { value: address.wrapping_add(self.extend32((value as u64) << 12)?), address: true, site: None },
            )),
            (Arch::Riscv32 | Arch::Riscv64, "lui" | "c.lui", &[R(rd), I(value)]) => {
                Some((rd, constant(self.extend32((value as u64) << 12)?)))
            }
            (Arch::Riscv32 | Arch::Riscv64, "addi", &[R(rd), R(rs), I(value)]) => {
                Some((rd, offset(self.get(rs)?, value)))
            }
            (Arch::Riscv32 | Arch::Riscv64, "addiw", &[R(rd), R(rs), I(value)]) => {
                let base = self.get(rs)?;
                Some((rd, Value { value: self.extend32(base.value.wrapping_add(value as u64))?, ..base }))
            }
            (Arch::Riscv32 | Arch::Riscv64, "addi" | "c.addi", &[R(rd), I(value)]) => {
                Some((rd, offset(self.get(rd)?, value)))
            }
            (Arch::Riscv32 | Arch::Riscv64, "mv" | "c.mv", &[R(rd), R(rs)]) => Some((rd, self.get(rs)?)),
            // A far call or jump through a register holding a known address: RISC-V `auipc` then `jalr`, or MIPS
            // `jalr $t9` after loading `$t9` from the GOT.
            (
                Arch::Riscv32 | Arch::Riscv64 | Arch::Mips | Arch::Mips64,
                "jalr" | "c.jalr" | "jr" | "c.jr" | "jalr.hb" | "jr.hb",
                operands,
            ) => {
                let (base, disp) = match *operands {
                    [R(base)] | [R(_), R(base)] => (base, 0),
                    [R(_), R(base), I(disp)] | [R(_), M { base, index: 0, disp }] => (base, disp),
                    _ => return None,
                };
                if let Some(value) = self.get(base) {
                    found.branch_target = Some(offset(value, disp).value);
                    found.data_ref = None;
                    found.accesses = false;
                } else if let Some(&(_, slot)) = self.slots.iter().find(|(register, _)| *register == base) {
                    // MIPS `lw $t9, %call16(f)($gp); jalr $t9`: a call through the import's GOT entry, as x86's
                    // `call [slot]` is.
                    found.data_ref = Some(slot);
                    found.accesses = true;
                }
                None
            }

            (Arch::PowerPc | Arch::PowerPc64, "lis", &[R(rd), I(value)]) => {
                Some((rd, constant(self.extend32(((value as i16) as i64 as u64) << 16)?)))
            }
            (Arch::PowerPc | Arch::PowerPc64, "addis", &[R(rd), R(ra), I(value)]) => {
                Some((rd, offset(self.get(ra)?, ((value as i16) as i64) << 16)))
            }
            (Arch::PowerPc | Arch::PowerPc64, "addi", &[R(rd), R(ra), I(value)]) => {
                Some((rd, offset(self.get(ra)?, (value as i16) as i64)))
            }
            (Arch::PowerPc | Arch::PowerPc64, "ori", &[R(rd), R(ra), I(value)]) => Some((rd, or(ra, value)?)),
            (Arch::PowerPc | Arch::PowerPc64, "mr", &[R(rd), R(rs)]) => Some((rd, self.get(rs)?)),
            (Arch::PowerPc | Arch::PowerPc64, "mflr", &[R(rd)]) => {
                Some((rd, Value { value: self.link?, address: true, site: None }))
            }
            (Arch::PowerPc | Arch::PowerPc64, "mtctr", &[R(rs)]) => Some((self.count_register?, self.get(rs)?)),
            // The bits of `lis` and `addi` that `mtctr` takes name the code called, and so does an import's entry.
            (Arch::PowerPc | Arch::PowerPc64, "bctr" | "bctrl", &[]) => {
                let count = self.count_register?;
                if let Some(value) = self.get(count) {
                    found.branch_target = Some(value.value);
                } else if let Some(&(_, slot)) = self.slots.iter().find(|(register, _)| *register == count) {
                    found.data_ref = Some(slot);
                    found.accesses = true;
                }
                None
            }

            (Arch::Sparc | Arch::Sparc64, "sethi", &[I(value), R(rd)]) => Some((rd, constant((value as u64) << 10))),
            (Arch::Sparc | Arch::Sparc64, "or", &[R(rs), I(value), R(rd)]) => Some((rd, or(rs, value)?)),
            (Arch::Sparc | Arch::Sparc64, "add", &[R(rs), I(value), R(rd)]) => Some((rd, offset(self.get(rs)?, value))),

            // The offsets of an offset table's entries from its address: `sethi %hix(…), rd; xor rd, %lox(…), rd`.
            (Arch::Sparc | Arch::Sparc64, "xor", &[R(rs), I(value), R(rd)]) => {
                let base = self.get(rs)?;
                Some((rd, constant(self.wrap(base.value ^ value as u64)?)))
            }
            (Arch::Sparc | Arch::Sparc64, "add", &[R(rs), R(rt), R(rd)]) => {
                let (left, right) = (self.get(rs)?, self.get(rt)?);
                let value = self.wrap(left.value.wrapping_add(right.value))?;
                Some((rd, Value { value, address: left.address || right.address, site: None }))
            }
            (Arch::Sparc | Arch::Sparc64, "sub", &[R(rs), R(rt), R(rd)]) => {
                let (left, right) = (self.get(rs)?, self.get(rt).filter(|value| !value.address)?);
                Some((rd, Value { value: self.wrap(left.value.wrapping_sub(right.value))?, site: None, ..left }))
            }
            (Arch::Sparc | Arch::Sparc64, "mov", &[R(rs), R(rd)]) => Some((rd, self.get(rs)?)),

            (Arch::S390x, "larl", &[R(rd), I(value)]) => {
                Some((rd, Value { value: value as u64, address: true, site: None }))
            }
            (
                Arch::S390x,
                "lgrl" | "lrl" | "lgfrl" | "llgfrl" | "lhrl" | "lghrl" | "stgrl" | "strl",
                &[_, I(value)],
            ) => {
                found.data_ref = Some(value as u64);
                found.accesses = true;
                None
            }
            (Arch::S390x, "la" | "lay", &[R(rd), M { base, index: 0, disp }]) => {
                // Load address forms its operand's address without reading it.
                found.accesses = false;
                Some((rd, offset(self.get(base)?, disp)))
            }
            (Arch::S390x, "aghi" | "agfi", &[R(rd), I(value)]) => Some((rd, offset(self.get(rd)?, value))),
            _ => None,
        }
    }
}

/// Whether a MIPS or RISC-V load or store writes, and the bytes it accesses; `None` for other instructions and
/// architectures.
fn memory_access(arch: Arch, mnemonic: &str) -> Option<(bool, u8)> {
    let mnemonic = mnemonic.strip_prefix("c.").unwrap_or(mnemonic);
    match arch {
        Arch::Mips | Arch::Mips64 => match mnemonic {
            "lb" | "lbu" => Some((false, 1)),
            "lh" | "lhu" => Some((false, 2)),
            "lw" | "lwu" | "lwl" | "lwr" | "ll" | "lwc1" => Some((false, 4)),
            "ld" | "ldl" | "ldr" | "lld" | "ldc1" => Some((false, 8)),
            _ => mips_store_size(mnemonic).map(|size| (true, size as u8)),
        },
        Arch::Riscv32 | Arch::Riscv64 => match mnemonic {
            "lb" | "lbu" => Some((false, 1)),
            "lh" | "lhu" => Some((false, 2)),
            "lw" | "lwu" | "flw" => Some((false, 4)),
            "ld" | "fld" => Some((false, 8)),
            "sb" => Some((true, 1)),
            "sh" => Some((true, 2)),
            "sw" | "fsw" => Some((true, 4)),
            "sd" | "fsd" => Some((true, 8)),
            _ => None,
        },
        _ => None,
    }
}

/// The bytes a MIPS store writes, or `None` for any other instruction.
fn mips_store_size(mnemonic: &str) -> Option<i64> {
    match mnemonic {
        "sb" => Some(1),
        "sh" => Some(2),
        "sw" | "swl" | "swr" | "sc" | "swc1" | "swc2" => Some(4),
        "sd" | "sdl" | "sdr" | "scd" | "sdc1" | "sdc2" => Some(8),
        _ => None,
    }
}

/// Pointer-sized loads, whose destination can take a GOT entry's value.
const LOADS: [&str; 7] = ["lw", "ld", "lwz", "ldr", "ldx", "lg", "l"];

fn register(operand: &Operand) -> Option<u16> {
    match *operand {
        Operand::Register(register) => Some(register),
        _ => None,
    }
}

/// Reduces Capstone's operands for tracking.
pub(crate) fn operands(detail: &InsnDetail) -> Vec<Operand> {
    detail
        .arch_detail()
        .operands()
        .into_iter()
        .map(|operand| match operand {
            ArchOperand::MipsOperand(arch::mips::MipsOperand::Reg(register))
            | ArchOperand::RiscVOperand(arch::riscv::RiscVOperand::Reg(register))
            | ArchOperand::PpcOperand(arch::ppc::PpcOperand::Reg(register))
            | ArchOperand::SparcOperand(arch::sparc::SparcOperand::Reg(register))
            | ArchOperand::SysZOperand(arch::sysz::SysZOperand::Reg(register)) => Operand::Register(register.0),
            ArchOperand::MipsOperand(arch::mips::MipsOperand::Imm(value))
            | ArchOperand::RiscVOperand(arch::riscv::RiscVOperand::Imm(value))
            | ArchOperand::PpcOperand(arch::ppc::PpcOperand::Imm(value))
            | ArchOperand::SparcOperand(arch::sparc::SparcOperand::Imm(value))
            | ArchOperand::SysZOperand(arch::sysz::SysZOperand::Imm(value)) => Operand::Immediate(value),
            ArchOperand::MipsOperand(arch::mips::MipsOperand::Mem(memory)) => {
                Operand::Memory { base: memory.base().0, index: 0, disp: memory.disp() }
            }
            ArchOperand::RiscVOperand(arch::riscv::RiscVOperand::Mem(memory)) => {
                Operand::Memory { base: memory.base().0, index: 0, disp: memory.disp() }
            }
            ArchOperand::PpcOperand(arch::ppc::PpcOperand::Mem(memory)) => {
                Operand::Memory { base: memory.base().0, index: 0, disp: i64::from(memory.disp()) }
            }
            ArchOperand::SparcOperand(arch::sparc::SparcOperand::Mem(memory)) => {
                Operand::Memory { base: memory.base().0, index: memory.index().0, disp: i64::from(memory.disp()) }
            }
            ArchOperand::SysZOperand(arch::sysz::SysZOperand::Mem(memory)) => Operand::Memory {
                base: u16::from(memory.base()),
                index: u16::from(memory.index()),
                disp: memory.disp(),
            },
            _ => Operand::Other,
        })
        .collect()
}

/// The registers an instruction changes: those Capstone reports, and its destination, the first register operand
/// (the last on SPARC); stores harmlessly forget their source. PowerPC update forms also change their base.
pub(crate) fn written_registers(arch: Arch, mnemonic: &str, detail: &InsnDetail, operands: &[Operand]) -> Vec<u16> {
    let mut written: Vec<u16> = detail.regs_write().iter().map(|register| register.0).collect();
    let mut registers = operands.iter().filter_map(register);
    let destination =
        if matches!(arch, Arch::Sparc | Arch::Sparc64) { registers.next_back() } else { registers.next() };
    // Neither do PowerPC's, RISC-V's, SPARC's and z/Architecture's stores, comparisons and branches change it, nor what
    // moves it elsewhere.
    let bare = mnemonic.strip_prefix("c.").unwrap_or(mnemonic);
    let reads = match arch {
        Arch::PowerPc | Arch::PowerPc64 => {
            bare.starts_with("st") || bare.starts_with("cmp") || bare.starts_with("mt") || bare.starts_with('b')
        }
        Arch::Sparc | Arch::Sparc64 => {
            matches!(bare, "cmp" | "tst" | "btst")
                || bare.starts_with("st")
                || bare.starts_with("fcmp")
                || bare.starts_with("br") && !bare.starts_with("bre")
        }
        Arch::Riscv32 | Arch::Riscv64 => {
            let branches = matches!(bare, "jr" | "beq" | "bne" | "beqz" | "bnez" | "blt" | "bge" | "bltu" | "bgeu");
            let stores = ["sb", "sh", "sw", "sd", "swsp", "sdsp", "fsw", "fsd", "fswsp", "fsdsp"];
            branches || matches!(bare, "bltz" | "bgez" | "blez" | "bgtz") || stores.contains(&bare)
        }
        // Conversions to an integer (`cgdbr`) and compare-and-swap do write theirs.
        Arch::S390x => {
            let compares = bare.starts_with('c') && !bare.ends_with("br") && !bare.starts_with("cs") && bare != "cds";
            let branches = bare.starts_with(['b', 'j']) && !bare.starts_with("brct") && !bare.starts_with("bct");
            compares || branches || bare.starts_with("st") || bare.starts_with("mv")
        }
        // Nor do MIPS's branches, traps and moves to other registers.
        Arch::Mips | Arch::Mips64 => {
            let compared = bare.strip_prefix('b').map(|kind| kind.strip_suffix('l').unwrap_or(kind));
            let compared = compared.map(|kind| kind.strip_suffix("a").unwrap_or(kind));
            let branches = ["eq", "ne", "eqz", "nez", "lez", "gtz", "ltz", "gez"];
            let traps = ["teq", "tne", "tge", "tgeu", "tlt", "tltu"];
            compared.is_some_and(|kind| branches.contains(&kind))
                || traps.contains(&bare)
                || matches!(bare, "jr" | "mthi" | "mtlo" | "mtc1" | "dmtc1")
        }
        _ => false,
    };
    // A MIPS store reads its first register (a store-conditional also writes it, with the outcome): a value saved
    // to the stack stays known.
    let mips_store = matches!(arch, Arch::Mips | Arch::Mips64)
        && mnemonic.starts_with('s')
        && !matches!(mnemonic, "sc" | "scd")
        && operands.iter().any(|operand| matches!(operand, Operand::Memory { .. }));
    written.extend(destination.filter(|_| !mips_store && !reads));
    if matches!(arch, Arch::PowerPc | Arch::PowerPc64) && (mnemonic.ends_with('u') || mnemonic.ends_with("ux")) {
        written.extend(operands.iter().filter_map(|operand| match *operand {
            Operand::Memory { base, .. } => Some(base),
            _ => None,
        }));
    }
    written
}

#[cfg(test)]
mod width_tests {
    use super::*;

    #[test]
    fn real_pilots_have_no_capstone_native_register_facts() {
        for arch in Arch::ALL.into_iter().skip(14) {
            let width = native_register_width(arch);
            assert_eq!(width, None, "{arch}");
            assert_eq!(wrap_native(u64::MAX, width), None);
        }
    }

    #[test]
    fn missing_register_width_does_not_preserve_a_guessed_64_bit_value() {
        assert_eq!(wrap_native(u64::MAX, None), None);
        assert_eq!(wrap_native(u64::MAX, Some(TargetWidth::Bits32)), Some(u64::from(u32::MAX)));
        assert_eq!(wrap_native(u64::MAX, Some(TargetWidth::Bits64)), Some(u64::MAX));
    }

    #[test]
    fn unknown_register_width_withholds_gp_and_clears_stale_calculations() {
        let mut tracker = Tracker {
            arch: Arch::Mips,
            register_width: None,
            known: vec![(1, Value { value: 0x1234, address: true, site: None })],
            global_pointer: Some((2, 0x2000)),
            got: None,
            forget_after: Some(1),
            called_at: None,
            link: None,
            count_register: None,
            table_base: None,
            returned: None,
            entry_register: None,
            callee_saved: Vec::new(),
            stack_registers: Vec::new(),
            sticky: Vec::new(),
            at_entry: None,
            slots: Vec::new(),
            base_access: None,
            offset_site: None,
            stepped: 0,
            gp_slots: Vec::new(),
            run_killed: Vec::new(),
            pending_last_use: None,
        };
        assert!(tracker.get(1).is_none());
        assert!(tracker.get(2).is_none());
        let found = tracker.step("lw", &[Operand::Memory { base: 2, index: 0, disp: 8 }], &[1], 0x1000, false);
        assert_eq!(found, Found::default());
        assert!(tracker.known.is_empty());
        assert_eq!(tracker.forget_after, None);
    }

    #[test]
    fn known_native_gp_is_not_truncated_before_the_original_arithmetic() {
        let tracker = Tracker {
            arch: Arch::Mips,
            register_width: Some(TargetWidth::Bits32),
            known: Vec::new(),
            global_pointer: Some((2, u64::MAX)),
            got: None,
            forget_after: None,
            called_at: None,
            link: None,
            count_register: None,
            table_base: None,
            returned: None,
            entry_register: None,
            callee_saved: Vec::new(),
            stack_registers: Vec::new(),
            sticky: Vec::new(),
            at_entry: None,
            slots: Vec::new(),
            base_access: None,
            offset_site: None,
            stepped: 0,
            gp_slots: Vec::new(),
            run_killed: Vec::new(),
            pending_last_use: None,
        };
        assert_eq!(tracker.get(2).unwrap().value, u64::MAX);
        assert_eq!(tracker.wrap(u64::MAX), Some(u64::from(u32::MAX)));
    }
}
