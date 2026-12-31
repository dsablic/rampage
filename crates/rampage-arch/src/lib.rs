pub mod a64;
pub mod aarch32;
pub mod assemble;
pub mod bytes;
mod code_modes;
mod cs;
mod flow;
pub mod hex;
pub mod ir;
mod m68k;
mod mips;
mod mips16;
pub mod moves;
mod mrs;
mod operand;
pub mod registers;
mod switches;
pub mod system_call;
mod track;
mod x86;
mod xtensa;

use serde::{Deserialize, Serialize};

pub use operand::{MemoryOperand, OperandEvidence, OperandKind};
pub use x86::entry::{EntryStep, X86Entry, x86_padding};
pub use xtensa::XtensaDisassembler;
pub use xtensa::entry::XtensaEntry;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Arch {
    X86,
    X86_64,
    Aarch64,
    /// 32-bit ARM, in both the A32 and T32 (Thumb) instruction sets.
    Arm,
    Mips,
    Mips64,
    PowerPc,
    PowerPc64,
    Riscv32,
    Riscv64,
    Sparc,
    Sparc64,
    S390x,
    M68k,
    Msp430,
    Avr8,
    Mos6502,
    Mc6805,
    I8051,
    Pic16,
    Sh2,
    V850,
    Tricore,
    Xtensa,
    Z80,
    Hcs12,
    Cr16c,
    Ebpf,
    Loongarch64,
    Hexagon,
}

/// Each architecture's name, followed by the other spellings it is known by.
const NAMES: [(Arch, &[&str]); 30] = [
    (Arch::X86, &["x86", "i386", "i686"]),
    (Arch::X86_64, &["x86_64", "x64", "amd64"]),
    (Arch::Aarch64, &["aarch64", "arm64"]),
    (Arch::Arm, &["arm", "arm32", "armv7"]),
    (Arch::Mips, &["mips", "mips32"]),
    (Arch::Mips64, &["mips64"]),
    (Arch::PowerPc, &["powerpc", "ppc", "ppc32"]),
    (Arch::PowerPc64, &["powerpc64", "ppc64"]),
    (Arch::Riscv32, &["riscv32", "rv32"]),
    (Arch::Riscv64, &["riscv64", "rv64"]),
    (Arch::Sparc, &["sparc"]),
    (Arch::Sparc64, &["sparc64", "sparcv9"]),
    (Arch::S390x, &["s390x", "systemz"]),
    (Arch::M68k, &["m68k"]),
    (Arch::Msp430, &["msp430"]),
    (Arch::Avr8, &["avr8"]),
    (Arch::Mos6502, &["mos6502", "6502"]),
    (Arch::Mc6805, &["mc6805", "6805"]),
    (Arch::I8051, &["i8051", "8051", "mcs51"]),
    (Arch::Pic16, &["pic16", "pic-16"]),
    (Arch::Sh2, &["sh2", "sh-2"]),
    (Arch::V850, &["v850"]),
    (Arch::Tricore, &["tricore"]),
    (Arch::Xtensa, &["xtensa"]),
    (Arch::Z80, &["z80"]),
    (Arch::Hcs12, &["hcs12", "hcs-12"]),
    (Arch::Cr16c, &["cr16c"]),
    (Arch::Ebpf, &["ebpf", "bpf"]),
    (Arch::Loongarch64, &["loongarch64", "loongarch"]),
    (Arch::Hexagon, &["hexagon"]),
];

impl Arch {
    pub const ALL: [Arch; 30] = {
        let mut all = [Arch::X86; 30];
        let mut index = 0;
        while index < NAMES.len() {
            all[index] = NAMES[index].0;
            index += 1;
        }
        all
    };

    /// Legacy architecture default, not a compiler-specific C layout or code-space bound.
    pub fn default_pointer_size(self) -> Option<u8> {
        match self {
            Arch::X86
            | Arch::Arm
            | Arch::Mips
            | Arch::PowerPc
            | Arch::Riscv32
            | Arch::Sparc
            | Arch::M68k
            | Arch::Xtensa => Some(4),
            Arch::X86_64
            | Arch::Aarch64
            | Arch::Mips64
            | Arch::PowerPc64
            | Arch::Riscv64
            | Arch::Sparc64
            | Arch::S390x => Some(8),
            Arch::Msp430
            | Arch::Avr8
            | Arch::Mos6502
            | Arch::Mc6805
            | Arch::I8051
            | Arch::Pic16
            | Arch::Sh2
            | Arch::V850
            | Arch::Tricore
            | Arch::Z80
            | Arch::Hcs12
            | Arch::Cr16c
            | Arch::Ebpf
            | Arch::Loongarch64
            | Arch::Hexagon => None,
        }
    }

    /// Machine address calculation width of the existing native architectures, not a C ABI or profile bound.
    pub fn native_address_width(self) -> Option<TargetWidth> {
        match self {
            Arch::X86
            | Arch::Arm
            | Arch::Mips
            | Arch::PowerPc
            | Arch::Riscv32
            | Arch::Sparc
            | Arch::M68k
            | Arch::Xtensa => Some(TargetWidth::Bits32),
            Arch::X86_64
            | Arch::Aarch64
            | Arch::Mips64
            | Arch::PowerPc64
            | Arch::Riscv64
            | Arch::Sparc64
            | Arch::S390x => Some(TargetWidth::Bits64),
            Arch::Msp430
            | Arch::Avr8
            | Arch::Mos6502
            | Arch::Mc6805
            | Arch::I8051
            | Arch::Pic16
            | Arch::Sh2
            | Arch::V850
            | Arch::Tricore
            | Arch::Z80
            | Arch::Hcs12
            | Arch::Cr16c
            | Arch::Ebpf
            | Arch::Loongarch64
            | Arch::Hexagon => None,
        }
    }

    /// Optional legacy default, not a compiler-specific C layout or a code-space bound.
    pub fn pointer_size(self) -> Option<u8> {
        self.default_pointer_size()
    }

    /// Instructions executed after a branch before it takes effect (MIPS and SPARC delay slots).
    pub fn delay_slots(self) -> u8 {
        match self {
            Arch::Mips | Arch::Mips64 | Arch::Sparc | Arch::Sparc64 => 1,
            _ => 0,
        }
    }

    fn names(self) -> &'static [&'static str] {
        NAMES.iter().find(|(arch, _)| *arch == self).map_or(&[], |(_, names)| names)
    }
}

impl std::str::FromStr for Arch {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.to_ascii_lowercase();
        NAMES.iter().find(|(_, names)| names.contains(&text.as_str())).map(|(arch, _)| *arch).ok_or_else(|| {
            let known: Vec<&str> = NAMES.iter().map(|(_, names)| names[0]).collect();
            format!("unknown architecture {text:?}; expected one of {}", known.join(", "))
        })
    }
}

impl std::fmt::Display for Arch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.names()[0])
    }
}

/// What a decoder needs to know about the code it reads, beyond the architecture.
#[derive(Debug, Clone)]
pub struct Target {
    pub arch: Arch,
    /// The byte order of instructions (little-endian in ARM BE8 images, whose data is big-endian).
    pub big_endian: bool,
    /// The byte order of data, such as literal pools within code.
    pub data_big_endian: bool,
    /// The sorted address ranges that hold code in the alternate instruction set: Thumb (T32) on ARM, MIPS16e on
    /// MIPS (when [`Target::mips16`] is set).
    pub thumb: std::sync::Arc<[std::ops::Range<u64>]>,
    /// The value the ABI keeps in its global-pointer register (MIPS `$gp`, PowerPC64 `r2`, RISC-V `gp`), through
    /// which position-independent code reaches its GOT and data.
    pub global_pointer: Option<u64>,
    /// The global offset table's contents, which position-independent code loads addresses from.
    pub got: Option<Got>,
    /// ARM only: an ARMv6-M/ARMv7-M(E) processor. All its code is Thumb, there is no A32 state to switch to, and
    /// A-profile-only instructions are UNDEFINED while the M-profile system-register moves decode.
    pub m_profile: bool,
    /// ARM only: the sorted addresses of `bl` instructions that are jumps. Thumb-1 code has no other jump that reaches
    /// further than 2 KiB; it overwrites `lr`, which the function has saved, and nothing returns.
    pub far_jumps: std::sync::Arc<[u64]>,
    /// ARM only: the routines of the compiler's library that dispatch a Thumb-1 switch, sorted by address.
    pub switch_helpers: std::sync::Arc<[(u64, SwitchHelper)]>,
    /// MIPS only: the image may hold MIPS16e code, which odd code addresses, `jalx` and [`Target::thumb`] select.
    /// Without it, `jalx` targets are not followed (a microMIPS image, a Raw MIPS image).
    pub mips16: bool,
    /// PowerPC64 only: the sorted addresses of functions with a second entry 8 bytes on (the ELFv2 ABI), which calls
    /// from code with the same table of contents use.
    pub local_entries: std::sync::Arc<[u64]>,
}

/// The distance from a PowerPC64 function's first entry to its second.
pub const LOCAL_ENTRY: u64 = 8;

/// A libgcc routine (`__gnu_thumb1_case_*`) that Thumb-1 code built for size calls with a switch's index in `r0` and the
/// table of case offsets right after the `bl`. It returns to the case, so the call is an indirect jump.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwitchHelper {
    /// `__gnu_thumb1_case_sqi`
    SignedBytes,
    /// `__gnu_thumb1_case_uqi`
    Bytes,
    /// `__gnu_thumb1_case_shi`
    SignedHalves,
    /// `__gnu_thumb1_case_uhi`
    Halves,
    /// `__gnu_thumb1_case_si`
    Words,
}

/// Pointer-sized entries starting at `address`, as stored in the file (before dynamic relocation).
#[derive(Debug, Clone)]
pub struct Got {
    pub address: u64,
    pub entries: std::sync::Arc<[u64]>,
    /// MIPS only: the local entries, indices `2..local_entries` after the two the dynamic linker reserves. Their
    /// stored values are link-time addresses even when zero (the first 64 KiB page of a PIE), where an import's
    /// entry holds zero or a lazy-binding stub. All entries of a statically linked program. Zero elsewhere.
    pub local_entries: usize,
}

impl Got {
    pub fn entry(&self, address: u64, pointer_size: u8) -> Option<u64> {
        self.entries.get(self.index(address, pointer_size)?).copied()
    }

    fn index(&self, address: u64, pointer_size: u8) -> Option<usize> {
        let offset = address.checked_sub(self.address)?;
        if offset % u64::from(pointer_size) != 0 {
            return None;
        }
        usize::try_from(offset / u64::from(pointer_size)).ok()
    }

    /// Whether the entry at `address` is a MIPS local entry, whose stored value the dynamic linker only moves by
    /// the load bias.
    pub fn is_local(&self, address: u64, pointer_size: u8) -> bool {
        self.index(address, pointer_size).is_some_and(|index| (2..self.local_entries).contains(&index))
    }

    /// The address a load from the entry at `address` yields: its stored value when nonzero, or zero for a MIPS
    /// local entry. `None` for an entry the dynamic linker fills (zero in the file).
    pub fn value(&self, address: u64, pointer_size: u8) -> Option<u64> {
        let index = self.index(address, pointer_size)?;
        let entry = *self.entries.get(index)?;
        (entry != 0 || self.is_local(address, pointer_size)).then_some(entry)
    }
}

impl Target {
    /// A little-endian target with no Thumb code.
    pub fn new(arch: Arch) -> Self {
        Self {
            arch,
            big_endian: false,
            data_big_endian: false,
            thumb: std::sync::Arc::new([]),
            global_pointer: None,
            got: None,
            m_profile: false,
            far_jumps: std::sync::Arc::new([]),
            switch_helpers: std::sync::Arc::new([]),
            mips16: false,
            local_entries: std::sync::Arc::new([]),
        }
    }

    /// The function `address` is the second entry of, or `address`.
    pub(crate) fn first_entry(&self, address: u64) -> u64 {
        let first = address.wrapping_sub(LOCAL_ENTRY);
        if self.local_entries.binary_search(&first).is_ok() { first } else { address }
    }

    /// Whether `address` lies in Thumb code.
    pub fn is_thumb(&self, address: u64) -> bool {
        let index = self.thumb.partition_point(|range| range.start <= address);
        index > 0 && address < self.thumb[index - 1].end
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    Next,
    Jump(u64),
    ConditionalJump(u64),
    Call(u64),
    IndirectJump,
    IndirectCall,
    Return,
    Halt,
    Invalid,
}

/// Serializes as `{"kind": "call", "target": "0x…"}`, with `target` only for direct branches.
impl Serialize for Flow {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let (kind, target) = match *self {
            Flow::Next => ("next", None),
            Flow::Jump(target) => ("jump", Some(target)),
            Flow::ConditionalJump(target) => ("conditional_jump", Some(target)),
            Flow::Call(target) => ("call", Some(target)),
            Flow::IndirectJump => ("indirect_jump", None),
            Flow::IndirectCall => ("indirect_call", None),
            Flow::Return => ("return", None),
            Flow::Halt => ("halt", None),
            Flow::Invalid => ("invalid", None),
        };
        let mut state = serializer.serialize_struct("Flow", 2)?;
        state.serialize_field("kind", kind)?;
        if let Some(target) = target {
            state.serialize_field("target", &format!("{target:#x}"))?;
        } else {
            state.skip_field("target")?;
        }
        state.end()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Insn {
    #[serde(serialize_with = "crate::hex::address")]
    pub address: u64,
    pub len: u8,
    pub flow: Flow,
    /// Absolute address of a memory operand (RIP-relative or absolute displacement), or an address the
    /// instruction forms (`lea`, `adr`, ADRP plus ADD).
    #[serde(serialize_with = "crate::hex::optional_address")]
    pub data_ref: Option<u64>,
    /// The instruction loads from or stores to `data_ref` rather than forming it. Memory accessed is data, even in
    /// a literal pool inside code; only a formed address may be a code pointer.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub accesses: bool,
    /// An address-sized constant that the instruction moves, pushes or loads from a PC-relative literal pool in
    /// read-only memory (ARM `ldr r0, =func`), which may be a pointer. Only callers that know immediates are
    /// meaningful as addresses (images not based at zero) should treat it as one.
    #[serde(serialize_with = "crate::hex::optional_address")]
    pub immediate: Option<u64>,
    /// The call, return or register-indirect jump the instruction makes happens only when a condition holds, so
    /// execution may instead continue at the next instruction: `flow` is then the call, or [`Flow::Next`] for a
    /// return or indirect jump, which may leave the function. Conditional direct jumps are
    /// [`Flow::ConditionalJump`] and leave this unset.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub conditional: bool,
}

/// Most entries a switch jump table is read for; a larger proven bound leaves the jump unresolved.
pub const MAX_JUMP_TABLE_ENTRIES: u64 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetWidth {
    Bits32,
    Bits64,
}

impl TargetWidth {
    pub fn bytes(self) -> u8 {
        match self {
            Self::Bits32 => 4,
            Self::Bits64 => 8,
        }
    }

    pub fn highest_address(self) -> u64 {
        match self {
            Self::Bits32 => u64::from(u32::MAX),
            Self::Bits64 => u64::MAX,
        }
    }
}

/// A switch jump table a register-indirect jump dispatches through, with the index bound that a comparison and
/// conditional branch before it proved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JumpTable {
    /// The bounding comparison. The bound holds only if no other path joins between it and the jump.
    pub guard: u64,
    pub table: u64,
    /// The bytes of an entry, or 0 when the table is code ([`JumpTable::is_code`]).
    pub entry_size: u8,
    /// The bound plus one, at most [`MAX_JUMP_TABLE_ENTRIES`].
    pub entries: u64,
    /// Whether entries are sign-extended.
    pub signed: bool,
    /// Targets are `base + (entry << shift)`, or the entry itself when there is no base.
    pub base: Option<u64>,
    pub shift: u8,
    /// Instruction alignment every target must have; with [`JumpTable::isa_bit`], the mode bit 0 selects decides
    /// instead (2 bytes when it is set, 4 when it is clear).
    pub alignment: u64,
    /// The width of the target address calculation, independent of the table entry size.
    pub target_width: TargetWidth,
    /// Bit 0 of a computed target selects the instruction set (MIPS16e beside MIPS32) and is not part of the
    /// address: it is cleared before the alignment check, which then asks 2-byte alignment of the alternate set's
    /// targets and 4-byte alignment of the others, and [`JumpTable::target_mode`] reports it.
    pub isa_bit: bool,
    /// No comparison bounds the index, as before a computed `goto` or in Rust's `match` of an enum: `entries` is only
    /// what its width or a mask of it allows, and the table may end sooner.
    pub open_ended: bool,
}

impl JumpTable {
    /// Whether the jump goes into a row of branch instructions, one per case, from `table` (A32 `add pc, pc, Rm, lsl
    /// #2`). There is nothing to read: a target is the address of such a branch, `index << shift` past `table`.
    pub fn is_code(&self) -> bool {
        self.entry_size == 0
    }

    /// The address of entry `index`.
    pub fn slot(&self, index: u64) -> Option<u64> {
        let offset = if self.is_code() {
            index.checked_mul(1u64.checked_shl(self.shift.into())?)?
        } else {
            index.checked_mul(u64::from(self.entry_size))?
        };
        self.table.checked_add(offset)
    }

    /// The target entry `index` selects and the mode it says the target runs in, if it says, with table memory read
    /// through `read` (address, size).
    pub fn entry(&self, index: u64, read: impl FnOnce(u64, u8) -> Option<u64>) -> Option<(u64, Option<bool>)> {
        let slot = self.slot(index)?;
        if self.is_code() {
            return Some((slot, None));
        }
        let raw = read(slot, self.entry_size)?;
        Some((self.target(raw)?, self.target_mode(raw)))
    }

    /// The target an entry whose raw, zero-extended value is `raw` selects, if it is aligned.
    pub fn target(&self, raw: u64) -> Option<u64> {
        let target = self.computed(raw)?;
        // MIPS16e and Thumb code is halfword aligned, MIPS32 and A32 code word aligned.
        let (target, alignment) = match self.isa_bit {
            true if target & 1 == 1 => (target & !1, 2),
            true => (target, 4),
            false => (target, self.alignment.max(1)),
        };
        target.is_multiple_of(alignment).then_some(target)
    }

    /// For a table whose targets carry an ISA bit, the mode the entry `raw` selects (`true` for the alternate set,
    /// MIPS16e); `None` otherwise.
    pub fn target_mode(&self, raw: u64) -> Option<bool> {
        self.isa_bit.then(|| self.computed(raw).map(|target| target & 1 == 1)).flatten()
    }

    /// The target address `raw` computes, before its ISA bit is cleared and its alignment checked.
    fn computed(&self, raw: u64) -> Option<u64> {
        let bits = u32::from(self.entry_size) * 8;
        let value = if self.signed && bits < 64 { ((raw << (64 - bits)) as i64 >> (64 - bits)) as u64 } else { raw };
        let target = match self.base {
            Some(base) => base.wrapping_add(value.checked_shl(self.shift.into())?),
            None => value,
        };
        Some(match self.target_width {
            TargetWidth::Bits32 => target & 0xffff_ffff,
            TargetWidth::Bits64 => target,
        })
    }
}

/// How a load or store reached its address through a base register that an earlier instruction of the same
/// straight-line run set to a known address: a literal-pool load (`ldr r1, =0x20001234`), a MOVW/MOVT pair, an
/// `adr`, or a completed address pair (MIPS `lui`/`addiu`). The access is at `base` plus an immediate offset, which
/// is how code reaches a field of a structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct BaseAccess {
    /// The instruction that put `base` in the register.
    #[serde(serialize_with = "crate::hex::address")]
    pub site: u64,
    #[serde(serialize_with = "crate::hex::address")]
    pub base: u64,
    /// A store rather than a load.
    pub write: bool,
    /// Bytes accessed.
    pub width: u8,
}

/// What a decoder's run has proven about registers at one point (known addresses, bounded indices, copies,
/// loaded table entries), for carrying across joins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterFacts(Facts);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Facts {
    X86(Box<x86::switch::Registers>),
    A64(Box<a64::flow::Addresses>),
    Xtensa(Box<xtensa::Registers>),
    Aarch32(Box<aarch32::Aarch32Registers>),
    Switches(Box<switches::Registers>),
}

impl RegisterFacts {
    fn xtensa(registers: xtensa::Registers) -> Self {
        RegisterFacts(Facts::Xtensa(Box::new(registers)))
    }

    fn aarch32(registers: aarch32::Aarch32Registers) -> Self {
        RegisterFacts(Facts::Aarch32(Box::new(registers)))
    }

    fn switches(registers: switches::Registers) -> Self {
        RegisterFacts(Facts::Switches(Box::new(registers)))
    }

    /// Whether these are the facts of a decoder that knows a table only with the bound of its index.
    pub fn bounds_every_table(&self) -> bool {
        self.switch_registers().is_some()
    }

    fn switch_registers(&self) -> Option<&switches::Registers> {
        match &self.0 {
            Facts::Switches(registers) => Some(registers),
            _ => None,
        }
    }

    fn aarch32_registers(&self) -> Option<&aarch32::Aarch32Registers> {
        match &self.0 {
            Facts::Aarch32(registers) => Some(registers),
            _ => None,
        }
    }

    /// Whether these facts carry the register bases that loads and stores reach structure fields through
    /// ([`Disassembler::base_access`]), so following them across joins can find more.
    pub fn carries_bases(&self) -> bool {
        matches!(self.0, Facts::Aarch32(_))
    }

    /// Whether any register holds a base that loads and stores can reach fields through.
    pub fn has_bases(&self) -> bool {
        self.aarch32_registers().is_some_and(aarch32::Aarch32Registers::has_bases)
    }

    fn xtensa_registers(&self) -> Option<xtensa::Registers> {
        match &self.0 {
            Facts::Xtensa(registers) => Some(**registers),
            _ => None,
        }
    }

    /// What holds on both of two paths that join.
    pub fn meet(&self, other: &Self) -> Self {
        match (&self.0, &other.0) {
            (Facts::X86(a), Facts::X86(b)) => RegisterFacts(Facts::X86(Box::new(a.meet(b)))),
            (Facts::A64(a), Facts::A64(b)) => RegisterFacts(Facts::A64(Box::new(a.meet(b)))),
            (Facts::Xtensa(a), Facts::Xtensa(b)) => RegisterFacts(Facts::Xtensa(Box::new(xtensa::meet(a, b)))),
            (Facts::Aarch32(a), Facts::Aarch32(b)) => RegisterFacts(Facts::Aarch32(Box::new(a.meet(b)))),
            (Facts::Switches(a), Facts::Switches(b)) => RegisterFacts::switches(switches::meet(a, b)),
            // Facts from different decoders share nothing.
            _ => RegisterFacts(Facts::X86(Box::default())),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DecodeGateReason {
    IncompletePcode,
    InternalPcodeBranch,
    MultipleExits,
    UnsupportedTargetSpace,
    UserDefinedOperation,
    DelaySlotAggregation,
    MalformedPcode,
    ContextMediatedFlow,
    ProcessorHelperRequired,
}

/// Valid instruction whose successors this backend cannot establish. Not an invalid opcode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DecodeGate {
    pub backend: &'static str,
    pub profile: &'static str,
    #[serde(serialize_with = "crate::hex::address")]
    pub address: u64,
    pub reason: DecodeGateReason,
}

pub trait Disassembler {
    /// Metadata for the last decoded valid instruction, even if its legacy flow is `Invalid`.
    /// Copy immediately after decode: another decode, format, reset or join may replace it.
    /// A gate forbids successors and noreturn inference; absence does not prove typed operands.
    fn decode_gate(&self) -> Option<DecodeGate> {
        None
    }

    /// Decoder-native evidence for exactly one complete instruction, without changing decoder state.
    /// `bytes` must contain the whole instruction and no trailing bytes. `None` means invalid,
    /// incomplete, or unsupported evidence, not proof that the instruction has no operands.
    /// Indices are zero-based in native Intel / preferred A64 explicit operand order; unsupported
    /// operands retain their indices rather than causing later operands to be renumbered.
    fn operands(&self, _bytes: &[u8], _address: u64) -> Option<Vec<OperandEvidence>> {
        None
    }

    /// Whether code calls functions of its own program, or imports, through a register that an earlier block may have
    /// loaded: worth following the register facts across blocks for.
    fn calls_through_registers(&self) -> bool {
        false
    }

    /// Decodes one instruction. Undecodable bytes yield a `Flow::Invalid` instruction.
    ///
    /// Decoders may carry state from one instruction to the next within a straight-line run (AArch64 builds
    /// addresses from ADRP plus ADD or a load); call [`Disassembler::reset`] wherever control flow joins.
    fn decode(&mut self, bytes: &[u8], address: u64) -> Insn;
    /// Decodes with access to trusted, immutable pointer-sized memory values.
    fn decode_with_memory(&mut self, bytes: &[u8], address: u64, _read: &dyn Fn(u64, u8) -> Option<u64>) -> Insn {
        self.decode(bytes, address)
    }
    /// Forgets state carried between instructions, such as AArch64 ADRP pages.
    fn reset(&mut self) {}
    /// Forgets what a straight-line run proved about registers where another path joins it, before decoding the
    /// instruction there. How the run decodes (such as its instruction-set mode) carries on.
    fn join(&mut self) {
        self.reset();
    }
    /// Starts an independent exploration, including restoring its initial memory assumptions.
    /// Block-level resets keep memory invalidation from stores/calls already observed within that exploration.
    fn begin_run(&mut self) {
        self.reset();
    }
    /// Starts exploring the function whose entry is `entry`, as [`Disassembler::begin_run`]. When the first
    /// instruction decoded is the entry, a decoder may assume the ABI's state there: MIPS `$t9` holds the function's
    /// address. Only callers that decode from a real function entry call this; a run from a block uses `begin_run`.
    fn begin_function(&mut self, _entry: u64) {
        self.begin_run();
    }
    /// Applies instruction-set modes learned from branches, before exploring another block.
    fn set_code_modes(&mut self, _modes: &[(u64, bool)]) {}
    /// [`Disassembler::set_code_modes`] with modes shared by many decoders, which a decoder that keeps modes holds
    /// without copying. A decoder that keeps modes, or wraps one, overrides it: the default copies the map on every
    /// call, which a discovery round makes once per function start.
    fn set_shared_code_modes(&mut self, modes: &std::sync::Arc<std::collections::BTreeMap<u64, bool>>) {
        let modes: Vec<(u64, bool)> = modes.iter().map(|(&at, &mode)| (at, mode)).collect();
        self.set_code_modes(&modes);
    }
    /// Records the instruction-set mode at `address` that a resolved switch table's entry selects with its ISA bit
    /// ([`JumpTable::target_mode`]), once every entry of the table is valid. Modes learned from branches stay.
    fn learn_code_mode(&mut self, _address: u64, _mode: bool) {}
    /// Decodes the instruction at `address` in `mode` (as [`Disassembler::learn_code_mode`] names it) without
    /// keeping that mode, to validate a switch table's entry before the table is accepted. A mode already known at
    /// `address` wins, as it would for `learn_code_mode`.
    fn decode_with_mode(&mut self, bytes: &[u8], address: u64, _mode: bool) -> Insn {
        self.decode(bytes, address)
    }
    /// ARM instruction-set modes learned at code addresses (`true` means Thumb).
    fn code_modes(&self) -> Vec<(u64, bool)> {
        Vec::new()
    }
    fn instruction_mode(&self) -> Option<bool> {
        None
    }
    fn code_mode_at(&self, _address: u64) -> Option<bool> {
        None
    }
    fn resolved_flow(&self) -> Option<Flow> {
        None
    }
    /// For the load or store just decoded, the base register's origin when its address (the instruction's
    /// `data_ref`) is a known base plus an immediate offset. Never for a stack- or PC-relative access.
    fn base_access(&self) -> Option<BaseAccess> {
        None
    }
    /// For an instruction just decoded that adds a constant to its own address, the instruction that loaded the
    /// constant: an offset, though its value may look like an address.
    fn offset_site(&self) -> Option<u64> {
        None
    }
    /// The address, formed from the code's own, that the instruction just decoded loads from by an index or into
    /// several registers: a table or constants, which `data_ref` leaves out.
    fn loaded_base(&self) -> Option<u64> {
        None
    }
    /// For the register-indirect jump just decoded, the code address its register was formed from: the target
    /// itself, or the base a switch adds its jump-table offset to.
    fn indirect_jump_base(&self) -> Option<u64> {
        None
    }
    /// For the instruction just decoded, the [`SwitchHelper`] it calls, which returns to a case of the switch.
    fn switch_helper(&self) -> Option<u64> {
        None
    }
    /// For the register-indirect jump just decoded, the bounded switch table its register was loaded from. Its
    /// entries are not read or validated.
    fn jump_table(&self) -> Option<JumpTable> {
        None
    }
    /// Whether the instruction just decoded jumps through a table under a condition, and otherwise goes on to the
    /// default (A32 `addls pc, pc, rN, lsl #2`), whether or not its bound is known.
    fn conditional_dispatch(&self) -> bool {
        false
    }
    /// Whether the instruction `bytes` at `address` puts the stack pointer aside, as `__builtin_setjmp` does beside the
    /// address it resumes at: stores it or, on AArch64, copies it to be stored. x86, ARM and MIPS tell.
    fn saves_stack_pointer(&self, _bytes: &[u8], _address: u64) -> bool {
        false
    }
    /// Whether the instruction `bytes` at `address` changes the stack pointer. Only x86 tells, where arguments are
    /// pushed; elsewhere they are stored below a stack pointer that stays.
    fn moves_stack_pointer(&self, _bytes: &[u8], _address: u64) -> bool {
        false
    }
    /// What the run has proven about registers on the fall-through path of the instruction just decoded, or `None`
    /// when this decoder cannot carry its facts across joins.
    fn facts(&self) -> Option<RegisterFacts> {
        None
    }
    /// What the run has proven about registers where the conditional branch just decoded is taken.
    fn taken_facts(&self) -> Option<RegisterFacts> {
        self.facts()
    }
    /// Continues the run from `facts`, which must hold on every path into the next instruction decoded. Facts from
    /// another kind of decoder say nothing, so the run forgets what it proved, as at a join.
    fn assume(&mut self, _facts: &RegisterFacts) {}
    /// Instructions executed after a branch before it takes effect (MIPS and SPARC delay slots).
    fn delay_slots(&self) -> u8 {
        0
    }
    /// The delay slots of the transfer just decoded, where they differ by instruction (MIPS16e branches and compact
    /// jumps have none, its other jumps one); `None` means [`Disassembler::delay_slots`].
    fn instruction_delay_slots(&self) -> Option<u8> {
        None
    }
    /// Renders one instruction as assembly text.
    fn format(&mut self, bytes: &[u8], address: u64) -> String;
}

/// Whether `bytes` start with a MIPS16e instruction rampage decodes (an `EXTEND` prefix with its instruction counts
/// as one), as a check that a candidate MIPS16e function pointer points at code.
pub fn decodes_as_mips16(bytes: &[u8], big_endian: bool) -> bool {
    mips16::decode(bytes, 0, big_endian, None).is_some()
}

#[derive(Debug, Clone, Copy, thiserror::Error)]
#[error("unsupported architecture: {0}")]
pub struct UnsupportedArch(pub Arch);

pub fn decoder_for(arch: Arch) -> Result<Box<dyn Disassembler>, UnsupportedArch> {
    decoder(&Target::new(arch))
}

/// A decoder for `target`: native ones for x86 (iced-x86), AArch64 and 32-bit ARM (generated from Arm's
/// specification) and little-endian Xtensa, Capstone for the rest.
pub fn decoder(target: &Target) -> Result<Box<dyn Disassembler>, UnsupportedArch> {
    match target.arch {
        Arch::X86 => Ok(Box::new(x86::X86Disassembler::new(32))),
        Arch::X86_64 => Ok(Box::new(x86::X86Disassembler::new(64))),
        Arch::Aarch64 => Ok(Box::new(a64::A64Disassembler::default())),
        Arch::Arm => Ok(Box::new(aarch32::Aarch32Disassembler::new(target))),
        Arch::Xtensa if !target.big_endian => Ok(Box::new(xtensa::XtensaDisassembler::new())),
        Arch::Mips if target.mips16 => Ok(Box::new(mips::MipsDisassembler::new(target)?)),
        _ => cs::CapstoneDisassembler::new(target).map(|decoder| Box::new(decoder) as Box<dyn Disassembler>),
    }
}

#[cfg(test)]
mod width_tests {
    use super::Arch;

    #[test]
    fn native_machine_widths_preserve_the_fourteen_address_bounds() {
        let expected = [4, 8, 8, 4, 4, 8, 4, 8, 4, 8, 4, 8, 8, 4];
        for (arch, bytes) in Arch::ALL.into_iter().take(14).zip(expected) {
            let width = arch.native_address_width().unwrap();
            assert_eq!(width.bytes(), bytes);
            assert_eq!(width.highest_address(), if bytes == 4 { u64::from(u32::MAX) } else { u64::MAX });
        }
    }

    #[test]
    fn optional_defaults_preserve_all_fourteen_legacy_widths() {
        let expected = [4, 8, 8, 4, 4, 8, 4, 8, 4, 8, 4, 8, 8, 4];
        assert_eq!(Arch::ALL.len(), 30);
        for (arch, width) in Arch::ALL.into_iter().take(14).zip(expected) {
            assert_eq!(arch.pointer_size(), Some(width), "{arch}");
            assert_eq!(arch.default_pointer_size(), Some(width), "{arch}");
        }
    }

    #[test]
    fn sleigh_only_identities_have_no_legacy_widths_or_native_decoders() {
        let names = [
            "msp430",
            "avr8",
            "mos6502",
            "mc6805",
            "i8051",
            "pic16",
            "sh2",
            "v850",
            "tricore",
            "z80",
            "hcs12",
            "cr16c",
            "ebpf",
            "loongarch64",
            "hexagon",
        ];
        // Xtensa left this list when it gained a native decoder (ESP32 and ESP8266 firmware).
        assert_eq!(Arch::ALL.len(), 14 + names.len() + 1);
        assert_eq!(Arch::Xtensa.pointer_size(), Some(4));
        assert!(super::decoder_for(Arch::Xtensa).is_ok());
        for (arch, name) in Arch::ALL.into_iter().skip(14).filter(|arch| *arch != Arch::Xtensa).zip(names) {
            assert_eq!(name.parse::<Arch>().unwrap(), arch);
            assert_eq!(arch.to_string(), name);
            assert_eq!(serde_json::to_value(arch).unwrap(), name);
            assert_eq!(arch.pointer_size(), None);
            assert_eq!(arch.default_pointer_size(), None);
            assert_eq!(arch.native_address_width(), None);
            assert_eq!(arch.delay_slots(), 0);
            assert!(super::decoder_for(arch).is_err());
            let mut big = super::Target::new(arch);
            big.big_endian = true;
            assert!(super::decoder(&big).is_err());
        }
        for (alias, arch) in [("6502", Arch::Mos6502), ("8051", Arch::I8051), ("sh-2", Arch::Sh2)] {
            assert_eq!(alias.parse::<Arch>().unwrap(), arch);
        }
        // Family names cover several distinct translators, so they never pick one silently.
        for family in ["superh", "cr16"] {
            assert!(family.parse::<Arch>().is_err(), "{family}");
        }
    }
}
