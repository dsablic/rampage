//! Control flow and address tracking for decoded A32 and T32 instructions, and the AArch32 `Disassembler`.

use crate::flow::Kind;
use crate::mrs::read_u32;
use crate::{BaseAccess, Disassembler, Flow, Got, Insn, Target};
use std::collections::BTreeMap;

use super::operands::label_target;
use super::spec_types::{a32_expand_imm, t32_expand_imm};
use super::{Decoded, ItState, LabelStyle, Set, decode_a32, decode_t32, decode_t32_m, format};

const PC: u64 = 15;
const LR: u64 = 14;
const SP: u64 = 13;

/// How many instructions after a call to the next instruction are searched for a read of the return address.
const LINK_READ_WINDOW: usize = 4;

fn register(decoded: &Decoded, name: &str) -> Option<u64> {
    let operand = decoded.syntax.operands.iter().find(|operand| {
        operand.name.strip_prefix('<').and_then(|name| name.strip_suffix('>')) == Some(name)
            && !operand.fields.is_empty()
    });
    let value = operand
        .map(|operand| decoded.encoding.operand_bits(decoded.word, operand).0)
        .or_else(|| decoded.field(name))?;
    if name == "Rdm" && decoded.encoding.name == "ADD_SP_r_T1" {
        Some(decoded.field("DM").unwrap_or(0) << 3 | value)
    } else {
        Some(value)
    }
}

fn destination(decoded: &Decoded) -> Option<u64> {
    ["Rd", "Rdn", "Rdm"].into_iter().find_map(|name| {
        decoded
            .syntax
            .operands
            .iter()
            .find(|operand| operand.name.strip_prefix('<').and_then(|name| name.strip_suffix('>')) == Some(name))
            .and_then(|_| register(decoded, name))
    })
}

fn loads_register_list(mnemonic: &str) -> bool {
    matches!(mnemonic, "POP" | "LDM" | "LDMIA" | "LDMFD" | "LDMDB" | "LDMIB" | "LDMDA")
}

fn wide_immediate(decoded: &Decoded) -> u64 {
    let f = |name| decoded.field(name).unwrap_or(0);
    let low = if decoded.set == Set::A32 { f("imm12") } else { f("i") << 11 | f("imm3") << 8 | f("imm8") };
    f("imm4") << 12 | low
}

fn unshifted(decoded: &Decoded) -> bool {
    decoded.field("type").is_none_or(|kind| kind == 0)
        && decoded.field("stype").is_none_or(|kind| kind == 0)
        && decoded.field("imm5").is_none_or(|amount| amount == 0)
        && decoded.field("imm3").is_none_or(|amount| amount == 0)
        && decoded.field("imm2").is_none_or(|amount| amount == 0)
        && decoded.field("Rs").is_none_or(|_| decoded.set == Set::T16)
}

/// Whether the instruction executes only under a condition: its own `cond` field or its IT block's.
fn conditional(decoded: &Decoded) -> bool {
    if matches!(decoded.mnemonic(), "CBZ" | "CBNZ") {
        return true;
    }
    let own = decoded.syntax.operands.iter().any(|operand| operand.name == "<c>" && !operand.fields.is_empty());
    match (own, decoded.field("cond")) {
        (true, Some(cond)) => cond < 14,
        _ => decoded.it.condition().is_some_and(|condition| condition < 14),
    }
}

/// The registers an LDM, POP or similar loads, including LR and PC from T32's M and P bits.
fn loaded_registers(decoded: &Decoded) -> u64 {
    let mut list = decoded.field("register_list").unwrap_or(0);
    if decoded.set != Set::A32 {
        if decoded.field("P") == Some(1) {
            list |= 1 << PC;
        }
        if decoded.field("M") == Some(1) {
            list |= 1 << LR;
        }
    }
    if decoded.syntax.operands.iter().any(|operand| operand.name == "<registers_with_pc>") {
        list |= 1 << PC;
    }
    list
}

fn kind(decoded: &Decoded, address: u64) -> Kind {
    let mnemonic = decoded.mnemonic();
    let target = || label_target(decoded, address);
    let rd = destination(decoded);
    match mnemonic {
        "B" => Kind::Jump(target()),
        "BL" | "BLX" if decoded.syntax.operands.iter().any(|operand| operand.name == "<label>") => Kind::Call(target()),
        "BLX" => Kind::Call(None),
        "BX" | "BXJ" if register(decoded, "Rm") == Some(LR) => Kind::Return,
        "BX" | "BXJ" => Kind::Jump(None),
        "CBZ" | "CBNZ" => Kind::Jump(target()),
        "TBB" | "TBH" => Kind::Jump(None),
        _ if loads_register_list(mnemonic) && loaded_registers(decoded) & (1 << PC) != 0 => {
            if mnemonic == "POP" || register(decoded, "Rn") == Some(SP) { Kind::Return } else { Kind::Jump(None) }
        }
        // POP of a single register is a post-indexed load from SP.
        "POP" if register(decoded, "Rt") == Some(PC) => Kind::Return,
        // Pops of PC (`ldr pc, [sp], #4`) return; other loads of PC jump through a table or veneer.
        "LDR" if register(decoded, "Rt") == Some(PC) => {
            if register(decoded, "Rn") == Some(SP) && decoded.field("P") == Some(0) {
                Kind::Return
            } else {
                Kind::Jump(None)
            }
        }
        "MOV" | "MOVS" if rd == Some(PC) => {
            if register(decoded, "Rm") == Some(LR) && unshifted(decoded) {
                Kind::Return
            } else {
                Kind::Jump(None)
            }
        }
        "SUBS"
            if (rd == Some(PC) && register(decoded, "Rn") == Some(LR))
                || decoded.encoding.name.starts_with("SUBS_PC_") =>
        {
            Kind::Return
        }
        _ if rd == Some(PC)
            && matches!(
                mnemonic.trim_end_matches('S'),
                "ADD"
                    | "SUB"
                    | "ORR"
                    | "AND"
                    | "EOR"
                    | "RSB"
                    | "ADC"
                    | "SBC"
                    | "BIC"
                    | "MVN"
                    | "LSL"
                    | "LSR"
                    | "ASR"
                    | "ROR"
                    | "RRX"
            ) =>
        {
            Kind::Jump(None)
        }
        // BKPT and HLT are debugger or semihosting calls, which resume at the next instruction.
        "UDF" => Kind::Halt,
        "ERET" | "RFE" | "RFEIA" | "RFEDA" | "RFEDB" | "RFEIB" => Kind::Return,
        _ => Kind::Next,
    }
}

/// The instruction's flow, with conditions applied: a conditional return or indirect jump falls through. The flag
/// is [`Insn::conditional`].
pub fn flow(decoded: &Decoded, address: u64) -> (Flow, bool) {
    let kind = kind(decoded, address);
    let conditional = conditional(decoded);
    (kind.flow(conditional), kind.is_conditional_transfer(conditional))
}

/// Register values known within a straight-line run: addresses built from literal pools, MOVW/MOVT pairs and
/// PC-relative additions, and the GOT entries loaded through them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Registers {
    values: [Option<Value>; 16],
    /// What they hold on the way to a switch dispatch of several instructions.
    switch: super::switch::WordSwitch,
    /// The registers the instruction being decoded writes, as bits; none between instructions.
    written: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Value {
    value: u64,
    /// Formed from PC (or loaded from the GOT): certainly an address. Other constants only may be.
    address: bool,
    /// The instruction that set a whole address: a literal-pool load, MOVT completing a MOVW, a PC-relative
    /// formation or a GOT load. `None` for small immediates and halves, which are not taken as a base's origin.
    site: Option<u64>,
}

/// What a register holds unless the condition of an instruction that changed it says otherwise.
#[derive(Debug, Clone, Copy)]
enum Perhaps {
    /// The address from before the change.
    Before(u64),
    /// The value it was given, where the condition holds and the flags are still the same.
    Under { condition: u8, value: Value },
}

/// What tracking learned from one instruction.
#[derive(Default)]
struct Found {
    data_ref: Option<u64>,
    /// The instruction loads from or stores to `data_ref` rather than forming it.
    accesses: bool,
    immediate: Option<u64>,
}

impl Registers {
    /// What holds on both of two paths that join: the values they agree on. Two paths that load the same base
    /// (an `if`/`else` that each `ldr r4, =X`) agree on it; its origin is then the lower of their sites.
    pub(crate) fn meet(&self, other: &Self) -> Self {
        let mut values = self.values;
        for (value, other) in values.iter_mut().zip(other.values) {
            *value = match (*value, other) {
                (Some(mine), Some(theirs)) if (mine.value, mine.address) == (theirs.value, theirs.address) => {
                    let site = mine.site.zip(theirs.site).map(|(mine, theirs)| mine.min(theirs));
                    Some(Value { site, ..mine })
                }
                _ => None,
            };
        }
        Registers { values, switch: self.switch.meet(&other.switch), written: 0 }
    }

    /// Whether any register holds a base: a whole address with the site that set it.
    pub(crate) fn has_bases(&self) -> bool {
        self.values.iter().flatten().any(|value| value.site.is_some())
    }

    fn get(&self, register: u64) -> Option<Value> {
        self.values[register as usize & 15]
    }

    /// Records `register`'s new value. SP is never known: a stack address is no structure at a fixed address.
    fn set(&mut self, register: u64, value: Option<Value>) {
        if register < 15 {
            self.written |= 1 << register;
            let value = value.filter(|_| register != SP);
            self.values[register as usize] = value.map(|value| Value { value: value.value & 0xffff_ffff, ..value });
        }
    }
}

pub struct Aarch32Disassembler {
    target: Target,
    /// The IT state for the instruction at the given address, while an IT block lasts.
    it: Option<(u64, ItState)>,
    /// The address last decoded and the IT state it was decoded in, for formatting it afterwards.
    decoded_in: Option<(u64, ItState, bool)>,
    registers: Registers,
    /// For the registers a conditional instruction left unknown.
    perhaps: [Option<Perhaps>; 16],
    modes: crate::code_modes::CodeModes,
    switches: BTreeMap<u64, bool>,
    sequential_mode: Option<(u64, bool)>,
    /// The base-relative access the instruction last decoded made, if any.
    base_access: Option<BaseAccess>,
    offset_site: Option<u64>,
    loaded_base: Option<u64>,
    /// When the instruction last decoded does not fall through: the registers known after it, which the next
    /// instruction decoded does not see. `None` when they are still in `registers`.
    exit_registers: Option<Registers>,
    /// The bound a straight-line run proves for a switch dispatch's index.
    guard: super::switch::Guard,
    /// Whether the instruction last decoded is a switch dispatch under a condition.
    conditional_dispatch: bool,
    /// The table of the switch dispatch last decoded.
    table: Option<crate::JumpTable>,
    /// The switch helper the instruction last decoded calls.
    helper: Option<u64>,
}

impl Aarch32Disassembler {
    /// The instruction that loaded the constant in `register`.
    fn offset_of(&self, register: u64) -> Option<u64> {
        self.registers.get(register).filter(|value| !value.address)?.site
    }

    pub fn new(target: &Target) -> Self {
        Self {
            base_access: None,
            offset_site: None,
            loaded_base: None,
            exit_registers: None,
            target: target.clone(),
            it: None,
            decoded_in: None,
            registers: Registers::default(),
            perhaps: Default::default(),
            modes: crate::code_modes::CodeModes::default(),
            switches: BTreeMap::new(),
            sequential_mode: None,
            guard: super::switch::Guard::default(),
            conditional_dispatch: false,
            table: None,
            helper: None,
        }
    }

    fn is_thumb(&self, address: u64) -> bool {
        // An M-profile processor has no A32 state: nothing switches it.
        if self.target.m_profile {
            return true;
        }
        self.modes
            .get(address)
            .or_else(|| {
                self.sequential_mode
                    .filter(|&(at, _)| {
                        at == address
                            && self.decoded_in.is_some_and(|(previous, _, _)| {
                                self.target.is_thumb(previous) == self.target.is_thumb(address)
                            })
                    })
                    .map(|(_, thumb)| thumb)
            })
            .unwrap_or_else(|| self.target.is_thumb(address))
    }

    fn it_at(&self, address: u64) -> ItState {
        match self.it {
            Some((at, state)) if at == address => state,
            _ => ItState::default(),
        }
    }

    fn halfword(&self, bytes: &[u8], offset: usize) -> Option<u16> {
        let pair: [u8; 2] = bytes.get(offset..offset + 2)?.try_into().ok()?;
        Some(if self.target.big_endian { u16::from_be_bytes(pair) } else { u16::from_le_bytes(pair) })
    }

    /// Whether the code after `call`, a `bl` to the next instruction at the start of `bytes`, takes the return
    /// address in LR as a value (the get-PC idiom `bl 1f; 1: mov r0, lr`) before anything saves, overwrites or
    /// branches: a callee's prologue pushes it instead.
    fn reads_link(&self, bytes: &[u8], call: &Decoded) -> bool {
        let mut offset = usize::from(call.size());
        for _ in 0..LINK_READ_WINDOW {
            let Some(decoded) =
                bytes.get(offset..).and_then(|rest| self.decode_in_mode(rest, call.set, ItState::default()))
            else {
                return false;
            };
            let is_link = |name| register(&decoded, name) == Some(LR);
            let saves = loaded_registers(&decoded) & (1 << LR) != 0;
            if kind(&decoded, 0) != Kind::Next || destination(&decoded) == Some(LR) || is_link("Rt") || saves {
                return false;
            }
            if is_link("Rn") || is_link("Rm") {
                return true;
            }
            offset += usize::from(decoded.size());
        }
        false
    }

    fn decode_at(&self, bytes: &[u8], address: u64, it: ItState) -> Option<Decoded> {
        self.decode_in_mode(bytes, if self.is_thumb(address) { Set::T32 } else { Set::A32 }, it)
    }

    fn decode_in_mode(&self, bytes: &[u8], set: Set, it: ItState) -> Option<Decoded> {
        if self.target.m_profile {
            let first = self.halfword(bytes, 0)?;
            decode_t32_m(first, self.halfword(bytes, 2), it)
        } else if set != Set::A32 {
            let first = self.halfword(bytes, 0)?;
            decode_t32(first, self.halfword(bytes, 2), it)
        } else {
            decode_a32(read_u32(bytes, 0, self.target.big_endian)?)
        }
    }

    /// The minimum instruction size, which is how far undecodable bytes are skipped.
    fn unit(&self, address: u64) -> u8 {
        if self.is_thumb(address) { 2 } else { 4 }
    }

    /// `memory` supplies a literal-pool word outside `bytes` (before the code, or past a short window); words
    /// inside `bytes` are always read from them.
    fn track(
        &mut self,
        decoded: &Decoded,
        address: u64,
        bytes: &[u8],
        memory: &dyn Fn(u64, u8) -> Option<u64>,
    ) -> Found {
        let mut found = Found::default();
        let thumb = decoded.set != Set::A32;
        let pc = address.wrapping_add(if thumb { 4 } else { 8 });
        let name = decoded.encoding.name;
        let mnemonic = decoded.mnemonic();
        let f = |name: &str| decoded.field(name);
        let r = |name: &str| register(decoded, name);
        let rd = destination(decoded);
        let conditional = conditional(decoded);
        let condition = decoded.it.condition().unwrap_or((decoded.word >> 28) as u8);
        let before = self.registers.values;
        let perhaps = self.perhaps;
        // What the same condition gave a register before.
        let given = |register: u64| match perhaps[register as usize & 15] {
            Some(Perhaps::Under { condition: then, value }) if conditional && then == condition => Some(value),
            _ => None,
        };
        let literal = |at: u64| -> Option<u64> {
            // A pool may also lie before the code that reads it.
            match at.checked_sub(address).and_then(|offset| usize::try_from(offset).ok()) {
                Some(offset) if offset < bytes.len() => {
                    read_u32(bytes, offset, self.target.data_big_endian).map(u64::from)
                }
                _ => memory(at, 4).map(|value| value & 0xffff_ffff),
            }
        };
        let read = |registers: &Registers, register: u64| -> Option<Value> {
            if register == PC { Some(Value { value: pc, address: true, site: None }) } else { registers.get(register) }
        };

        // The register written, and its new value when known.
        let mut written: Option<(u64, Option<Value>)> = None;
        if name.starts_with("LDR_l")
            || name.starts_with("LDRD_l")
            || mnemonic.starts_with("VLDR") && f("Rn") == Some(PC)
        {
            if let Some(slot) = label_target(decoded, address) {
                found.data_ref = Some(slot);
                found.accesses = true;
                if name.starts_with("LDR_l") {
                    let value = literal(slot);
                    found.immediate = value;
                    let site = Some(address);
                    written = r("Rt").map(|rt| (rt, value.map(|value| Value { value, address: false, site })));
                }
            }
        } else if name.starts_with("ADR") {
            // A32 `add ip, pc, #a, #12` begins a PLT entry's address; it is not one yet. M-profile code has no PLT,
            // and its `adr r0, #0` forms the address of data placed right after it (a string in the code).
            let partial = is_plt_step(decoded)
                || (!(thumb && self.target.m_profile) && label_target(decoded, address) == Some(pc));
            if let Some(target) = label_target(decoded, address) {
                if !partial {
                    found.data_ref = Some(target);
                }
                written = rd.map(|rd| (rd, Some(Value { value: target, address: true, site: Some(address) })));
            }
        } else if matches!(mnemonic, "MOVW") || name.starts_with("MOV_i_A2") || name.starts_with("MOV_i_T3") {
            let value = wide_immediate(decoded);
            written = rd.map(|rd| (rd, Some(Value { value, address: false, site: None })));
        } else if matches!(name, "MOV_i_T1" | "MOV_i_T2" | "MOVS_i_T2" | "MOV_i_A1" | "MOVS_i_A1") {
            // `movs r1, #64`, `mov.w r1, #0xc80`: a constant a later load or store may use as its address.
            let value = match decoded.set {
                Set::A32 => f("imm12").map(a32_expand_imm),
                Set::T16 => f("imm8"),
                Set::T32 => Some(t32_expand_imm(
                    f("i").unwrap_or(0) << 11 | f("imm3").unwrap_or(0) << 8 | f("imm8").unwrap_or(0),
                )),
            };
            written = rd.map(|rd| (rd, value.map(|value| Value { value, address: false, site: None })));
        } else if mnemonic == "MOVT" {
            let high = wide_immediate(decoded);
            if let Some(rd) = rd {
                let low = self.registers.get(rd).map(|value| value.value & 0xffff);
                let value = low.map(|low| Value { value: high << 16 | low, address: false, site: Some(address) });
                found.immediate = value.map(|value| value.value);
                written = Some((rd, value));
            }
        } else if let Some(add) = immediate_add(decoded) {
            // Add or subtract an immediate to a known base; linker-made PLT entries build addresses so, and Thumb
            // code steps from a literal-pool base to a structure inside it (`adds r3, #0x40`).
            let rn = f("Rn").or_else(|| f("Rdn")).unwrap_or(0);
            let thumb_imm = |expand: bool| {
                let imm = f("i")? << 11 | f("imm3")? << 8 | f("imm8")?;
                Some(if expand { t32_expand_imm(imm) } else { imm })
            };
            let imm = match decoded.set {
                Set::A32 => f("imm12").map(a32_expand_imm),
                Set::T16 => f("imm3").or_else(|| f("imm8")),
                Set::T32 => thumb_imm(!name.ends_with("_T4")),
            };
            // Thumb sums are kept only from a base with an origin, not from plain constants.
            let base = read(&self.registers, rn).filter(|base| decoded.set == Set::A32 || base.site.is_some());
            let value = base.zip(imm).map(|(base, imm)| {
                let value = if add { base.value.wrapping_add(imm) } else { base.value.wrapping_sub(imm) };
                // An offset from PC is formed here; from another base, it keeps that base's origin. A Thumb sum
                // is only taken as a base for loads and stores, never reported as an address formed.
                let site = if rn == PC { Some(address) } else { base.site };
                Value { value, site, address: base.address && decoded.set == Set::A32 }
            });
            written = rd.map(|rd| (rd, value));
        } else if mnemonic == "ADD" && (name.starts_with("ADD_r") || name.starts_with("ADD_SP_r")) {
            // `add r0, pc, r0` and Thumb's `add r0, pc`: a PC-relative offset made an address.
            let (rn, rm) = (r("Rn").or(rd).unwrap_or(0), r("Rm").unwrap_or(0));
            let value = match (rn, rm) {
                (PC, other) | (other, PC) if other != PC && unshifted(decoded) => self
                    .registers
                    .get(other)
                    .or_else(|| given(other))
                    .map(|offset| Value { value: pc.wrapping_add(offset.value), address: true, site: Some(address) }),
                _ => None,
            };
            if let Some(value) = value {
                found.data_ref = Some(value.value & 0xffff_ffff);
                let offset = if rn == PC { rm } else { rn };
                let given = given(offset).filter(|offset| !offset.address).and_then(|offset| offset.site);
                self.offset_site = self.offset_of(offset).or(given);
            }
            written = rd.map(|rd| (rd, value));
        } else if mnemonic == "MOV" && name.starts_with("MOV_r") && unshifted(decoded) {
            written = rd.map(|rd| (rd, r("Rm").and_then(|rm| self.registers.get(rm))));
        } else if mnemonic.starts_with("LDR") || mnemonic.starts_with("STR") {
            // Loads and stores through a known base, with an immediate offset.
            let rn = r("Rn").or_else(|| {
                decoded
                    .syntax
                    .tokens
                    .iter()
                    .any(|token| matches!(token, crate::mrs::Token::Text(text) if text.contains("[SP")))
                    .then_some(SP)
            });
            if let Some(index) = f("Rm") {
                match rn {
                    // `ldr r0, [pc, r0]`.
                    Some(PC) => self.offset_site = self.offset_of(index),
                    Some(rn) => {
                        let table = self.registers.get(rn).filter(|base| base.address);
                        self.loaded_base = table.map(|base| base.value & 0xffff_ffff);
                    }
                    None => {}
                }
            }
            if let Some(base) = rn.and_then(|rn| read(&self.registers, rn)) {
                let imm = f("imm12")
                    .or_else(|| f("imm8"))
                    .or_else(|| f("imm5"))
                    .or_else(|| Some(f("imm4H")? << 4 | f("imm4L")?));
                let indexed = f("P") != Some(0);
                if let (Some(imm), true, None) = (imm, indexed, f("Rm")) {
                    let scale = match decoded.set {
                        Set::T16 if matches!(mnemonic, "LDR" | "STR") => 4,
                        Set::T16 if matches!(mnemonic, "LDRH" | "STRH") => 2,
                        Set::T32 if f("imm8").is_some() && matches!(mnemonic, "LDRD" | "STRD" | "LDREX" | "STREX") => 4,
                        _ => 1,
                    };
                    let offset = imm * scale;
                    let at = if f("U") == Some(0) {
                        base.value.wrapping_sub(offset)
                    } else {
                        base.value.wrapping_add(offset)
                    };
                    found.data_ref = Some(at & 0xffff_ffff);
                    found.accesses = true;
                    // Stack slots are not fields of a structure at a known address.
                    if let Some(site) = base.site.filter(|_| !matches!(rn, Some(SP | PC))) {
                        self.base_access = Some(BaseAccess {
                            site,
                            base: base.value,
                            write: mnemonic.starts_with("STR"),
                            width: access_width(mnemonic),
                        });
                    }
                    if mnemonic == "LDR" {
                        let entry =
                            self.target.got.as_ref().and_then(|got: &Got| got.entry(at, 4)).filter(|&entry| entry != 0);
                        written = r("Rt")
                            .map(|rt| (rt, entry.map(|value| Value { value, address: true, site: Some(address) })));
                    }
                }
            }
            if mnemonic.starts_with("LDR") && written.is_none() {
                written = r("Rt").map(|rt| (rt, None));
            }
        } else if let Some(rd) = rd {
            written = Some((rd, None));
        }

        // `vld1.64 {d16, d17}, [r1]` and `ldm r1, {r2, r3}` after `adr r1, …`: constants kept in the code.
        if (mnemonic.starts_with("VLD") || mnemonic.starts_with("LDM"))
            && self.loaded_base.is_none()
            && let Some(rn) = r("Rn").filter(|&rn| rn != PC)
        {
            let base = self.registers.get(rn).filter(|base| base.address);
            self.loaded_base = base.map(|base| base.value & 0xffff_ffff);
        }
        // Data is loaded there, whatever a conditional instruction has added to the address since.
        if (mnemonic.contains("LD") || mnemonic.contains("ST"))
            && self.loaded_base.is_none()
            && let Some(Some(Perhaps::Before(address))) = r("Rn").map(|rn| perhaps[rn as usize & 15])
        {
            self.loaded_base = Some(address);
        }
        let mut new = None;
        let core_transfer = decoded
            .syntax
            .operands
            .iter()
            .find(|operand| {
                operand.name.starts_with("<R") || operand.name.starts_with("<S") || operand.name.starts_with("<D")
            })
            .is_some_and(|operand| matches!(operand.name, "<Rt>" | "<Rt2>"));
        for operand in decoded.syntax.operands {
            let Some(name) = operand.name.strip_prefix('<').and_then(|name| name.strip_suffix('>')) else {
                continue;
            };
            if !matches!(name, "Rd" | "Rdn" | "Rdm" | "RdLo" | "RdHi" | "Rt" | "Rt2") {
                continue;
            }
            if matches!(name, "Rt" | "Rt2")
                && (mnemonic.starts_with("ST")
                    || mnemonic.starts_with("VST")
                    || mnemonic.starts_with("MCR")
                    || mnemonic == "PUSH"
                    || matches!(mnemonic, "VMSR" | "VDUP")
                    || mnemonic == "VMOV" && !core_transfer)
            {
                continue;
            }
            if let Some(register) = register(decoded, name) {
                self.registers.set(register, None);
            }
        }
        // A formed address is reported once complete: not halfway (PC itself, MOVW before MOVT).
        if let Some((register, value)) = written {
            new = value.map(|value| (register, value));
            let value = value.filter(|_| !conditional);
            if let Some(value) = value
                && value.address
                && value.value != pc
                && found.data_ref.is_none()
                && !is_plt_step(decoded)
            {
                found.data_ref = Some(value.value & 0xffff_ffff);
            }
            self.registers.set(register, value);
        }
        // Writeback, list loads and calls change other registers.
        let list_writeback = decoded.set == Set::T16
            && (mnemonic == "STM"
                || loads_register_list(mnemonic)
                    && r("Rn").is_some_and(|rn| loaded_registers(decoded) & (1 << rn) == 0));
        if (f("W") == Some(1) || f("P") == Some(0) || list_writeback)
            && let Some(rn) = r("Rn")
        {
            self.registers.set(rn, None);
        }
        let loaded = loaded_registers(decoded);
        if loads_register_list(mnemonic) {
            for register in 0..15 {
                if loaded & (1 << register) != 0 {
                    self.registers.set(register, None);
                }
            }
        }
        if matches!(mnemonic, "LDRD" | "LDREXD")
            && decoded.set == Set::A32
            && let Some(rt) = r("Rt")
        {
            self.registers.set(rt + 1, None);
        }
        if mnemonic == "SVC" {
            self.registers = Registers::default();
            self.perhaps = Default::default();
        } else if matches!(mnemonic, "BL" | "BLX") {
            // A call preserves r4-r11 (AAPCS); the argument, scratch and link registers are its to change.
            for register in [0, 1, 2, 3, 12, 14] {
                self.registers.set(register, None);
            }
        }
        if matches!(mnemonic, "PUSH" | "POP") || decoded.syntax.operands.iter().any(|operand| operand.name == "SP") {
            self.registers.set(SP, None);
        }
        if sets_flags(mnemonic) {
            for perhaps in self.perhaps.iter_mut().filter(|known| matches!(known, Some(Perhaps::Under { .. }))) {
                *perhaps = None;
            }
        }
        for register in (0..13).filter(|register| self.registers.written & 1 << register != 0) {
            let value = new.filter(|&(written, _)| written == register as u64).map(|(_, value)| value);
            let address = before[register].filter(|before| before.address).map(|before| Perhaps::Before(before.value));
            self.perhaps[register] = match (conditional, value, self.perhaps[register]) {
                (false, ..) => None,
                (true, Some(value), _) if address.is_none() => Some(Perhaps::Under { condition, value }),
                (true, _, Some(before @ Perhaps::Before(_))) => Some(before),
                (true, ..) => address,
            };
        }
        found
    }
}

/// Whether an instruction may change the condition flags, by its mnemonic alone: also of some that never do.
fn sets_flags(mnemonic: &str) -> bool {
    matches!(mnemonic, "CMP" | "CMN" | "TST" | "TEQ" | "VMRS" | "MSR" | "BL" | "BLX" | "SVC" | "MRC" | "MRRC")
        || mnemonic.ends_with('S')
}

/// For an add or subtract of an immediate to a register (not SP), whether it adds. A32 keeps to ADD and SUB, whose
/// sums build PLT addresses; Thumb takes every immediate form, flag-setting ones included.
fn immediate_add(decoded: &Decoded) -> Option<bool> {
    let name = decoded.encoding.name;
    if decoded.set == Set::A32 {
        let mnemonic = decoded.mnemonic();
        return (matches!(mnemonic, "ADD" | "SUB") && name.contains("_i_") && decoded.field("Rn").is_some())
            .then_some(mnemonic == "ADD");
    }
    if decoded.field("Rn").is_none() && decoded.field("Rdn").is_none() {
        return None;
    }
    match name.split_once("_i_T")?.0 {
        "ADD" | "ADDS" => Some(true),
        "SUB" | "SUBS" => Some(false),
        _ => None,
    }
}

/// The bytes a load or store (`LDRB`, `STRH`, `LDRSB`, `LDRD`, `LDREX`, ...) accesses.
fn access_width(mnemonic: &str) -> u8 {
    let rest = mnemonic.strip_prefix("LDR").or_else(|| mnemonic.strip_prefix("STR")).unwrap_or("");
    let rest = rest.strip_prefix("EX").unwrap_or(rest);
    match rest.trim_start_matches('S').as_bytes().first() {
        Some(b'B') => 1,
        Some(b'H') => 2,
        Some(b'D') => 8,
        _ => 4,
    }
}

/// Whether an instruction is a step of a linker-made A32 PLT entry, `add ip, pc, #a, #12; add ip, ip, #b, #20; ldr pc,
/// [ip, #c]!` (from `add ip, pc, #a, #4` in the long form). Each adds the next eight bits of the offset, and only the
/// load has the slot: in a GOT of more than 4 KiB the sum before it is the slot of another import.
fn is_plt_step(decoded: &Decoded) -> bool {
    let f = |name: &str| decoded.field(name);
    if decoded.set != Set::A32 || f("Rd") != Some(12) {
        return false;
    }
    // `add ip, pc, #a` is an ADR, which has no base register field.
    match (decoded.encoding.name, f("Rn"), f("imm12").map(|imm12| 2 * (imm12 >> 8))) {
        ("ADR_A1", _, Some(4 | 12)) => true,
        (name, Some(12), Some(12 | 20)) => name.starts_with("ADD_i"),
        _ => false,
    }
}

impl Disassembler for Aarch32Disassembler {
    fn decode(&mut self, bytes: &[u8], address: u64) -> Insn {
        self.decode_with_memory(bytes, address, &|_, _| None)
    }

    /// Like `decode`, reading a literal-pool word past `bytes` through `read`, so a caller decoding a bounded
    /// window still learns the constant an `ldr rN, [pc, #imm]` loads.
    fn decode_with_memory(&mut self, bytes: &[u8], address: u64, read: &dyn Fn(u64, u8) -> Option<u64>) -> Insn {
        self.switches.clear();
        self.base_access = None;
        self.offset_site = None;
        self.loaded_base = None;
        self.exit_registers = None;
        self.table = None;
        self.conditional_dispatch = false;
        let invalid = Insn {
            address,
            len: self.unit(address),
            flow: Flow::Invalid,
            data_ref: None,
            accesses: false,
            immediate: None,
            conditional: false,
        };
        let it = self.it_at(address);
        let thumb = self.is_thumb(address);
        let decoded = self.decode_at(bytes, address, it);
        self.decoded_in = Some((address, it, thumb));
        let Some(decoded) = decoded else {
            let next = address.wrapping_add(u64::from(invalid.len));
            let advanced = it.advance();
            self.it = advanced.in_block().then_some((next, advanced));
            self.sequential_mode = Some((next, thumb));
            self.registers = Registers::default();
            self.perhaps = Default::default();
            self.guard = Default::default();
            return invalid;
        };
        let next = address.wrapping_add(u64::from(decoded.size()));
        // An IT instruction starts a block; inside one, each instruction advances it.
        self.it = if decoded.mnemonic() == "IT" {
            let state =
                ItState::new(decoded.field("firstcond").unwrap_or(0) as u8, decoded.field("mask").unwrap_or(0) as u8);
            Some((next, state))
        } else {
            let advanced = decoded.it.advance();
            advanced.in_block().then_some((next, advanced))
        };
        let in_it = decoded.it.condition().is_some();
        // A switch reads the registers as they were before the instruction changed them.
        let before = self.registers.values;
        let value = |register: u8| before[usize::from(register)].map(|value| value.value);
        self.table = self.guard.step(bytes, address, decoded.set != Set::A32, self.target.big_endian, in_it, value);
        let (mut flow, mut conditional_transfer) = flow(&decoded, address);
        self.conditional_dispatch = conditional_transfer
            && super::switch::dispatch(bytes, address, decoded.set != Set::A32, self.target.big_endian).is_some();
        // The condition under which the instruction returns or jumps away, when it may do otherwise.
        let leaves = (conditional_transfer && !decoded.mnemonic().starts_with("BL")
            || in_it && matches!(flow, Flow::ConditionalJump(_)))
        .then(|| decoded.it.condition().unwrap_or((decoded.word >> 28) as u8));
        let switch = (thumb && !self.target.switch_helpers.is_empty()).then(|| self.registers.switch.clone());
        let found = self.track(&decoded, address, bytes, read);
        let written = std::mem::take(&mut self.registers.written);
        // The base register of a 32-bit load or store, or the operand of an `add.w`, is in its first halfword's low
        // bits, where a branch has part of its offset. SP is 13.
        let word = decoded.word;
        let stack = match decoded.set {
            Set::T32 => word & 0xF800_8000 != 0xF000_8000 && u64::from(word >> 16 & 15) == SP,
            _ => true,
        };
        let tracker = &mut self.registers.switch;
        let table = match decoded.set {
            Set::A32 => {
                let table = tracker.step_a32(word, address, written, value);
                if let Some(condition) = leaves {
                    tracker.left(condition);
                }
                table
            }
            _ if in_it => {
                tracker.step_in_it((decoded.set == Set::T16).then_some(word as u16), written, stack, leaves);
                None
            }
            Set::T16 => tracker.step(word as u16, address, written, value),
            Set::T32 => tracker.step_wide(word, address, written, stack, value),
        };
        self.table = self.table.or(table);
        if decoded.mnemonic() == "LDR"
            && register(&decoded, "Rt") == Some(PC)
            && let Some(pointer) = found.immediate
        {
            flow = Kind::Jump(Some(pointer & !1)).flow(conditional(&decoded));
            conditional_transfer = false;
            self.modes.learn(pointer & !1, pointer & 1 != 0);
            self.switches.insert(pointer & !1, pointer & 1 != 0);
        }
        if decoded.mnemonic() == "BL" && flow == Flow::Call(next) && self.reads_link(bytes, &decoded) {
            flow = Flow::Next;
        }
        let thumb = decoded.set != Set::A32;
        if let Flow::Call(target) = flow
            && thumb
            && decoded.mnemonic() == "BL"
            && self.target.far_jumps.binary_search(&address).is_ok()
        {
            flow = Flow::Jump(target);
        }
        self.helper = None;
        if let Flow::Call(target) = flow
            && let Some(switch) = switch
            && decoded.mnemonic() == "BL"
            && let Ok(index) = self.target.switch_helpers.binary_search_by_key(&target, |&(at, _)| at)
        {
            flow = Flow::IndirectJump;
            self.helper = Some(target);
            self.table = switch.helper_table(self.target.switch_helpers[index].1, next);
        }
        if let Flow::Call(target) | Flow::Jump(target) | Flow::ConditionalJump(target) = flow {
            let mode = if decoded.mnemonic() == "BLX" { !thumb } else { thumb };
            if !(decoded.mnemonic() == "LDR" && found.immediate.is_some()) {
                self.modes.learn(target, mode);
            }
            if !(decoded.mnemonic() == "LDR" && found.immediate.is_some()) {
                self.switches.insert(target, mode);
            }
        }
        if matches!(flow, Flow::ConditionalJump(_)) {
            let mode = if self.target.is_thumb(address) == self.target.is_thumb(next) {
                thumb
            } else {
                self.target.is_thumb(next)
            };
            self.modes.learn(next, mode);
            self.switches.insert(next, mode);
        }
        self.sequential_mode =
            matches!(flow, Flow::Next | Flow::Call(_) | Flow::IndirectCall | Flow::ConditionalJump(_))
                .then_some((next, thumb));
        if self.sequential_mode.is_none() {
            // Nothing falls through to the next instruction, which is reached (if at all) from elsewhere with other
            // register values: a `movs r4, #0; b ...` must not make the next block's `str r5, [r4]` store to 0.
            self.exit_registers = Some(std::mem::take(&mut self.registers));
        }
        Insn {
            address,
            len: decoded.size(),
            flow,
            data_ref: found.data_ref,
            accesses: found.accesses,
            immediate: found.immediate,
            conditional: conditional_transfer,
        }
    }

    fn format(&mut self, bytes: &[u8], address: u64) -> String {
        // Formatting follows decoding of the same instruction, whose IT state `decode` has already moved on.
        let decoded = match self.decoded_in {
            Some((at, it, thumb)) if at == address => {
                self.decode_in_mode(bytes, if thumb { Set::T32 } else { Set::A32 }, it)
            }
            _ => self.decode_at(bytes, address, self.it_at(address)),
        };
        decoded
            .and_then(|decoded| format(&decoded, address, LabelStyle::Absolute))
            .unwrap_or_else(|| "(bad)".to_owned())
    }

    fn base_access(&self) -> Option<BaseAccess> {
        self.base_access
    }

    fn offset_site(&self) -> Option<u64> {
        self.offset_site
    }

    fn loaded_base(&self) -> Option<u64> {
        self.loaded_base
    }

    fn facts(&self) -> Option<crate::RegisterFacts> {
        let registers = self.exit_registers.as_ref().unwrap_or(&self.registers);
        let switch = registers.switch.fall_through();
        Some(crate::RegisterFacts::aarch32(Registers { switch, ..registers.clone() }))
    }

    fn taken_facts(&self) -> Option<crate::RegisterFacts> {
        let registers = self.exit_registers.as_ref().unwrap_or(&self.registers);
        let switch = registers.switch.where_taken();
        Some(crate::RegisterFacts::aarch32(Registers { switch, ..registers.clone() }))
    }

    fn assume(&mut self, facts: &crate::RegisterFacts) {
        self.registers = facts.aarch32_registers().cloned().unwrap_or_default();
        self.perhaps = Default::default();
    }

    fn reset(&mut self) {
        self.it = None;
        self.decoded_in = None;
        self.registers = Registers::default();
        self.perhaps = Default::default();
        self.exit_registers = None;
        self.sequential_mode = None;
        self.guard = Default::default();
        self.table = None;
    }

    fn join(&mut self) {
        self.registers = Registers::default();
        self.perhaps = Default::default();
        self.guard = Default::default();
    }

    fn switch_helper(&self) -> Option<u64> {
        self.helper
    }

    fn jump_table(&self) -> Option<crate::JumpTable> {
        self.table
    }

    fn conditional_dispatch(&self) -> bool {
        self.conditional_dispatch
    }

    fn saves_stack_pointer(&self, bytes: &[u8], address: u64) -> bool {
        if self.is_thumb(address) {
            // str.w sp, [rN, ...]
            let half = |offset| crate::bytes::read_uint(bytes, offset, 2, self.target.big_endian);
            let (Some(first), Some(second)) = (half(0), half(2)) else { return false };
            return matches!(first & 0xfff0, 0xf840 | 0xf8c0) && second >> 12 == 13;
        }
        // str sp, [rN, ...]
        read_u32(bytes, 0, self.target.big_endian)
            .is_some_and(|word| word >> 28 != 15 && word & 0x0c50_f000 == 0x0400_d000)
    }

    fn set_code_modes(&mut self, modes: &[(u64, bool)]) {
        self.modes.set(modes);
        self.switches.clear();
    }

    fn set_shared_code_modes(&mut self, modes: &std::sync::Arc<BTreeMap<u64, bool>>) {
        self.modes.set_shared(modes);
        self.switches.clear();
    }

    fn learn_code_mode(&mut self, address: u64, thumb: bool) {
        if !self.target.m_profile {
            self.modes.learn(address, thumb);
        }
    }

    fn decode_with_mode(&mut self, bytes: &[u8], address: u64, thumb: bool) -> crate::Insn {
        let fresh = !self.target.m_profile && self.modes.learn_new(address, thumb);
        let insn = Disassembler::decode(self, bytes, address);
        if fresh {
            self.modes.forget(address);
        }
        insn
    }

    fn code_modes(&self) -> Vec<(u64, bool)> {
        if self.target.m_profile {
            return Vec::new();
        }
        self.switches.iter().map(|(&address, &thumb)| (address, thumb)).collect()
    }

    fn instruction_mode(&self) -> Option<bool> {
        self.decoded_in.map(|(_, _, thumb)| thumb)
    }

    fn code_mode_at(&self, address: u64) -> Option<bool> {
        if self.target.m_profile {
            // Always Thumb: never an A32 hint.
            return Some(true);
        }
        if let Some((next, thumb)) = self.sequential_mode
            && next == address
        {
            let previous = self.decoded_in.map(|(at, _, _)| at)?;
            if self.target.is_thumb(previous) == self.target.is_thumb(address) {
                return Some(thumb);
            }
        }
        Some(self.is_thumb(address))
    }
}
