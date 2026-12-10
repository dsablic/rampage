use rampage_arch::{Arch, Disassembler, Flow, MAX_JUMP_TABLE_ENTRIES, TargetWidth};
use serde::Serialize;

use crate::{ApiError, Project};

#[derive(Debug, Serialize)]
pub struct JumpTable {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    /// The register-indirect jump that dispatches through the table, when `at` named one.
    #[serde(serialize_with = "rampage_arch::hex::optional_address", skip_serializing_if = "Option::is_none")]
    pub dispatch: Option<u64>,
    pub encoding: String,
    pub entries: Vec<JumpTableEntry>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct JumpTableEntry {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub slot: u64,
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub target: u64,
}

/// Blocks before a switch's bounding comparison that replaying its dispatch tries as the start of the run.
const MAX_REPLAYED_RUNS: usize = 16;

use rampage_arch::aarch32::switch::Dispatch as ArmDispatch;

impl Project {
    /// Validates a jump table's entries; does not invent the index range or branch xrefs. `at` is an explicit ARM64
    /// table (`count` entries, absolute or relative to `relative_base`), or a register-indirect jump: one whose
    /// switch discovery resolved (its bound gives the count), or a 32-bit ARM inline dispatch (`tbb`, `tbh`,
    /// `ldr pc, [pc, rM, lsl #2]`, `add pc, pc, rM, lsl #2`) with `count` entries.
    pub fn inspect_jump_table(
        &self,
        address: u64,
        count: Option<usize>,
        relative_base: Option<u64>,
    ) -> Result<JumpTable, ApiError> {
        if let Some(table) = self.discovered_table(address)? {
            let entries = self.validated_entries(&table)?;
            return Ok(JumpTable {
                address: table.table,
                dispatch: Some(address),
                encoding: encoding(&table),
                entries,
                limitations: vec![
                    format!(
                        "The switch discovery resolved at this jump: its comparison at {:#x} bounds the index to {} \
                         entries, and its cases are the jump's CFG edges.",
                        table.guard, table.entries
                    ),
                    "Authenticated, writable and unbacked targets are rejected rather than guessed.".to_owned(),
                ],
            });
        }
        let count = count.filter(|count| (1..=MAX_JUMP_TABLE_ENTRIES).contains(&(*count as u64)));
        if self.binary.arch == Arch::Arm
            && let Some(dispatch) = self.arm_dispatch(address)?
        {
            let count = count.ok_or_else(|| {
                ApiError::Invalid(format!("an ARM dispatch needs count: 1–{MAX_JUMP_TABLE_ENTRIES} entries"))
            })?;
            let (table, encoding, entries) = match dispatch {
                ArmDispatch::Table(table) => {
                    let table = rampage_arch::JumpTable { entries: count as u64, ..table };
                    (table.table, self::encoding(&table), self.validated_entries(&table)?)
                }
                ArmDispatch::Branches(table) => (table, "branch_instructions".to_owned(), self.branches(table, count)?),
            };
            return Ok(JumpTable {
                address: table,
                dispatch: Some(address),
                encoding,
                entries,
                limitations: vec![
                    "The index range is supplied by the analyst; the dispatch instruction fixes the table and its \
                     encoding."
                        .to_owned(),
                    "Valid entries do not prove execution; no CFG edges or function seeds are inserted automatically."
                        .to_owned(),
                ],
            });
        }
        let count = count.filter(|_| self.binary.arch == Arch::Aarch64).ok_or_else(|| {
            ApiError::Invalid(format!(
                "jump-table inspection needs a switch jump discovery resolved, an ARM tbb/tbh/ldr pc/add pc dispatch, \
                 or an ARM64 table, with 1–{MAX_JUMP_TABLE_ENTRIES} entries"
            ))
        })?;
        let size = if relative_base.is_some() { 4u8 } else { 8u8 };
        if !address.is_multiple_of(u64::from(size)) {
            return Err(ApiError::Invalid("jump-table address is not aligned to entry size".to_owned()));
        }
        // The analyst supplies the index range, so there is no bounding comparison.
        let table = rampage_arch::JumpTable {
            guard: address,
            table: address,
            entry_size: size,
            entries: count as u64,
            signed: relative_base.is_some(),
            base: relative_base,
            shift: 0,
            alignment: 4,
            target_width: TargetWidth::Bits64,
            isa_bit: false,
        };
        let mut entries = Vec::with_capacity(count);
        for index in 0..table.entries {
            let slot =
                table.slot(index).ok_or_else(|| ApiError::Invalid("jump table overflows address space".to_owned()))?;
            let raw = self
                .binary
                .read_constant(slot, size)
                .ok_or_else(|| ApiError::Invalid(format!("table slot {slot:#x} is not readable immutable memory")))?;
            let target = table
                .target(raw)
                .ok_or_else(|| ApiError::Invalid(format!("table slot {slot:#x} selects a misaligned target")))?;
            if !self.binary.is_code(target)
                || self.binary.read(target, 4).is_none()
                || self
                    .binary
                    .segment_containing(target)
                    .is_none_or(|segment| segment.perms.write || !segment.perms.read)
            {
                return Err(ApiError::Invalid(format!(
                    "table target {target:#x} is not aligned file-backed ARM64 code"
                )));
            }
            let mut decoder = self.binary.decoder()?;
            if decoder.decode(self.binary.read(target, 4).unwrap(), target).flow == rampage_arch::Flow::Invalid {
                return Err(ApiError::Invalid(format!("table target {target:#x} does not decode")));
            }
            entries.push(JumpTableEntry { slot, target });
        }
        Ok(JumpTable {
            address,
            dispatch: None,
            encoding: if relative_base.is_some() { "signed_relative32" } else { "absolute64" }.to_owned(),
            entries,
            limitations: vec![
                "Explicit table inspection only; the index range and dispatch instruction are supplied by the analyst."
                    .to_owned(),
                "Valid entries do not prove execution; no CFG edges or function seeds are inserted automatically."
                    .to_owned(),
                "Authenticated, writable and unbacked targets are rejected rather than guessed.".to_owned(),
            ],
        })
    }

    /// A decoder that knows the instruction-set modes discovery learned.
    fn mode_aware_decoder(&self) -> Result<Box<dyn Disassembler>, ApiError> {
        let mut decoder = crate::decoder::project_decoder(self)?;
        if self.binary.has_code_modes() {
            decoder.set_code_modes(&self.analysis()?.program.code_modes);
        }
        Ok(decoder)
    }

    /// The table of the switch discovery resolved at the register-indirect jump `jump`, as its recogniser describes
    /// it: the straight-line run from a block at or before the bounding comparison is decoded again up to the jump.
    fn discovered_table(&self, jump: u64) -> Result<Option<rampage_arch::JumpTable>, ApiError> {
        let program = &self.analysis()?.program;
        for function in &program.functions {
            let Some(switch) = function.switches.iter().find(|switch| switch.jump == jump) else { continue };
            let mut starts: Vec<u64> =
                function.blocks.iter().map(|block| block.start).filter(|&start| start <= switch.guard).collect();
            starts.sort_unstable_by(|a, b| b.cmp(a));
            for run in starts.into_iter().take(MAX_REPLAYED_RUNS) {
                let mut decoder = self.mode_aware_decoder()?;
                if run == function.address {
                    decoder.begin_function(run);
                } else {
                    decoder.begin_run();
                }
                let mut at = run;
                // A forward branch toward the jump (MIPS16e `btnez` over the default) is followed once its delay
                // slots have run: the branch target and the delay slots left.
                let mut taken: Option<(u64, u8)> = None;
                while at <= jump {
                    let Some(bytes) = self.binary.code_from(at) else { break };
                    let insn = decoder.decode_with_memory(bytes, at, &|at, size| self.binary.read_pointer(at, size));
                    if at == jump {
                        match decoder.jump_table() {
                            Some(table) if table.guard == switch.guard => return Ok(Some(table)),
                            _ => break,
                        }
                    }
                    if insn.flow == Flow::Invalid || insn.len == 0 {
                        break;
                    }
                    at += u64::from(insn.len);
                    if let Flow::ConditionalJump(target) = insn.flow
                        && at <= target
                        && target <= jump
                        && taken.is_none()
                    {
                        taken = Some((target, decoder.instruction_delay_slots().unwrap_or(decoder.delay_slots())));
                    } else if let Some((target, slots)) = taken {
                        taken = Some((target, slots.saturating_sub(1)));
                    }
                    if let Some((target, 0)) = taken {
                        if let Some(facts) = decoder.taken_facts() {
                            decoder.assume(&facts);
                        }
                        at = target;
                        taken = None;
                    }
                }
            }
        }
        Ok(None)
    }

    /// The inline table a 32-bit ARM dispatch instruction at `at` reads, if it is one (the recogniser discovery
    /// uses).
    fn arm_dispatch(&self, at: u64) -> Result<Option<ArmDispatch>, ApiError> {
        let thumb = self.mode_aware_decoder()?.code_mode_at(at).unwrap_or(false);
        let Some(bytes) = self.binary.read(at, 4) else { return Ok(None) };
        let big_endian = self.binary.target().big_endian;
        Ok(rampage_arch::aarch32::switch::dispatch(bytes, at, thumb, big_endian).map(|found| found.dispatch))
    }

    /// The targets of `count` branch instructions from `table`, each a direct jump.
    fn branches(&self, table: u64, count: usize) -> Result<Vec<JumpTableEntry>, ApiError> {
        let mut decoder = self.mode_aware_decoder()?;
        (0..count as u64)
            .map(|index| {
                let slot = table + index * 4;
                let bytes = self
                    .binary
                    .code_from(slot)
                    .ok_or_else(|| ApiError::Invalid(format!("table slot {slot:#x} is not file-backed code")))?;
                decoder.begin_run();
                match decoder.decode(bytes, slot).flow {
                    Flow::Jump(target) => Ok(JumpTableEntry { slot, target }),
                    _ => Err(ApiError::Invalid(format!("table slot {slot:#x} is not a branch"))),
                }
            })
            .collect()
    }

    /// Every entry of `table`, each read from immutable memory and selecting file-backed code that decodes.
    fn validated_entries(&self, table: &rampage_arch::JumpTable) -> Result<Vec<JumpTableEntry>, ApiError> {
        let mut decoder = self.mode_aware_decoder()?;
        (0..table.entries)
            .map(|index| {
                let slot = table
                    .slot(index)
                    .ok_or_else(|| ApiError::Invalid("jump table overflows address space".to_owned()))?;
                let raw = self.binary.read_constant(slot, table.entry_size).ok_or_else(|| {
                    ApiError::Invalid(format!("table slot {slot:#x} is not readable immutable memory"))
                })?;
                let target = table
                    .target(raw)
                    .ok_or_else(|| ApiError::Invalid(format!("table slot {slot:#x} selects a misaligned target")))?;
                let code = self.binary.code_from(target).filter(|_| {
                    self.binary.is_code(target)
                        && self
                            .binary
                            .segment_containing(target)
                            .is_some_and(|segment| !segment.perms.write && segment.perms.read)
                });
                let Some(bytes) = code else {
                    return Err(ApiError::Invalid(format!("table target {target:#x} is not file-backed code")));
                };
                if let Some(mode) = table.target_mode(raw) {
                    decoder.learn_code_mode(target, mode);
                }
                decoder.begin_run();
                if decoder.decode(bytes, target).flow == Flow::Invalid {
                    return Err(ApiError::Invalid(format!("table target {target:#x} does not decode")));
                }
                Ok(JumpTableEntry { slot, target })
            })
            .collect()
    }
}

/// How a table's entries encode targets: `absolute32`, `signed_relative16`, with `_shl1` for scaled offsets and
/// `_isa_bit` when bit 0 selects the instruction set.
fn encoding(table: &rampage_arch::JumpTable) -> String {
    let kind = match table.base {
        Some(_) if table.signed => "signed_relative",
        Some(_) => "relative",
        None => "absolute",
    };
    let mut name = format!("{kind}{}", u32::from(table.entry_size) * 8);
    if table.shift > 0 {
        name.push_str(&format!("_shl{}", table.shift));
    }
    if table.isa_bit {
        name.push_str("_isa_bit");
    }
    name
}
