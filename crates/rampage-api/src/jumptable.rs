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
        if let Some(count) = count
            && !(1..=MAX_JUMP_TABLE_ENTRIES).contains(&(count as u64))
        {
            return Err(ApiError::Invalid(format!("count must be 1–{MAX_JUMP_TABLE_ENTRIES} entries, not {count}")));
        }
        if let Some(table) = self.discovered_table(address)? {
            let entries = self.validated_entries(&table)?;
            let mut limitations = vec![
                format!(
                    "The switch discovery resolved at this jump, of {} entries: the comparison, mask or byte load at \
                     {:#x} bounds its index, and its cases are the jump's CFG edges.",
                    table.entries, table.guard
                ),
                "Authenticated, writable and unbacked targets are rejected rather than guessed.".to_owned(),
            ];
            if let Some(count) = count.filter(|&count| count as u64 != table.entries) {
                limitations.push(format!(
                    "count {count} was ignored: the bound discovery proved gives {} entries.",
                    table.entries
                ));
            }
            return Ok(JumpTable {
                address: table.table,
                dispatch: Some(address),
                encoding: encoding(&table),
                entries,
                limitations,
            });
        }
        if self.binary.arch == Arch::Arm
            && let Some(dispatch) = self.arm_dispatch(address)?
        {
            let count = count.ok_or_else(|| {
                ApiError::Invalid(format!("an ARM dispatch needs count: 1–{MAX_JUMP_TABLE_ENTRIES} entries"))
            })?;
            let table = rampage_arch::JumpTable { entries: count as u64, ..dispatch };
            let entries = self.validated_entries(&table)?;
            return Ok(JumpTable {
                address: table.table,
                dispatch: Some(address),
                encoding: encoding(&table),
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
            open_ended: false,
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

    /// The table of the switch discovery resolved at the register-indirect jump `jump`, as its recogniser resolved
    /// it (straight-line or across the function's blocks).
    fn discovered_table(&self, jump: u64) -> Result<Option<rampage_arch::JumpTable>, ApiError> {
        let program = &self.analysis()?.program;
        let switch = program.functions.iter().find_map(|function| {
            let index = function.switches.binary_search_by_key(&jump, |switch| switch.jump).ok()?;
            Some(&function.switches[index])
        });
        Ok(switch.map(|switch| rampage_arch::JumpTable { guard: switch.guard, ..switch.layout }))
    }

    /// The inline table a 32-bit ARM dispatch instruction at `at` reads, if it is one (the recogniser discovery
    /// uses).
    fn arm_dispatch(&self, at: u64) -> Result<Option<rampage_arch::JumpTable>, ApiError> {
        let thumb = self.mode_aware_decoder()?.code_mode_at(at).unwrap_or(false);
        let Some(bytes) = self.binary.read(at, 4) else { return Ok(None) };
        let big_endian = self.binary.target().big_endian;
        Ok(rampage_arch::aarch32::switch::dispatch(bytes, at, thumb, big_endian).map(|found| found.table))
    }

    /// The targets of the branch instructions a dispatch into code selects from, each a direct jump.
    fn branches(&self, table: &rampage_arch::JumpTable) -> Result<Vec<JumpTableEntry>, ApiError> {
        let mut decoder = self.mode_aware_decoder()?;
        (0..table.entries)
            .map(|index| {
                let slot = table
                    .slot(index)
                    .ok_or_else(|| ApiError::Invalid("jump table overflows address space".to_owned()))?;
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
        if table.is_code() {
            return self.branches(table);
        }
        let mut decoder = self.mode_aware_decoder()?;
        (0..table.entries)
            .map(|index| {
                let slot = table
                    .slot(index)
                    .ok_or_else(|| ApiError::Invalid("jump table overflows address space".to_owned()))?;
                let sealed =
                    || self.binary.read_sealed_pointer(slot, table.entry_size).filter(|_| table.base.is_none());
                let raw = self.binary.read_constant(slot, table.entry_size).or_else(sealed).ok_or_else(|| {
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
                decoder.begin_run();
                // An entry's ISA bit says how its target decodes; the mode is not kept for the next entry.
                let instruction = match table.target_mode(raw) {
                    Some(mode) => decoder.decode_with_mode(bytes, target, mode),
                    None => decoder.decode(bytes, target),
                };
                if instruction.flow == Flow::Invalid {
                    return Err(ApiError::Invalid(format!("table target {target:#x} does not decode")));
                }
                Ok(JumpTableEntry { slot, target })
            })
            .collect()
    }
}

/// How a table's entries encode targets: `absolute32`, `signed_relative16`, with `_shl1` for scaled offsets and
/// `_isa_bit` when bit 0 selects the instruction set; `branch_instructions` for a row of branches.
pub(crate) fn encoding(table: &rampage_arch::JumpTable) -> String {
    if table.is_code() {
        return "branch_instructions".to_owned();
    }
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
