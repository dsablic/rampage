//! `peripheral_map` with `vectors`: a Cortex-M image's exception vector table, every slot read with its handler and
//! the function there, the shared default handler (the target most slots name, or a handler that branches to
//! itself) and the handlers grouped by target.

use std::collections::BTreeMap;

use rampage_loaders::raw_vectors::{self, VectorStatus};
use serde::Serialize;

use crate::{ApiError, Project};

/// Core exceptions before the external interrupts.
const SYSTEM_VECTORS: usize = 16;
/// Instructions a handler may have and still be read as a self loop (`push; mov r7, sp; b .`).
const SELF_LOOP_INSTRUCTIONS: usize = 4;
/// Slots a handler that is no self loop needs to be the default, unless it holds a quarter of the handler slots.
const MIN_DEFAULT_SLOTS: usize = 4;
/// Slots listed per group of handlers sharing a target.
const MAX_GROUP_SLOTS: usize = 16;

#[derive(Debug, Serialize)]
pub struct VectorRow {
    /// Slot in the table; for slots 1..15 also the exception number.
    pub index: usize,
    /// `initial_sp`, the core exception's name, or `IRQ<n>`.
    pub name: String,
    /// The external interrupt number, from slot 16.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub irq: Option<usize>,
    /// The word as stored (the initial SP, or a handler with its Thumb bit set).
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub word: u64,
    /// The handler's first instruction (the Thumb bit cleared), when the word is one.
    #[serde(serialize_with = "rampage_arch::hex::optional_address", skip_serializing_if = "Option::is_none")]
    pub handler: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
    /// The handler is the shared default one.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub default: bool,
    /// `empty`, `erased` or `refused` (with why) when the slot names no handler.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct HandlerGroup {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub handler: u64,
    pub function: String,
    pub slots: usize,
    /// Slot names, the first few.
    pub vectors: Vec<String>,
    /// The handler's first instruction branches to itself (`b .`).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub self_loop: bool,
}

#[derive(Debug, Serialize)]
pub struct VectorTableReport {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    /// Slots read: 16 core slots, then external interrupts until the table ends (`stop`).
    pub slots: usize,
    pub stop: String,
    /// The handler most slots share (two or more), or a lone handler that branches to itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_handler: Option<HandlerGroup>,
    /// Other handlers two or more slots share, the most-shared first.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub shared_handlers: Vec<HandlerGroup>,
    /// Handlers only one slot names (each in its row).
    pub unique_handlers: usize,
    pub total: usize,
    pub offset: usize,
    pub rows: Vec<VectorRow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<usize>,
}

impl Project {
    /// The image's Cortex-M vector table, slots `offset..offset + limit` listed.
    pub fn vector_table_report(&self, offset: usize, limit: usize) -> Result<VectorTableReport, ApiError> {
        if !self.binary.m_profile() {
            return Err(ApiError::Invalid(
                "vectors reads a Cortex-M (M-profile) image's exception vector table; this target is not one".into(),
            ));
        }
        let table = raw_vectors::image_table(&self.binary).ok_or_else(|| {
            ApiError::NotFound(
                "no Cortex-M vector table checks out: on a Raw project none at the base (or the one `vector_table` \
                 names was refused); on an ELF none in a vector-table section or at the start of the image whose \
                 Reset is the entry"
                    .into(),
            )
        })?;
        let bytes = self.binary.read(table.address, 4 * table.words_read as u64).unwrap_or_default();
        let annotations = self.annotations();
        let name = |address: u64| self.function_name_in(&annotations, address);
        let mut rows: Vec<VectorRow> = (0..table.words_read)
            .map(|index| {
                let listed = table.vectors.iter().find(|vector| usize::from(vector.index) == index);
                let word = listed.map_or_else(
                    || {
                        bytes
                            .get(4 * index..4 * index + 4)
                            .map_or(0, |word| u64::from(u32::from_le_bytes(word.try_into().unwrap_or_default())))
                    },
                    |vector| vector.word,
                );
                let status = match listed.map(|vector| (vector.status, vector.refused_reason)) {
                    Some((VectorStatus::Accepted | VectorStatus::StackPointer, _)) => None,
                    Some((VectorStatus::Refused, Some(reason))) => Some(format!(
                        "refused: {}",
                        serde_json::to_string(&reason).unwrap_or_default().trim_matches('"')
                    )),
                    _ if word == 0 => Some("empty".to_owned()),
                    _ if word == 0xffff_ffff => Some("erased".to_owned()),
                    _ => Some("refused".to_owned()),
                };
                let handler = listed.and_then(|vector| vector.target);
                VectorRow {
                    index,
                    name: raw_vectors::slot_name(index),
                    irq: index.checked_sub(SYSTEM_VECTORS),
                    word,
                    handler,
                    function: handler.map(name),
                    default: false,
                    status,
                }
            })
            .collect();
        // Handlers by target; Reset is never the shared default.
        let mut targets: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
        for row in rows.iter().filter(|row| row.index >= 2) {
            if let Some(handler) = row.handler {
                targets.entry(handler).or_default().push(row.index);
            }
        }
        // A short handler that ends in `b .` (a Thumb branch to itself), after at most a frame setup.
        let analysis = self.analysis()?;
        let self_loop = |address: u64| {
            let branch_to_self = |at: u64| self.binary.read(at, 2) == Some(&[0xfe, 0xe7][..]);
            match analysis.program.function_at(address) {
                Some(function) if function.instruction_count <= SELF_LOOP_INSTRUCTIONS => {
                    function.blocks.iter().any(|block| block.end >= block.start + 2 && branch_to_self(block.end - 2))
                }
                Some(_) => false,
                None => branch_to_self(address),
            }
        };
        let group = |handler: u64, slots: &[usize]| HandlerGroup {
            handler,
            function: name(handler),
            slots: slots.len(),
            vectors: slots.iter().take(MAX_GROUP_SLOTS).map(|&index| raw_vectors::slot_name(index)).collect(),
            self_loop: self_loop(handler),
        };
        let mut groups: Vec<HandlerGroup> = targets.iter().map(|(&handler, slots)| group(handler, slots)).collect();
        groups.sort_by_key(|group| (std::cmp::Reverse(group.slots), std::cmp::Reverse(group.self_loop), group.handler));
        // A shared self loop is the default first; else the most-shared handler, when its share is meaningful (two
        // IRQs sharing a real handler are not a default); else the one self loop.
        let handler_slots: usize = groups.iter().map(|group| group.slots).sum();
        let meaningful = |group: &HandlerGroup| {
            group.slots >= MIN_DEFAULT_SLOTS || group.slots * 4 >= handler_slots && group.slots >= 2
        };
        let loops: Vec<usize> = (0..groups.len()).filter(|&at| groups[at].self_loop).collect();
        let default = loops
            .iter()
            .copied()
            .find(|&at| groups[at].slots >= 2)
            .or_else(|| groups.first().filter(|first| meaningful(first)).map(|_| 0))
            .or_else(|| (loops.len() == 1).then(|| loops[0]));
        let default_handler = default.map(|at| groups.remove(at));
        let unique_handlers = groups.iter().filter(|group| group.slots == 1).count();
        groups.retain(|group| group.slots >= 2);
        if let Some(shared) = &default_handler {
            for row in rows.iter_mut().filter(|row| row.index >= 2 && row.handler == Some(shared.handler)) {
                row.default = true;
            }
        }
        let total = rows.len();
        let offset = offset.min(total);
        let end = offset.saturating_add(limit.max(1)).min(total);
        let rows: Vec<VectorRow> = rows.drain(offset..end).collect();
        Ok(VectorTableReport {
            address: table.address,
            slots: total,
            stop: table.stop_detail.clone(),
            default_handler,
            shared_handlers: groups,
            unique_handlers,
            total,
            offset,
            rows,
            next_offset: (end < total).then_some(end),
        })
    }
}
