//! What the pointers in a `read_data` window lead to, one level deep: a function by name (its ISA bit read), a named
//! object or peripheral, and the first words of plain data there, so a constant record of pointers and settings
//! reads in one call.

use serde_json::{Value, json};

use crate::{ApiError, DataInspection, Project};

/// Words of a pointer's target shown.
const FOLLOWED_WORDS: u64 = 4;
/// JSON bytes the targets of one window take at most; the rest are counted.
const MAX_BYTES: usize = 8_000;
/// Values below this are numbers, unless a relocation, a vector table or neighbouring pointers say otherwise.
pub(crate) const SMALL_VALUE: u64 = 0x1_0000;

impl Project {
    /// The names a word can stand for: the function a code pointer starts, or the symbol, user name or peripheral
    /// register at that address. A small value names something only when it is `proven` to be a pointer.
    fn pointer_name(&self, value: u64, proven: bool) -> Result<Option<Value>, ApiError> {
        if value < SMALL_VALUE && !proven {
            return Ok(None);
        }
        // Discovery runs only for a value that lands in code.
        if self.binary.is_code(value & !1)
            && let Some(function) = self.pointed_function(&self.analysis()?.program, value)
        {
            return Ok(Some(json!({"address": format!("{function:#x}"), "function": self.function_name(function)})));
        }
        Ok(self.name_at(value).map(|name| json!({"address": format!("{value:#x}"), "name": name})))
    }

    /// The name alone of what [`Self::pointer_name`] finds for `value`.
    pub(crate) fn pointer_label(&self, value: u64, proven: bool) -> Result<Option<String>, ApiError> {
        let found = self.pointer_name(value, proven)?;
        let name = found.as_ref().and_then(|found| found.get("function").or(found.get("name")));
        Ok(name.and_then(Value::as_str).map(|name| name.replace("*/", "* /")))
    }

    /// What `value`, stored in a data word, points at; `None` when nothing is known there.
    fn pointer_target(&self, value: u64, width: u8, proven: bool) -> Result<Option<Value>, ApiError> {
        let named = self.pointer_name(value, proven)?;
        if named.as_ref().is_some_and(|target| target.get("function").is_some()) || value < SMALL_VALUE && !proven {
            return Ok(named);
        }
        let readable = self.binary.segment_containing(value).is_some_and(|segment| segment.perms.read);
        let followed = readable && value.is_multiple_of(u64::from(width)) && !self.binary.is_code(value);
        // Text shows as the word's own preview.
        if !followed || crate::listing::string_at(&self.binary, value).is_some() {
            return Ok(named);
        }
        let mut words = Vec::new();
        for index in 0..FOLLOWED_WORDS {
            let Some(at) = value.checked_add(index * u64::from(width)) else { break };
            let relocated = self.loaded_pointer(at);
            let Some(held) = relocated.or_else(|| self.binary.stored_word(at, width)) else { break };
            let mut word = json!({"value": format!("{held:#x}")});
            if (relocated.is_some() || !self.loaded_pointers().exhaustive)
                && let Some(Value::Object(name)) = self.pointer_name(held, relocated.is_some())?
            {
                word["name"] = name.get("function").or(name.get("name")).cloned().unwrap_or_default();
            }
            words.push(word);
        }
        let mut target = named.unwrap_or_else(|| json!({"address": format!("{value:#x}")}));
        if !words.is_empty() {
            let more = (self.object_size(value) / u64::from(width)).saturating_sub(words.len() as u64);
            target["words"] = Value::from(words);
            if more > 0 {
                target["words_more"] = Value::from(more);
            }
        }
        Ok(Some(target))
    }

    /// The size of the data symbol at `address`, 0 when none gives one.
    fn object_size(&self, address: u64) -> u64 {
        let symbols = &self.binary.symbols;
        let first = symbols.partition_point(|symbol| symbol.address < address);
        let here = symbols[first..].iter().take_while(|symbol| symbol.address == address);
        here.filter(|symbol| symbol.kind == rampage_loaders::SymbolKind::Data)
            .map(|symbol| symbol.size)
            .max()
            .unwrap_or(0)
    }

    /// Adds `points_to` to the words of `value`, the JSON of a report holding `raw`, whose pointer leads somewhere
    /// known, within `room` bytes; the words left out are counted. Where the image's relocations list every pointer,
    /// only the words they name are pointers.
    pub(crate) fn add_pointer_targets(
        &self,
        raw: &DataInspection,
        value: &mut Value,
        room: usize,
    ) -> Result<(), ApiError> {
        if self.binary.format == rampage_loaders::Format::Snapshot
            || self.binary.stored_pointer_size() != Some(raw.word_size)
        {
            return Ok(());
        }
        let Some(rows) = value["raw"]["words"].as_array_mut() else { return Ok(()) };
        let mut left = room.min(MAX_BYTES);
        let (mut omitted, mut numbers) = (0, 0);
        let exhaustive = self.loaded_pointers().exhaustive;
        for (row, word) in rows.iter_mut().zip(&raw.words) {
            let by_name = self.loaded_pointers().bound_by_name.binary_search(&word.address).is_ok();
            if word.import.is_some() && !by_name || word.interpretation == "partial_pointer_metadata" {
                continue;
            }
            let relocated = self.loaded_pointer(word.address);
            let Some(held) = relocated.or(word.raw_value).filter(|&held| held != 0) else { continue };
            // A small number that is a function's entry (firmware at address 0) needs the evidence a data reference
            // does.
            let proven = relocated.is_some()
                || held < SMALL_VALUE
                    && !exhaustive
                    && self.binary.is_code(held & !1)
                    && self.data_pointers()?.at(word.address).is_some();
            let Some(mut target) = self.pointer_target(held, raw.word_size, proven)? else { continue };
            if by_name {
                target["bound_by_name"] = json!(crate::data_pointers::BOUND_BY_NAME);
            }
            if exhaustive && relocated.is_none() {
                numbers += 1;
                continue;
            }
            let cost = target.to_string().len() + 16;
            if cost > left {
                omitted += 1;
                continue;
            }
            left -= cost;
            row["points_to"] = target;
        }
        if omitted > 0 {
            value["points_to_omitted"] = json!({
                "words": omitted,
                "note": "the targets of these pointers did not fit: read fewer bytes at a time",
            });
        }
        if numbers > 0 {
            value["numbers_equal_to_addresses"] = json!({
                "words": numbers,
                "note": "these words equal a known address, but the image's relocations list every pointer and not them",
            });
        }
        Ok(())
    }
}
