//! Chosen DWARF types, and what they use, as a type-import report.
//!
//! [`type_graph`](super::type_graph) proves every DIE of an image, so it only covers small ones. This reader starts
//! from the name index instead: it reads the chosen types, what they hold by value and what they point at, until the
//! report is full. What it cannot carry over it states instead of guessing:
//!
//! * a record reached only through a pointer that does not fit, has no definition or cannot be laid out stays an
//!   incomplete `struct X;` ([`DebugTypeKind::Opaque`]), so the pointer keeps its type;
//! * a run of bit-fields becomes one integer member over its storage, `bits_0x10`;
//! * unnamed members get a name from their offset, and base classes one from their class (`base_Shape`);
//! * qualifiers are dropped, and pointers to types C declarations here cannot express become `void *`.
//!
//! The report counts each of these in its warnings.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use gimli::Dwarf;

use super::lookup::{Die, DieReader, DwarfTypeIndex, record_tag, split_keyword};
use super::{DebugReader, c_keyword, identifier};
use crate::debug_types::{
    DebugEnumerator, DebugMember, DebugScalarEncoding, DebugSignature, DebugSourceKind, DebugType, DebugTypeKind,
    DebugTypeLimits, DebugTypeOrigin, DebugTypeProvenance, DebugTypeReport, MAX_DEBUG_FIELDS, MAX_DEBUG_TYPES,
};
use crate::{Binary, Format};

/// Types read before function signatures get the rest of the report.
const MAX_SELECTED_TYPES: usize = 192;
/// Declared text, member lines counted at their name lengths, below the importer's 64 KiB limit.
const MAX_DECLARED_BYTES: usize = 48 * 1024;
const MAX_SELECTED_MEMBERS: usize = 1536;
pub const MAX_SELECTED_NAMES: usize = 64;
const MAX_CHAIN: usize = 32;
/// Functions examined for a use of the chosen types.
const MAX_FUNCTIONS_SCANNED: usize = 200_000;
/// Function DIEs after which the scan starts with a fresh reader, so its cache and budget stay small.
const FUNCTIONS_PER_READER: usize = 2_000;
const VOID: &str = "dwarf:void";

/// Why a type cannot be carried over.
type Reject = String;

#[derive(Default, Clone)]
struct Notes {
    qualifiers: usize,
    void_pointers: usize,
    bit_runs: usize,
    unnamed: usize,
    bases: usize,
    flexible: Vec<String>,
    gaps: usize,
}

#[derive(Clone, Default)]
struct State {
    types: Vec<DebugType>,
    /// Report ids by canonical DIE, and of the pointer to each id.
    ids: BTreeMap<usize, String>,
    pointers: BTreeMap<String, String>,
    names: BTreeSet<String>,
    /// Names that typedefs give to the unnamed records and enums they define.
    given: BTreeMap<usize, String>,
    /// Records behind pointers, still to be read or left incomplete: DIE, id and declared name.
    pending: VecDeque<(usize, String, String)>,
    declared: usize,
    members: usize,
    notes: Notes,
}

struct Builder<'d, 'a> {
    dwarf: &'d Dwarf<DebugReader<'a>>,
    reader: DieReader<'d, 'a>,
    index: &'d DwarfTypeIndex,
    state: State,
    limit: usize,
}

/// A value's place in a record: how large it is and how it must be aligned.
#[derive(Clone, Copy)]
struct Extent {
    size: u64,
    align: u64,
}

impl DwarfTypeIndex {
    /// Reads the named types, or with no names as many of the image's records as fit, in image order.
    pub fn select(&self, binary: &Binary, names: &[String]) -> Result<DebugTypeReport, String> {
        let target = matches!(binary.format, Format::Elf | Format::MachO)
            && matches!(binary.arch, rampage_arch::Arch::X86_64 | rampage_arch::Arch::Aarch64);
        if !target || self.sections.big_endian {
            return Err("choosing DWARF types needs a little-endian 64-bit x86-64 or AArch64 ELF or Mach-O".into());
        }
        if names.len() > MAX_SELECTED_NAMES {
            return Err(format!("at most {MAX_SELECTED_NAMES} type names"));
        }
        let image = binary.image_bytes();
        if image.len() != self.sections.image_len {
            return Err("DWARF index belongs to a different image".into());
        }
        let dwarf = self.sections.dwarf(image);
        let mut builder = Builder {
            dwarf: &dwarf,
            reader: DieReader::new(&dwarf, self),
            index: self,
            state: State::default(),
            limit: MAX_SELECTED_TYPES,
        };
        builder.state.types.push(scalar(VOID.into(), DebugScalarEncoding::Void, 0, None, origin(0, 0)));
        let mut warnings = Vec::new();
        let mut roots = BTreeSet::new();
        if names.is_empty() {
            builder.fill(&mut roots, &mut warnings)?;
        } else {
            builder.choose(names, &mut roots, &mut warnings)?;
        }
        builder.settle();
        let signatures = builder.signatures(binary, &roots, &mut warnings);
        Ok(builder.report(signatures, warnings, sha256(image)))
    }
}

impl Builder<'_, '_> {
    /// Adds every named type; a name that finds nothing or cannot be carried over is an error, not a gap.
    fn choose(
        &mut self,
        names: &[String],
        roots: &mut BTreeSet<usize>,
        warnings: &mut Vec<String>,
    ) -> Result<(), String> {
        for requested in names {
            let (keyword, name) = split_keyword(requested.trim());
            let mut entries = match self.index.names.get(name) {
                Some(entries) => entries.clone(),
                None => self.reader.nested(name)?,
            };
            entries.sort_by_key(|entry| (entry.rank, entry.die));
            let mut chosen = None;
            for entry in &entries {
                let die = self.reader.die(entry.die)?;
                if keyword.is_some_and(|tag| tag != die.tag) {
                    continue;
                }
                if entry.rank == 2 {
                    let complete = self.reader.complete(die.clone())?;
                    if complete.declaration {
                        continue;
                    }
                }
                chosen = Some(entry.die);
                break;
            }
            let Some(die) = chosen else {
                let similar = self.index.suggestions(name.rsplit("::").next().unwrap_or(name));
                let hint =
                    if similar.is_empty() { String::new() } else { format!("; similar names: {}", similar.join(", ")) };
                return Err(format!("no defined DWARF type named {requested:?}{hint}"));
            };
            let before = self.state.clone();
            if let Err(reason) = self.value(die, 0) {
                self.state = before;
                return Err(format!("{requested:?} cannot be imported: {reason}"));
            }
            if let Some(record) = self.record_behind(die)? {
                roots.insert(record);
            }
            let definitions = entries.iter().filter(|entry| entry.rank == 0).count();
            if definitions > 1 {
                let sizes = self.sizes(&entries.iter().filter(|e| e.rank == 0).map(|e| e.die).collect::<Vec<_>>());
                if sizes.len() > 1 {
                    warnings.push(format!(
                        "{definitions} definitions of {name:?} with different sizes ({}); used the first",
                        sizes.iter().map(|size| format!("{size:#x}")).collect::<Vec<_>>().join(", ")
                    ));
                }
            }
        }
        Ok(())
    }

    fn sizes(&mut self, dies: &[usize]) -> BTreeSet<u64> {
        dies.iter()
            .take(super::MAX_LOOKUP_CANDIDATES)
            .filter_map(|&die| self.reader.die(die).ok().and_then(|die| die.byte_size))
            .collect()
    }

    /// Adds the image's record definitions in order until the report is full.
    fn fill(&mut self, roots: &mut BTreeSet<usize>, warnings: &mut Vec<String>) -> Result<(), String> {
        let mut records: Vec<usize> = self
            .index
            .names
            .values()
            .filter_map(|entries| entries.iter().find(|entry| entry.record && entry.rank == 0).map(|entry| entry.die))
            .collect();
        records.sort_unstable();
        let mut rejected = 0;
        let mut tried = 0;
        for &die in &records {
            if self.reader.exhausted() || self.full() {
                break;
            }
            tried += 1;
            let before = self.state.clone();
            match self.value(die, 0) {
                Ok(_) => {
                    roots.insert(die);
                }
                Err(_) => {
                    rejected += 1;
                    self.state = before;
                }
            }
        }
        warnings.push(format!(
            "partial import: {} of {} DWARF records, in image order ({rejected} skipped as not expressible or too \
             large, {} not tried); name the types to import with `types`",
            roots.len(),
            records.len(),
            records.len() - tried
        ));
        Ok(())
    }

    /// Little enough room is left that few more records would fit.
    fn full(&self) -> bool {
        self.state.types.len() + self.state.pending.len() + 8 >= self.limit
            || self.state.declared + MAX_DECLARED_BYTES / 16 >= MAX_DECLARED_BYTES
    }

    /// Reads the records left behind pointers while they fit; the rest stay incomplete.
    fn settle(&mut self) {
        while let Some((die, id, name)) = self.state.pending.pop_front() {
            let before = self.state.clone();
            let read = self.reader.die(die).and_then(|record| self.record(&record, id.clone(), name.clone(), 0));
            if read.is_err() {
                self.state = before;
                self.opaque(die, id, name);
            }
        }
    }

    fn opaque(&mut self, die: usize, id: String, name: String) {
        let union = self.reader.die(die).is_ok_and(|die| die.tag == gimli::DW_TAG_union_type);
        let origin = self.origin(die);
        let original = self.reader.die(die).ok().and_then(|die| self.source_name(&die));
        self.state.types.push(DebugType {
            id,
            original_name: original,
            emitted_name: Some(name),
            byte_size: None,
            alignment: None,
            kind: DebugTypeKind::Opaque { union },
            origin,
            unsupported: Vec::new(),
        });
    }

    fn origin(&mut self, die: usize) -> DebugTypeOrigin {
        origin(self.reader.unit_of(die).unwrap_or(0), die)
    }

    fn id(&mut self, die: usize) -> String {
        let unit = self.reader.unit_of(die).unwrap_or(0);
        format!("dwarf:cu:{unit:x}:die:{die:x}")
    }

    /// The qualified source name, without a keyword.
    fn qualified(&self, die: &Die) -> Option<String> {
        die.name.as_ref()?;
        let spelled = self.reader.spelled(die);
        Some(split_keyword(&spelled).1.to_owned())
    }

    /// The qualified name, or for an unnamed record that of the typedef defining it.
    fn source_name(&self, die: &Die) -> Option<String> {
        self.qualified(die).or_else(|| self.state.given.get(&die.offset).cloned())
    }

    /// The definition every DIE of one named type stands for: units repeat the types they use. Types of one name but
    /// different sizes stay apart.
    fn canonical(&mut self, die: Die) -> Result<Die, Reject> {
        let die = self.reader.complete(die)?;
        let Some(name) = self.qualified(&die) else { return Ok(die) };
        let Some(entries) = self.index.names.get(&name) else { return Ok(die) };
        if entries.binary_search_by_key(&die.offset, |entry| entry.die).is_err() {
            return Ok(die);
        }
        let rank = if die.tag == gimli::DW_TAG_typedef { 1 } else { 0 };
        let Some(first) = entries.iter().find(|entry| entry.rank == rank) else { return Ok(die) };
        let first = self.reader.die(first.die)?;
        Ok(if first.tag == die.tag && first.byte_size == die.byte_size { first } else { die })
    }

    /// A C identifier for a type, distinct from every other one in the report.
    fn emitted(&mut self, name: Option<&str>, fallback: &str, die: usize) -> String {
        let mut text = String::new();
        for character in name.unwrap_or(fallback).chars() {
            if character.is_ascii_alphanumeric() || character == '_' {
                text.push(character);
            } else if !text.ends_with('_') {
                text.push('_');
            }
        }
        text.truncate(100);
        if text.is_empty() || text.starts_with(|c: char| c.is_ascii_digit()) || reserved(&text) {
            text.insert_str(0, "type_");
        }
        if self.state.names.contains(&text) {
            text = format!("{text}_d{die:x}");
        }
        self.state.names.insert(text.clone());
        text
    }

    fn charge(&mut self, text: usize) -> Result<(), Reject> {
        self.state.declared += text;
        if self.state.declared > MAX_DECLARED_BYTES || self.state.members > MAX_SELECTED_MEMBERS {
            return Err("the import's declaration text is full".into());
        }
        if self.state.types.len() + self.state.pending.len() >= self.limit {
            return Err(format!("the import holds its {} types", self.limit));
        }
        Ok(())
    }

    fn push(&mut self, ty: DebugType) -> Result<String, Reject> {
        self.charge(16 + 2 * ty.emitted_name.as_ref().map_or(0, String::len))?;
        let id = ty.id.clone();
        self.state.types.push(ty);
        Ok(id)
    }

    /// Follows qualifiers, which the report does not carry.
    fn unqualified(&mut self, mut target: Option<usize>) -> Result<Option<Die>, Reject> {
        for _ in 0..MAX_CHAIN {
            let Some(offset) = target else { return Ok(None) };
            let die = self.reader.die(offset)?;
            if !matches!(
                die.tag,
                gimli::DW_TAG_const_type
                    | gimli::DW_TAG_volatile_type
                    | gimli::DW_TAG_restrict_type
                    | gimli::DW_TAG_atomic_type
            ) {
                return Ok(Some(die));
            }
            self.state.notes.qualifiers += 1;
            target = die.target;
        }
        Err("type chain too deep".into())
    }

    /// The canonical record a type names through typedefs, qualifiers and pointers.
    fn record_behind(&mut self, die: usize) -> Result<Option<usize>, String> {
        let mut next = Some(die);
        for _ in 0..MAX_CHAIN {
            let Some(offset) = next else { return Ok(None) };
            let die = self.reader.die(offset)?;
            if record_tag(die.tag) {
                return Ok(Some(self.canonical(die)?.offset));
            }
            if !matches!(
                die.tag,
                gimli::DW_TAG_const_type
                    | gimli::DW_TAG_volatile_type
                    | gimli::DW_TAG_restrict_type
                    | gimli::DW_TAG_typedef
                    | gimli::DW_TAG_pointer_type
                    | gimli::DW_TAG_reference_type
                    | gimli::DW_TAG_rvalue_reference_type
            ) {
                return Ok(None);
            }
            next = die.target;
        }
        Ok(None)
    }

    /// Adds a type held by value and gives its id and extent.
    fn value(&mut self, offset: usize, depth: usize) -> Result<(String, Extent), Reject> {
        if depth > MAX_CHAIN {
            return Err("type nesting too deep".into());
        }
        let Some(die) = self.unqualified(Some(offset))? else { return Err("void has no size".into()) };
        match die.tag {
            gimli::DW_TAG_base_type => self.base(&die),
            gimli::DW_TAG_pointer_type | gimli::DW_TAG_reference_type | gimli::DW_TAG_rvalue_reference_type => {
                let id = self.pointer(die.target, die.offset, depth)?;
                Ok((id, Extent { size: 8, align: 8 }))
            }
            gimli::DW_TAG_typedef => self.typedef(&die, depth),
            gimli::DW_TAG_enumeration_type => self.enumeration(&die),
            gimli::DW_TAG_array_type => self.array(&die, depth),
            tag if record_tag(tag) => {
                let die = self.canonical(die)?;
                let id = match self.state.ids.get(&die.offset) {
                    Some(id) => id.clone(),
                    None => {
                        let id = self.id(die.offset);
                        let qualified = self.qualified(&die);
                        let name = self.emitted(qualified.as_deref(), "record", die.offset);
                        self.state.ids.insert(die.offset, id.clone());
                        self.record(&die, id.clone(), name, depth)?;
                        return self.extent(&id).map(|extent| (id, extent));
                    }
                };
                // A record waiting behind a pointer is now needed whole.
                if let Some(at) = self.state.pending.iter().position(|(pending, ..)| *pending == die.offset) {
                    let (_, id, name) = self.state.pending.remove(at).expect("position just found");
                    self.record(&die, id, name, depth)?;
                }
                self.extent(&id).map(|extent| (id, extent))
            }
            _ => Err(format!("{} has no C declaration here", tag_name(die.tag))),
        }
    }

    /// Size and alignment of a type already in the report.
    fn extent(&self, id: &str) -> Result<Extent, Reject> {
        let mut id = id;
        let mut count = 1u64;
        for _ in 0..MAX_CHAIN {
            let ty = self.state.types.iter().find(|ty| ty.id == id).ok_or("the record holds itself")?;
            match &ty.kind {
                DebugTypeKind::Typedef { target, .. } => id = target,
                DebugTypeKind::Array { element, count: Some(n), .. } => {
                    count = count.checked_mul(*n).ok_or("array too large")?;
                    id = element;
                }
                DebugTypeKind::Struct { members } | DebugTypeKind::Union { members } => {
                    let mut align = 1;
                    for member in members {
                        align = align.max(self.extent(&member.type_id)?.align);
                    }
                    let size = ty.byte_size.ok_or("record without a size")?;
                    return Ok(Extent { size: size.checked_mul(count).ok_or("array too large")?, align });
                }
                _ => {
                    let size = ty.byte_size.filter(|&size| size > 0).ok_or("type without a size")?;
                    return Ok(Extent { size: size.checked_mul(count).ok_or("array too large")?, align: size });
                }
            }
        }
        Err("type chain too deep".into())
    }

    fn base(&mut self, die: &Die) -> Result<(String, Extent), Reject> {
        let size = die.byte_size.ok_or("scalar without a size")?;
        let encoding = match die.encoding {
            Some(gimli::DW_ATE_signed | gimli::DW_ATE_signed_char) => DebugScalarEncoding::Signed,
            Some(gimli::DW_ATE_unsigned | gimli::DW_ATE_unsigned_char | gimli::DW_ATE_UTF) => {
                DebugScalarEncoding::Unsigned
            }
            Some(gimli::DW_ATE_float) => DebugScalarEncoding::Float,
            Some(gimli::DW_ATE_boolean) => DebugScalarEncoding::Boolean,
            _ => return Err(format!("scalar {} has an unsupported encoding", self.reader.spelled(die))),
        };
        if encoding == DebugScalarEncoding::Signed && size == 1 && die.name.as_deref() == Some("char") {
            return self.named_scalar(encoding, size, Some("char"), die.offset);
        }
        self.scalar(encoding, size, die.offset)
    }

    /// One scalar per encoding and width: C declarations here only know those.
    fn scalar(&mut self, encoding: DebugScalarEncoding, size: u64, die: usize) -> Result<(String, Extent), Reject> {
        self.named_scalar(encoding, size, None, die)
    }

    fn named_scalar(
        &mut self,
        encoding: DebugScalarEncoding,
        size: u64,
        name: Option<&str>,
        die: usize,
    ) -> Result<(String, Extent), Reject> {
        let fits = match encoding {
            DebugScalarEncoding::Float => matches!(size, 4 | 8),
            DebugScalarEncoding::Boolean => size == 1,
            _ => matches!(size, 1 | 2 | 4 | 8),
        };
        if !fits {
            return Err(format!("a {size}-byte {encoding:?} scalar has no C type here"));
        }
        let extent = Extent { size, align: size };
        let held = self.state.types.iter().find(|ty| match &ty.kind {
            DebugTypeKind::Scalar { encoding: held, c_name } => {
                *held == encoding && c_name.as_deref() == name && ty.byte_size == Some(size)
            }
            _ => false,
        });
        if let Some(held) = held {
            return Ok((held.id.clone(), extent));
        }
        let spelled = name.map_or_else(|| format!("{encoding:?}{size}").to_ascii_lowercase(), str::to_owned);
        let id = format!("{}:{spelled}", self.id(die));
        let origin = self.origin(die);
        self.push(scalar(id, encoding, size, name, origin)).map(|id| (id, extent))
    }

    fn typedef(&mut self, die: &Die, depth: usize) -> Result<(String, Extent), Reject> {
        let die = self.canonical(die.clone())?;
        if let Some(id) = self.state.ids.get(&die.offset).cloned() {
            return self.extent(&id).map(|extent| (id, extent));
        }
        let Some(target) = self.unqualified(die.target)? else { return Err("void has no size".into()) };
        self.name_after_typedef(&die, target.clone())?;
        let (target, extent) = self.value(target.offset, depth + 1)?;
        self.alias(&die, target).map(|id| (id, extent))
    }

    /// `typedef struct { ... } Name;`: the record has no name but the typedef's.
    fn name_after_typedef(&mut self, typedef: &Die, target: Die) -> Result<(), Reject> {
        if target.name.is_some() || self.state.ids.contains_key(&target.offset) {
            return Ok(());
        }
        if target.tag == gimli::DW_TAG_enumeration_type {
            let qualified = self.qualified(typedef);
            self.state.given.extend(qualified.map(|name| (target.offset, name)));
        }
        if !record_tag(target.tag) {
            return Ok(());
        }
        let id = self.id(target.offset);
        let qualified = self.qualified(typedef);
        let name = self.emitted(qualified.as_deref(), "record", target.offset);
        self.state.given.extend(qualified.map(|name| (target.offset, name)));
        self.state.ids.insert(target.offset, id.clone());
        self.state.pending.push_back((target.offset, id, name));
        Ok(())
    }

    /// Adds a typedef, unless the type it names already goes by that name.
    fn alias(&mut self, die: &Die, target: String) -> Result<String, Reject> {
        let qualified = self.qualified(die);
        // The target may be pending, or a record still being read.
        let named = match self.state.types.iter().find(|ty| ty.id == target) {
            Some(ty) => ty.original_name.clone(),
            None => match self.state.ids.iter().find(|(_, id)| **id == target).map(|(die, _)| *die) {
                Some(record) => {
                    let record = self.reader.die(record)?;
                    self.source_name(&record)
                }
                None => None,
            },
        };
        // `typedef unsigned char uint8_t;` names a scalar the declaration parser already knows.
        let known = qualified.as_deref().is_some_and(reserved)
            && self.state.types.iter().any(|ty| ty.id == target && matches!(ty.kind, DebugTypeKind::Scalar { .. }));
        if known || qualified.is_some() && named == qualified {
            self.state.ids.insert(die.offset, target.clone());
            return Ok(target);
        }
        let id = self.id(die.offset);
        let name = self.emitted(qualified.as_deref(), "alias", die.offset);
        let origin = self.origin(die.offset);
        let id = self.push(DebugType {
            id,
            original_name: qualified,
            emitted_name: Some(name),
            byte_size: None,
            alignment: None,
            kind: DebugTypeKind::Typedef { target, constant: false, volatile: false },
            origin,
            unsupported: Vec::new(),
        })?;
        self.state.ids.insert(die.offset, id.clone());
        Ok(id)
    }

    /// Adds a pointer. Its target is read later if it is a record, and is `void` if it cannot be declared.
    fn pointer(&mut self, target: Option<usize>, die: usize, depth: usize) -> Result<String, Reject> {
        let before = self.state.clone();
        let target = match self.pointee(target, depth + 1) {
            Ok(target) => target,
            Err(_) => {
                self.state = before;
                self.state.notes.void_pointers += 1;
                VOID.to_owned()
            }
        };
        if let Some(id) = self.state.pointers.get(&target) {
            return Ok(id.clone());
        }
        let id = format!("{}:pointer", target);
        let origin = self.origin(die);
        self.push(DebugType {
            id: id.clone(),
            original_name: None,
            emitted_name: None,
            byte_size: Some(8),
            alignment: None,
            kind: DebugTypeKind::Pointer { target: target.clone() },
            origin,
            unsupported: Vec::new(),
        })?;
        self.state.pointers.insert(target, id.clone());
        Ok(id)
    }

    fn pointee(&mut self, target: Option<usize>, depth: usize) -> Result<String, Reject> {
        if depth > MAX_CHAIN {
            return Err("type nesting too deep".into());
        }
        let Some(die) = self.unqualified(target)? else { return Ok(VOID.to_owned()) };
        match die.tag {
            tag if record_tag(tag) => {
                let die = self.canonical(die)?;
                if let Some(id) = self.state.ids.get(&die.offset) {
                    return Ok(id.clone());
                }
                if die.name.is_none() {
                    return self.value(die.offset, depth).map(|(id, _)| id);
                }
                self.charge(16)?;
                let id = self.id(die.offset);
                let qualified = self.qualified(&die);
                let name = self.emitted(qualified.as_deref(), "record", die.offset);
                self.state.ids.insert(die.offset, id.clone());
                self.state.pending.push_back((die.offset, id.clone(), name));
                Ok(id)
            }
            gimli::DW_TAG_typedef => {
                let die = self.canonical(die)?;
                if let Some(id) = self.state.ids.get(&die.offset) {
                    return Ok(id.clone());
                }
                let Some(target) = self.unqualified(die.target)? else { return Ok(VOID.to_owned()) };
                self.name_after_typedef(&die, target.clone())?;
                let target = self.pointee(Some(target.offset), depth + 1)?;
                self.alias(&die, target)
            }
            gimli::DW_TAG_subroutine_type => {
                if let Some(id) = self.state.ids.get(&die.offset) {
                    return Ok(id.clone());
                }
                let id = self.id(die.offset);
                let name = self.emitted(None, &format!("fn_d{:x}", die.offset), die.offset);
                self.function(&die, die.target, id, Some(name), None, depth)
            }
            _ => self.value(die.offset, depth).map(|(id, _)| id),
        }
    }

    /// Adds a function type. Parameters and results must be scalars or pointers; an enum passes as its integer.
    fn function(
        &mut self,
        die: &Die,
        result: Option<usize>,
        id: String,
        name: Option<String>,
        original: Option<String>,
        depth: usize,
    ) -> Result<String, Reject> {
        let (children, cut) = self.reader.children(die.offset)?;
        if cut {
            return Err("too many parameters".into());
        }
        let return_type = match result {
            Some(result) => self.passed(result, depth + 1)?,
            None => VOID.to_owned(),
        };
        let mut parameters = Vec::new();
        for child in children {
            match child.tag {
                gimli::DW_TAG_formal_parameter => {
                    let ty = child.target.ok_or("parameter without a type")?;
                    parameters.push(self.passed(ty, depth + 1)?);
                }
                gimli::DW_TAG_unspecified_parameters => return Err("variadic functions are not imported".into()),
                _ => {}
            }
        }
        if parameters.len() > 64 {
            return Err("too many parameters".into());
        }
        let origin = self.origin(die.offset);
        self.charge(24 * parameters.len())?;
        self.state.ids.insert(die.offset, id.clone());
        self.push(DebugType {
            id,
            original_name: original,
            emitted_name: name,
            byte_size: None,
            alignment: None,
            kind: DebugTypeKind::Function { convention: "normal".into(), parameters, return_type, variadic: false },
            origin,
            unsupported: Vec::new(),
        })
    }

    fn passed(&mut self, target: usize, depth: usize) -> Result<String, Reject> {
        let mut next = Some(target);
        for _ in 0..MAX_CHAIN {
            let Some(die) = self.unqualified(next)? else { return Ok(VOID.to_owned()) };
            match die.tag {
                gimli::DW_TAG_typedef => next = die.target,
                gimli::DW_TAG_enumeration_type => return self.enum_integer(&die).map(|(id, _)| id),
                gimli::DW_TAG_base_type
                | gimli::DW_TAG_pointer_type
                | gimli::DW_TAG_reference_type
                | gimli::DW_TAG_rvalue_reference_type => return self.value(target, depth).map(|(id, _)| id),
                _ => return Err(format!("{} is passed by value", tag_name(die.tag))),
            }
        }
        Err("type chain too deep".into())
    }

    /// The integer an enum is stored as.
    fn enum_integer(&mut self, die: &Die) -> Result<(String, Extent), Reject> {
        let mut next = die.target;
        let mut encoding = DebugScalarEncoding::Unsigned;
        for _ in 0..MAX_CHAIN {
            let Some(die) = self.unqualified(next)? else { break };
            if die.tag == gimli::DW_TAG_base_type {
                if matches!(die.encoding, Some(gimli::DW_ATE_signed | gimli::DW_ATE_signed_char)) {
                    encoding = DebugScalarEncoding::Signed;
                }
                break;
            }
            next = die.target;
        }
        let size = die.byte_size.ok_or("enum without a size")?;
        self.scalar(encoding, size, die.offset)
    }

    /// Adds an enum. The native library knows 32-bit enums with `int` values; any other one is its integer type.
    fn enumeration(&mut self, die: &Die) -> Result<(String, Extent), Reject> {
        let die = self.canonical(die.clone())?;
        if let Some(id) = self.state.ids.get(&die.offset).cloned() {
            return self.extent(&id).map(|extent| (id, extent));
        }
        let (children, cut) = self.reader.children(die.offset)?;
        let mut names = BTreeSet::new();
        let values: Vec<_> = children
            .iter()
            .filter(|child| child.tag == gimli::DW_TAG_enumerator)
            .filter_map(|child| Some((child.name.clone()?, child.value?)))
            .collect();
        let native = die.byte_size == Some(4)
            && !cut
            && (1..=256).contains(&values.len())
            && values.iter().all(|(name, value)| {
                field_name(name) && names.insert(name.clone()) && i32::try_from(*value).is_ok()
                    // Enumerators share one name space with each other and with the types.
                    && !self.state.names.contains(name)
            });
        let qualified = self.source_name(&die);
        if !native {
            let (target, extent) = self.enum_integer(&die)?;
            return match self.qualified(&die) {
                Some(_) => self.alias(&die, target).map(|id| (id, extent)),
                None => Ok((target, extent)),
            };
        }
        self.charge(values.iter().map(|(name, _)| name.len() + 16).sum())?;
        self.state.names.extend(names);
        let id = self.id(die.offset);
        let underlying = format!("{id}:underlying");
        let origin = self.origin(die.offset);
        self.push(scalar(underlying.clone(), DebugScalarEncoding::Signed, 4, None, origin.clone()))?;
        let name = self.emitted(qualified.as_deref(), "enumeration", die.offset);
        let id = self.push(DebugType {
            id,
            original_name: qualified,
            emitted_name: Some(name),
            byte_size: Some(4),
            alignment: None,
            kind: DebugTypeKind::Enum {
                underlying,
                values: values
                    .into_iter()
                    .map(|(name, value)| DebugEnumerator { name, value: value.to_string() })
                    .collect(),
            },
            origin,
            unsupported: Vec::new(),
        })?;
        self.state.ids.insert(die.offset, id.clone());
        Ok((id, Extent { size: 4, align: 4 }))
    }

    fn array(&mut self, die: &Die, depth: usize) -> Result<(String, Extent), Reject> {
        let (dimensions, _) = self.reader.dimensions(die)?;
        if dimensions.is_empty() || dimensions.len() > 8 {
            return Err("array without dimensions".into());
        }
        let target = die.target.ok_or("array without an element type")?;
        let (mut element, mut extent) = self.value(target, depth + 1)?;
        for (level, count) in dimensions.iter().enumerate().rev() {
            let count = count.filter(|&count| count > 0).ok_or("array without a length")?;
            if count > 65_536 {
                return Err("array too long".into());
            }
            extent.size = extent.size.checked_mul(count).filter(|&size| size <= 1 << 20).ok_or("array too large")?;
            element = self.sized_array(element, count, extent.size, die.offset, level)?;
        }
        Ok((element, extent))
    }

    fn sized_array(
        &mut self,
        element: String,
        count: u64,
        size: u64,
        die: usize,
        level: usize,
    ) -> Result<String, Reject> {
        let held = self.state.types.iter().find(|ty| match &ty.kind {
            DebugTypeKind::Array { element: held, count: Some(held_count), .. } => {
                *held == element && *held_count == count
            }
            _ => false,
        });
        if let Some(held) = held {
            return Ok(held.id.clone());
        }
        let id = format!("{}:array{level}:{count}:{}", self.id(die), self.state.types.len());
        let origin = self.origin(die);
        self.push(DebugType {
            id,
            original_name: None,
            emitted_name: None,
            byte_size: Some(size),
            alignment: None,
            kind: DebugTypeKind::Array { element, count: Some(count), stride: None },
            origin,
            unsupported: Vec::new(),
        })
    }

    /// Reads a record's members. The layout a C compiler gives them must be the one DWARF states.
    fn record(&mut self, die: &Die, id: String, name: String, depth: usize) -> Result<(), Reject> {
        let die = self.canonical(die.clone())?;
        if die.declaration {
            return Err("only declared in the debug information".into());
        }
        let size = die.byte_size.filter(|&size| size > 0).ok_or("record without a size")?;
        if size > 1 << 20 {
            return Err("record too large".into());
        }
        let union = die.tag == gimli::DW_TAG_union_type;
        let (children, cut) = self.reader.children(die.offset)?;
        if cut {
            return Err("too many members".into());
        }
        let mut members: Vec<(u64, Extent, DebugMember)> = Vec::new();
        let mut bits: Vec<(u64, u64)> = Vec::new();
        let mut used = BTreeSet::new();
        for child in &children {
            let base = child.tag == gimli::DW_TAG_inheritance;
            if child.tag != gimli::DW_TAG_member && !base
                || child.declaration
                || child.external && child.member_location.is_none() && !union
            {
                continue;
            }
            if let Some(width) = child.bit_size {
                let start = child.data_bit_offset.ok_or("bit-field without a bit offset")?;
                bits.push((start, start.checked_add(width).ok_or("bit-field out of range")?));
                continue;
            }
            let offset = child.member_location.or(union.then_some(0)).ok_or("member without a constant offset")?;
            let target = child.target.ok_or("member without a type")?;
            // An empty class has no contents to declare; where it takes a byte of its own, that is filled below.
            if self.empty_record(target)? {
                continue;
            }
            // `char data[]` at the end, or a `char padding[0]` anywhere: neither takes any room.
            if !base && self.unsized_array(target)? {
                let member = child.name.as_deref().unwrap_or("?");
                self.state.notes.flexible.push(format!("{name}.{member}"));
                continue;
            }
            let (type_id, extent) = self.value(target, depth + 1)?;
            let member = match &child.name {
                Some(name) if field_name(name) && !used.contains(name) => name.clone(),
                Some(name) => sanitized(name, offset),
                None if base => {
                    self.state.notes.bases += 1;
                    let class = self.reader.die(target)?.name.unwrap_or_default();
                    sanitized(&format!("base_{class}"), offset)
                }
                None => {
                    self.state.notes.unnamed += 1;
                    format!("unnamed_{offset:#x}")
                }
            };
            let member = if used.contains(&member) { format!("{member}_{}", members.len()) } else { member };
            used.insert(member.clone());
            members.push((offset, extent, member_of(member, type_id, offset)));
        }
        for (start, end) in bit_runs(bits) {
            let length = end - start;
            let (unsigned, one) = self.scalar(DebugScalarEncoding::Unsigned, 1, die.offset)?;
            let (type_id, extent) = if matches!(length, 1 | 2 | 4 | 8) && start % length == 0 {
                self.scalar(DebugScalarEncoding::Unsigned, length, die.offset)?
            } else {
                let array = self.sized_array(unsigned, length, length, die.offset, 0)?;
                (array, Extent { size: length, align: one.align })
            };
            self.state.notes.bit_runs += 1;
            members.push((start, extent, member_of(format!("bits_{start:#x}"), type_id, start)));
        }
        if members.is_empty() || members.len() > MAX_DEBUG_FIELDS {
            return Err(format!("{} members", members.len()));
        }
        members.sort_by_key(|(offset, ..)| *offset);
        self.fill_gaps(&mut members, size, union, die.offset)?;
        natural_layout(&members, size, union)?;
        self.state.members += members.len();
        let text = members.iter().map(|(_, _, member)| member.name.as_ref().map_or(0, String::len) + 48).sum();
        self.charge(text)?;
        let members = members.into_iter().map(|(_, _, member)| member).collect();
        let origin = self.origin(die.offset);
        let original_name = self.source_name(&die);
        self.push(DebugType {
            id,
            original_name,
            emitted_name: Some(name),
            byte_size: Some(size),
            alignment: None,
            kind: if union { DebugTypeKind::Union { members } } else { DebugTypeKind::Struct { members } },
            origin,
            unsupported: Vec::new(),
        })?;
        Ok(())
    }

    /// Adds byte arrays where the compiler left room C would not: after over-aligned or empty members, and at the end.
    fn fill_gaps(
        &mut self,
        members: &mut Vec<(u64, Extent, DebugMember)>,
        size: u64,
        union: bool,
        die: usize,
    ) -> Result<(), Reject> {
        let align = members.iter().map(|(_, extent, _)| extent.align).max().unwrap_or(1);
        let mut gaps = Vec::new();
        let mut end = 0u64;
        for (offset, extent, _) in members.iter().filter(|_| !union) {
            if end.next_multiple_of(extent.align) < *offset {
                gaps.push((end, *offset));
            }
            end = end.max(offset.checked_add(extent.size).ok_or("member out of range")?);
        }
        if union {
            end = members.iter().map(|(_, extent, _)| extent.size).max().unwrap_or(0);
        }
        if end.next_multiple_of(align) < size {
            gaps.push((if union { 0 } else { end }, size));
        }
        for (start, end) in gaps {
            let (byte, one) = self.scalar(DebugScalarEncoding::Unsigned, 1, die)?;
            let type_id = self.sized_array(byte, end - start, end - start, die, 0)?;
            let extent = Extent { size: end - start, align: one.align };
            members.push((start, extent, member_of(format!("padding_{start:#x}"), type_id, start)));
            self.state.notes.gaps += 1;
        }
        members.sort_by_key(|(offset, ..)| *offset);
        Ok(())
    }

    /// Signatures of the functions that take or return a pointer to an imported record, while the report has room;
    /// those using one of `roots` come first.
    fn signatures(
        &mut self,
        binary: &Binary,
        roots: &BTreeSet<usize>,
        warnings: &mut Vec<String>,
    ) -> Vec<DebugSignature> {
        self.limit = MAX_DEBUG_TYPES - 1;
        let mut signatures = Vec::new();
        let (mut skipped, mut full) = (0, false);
        let [first, others] = self.users(roots);
        for (at, function) in first.into_iter().chain(others).enumerate() {
            if at % FUNCTIONS_PER_READER == 0 || self.reader.exhausted() {
                self.reader = DieReader::new(self.dwarf, self.index);
            }
            let before = self.state.clone();
            match self.signature(function, binary) {
                Ok(Some(signature)) => signatures.push(signature),
                Ok(None) => {}
                Err(_) => {
                    self.state = before;
                    if self.state.types.len() + self.state.pending.len() + 1 >= self.limit {
                        full = true;
                        break;
                    }
                    skipped += 1;
                }
            }
        }
        // What only a signature mentions stays incomplete.
        while let Some((die, id, name)) = self.state.pending.pop_front() {
            self.opaque(die, id, name);
        }
        if skipped > 0 {
            warnings.push(format!(
                "{skipped} functions use these types but cannot be declared (variadic, or a record passed by value)"
            ));
        }
        if full {
            warnings.push(format!("function signatures stopped at the import's {MAX_DEBUG_TYPES} types"));
        }
        signatures
    }

    /// The functions that take or return a pointer to one of `roots`, and those that do to another imported record.
    fn users(&mut self, roots: &BTreeSet<usize>) -> [Vec<usize>; 2] {
        let complete: BTreeSet<&str> = self
            .state
            .types
            .iter()
            .filter(|ty| matches!(ty.kind, DebugTypeKind::Struct { .. } | DebugTypeKind::Union { .. }))
            .map(|ty| ty.id.as_str())
            .collect();
        let imported: BTreeSet<usize> =
            self.state.ids.iter().filter(|(_, id)| complete.contains(id.as_str())).map(|(&die, _)| die).collect();
        let mut users = [Vec::new(), Vec::new()];
        let mut scanned = 0;
        for &unit in &self.index.units {
            if imported.is_empty() || scanned >= MAX_FUNCTIONS_SCANNED {
                break;
            }
            self.reader = DieReader::new(self.dwarf, self.index);
            for function in self.reader.functions(unit).unwrap_or_default() {
                scanned += 1;
                if scanned % FUNCTIONS_PER_READER == 0 || self.reader.exhausted() {
                    self.reader = DieReader::new(self.dwarf, self.index);
                }
                let records = self.records_used(function).unwrap_or_default();
                if records.iter().any(|record| roots.contains(record)) {
                    users[0].push(function);
                } else if records.iter().any(|record| imported.contains(record)) {
                    users[1].push(function);
                }
            }
        }
        users
    }

    fn records_used(&mut self, function: usize) -> Result<Vec<usize>, String> {
        let die = self.reader.die(function)?;
        let mut targets = vec![self.returned(&die)?];
        let (children, _) = self.reader.children(function)?;
        targets.extend(
            children.iter().filter(|child| child.tag == gimli::DW_TAG_formal_parameter).map(|child| child.target),
        );
        let mut records = Vec::new();
        for target in targets.into_iter().flatten() {
            records.extend(self.record_behind(target)?);
        }
        Ok(records)
    }

    /// A function's result type, which a C++ method's definition leaves to its declaration.
    fn returned(&mut self, die: &Die) -> Result<Option<usize>, String> {
        match die.specification {
            Some(declaration) if die.target.is_none() => Ok(self.reader.die(declaration)?.target),
            _ => Ok(die.target),
        }
    }

    fn signature(&mut self, function: usize, binary: &Binary) -> Result<Option<DebugSignature>, Reject> {
        let die = self.reader.die(function)?;
        let Some(address) = die.low_pc.filter(|&address| binary.is_code(address)) else { return Ok(None) };
        let name = match (&die.name, die.specification) {
            (None, Some(declaration)) => self.reader.die(declaration)?.name,
            (name, _) => name.clone(),
        };
        let result = self.returned(&die)?;
        let id = self.id(function);
        let declared = self.emitted(Some(&format!("fn_{}", name.as_deref().unwrap_or_default())), "fn", function);
        let type_id = self.function(&die, result, id, Some(declared), name.clone(), 0)?;
        let origin = self.origin(function);
        let parameters = self.reader.children(function)?.0;
        let parameter_names = parameters
            .iter()
            .filter(|child| child.tag == gimli::DW_TAG_formal_parameter)
            .map(|child| child.name.clone().filter(|name| identifier(name) && !reserved(name)).unwrap_or_default())
            .collect();
        Ok(Some(DebugSignature { address, name, type_id, parameter_names, origin, unsupported: Vec::new() }))
    }

    fn report(self, signatures: Vec<DebugSignature>, mut warnings: Vec<String>, sha256: String) -> DebugTypeReport {
        let notes = &self.state.notes;
        let opaque: Vec<_> = self
            .state
            .types
            .iter()
            .filter(|ty| matches!(ty.kind, DebugTypeKind::Opaque { .. }))
            .filter_map(|ty| ty.original_name.as_deref())
            .collect();
        if !opaque.is_empty() {
            let shown = opaque.iter().take(12).copied().collect::<Vec<_>>().join(", ");
            let more = if opaque.len() > 12 { ", ..." } else { "" };
            warnings.push(format!(
                "{} records behind pointers are imported by name only, without members: {shown}{more}",
                opaque.len()
            ));
        }
        for (count, text) in [
            (notes.bit_runs, "runs of bit-fields became one integer member each (bits_0x...)"),
            (notes.unnamed, "unnamed members got a name from their offset (unnamed_0x...)"),
            (notes.gaps, "gaps a C compiler would not leave became byte arrays (padding_0x...)"),
            (notes.bases, "base classes became members (base_...)"),
            (notes.void_pointers, "pointers to types that cannot be declared became void *"),
            (notes.qualifiers, "const, volatile, restrict and atomic qualifiers were dropped"),
        ] {
            if count > 0 {
                warnings.push(format!("{count} {text}"));
            }
        }
        if !notes.flexible.is_empty() {
            let shown = notes.flexible.iter().take(8).cloned().collect::<Vec<_>>().join(", ");
            warnings.push(format!("{} arrays without a length were left out: {shown}", notes.flexible.len()));
        }
        DebugTypeReport {
            types: self.state.types,
            signatures,
            provenance: DebugTypeProvenance {
                source: DebugSourceKind::Dwarf,
                source_sha256: sha256,
                pdb_guid: None,
                pdb_age: None,
            },
            warnings,
            limits: DebugTypeLimits::default(),
        }
    }

    fn empty_record(&mut self, target: usize) -> Result<bool, Reject> {
        let die = self.reader.die(target)?;
        let (die, _) = self.reader.strip(die)?;
        let die = self.canonical(die)?;
        if !record_tag(die.tag) || die.declaration || die.byte_size != Some(1) {
            return Ok(false);
        }
        let (children, _) = self.reader.children(die.offset)?;
        for child in children {
            match child.tag {
                gimli::DW_TAG_member if !child.declaration && !child.external => return Ok(false),
                gimli::DW_TAG_inheritance => {
                    let Some(base) = child.target else { return Ok(false) };
                    if base == target || !self.empty_record(base)? {
                        return Ok(false);
                    }
                }
                _ => {}
            }
        }
        Ok(true)
    }

    fn unsized_array(&mut self, target: usize) -> Result<bool, Reject> {
        let die = self.reader.die(target)?;
        let (die, _) = self.reader.strip(die)?;
        Ok(die.tag == gimli::DW_TAG_array_type
            && self.reader.dimensions(&die)?.0.first().is_none_or(|count| count.is_none_or(|count| count == 0)))
    }
}

/// Names the native declaration parser gives a meaning of its own.
fn reserved(name: &str) -> bool {
    let stem = name.trim_end_matches(|c: char| c.is_ascii_digit());
    c_keyword(name)
        || matches!(
            stem,
            "int"
                | "uint"
                | "float"
                | "undefined"
                | "unkbyte"
                | "unkuint"
                | "unkint"
                | "unkfloat"
                | "wchar"
                | "code"
                | "bool"
                | "char"
                | "byte"
                | "word"
                | "dword"
                | "qword"
                | "string"
        )
}

fn tag_name(tag: gimli::DwTag) -> &'static str {
    tag.static_string().unwrap_or("an unknown DWARF type")
}

fn origin(unit: usize, die: usize) -> DebugTypeOrigin {
    DebugTypeOrigin { source: DebugSourceKind::Dwarf, unit: Some(format!("{unit:x}")), index: die as u64 }
}

fn scalar(
    id: String,
    encoding: DebugScalarEncoding,
    size: u64,
    name: Option<&str>,
    origin: DebugTypeOrigin,
) -> DebugType {
    DebugType {
        id,
        original_name: None,
        emitted_name: None,
        byte_size: Some(size),
        alignment: None,
        kind: DebugTypeKind::Scalar { encoding, c_name: name.map(str::to_owned) },
        origin,
        unsupported: Vec::new(),
    }
}

fn member_of(name: String, type_id: String, offset: u64) -> DebugMember {
    DebugMember { name: Some(name), type_id, byte_offset: offset, bitfield: None, unsupported: Vec::new() }
}

fn field_name(name: &str) -> bool {
    identifier(name) && !c_keyword(name)
}

fn sanitized(name: &str, offset: u64) -> String {
    let mut text: String =
        name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' }).take(100).collect();
    if !field_name(&text) {
        text = format!("{text}_{offset:#x}");
    }
    if field_name(&text) { text } else { format!("member_{offset:#x}") }
}

/// Byte ranges bit-fields occupy, those that touch or share a byte joined.
fn bit_runs(mut bits: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    bits.sort_unstable();
    let mut runs: Vec<(u64, u64)> = Vec::new();
    for (start, end) in bits.into_iter().filter(|(start, end)| start < end) {
        let (start, end) = (start / 8, end.div_ceil(8));
        match runs.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => runs.push((start, end)),
        }
    }
    runs
}

/// Checks that members laid out in order by size and alignment end up at their DWARF offsets.
fn natural_layout(members: &[(u64, Extent, DebugMember)], size: u64, union: bool) -> Result<(), Reject> {
    let mut end = 0u64;
    let mut align = 1u64;
    for (offset, extent, member) in members {
        let expected = if union { 0 } else { end.next_multiple_of(extent.align) };
        if *offset != expected {
            return Err(format!(
                "a C compiler puts {} at {expected:#x}, not {offset:#x} (packed, over-aligned or in a base's padding)",
                member.name.as_deref().unwrap_or("a member")
            ));
        }
        align = align.max(extent.align);
        end = end.max(offset.checked_add(extent.size).ok_or("member out of range")?);
    }
    if end.next_multiple_of(align) != size {
        return Err(format!("a C compiler gives it {:#x} bytes, not {size:#x}", end.next_multiple_of(align)));
    }
    Ok(())
}

fn sha256(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    rampage_arch::hex::bytes(&Sha256::digest(bytes))
}
