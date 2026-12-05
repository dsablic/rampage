//! Reads a Mach-O image's Swift reflection and conformance metadata (`__swift5_types`, `__swift5_fieldmd`,
//! `__swift5_proto`, `__swift5_protos`): the nominal types the image defines (kind, name, generic parameters,
//! superclass, stored fields), its protocol conformances with their witnesses, and the protocols it declares.
//! A stripped Swift binary still carries all of it, so its type metadata accessors and protocol witnesses gain the
//! names `swift-demangle --simplified` would print for their stripped symbols (`type metadata accessor for Foo`,
//! `protocol witness for Equatable.== infix(_:_:) in conformance Foo`).
//!
//! The metadata is untrusted input. Every structure is read through the image's mapped bytes; counts are checked
//! against what the image holds and against caps; total work is bounded; parent chains are walked with a depth cap
//! and a visited set; nested demanglings are bounded by the demangler. Anything inconsistent is skipped with a
//! warning; nothing here panics or fails a load.
//!
//! Relative pointers are 32-bit signed offsets from the field that holds them. An *indirectable* one with its low
//! bit set points at a pointer-sized slot instead, which a chained fixup rebases (a local descriptor) or binds (an
//! import, named by its symbol, such as `_$sSQMp`, the protocol descriptor of `Equatable`).

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet};

use rampage_swift_demangle::{
    self as demangle, DemangleOptions, Directness, Kind, NodeFactory, NodeId, SymbolicReference, SymbolicReferenceKind,
    SymbolicReferenceResolver,
};
use serde::Serialize;

use crate::model::{Symbol, SymbolKind};
use crate::warnings::CappedWarnings;
use crate::{Binary, Format};

const WARNINGS: CappedWarnings = CappedWarnings::new(256, "Swift");
/// Records read from one metadata section.
const MAX_RECORDS: u64 = 1 << 16;
/// Fields of one type, requirements of one protocol, witnesses of one conformance.
const MAX_LIST: u32 = 4096;
/// Structures read across the whole image, so a crafted image of many large lists stays bounded.
const MAX_WORK: u64 = 1 << 20;
/// Context trees built across the whole image: a tree's extension contexts demangle names whose symbolic references
/// build trees in turn, so crafted metadata could otherwise multiply the work at every level.
const MAX_TREES: u64 = 1 << 18;
/// Contexts between a descriptor and its module.
const MAX_PARENT_DEPTH: usize = 32;
const MAX_NAME_BYTES: usize = 1024;
const MAX_MANGLED_BYTES: usize = 4096;

/// `ContextDescriptorKind`.
const KIND_MODULE: u8 = 0;
const KIND_EXTENSION: u8 = 1;
const KIND_ANONYMOUS: u8 = 2;
const KIND_PROTOCOL: u8 = 3;
const KIND_CLASS: u8 = 16;
const KIND_STRUCT: u8 = 17;
const KIND_ENUM: u8 = 18;
/// `ContextDescriptorFlags`: the context has a generic context header.
const FLAG_GENERIC: u32 = 0x80;
/// `AnonymousContextDescriptorFlags`: the context carries a mangled name.
const ANONYMOUS_HAS_MANGLED_NAME: u32 = 1 << 16;
/// `GenericContextDescriptorFlags`: type packs or value parameters, which print differently from plain parameters.
const GENERIC_PACKS_OR_VALUES: u16 = 0x1 | 0x4;
/// `GenericContextDescriptorFlags`: the type is conditionally `Copyable` or `Escapable`.
const GENERIC_CONDITIONAL_INVERSES: u16 = 0x2;
/// `TypeContextDescriptorFlags::HasImportInfo`, in the kind-specific flags.
const TYPE_HAS_IMPORT_INFO: u32 = 1 << (16 + 2);
/// `GenericRequirementKind`s.
const REQUIREMENT_SAME_TYPE: u32 = 1;
const REQUIREMENT_SAME_CONFORMANCE: u32 = 3;
const REQUIREMENT_SAME_SHAPE: u32 = 4;
const REQUIREMENT_INVERTED: u32 = 5;
/// Generic parameters a type may have; more is refused (a bound tree costs one node per parameter).
const MAX_GENERIC_PARAMS: u16 = 256;
/// Bytes of demangled field and superclass type names across the image.
const MAX_TYPE_NAME_BYTES: u64 = 16 << 20;
/// `ConformanceFlags`.
const CONFORMANCE_RETROACTIVE: u32 = 1 << 6;
const CONFORMANCE_RESILIENT_WITNESSES: u32 = 1 << 16;
/// `FieldRecordFlags`.
const FIELD_INDIRECT_CASE: u32 = 0x1;
const FIELD_VAR: u32 = 0x2;

/// `ProtocolRequirementFlags::Kind`, in order.
const REQUIREMENT_KINDS: [&str; 9] = [
    "base_protocol",
    "method",
    "init",
    "getter",
    "setter",
    "read_coroutine",
    "modify_coroutine",
    "associated_type",
    "associated_conformance",
];

#[derive(Debug, Default, Serialize)]
pub struct SwiftReport {
    pub types: Vec<SwiftType>,
    pub conformances: Vec<SwiftConformance>,
    pub protocols: Vec<SwiftProtocol>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct SwiftType {
    /// The nominal type descriptor.
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    /// `class`, `struct` or `enum`.
    pub kind: &'static str,
    /// The qualified name, `Module.Outer.Inner`. A private type's discriminator is not in the metadata.
    pub name: String,
    /// Declared inside a function (a local type): its name lacks the function, so its functions are not named.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub local: bool,
    /// Generic parameters, including those of enclosing generic types.
    #[serde(skip_serializing_if = "is_zero")]
    pub generic_params: u16,
    /// A class's superclass, as its mangled type name demangles.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub superclass: Option<String>,
    /// Stored properties, or an enum's cases.
    pub fields: Vec<SwiftField>,
    /// The type metadata accessor function and the name it is given.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata_accessor: Option<SwiftFunction>,
}

fn is_zero(value: &u16) -> bool {
    *value == 0
}

#[derive(Debug, Serialize)]
pub struct SwiftField {
    pub name: String,
    /// The field's type, demangled; `None` for an enum case without payload or a name that does not demangle.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    /// `var` rather than `let` (stored properties).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub var: bool,
    /// An `indirect` enum case.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub indirect: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SwiftFunction {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    pub name: String,
}

#[derive(Debug, Serialize)]
pub struct SwiftConformance {
    /// The protocol conformance descriptor.
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    /// The conforming type; `None` when it cannot be resolved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    /// The witness table pattern; resilient conformances list their witnesses in the descriptor instead.
    #[serde(serialize_with = "rampage_arch::hex::optional_address", skip_serializing_if = "Option::is_none")]
    pub witness_table: Option<u64>,
    /// Declared in a module that owns neither the type nor the protocol.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub retroactive: bool,
    #[serde(skip_serializing_if = "is_zero_u8")]
    pub conditional_requirements: u8,
    /// The witness functions, named; serialized as their count, since each is also a function name
    /// ([`SwiftReport::function_names`]).
    #[serde(rename = "witness_count", serialize_with = "count")]
    pub witnesses: Vec<SwiftWitness>,
}

fn count<S: serde::Serializer, T>(items: &[T], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_u64(items.len() as u64)
}

fn is_zero_u8(value: &u8) -> bool {
    *value == 0
}

#[derive(Debug, Clone, Serialize)]
pub struct SwiftWitness {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    pub name: String,
    /// The requirement the function witnesses, when the image names it (an imported protocol's method
    /// descriptor); a requirement of the image's own protocol is known only by position, and `name` says so.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requirement: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SwiftProtocol {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    pub name: String,
    /// In witness-table order (entry `n + 1` of a witness table witnesses requirement `n`).
    pub requirements: Vec<SwiftRequirement>,
    pub associated_types: Vec<String>,
    /// Where the requirement descriptors start (8 bytes each), which a resilient witness's requirement points into.
    #[serde(skip)]
    pub requirements_address: u64,
}

#[derive(Debug, Serialize)]
pub struct SwiftRequirement {
    /// `method`, `init`, `getter`, `setter`, `read_coroutine`, `modify_coroutine`, `base_protocol`,
    /// `associated_type`, `associated_conformance`, or `unknown`.
    pub kind: &'static str,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub instance: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub is_async: bool,
    /// The protocol extension's default implementation, when the requirement has one.
    #[serde(serialize_with = "rampage_arch::hex::optional_address", skip_serializing_if = "Option::is_none")]
    pub default_implementation: Option<u64>,
}

/// What a pointer-sized slot holds once loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Pointer<'a> {
    Null,
    Local(u64),
    Import(&'a str),
}

/// The image access the reader needs; [`Binary`] provides it, tests provide hand-built images.
pub(crate) trait SwiftImage {
    fn bytes(&self, address: u64, len: u64) -> Option<&[u8]>;
    /// The bytes from `address` to the end of its segment's file data.
    fn bytes_to_end(&self, address: u64) -> Option<&[u8]>;
    /// What the pointer-sized slot at `address` holds once loaded.
    fn pointer(&self, address: u64) -> Option<Pointer<'_>>;
    fn is_code(&self, address: u64) -> bool;
    /// The address and size of every section named `name`.
    fn sections(&self, name: &str) -> Vec<(u64, u64)>;
    fn pointer_size(&self) -> u64;
}

impl SwiftImage for Binary {
    fn bytes(&self, address: u64, len: u64) -> Option<&[u8]> {
        self.read(address, len)
    }

    fn bytes_to_end(&self, address: u64) -> Option<&[u8]> {
        self.read_to_segment_end(address)
    }

    fn pointer(&self, address: u64) -> Option<Pointer<'_>> {
        if let Some(slot) = self.import_slot(address) {
            return Some(Pointer::Import(&slot.name));
        }
        if let Some(target) = self.rebase_target(address) {
            return Some(Pointer::Local(target));
        }
        let size = SwiftImage::pointer_size(self);
        let bytes = self.read(address, size)?;
        let value = rampage_arch::bytes::read_uint(bytes, 0, size as usize, false)?;
        match value {
            0 => Some(Pointer::Null),
            _ if self.has_chained_fixups() => None,
            value => Some(Pointer::Local(value)),
        }
    }

    fn is_code(&self, address: u64) -> bool {
        Binary::is_code(self, address)
    }

    fn sections(&self, name: &str) -> Vec<(u64, u64)> {
        self.sections.iter().filter(|section| section.name == name).map(|s| (s.address, s.size)).collect()
    }

    fn pointer_size(&self) -> u64 {
        8
    }
}

/// Parses the image's Swift metadata. Images without it, or that are not little-endian 64-bit Mach-O, yield an
/// empty report.
pub fn parse(binary: &Binary) -> SwiftReport {
    if binary.format != Format::MachO
        || binary.big_endian
        || binary.arch.default_pointer_size() != Some(8)
        || !binary.sections.iter().any(|section| section.name.starts_with("__swift5_"))
    {
        return SwiftReport::default();
    }
    parse_image(binary)
}

pub(crate) fn parse_image(image: &dyn SwiftImage) -> SwiftReport {
    let reader = Reader::new(image);
    let protocols = reader.protocols();
    let types = reader.types();
    let conformances = reader.conformances(&protocols);
    let warnings = reader.warnings.into_inner();
    SwiftReport { types, conformances, protocols: protocols.into_values().map(|own| own.report).collect(), warnings }
}

impl SwiftReport {
    /// Every function the metadata names, by address: metadata accessors and protocol witnesses. An address named
    /// two different ways (a function shared by two conformances) is left out.
    pub fn function_names(&self) -> BTreeMap<u64, String> {
        let mut names: BTreeMap<u64, Option<String>> = BTreeMap::new();
        let accessors = self.types.iter().filter_map(|ty| ty.metadata_accessor.as_ref());
        let witnesses = self.conformances.iter().flat_map(|conformance| &conformance.witnesses);
        let all = accessors.map(|f| (f.address, &f.name)).chain(witnesses.map(|w| (w.address, &w.name)));
        for (address, name) in all {
            names
                .entry(address)
                .and_modify(|known| {
                    if known.as_deref() != Some(name.as_str()) {
                        *known = None;
                    }
                })
                .or_insert_with(|| Some(name.clone()));
        }
        names.into_iter().filter_map(|(address, name)| Some((address, name?))).collect()
    }
}

impl Binary {
    /// Names unnamed Swift type metadata accessors and protocol witnesses from the image's Swift metadata,
    /// attaching them as `SymbolKind::Function` symbols. Additive, like [`Binary::recover_objc_symbols`]: an
    /// address that already has a symbol keeps it.
    pub fn recover_swift_symbols(&mut self) -> SwiftReport {
        #[cfg(test)]
        crate::load::note_optional_recovery_entry();
        let report = parse(self);
        let names = report.function_names();
        if names.is_empty() {
            return report;
        }
        let mut taken: HashSet<u64> = self.symbols.iter().map(|symbol| symbol.address).collect();
        let mut added = false;
        for (address, name) in names {
            if taken.insert(address) {
                self.symbols.push(Symbol { name, address, size: 0, kind: SymbolKind::Function });
                added = true;
            }
        }
        if added {
            self.symbols.sort_by(|a, b| (a.address, &a.name).cmp(&(b.address, &b.name)));
        }
        report
    }
}

/// A context descriptor's common fields and what the reader uses of its kind-specific ones.
#[derive(Debug, Clone)]
struct Context {
    flags: u32,
    parent: Option<u64>,
    /// A parent bound to an imported descriptor (its symbol).
    parent_import: Option<String>,
    /// A module's, type's or protocol's name.
    name: Option<String>,
    /// From the generic context header: parameters (including enclosing contexts') and requirements.
    generic_params: u16,
    generic_requirements: u16,
    generic_flags: u16,
    /// A type's generic requirements other than invertible-protocol inverses (`T: ~Copyable`); `None` when its
    /// requirement descriptors cannot be read.
    plain_requirements: Option<u16>,
    /// An extension's extended type (mangled name address).
    extended: Option<u64>,
    /// A type's metadata accessor.
    accessor: Option<u64>,
    /// A type's field descriptor.
    fields: Option<u64>,
    /// A class's superclass (mangled name address).
    superclass: Option<u64>,
    /// An imported C type's import info: a typedef imported as a distinct type, or a related entity (an error
    /// code type and the like).
    c_typedef: bool,
    related_entity: bool,
}

impl Context {
    fn kind(&self) -> u8 {
        (self.flags & 0x1f) as u8
    }

    fn is_type(&self) -> bool {
        matches!(self.kind(), KIND_CLASS | KIND_STRUCT | KIND_ENUM)
    }
}

/// A context chain from its module down: an imported root's symbol, if the chain starts at one, then each
/// descriptor with its address.
type ContextPath = (Option<String>, Vec<(u64, Context)>);

/// A context's demangling tree.
struct ContextTree {
    node: NodeId,
    /// The chain passes a local (function) context.
    local: bool,
}

/// An own protocol: its report entry, and where its requirement descriptors lie (for resilient witnesses).
struct OwnProtocol {
    report: SwiftProtocol,
    requirements_at: u64,
}

struct Reader<'a> {
    image: &'a dyn SwiftImage,
    budget: Cell<u64>,
    trees: Cell<u64>,
    name_bytes: Cell<u64>,
    contexts: RefCell<HashMap<u64, Option<Context>>>,
    warnings: RefCell<Vec<String>>,
}

/// A context tree's options: bind generic parameters (`Foo<A>`, as a conformance prints), and refuse contexts
/// whose printed name would be incomplete (local types), as a function name needs.
#[derive(Clone, Copy)]
struct TreeOptions {
    bind: bool,
    strict: bool,
}

impl<'a> Reader<'a> {
    fn new(image: &'a dyn SwiftImage) -> Self {
        Self {
            image,
            budget: Cell::new(MAX_WORK),
            trees: Cell::new(MAX_TREES),
            name_bytes: Cell::new(MAX_TYPE_NAME_BYTES),
            contexts: RefCell::new(HashMap::new()),
            warnings: RefCell::new(Vec::new()),
        }
    }

    fn warn(&self, warning: String) {
        WARNINGS.push(&mut self.warnings.borrow_mut(), warning);
    }

    /// Spends `count` units of the work budget; `false` (with one warning) once it is spent.
    fn spend(&self, count: u64) -> bool {
        let left = self.budget.get();
        if count > left {
            if left > 0 {
                self.warn(format!("Swift metadata exceeds {MAX_WORK} structures; the rest is skipped"));
                self.budget.set(0);
            }
            return false;
        }
        self.budget.set(left - count);
        true
    }

    fn u32(&self, address: u64) -> Option<u32> {
        let bytes = self.image.bytes(address, 4)?;
        Some(u32::from_le_bytes(bytes.try_into().ok()?))
    }

    fn u16(&self, address: u64) -> Option<u16> {
        let bytes = self.image.bytes(address, 2)?;
        Some(u16::from_le_bytes(bytes.try_into().ok()?))
    }

    /// The target of the relative direct pointer at `address`; `None` for a null (zero) one or an unreadable field.
    fn relative(&self, address: u64) -> Option<u64> {
        let offset = self.u32(address)? as i32;
        (offset != 0).then(|| address.checked_add_signed(i64::from(offset))).flatten()
    }

    /// What the relative indirectable pointer at `address` reaches: its target, or for an indirect one (low bit
    /// set) what the slot it reaches holds. `mask` clears low bits used as flags by the record.
    fn indirectable(&self, address: u64, mask: u32) -> Option<Pointer<'a>> {
        let raw = self.u32(address)?;
        let offset = (raw & !mask & !1) as i32;
        if offset == 0 {
            return Some(Pointer::Null);
        }
        let target = address.checked_add_signed(i64::from(offset))?;
        if raw & 1 == 0 {
            return Some(Pointer::Local(target));
        }
        self.image.pointer(target)
    }

    /// The non-empty NUL-terminated string at `address`, at most [`MAX_NAME_BYTES`] long.
    fn string(&self, address: u64) -> Option<String> {
        let bytes = self.image.bytes_to_end(address)?;
        let bytes = &bytes[..bytes.len().min(MAX_NAME_BYTES + 1)];
        let end = bytes.iter().position(|&byte| byte == 0).filter(|&end| end > 0)?;
        Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
    }

    /// The mangled name at `address`, through its terminating NUL: symbolic references (`\x01`-`\x17` and a 32-bit
    /// offset, `\x18`-`\x1f` and a pointer) may hold zero bytes.
    fn mangled(&self, address: u64) -> Option<&'a [u8]> {
        let bytes = self.image.bytes_to_end(address)?;
        let bytes = &bytes[..bytes.len().min(MAX_MANGLED_BYTES)];
        let mut at = 0;
        while let Some(&byte) = bytes.get(at) {
            at += match byte {
                0 => return (at > 0).then(|| &bytes[..at]),
                0x01..=0x17 => 5,
                0x18..=0x1f => 1 + self.image.pointer_size() as usize,
                _ => 1,
            };
        }
        None
    }

    /// The section's records: the targets of its relative pointers, with the low bits masked by `mask` kept as
    /// the record's flags.
    fn records(&self, section: &str, mask: u32) -> Vec<(u64, Pointer<'a>)> {
        let mut records = Vec::new();
        for (address, size) in self.image.sections(section) {
            let count = size / 4;
            if count > MAX_RECORDS {
                self.warn(format!("{section} lists {count} records; reading the first {MAX_RECORDS}"));
            }
            for index in 0..count.min(MAX_RECORDS) {
                let Some(at) = address.checked_add(index * 4) else { break };
                match self.indirectable(at, mask) {
                    Some(Pointer::Null) => {}
                    Some(target) => records.push((at, target)),
                    None => self.warn(format!("{section} record at {at:#x} does not resolve")),
                }
            }
        }
        records
    }

    fn context(&self, address: u64) -> Option<Context> {
        if let Some(known) = self.contexts.borrow().get(&address) {
            return known.clone();
        }
        let context = self.read_context(address);
        if context.is_none() {
            self.warn(format!("context descriptor at {address:#x} is unreadable"));
        }
        self.contexts.borrow_mut().insert(address, context.clone());
        context
    }

    fn read_context(&self, address: u64) -> Option<Context> {
        if !address.is_multiple_of(4) || !self.spend(1) {
            return None;
        }
        let flags = self.u32(address)?;
        let (parent, parent_import) = match self.indirectable(address.checked_add(4)?, 0)? {
            Pointer::Null => (None, None),
            Pointer::Local(parent) => (Some(parent), None),
            Pointer::Import(symbol) => (None, Some(symbol.to_owned())),
        };
        let mut context = Context {
            flags,
            parent,
            parent_import,
            name: None,
            generic_params: 0,
            generic_requirements: 0,
            generic_flags: 0,
            plain_requirements: Some(0),
            extended: None,
            accessor: None,
            fields: None,
            superclass: None,
            c_typedef: false,
            related_entity: false,
        };
        let field = |offset: u64| address.checked_add(offset);
        // Where the generic context header (NumParams, NumRequirements, NumKeyArguments, Flags) starts.
        let generic_header = match context.kind() {
            KIND_MODULE => {
                context.name = Some(self.string(self.relative(field(8)?)?)?);
                None
            }
            KIND_EXTENSION => {
                context.extended = self.relative(field(8)?);
                Some(12)
            }
            KIND_ANONYMOUS => Some(8),
            KIND_PROTOCOL => {
                context.name = Some(self.string(self.relative(field(8)?)?)?);
                None
            }
            KIND_CLASS | KIND_STRUCT | KIND_ENUM => {
                let name = self.relative(field(8)?)?;
                context.name = Some(self.string(name)?);
                if flags & TYPE_HAS_IMPORT_INFO != 0 {
                    self.import_info(name, &mut context);
                }
                context.accessor = self.relative(field(12)?);
                context.fields = self.relative(field(16)?);
                let fixed = if context.kind() == KIND_CLASS {
                    context.superclass = self.relative(field(20)?);
                    44
                } else {
                    28
                };
                // A type's header follows its instantiation cache and default pattern.
                Some(fixed + 8)
            }
            _ => None,
        };
        if let Some(offset) = generic_header.filter(|_| flags & FLAG_GENERIC != 0) {
            let header = field(offset)?;
            context.generic_params = self.u16(header)?;
            context.generic_requirements = self.u16(header.checked_add(2)?)?;
            context.generic_flags = self.u16(header.checked_add(6)?)?;
            if context.generic_params > MAX_GENERIC_PARAMS {
                self.warn(format!(
                    "context at {address:#x} has {} generic parameters, more than {MAX_GENERIC_PARAMS}",
                    context.generic_params
                ));
                return None;
            }
            if !self.spend(u64::from(context.generic_params) + u64::from(context.generic_requirements)) {
                return None;
            }
            // The parameter descriptors (a byte each, padded to 4) follow the header, then the requirements.
            context.plain_requirements = if context.is_type() {
                let params = header.checked_add(8)?;
                let requirements =
                    params.checked_add(u64::from(context.generic_params))?.checked_next_multiple_of(4)?;
                (0..u64::from(context.generic_requirements)).try_fold(0u16, |count, index| {
                    let flags = self.u32(requirements.checked_add(index * 12)?)?;
                    Some(count + u16::from(flags & 0x1f != REQUIREMENT_INVERTED))
                })
            } else {
                None
            };
        }
        Some(context)
    }

    /// Reads the import info that follows an imported type's name (`ParsedTypeIdentity::parse`): NUL-terminated
    /// components after the name, ended by an empty one. An ABI name (`N`) replaces the name in manglings.
    fn import_info(&self, name: u64, context: &mut Context) {
        let Some(bytes) = self.image.bytes_to_end(name) else { return };
        let bytes = &bytes[..bytes.len().min(MAX_NAME_BYTES * 4)];
        let mut components = bytes.split(|&byte| byte == 0).skip(1);
        for _ in 0..8 {
            let Some(component) = components.next().filter(|component| !component.is_empty()) else { break };
            match component[0] {
                b'N' if component.len() > 1 => {
                    context.name = Some(String::from_utf8_lossy(&component[1..]).into_owned());
                }
                b'S' => context.c_typedef = &component[1..] == b"t",
                b'R' => context.related_entity = true,
                _ => {}
            }
        }
    }

    /// The contexts from the module down to `address`. A same-module unconstrained extension is replaced by the
    /// type it extends, as the compiler mangles such a context. `None` for a cycle, a chain past
    /// [`MAX_PARENT_DEPTH`] or an unreadable descriptor.
    fn path(&self, address: u64) -> Option<ContextPath> {
        let mut path = Vec::new();
        let mut visited = HashSet::new();
        let mut current = address;
        loop {
            if path.len() >= MAX_PARENT_DEPTH || !visited.insert(current) {
                self.warn(format!("context at {address:#x} has a parent chain that loops or runs too deep"));
                return None;
            }
            let context = self.context(current)?;
            if context.kind() == KIND_EXTENSION
                && let Some(nominal) = self.collapsed_extension(&context)
            {
                current = nominal;
                continue;
            }
            let (parent, import) = (context.parent, context.parent_import.clone());
            path.push((current, context));
            match (parent, import) {
                (Some(parent), _) => current = parent,
                (None, import) => {
                    path.reverse();
                    return Some((import, path));
                }
            }
        }
    }

    /// The local type an extension extends, when the compiler mangles the extension's members as the type's own:
    /// both in one module, and the extension adds no generic requirement.
    fn collapsed_extension(&self, extension: &Context) -> Option<u64> {
        let mangled = self.mangled(extension.extended?)?;
        // A direct context reference, possibly followed by generic arguments.
        if mangled.first() != Some(&1) || mangled.len() < 5 {
            return None;
        }
        let offset = i32::from_le_bytes(mangled[1..5].try_into().ok()?);
        let nominal = extension.extended?.checked_add(1)?.checked_add_signed(i64::from(offset))?;
        let target = self.context(nominal)?;
        if !target.is_type() || target.generic_requirements != extension.generic_requirements {
            return None;
        }
        let module_of = |address: u64| {
            let mut current = address;
            for _ in 0..MAX_PARENT_DEPTH {
                let context = self.context(current)?;
                if context.kind() == KIND_MODULE {
                    return context.name;
                }
                current = context.parent?;
            }
            None
        };
        let extension_module = module_of(extension.parent?)?;
        (module_of(nominal)? == extension_module).then_some(nominal)
    }

    /// The demangling tree of the context at `address` (a `Structure`, `Class`, `Enum`, `Protocol`, ... node, or a
    /// `BoundGeneric*` one when `options.bind`), built in `nodes` as the Swift runtime's
    /// `_buildDemanglingForContext` builds it.
    fn tree(&self, nodes: &mut NodeFactory, address: u64, options: TreeOptions) -> Option<ContextTree> {
        match self.trees.get() {
            0 => return None,
            1 => {
                self.warn(format!("Swift metadata needs more than {MAX_TREES} context names; the rest are skipped"));
                self.trees.set(0);
                return None;
            }
            left => self.trees.set(left - 1),
        }
        let (import, path) = self.path(address)?;
        let mut node = match import {
            Some(symbol) => Some(self.imported_context(nodes, &symbol)?),
            None => None,
        };
        let mut used = 0u16;
        let mut levels: Vec<u16> = Vec::new();
        let mut local = false;
        let mut previous_anonymous = false;
        for (at, context) in &path {
            let anonymous = context.kind() == KIND_ANONYMOUS;
            let generic_list =
                |nodes: &mut NodeFactory, used: &mut u16, levels: &mut Vec<u16>| -> Option<Option<NodeId>> {
                    if !options.bind || context.flags & FLAG_GENERIC == 0 || context.generic_params <= *used {
                        return Some(None);
                    }
                    if context.generic_flags & GENERIC_PACKS_OR_VALUES != 0 {
                        return None;
                    }
                    let list = nodes.create_node(Kind::TypeList);
                    for index in 0..context.generic_params - *used {
                        let param = nodes.create_node(Kind::DependentGenericParamType);
                        let depth = nodes.create_index_node(Kind::Index, levels.len() as u64);
                        let index = nodes.create_index_node(Kind::Index, u64::from(index));
                        nodes.add_child(param, depth);
                        nodes.add_child(param, index);
                        let ty = wrap(nodes, Kind::Type, param);
                        nodes.add_child(list, ty);
                    }
                    levels.push(context.generic_params - *used);
                    *used = context.generic_params;
                    Some(Some(list))
                };
            match context.kind() {
                KIND_MODULE => node = Some(nodes.create_text_node(Kind::Module, context.name.as_deref()?.as_bytes())),
                KIND_ANONYMOUS => {
                    // A private declaration sits in an anonymous context of its own; a local one in that of its
                    // function as well, so two in a row (or one with a mangled name) mean a local context.
                    if previous_anonymous || context.flags & ANONYMOUS_HAS_MANGLED_NAME != 0 {
                        if options.strict {
                            return None;
                        }
                        local = true;
                    }
                }
                KIND_EXTENSION => {
                    // A constrained extension's members print with its generic signature, which is not rebuilt.
                    if options.strict && context.flags & FLAG_GENERIC != 0 {
                        return None;
                    }
                    let mangled = self.mangled(context.extended?)?;
                    let mut resolver = Resolver { reader: self, base: context.extended? };
                    let extended = demangle::demangle_type_into(nodes, mangled, Some(&mut resolver))?;
                    let mut extended = match nodes.kind(extended) {
                        Kind::Type => nodes.first_child(extended)?,
                        _ => extended,
                    };
                    if matches!(
                        nodes.kind(extended),
                        Kind::BoundGenericEnum
                            | Kind::BoundGenericStructure
                            | Kind::BoundGenericClass
                            | Kind::BoundGenericOtherNominalType
                    ) {
                        let unbound = nodes.first_child(extended)?;
                        extended = match generic_list(nodes, &mut used, &mut levels)? {
                            Some(list) => {
                                let bound = nodes.create_node(nodes.kind(extended));
                                nodes.add_child(bound, unbound);
                                nodes.add_child(bound, list);
                                bound
                            }
                            None => nodes.first_child(unbound)?,
                        };
                    }
                    let extension = nodes.create_node(Kind::Extension);
                    nodes.add_child(extension, node?);
                    nodes.add_child(extension, extended);
                    node = Some(extension);
                }
                kind => {
                    let node_kind = match kind {
                        KIND_PROTOCOL => Kind::Protocol,
                        KIND_CLASS => Kind::Class,
                        KIND_STRUCT => Kind::Structure,
                        KIND_ENUM => Kind::Enum,
                        _ => {
                            self.warn(format!("context at {at:#x} has unsupported kind {kind}"));
                            return None;
                        }
                    };
                    // Imported C types mangle as the runtime demangles them: a typedef as a type alias, a tag
                    // type (an enum) as a structure. A related entity's name is not rebuilt.
                    if context.related_entity && options.strict {
                        return None;
                    }
                    let parent = node?;
                    let c_module = nodes.kind(parent) == Kind::Module && nodes.text(parent) == b"__C";
                    let node_kind = if context.c_typedef {
                        Kind::TypeAlias
                    } else if c_module && node_kind == Kind::Enum && !context.related_entity {
                        Kind::Structure
                    } else {
                        node_kind
                    };
                    let nominal = nodes.create_node(node_kind);
                    nodes.add_child(nominal, parent);
                    let name = nodes.create_text_node(Kind::Identifier, context.name.as_deref()?.as_bytes());
                    nodes.add_child(nominal, name);
                    node = Some(nominal);
                    if kind != KIND_PROTOCOL
                        && let Some(list) = generic_list(nodes, &mut used, &mut levels)?
                    {
                        let unbound = wrap(nodes, Kind::Type, nominal);
                        let bound = nodes.create_node(match kind {
                            KIND_CLASS => Kind::BoundGenericClass,
                            KIND_STRUCT => Kind::BoundGenericStructure,
                            _ => Kind::BoundGenericEnum,
                        });
                        nodes.add_child(bound, unbound);
                        nodes.add_child(bound, list);
                        node = Some(bound);
                    }
                }
            }
            previous_anonymous = anonymous;
        }
        if nodes.over_budget() {
            return None;
        }
        Some(ContextTree { node: node?, local })
    }

    /// The context an imported descriptor symbol names (`_$s4Main3FooVMn` is `Main.Foo`, `_$s4MainMXM` is `Main`),
    /// or an imported Objective-C class.
    fn imported_context(&self, nodes: &mut NodeFactory, symbol: &str) -> Option<NodeId> {
        if let Some(class) = ["_OBJC_CLASS_$_", "OBJC_CLASS_$_"].iter().find_map(|p| symbol.strip_prefix(p)) {
            let module = nodes.create_text_node(Kind::Module, b"__C");
            let name = nodes.create_text_node(Kind::Identifier, class.as_bytes());
            let node = nodes.create_node(Kind::Class);
            nodes.add_child(node, module);
            nodes.add_child(node, name);
            return Some(node);
        }
        let root = demangle::demangle_symbol_into(nodes, symbol.as_bytes(), None)?;
        let descriptor = nodes.first_child(root)?;
        match nodes.kind(descriptor) {
            Kind::NominalTypeDescriptor | Kind::ProtocolDescriptor => {
                let ty = nodes.first_child(descriptor)?;
                (nodes.kind(ty) == Kind::Type).then(|| nodes.first_child(ty)).flatten()
            }
            Kind::ModuleDescriptor => nodes.first_child(descriptor),
            _ => None,
        }
    }

    /// Prints the tree of the context at `address`, `Type`-wrapped as a type prints, with `options`.
    fn context_name(&self, address: u64, tree: TreeOptions, print: &DemangleOptions) -> Option<(String, bool)> {
        let mut nodes = NodeFactory::new();
        let ContextTree { node, local, .. } = self.tree(&mut nodes, address, tree)?;
        let ty = wrap(&mut nodes, Kind::Type, node);
        Some((demangle::print_node(&nodes, ty, print)?, local))
    }

    /// Demangles the mangled type name at `address`, resolving its symbolic references.
    fn type_name(&self, address: u64, print: &DemangleOptions) -> Option<String> {
        let mangled = self.mangled(address)?;
        let mut nodes = NodeFactory::new();
        let mut resolver = Resolver { reader: self, base: address };
        let root = demangle::demangle_type_into(&mut nodes, mangled, Some(&mut resolver))?;
        let name = demangle::print_node(&nodes, root, print)?;
        let left = self.name_bytes.get();
        let cost = name.len() as u64 + mangled.len() as u64;
        if cost > left {
            if left > 0 {
                self.warn(format!("Swift type names exceed {MAX_TYPE_NAME_BYTES} bytes; the rest are not demangled"));
                self.name_bytes.set(0);
            }
            return None;
        }
        self.name_bytes.set(left - cost);
        Some(name)
    }

    fn types(&self) -> Vec<SwiftType> {
        let mut types = Vec::new();
        let mut seen = HashSet::new();
        // `TypeMetadataRecord`: the low two bits are the type reference kind (direct or indirect).
        for (at, target) in self.records("__swift5_types", 3) {
            let Pointer::Local(descriptor) = target else {
                self.warn(format!("__swift5_types record at {at:#x} names an imported descriptor"));
                continue;
            };
            if seen.insert(descriptor)
                && let Some(ty) = self.nominal_type(descriptor)
            {
                types.push(ty);
            }
        }
        // A type with no record of its own (a namespace enum without cases) is still the parent of listed ones.
        let mut index = 0;
        while let Some(ty) = types.get(index) {
            index += 1;
            let mut current = self.context(ty.address).and_then(|context| context.parent);
            for _ in 0..MAX_PARENT_DEPTH {
                let Some(address) = current else { break };
                let Some(context) = self.context(address) else { break };
                if context.is_type()
                    && seen.insert(address)
                    && let Some(parent) = self.nominal_type(address)
                {
                    types.push(parent);
                }
                current = context.parent;
            }
        }
        types
    }

    fn nominal_type(&self, address: u64) -> Option<SwiftType> {
        let context = self.context(address)?;
        let kind = match context.kind() {
            KIND_CLASS => "class",
            KIND_STRUCT => "struct",
            KIND_ENUM => "enum",
            other => {
                self.warn(format!("__swift5_types entry at {address:#x} is a context of kind {other}"));
                return None;
            }
        };
        let unbound = TreeOptions { bind: false, strict: false };
        let Some((name, local)) = self.context_name(address, unbound, &DemangleOptions::full()) else {
            self.warn(format!("type descriptor at {address:#x} has no resolvable name"));
            return None;
        };
        let simplified = DemangleOptions::simplified();
        let superclass = context.superclass.and_then(|at| self.type_name(at, &simplified));
        let fields = context.fields.map(|at| self.fields(at, &name)).unwrap_or_default();
        let metadata_accessor = context.accessor.filter(|&at| self.image.is_code(at)).and_then(|at| {
            let mut nodes = NodeFactory::new();
            let node = self.tree(&mut nodes, address, TreeOptions { bind: false, strict: true })?.node;
            let ty = wrap(&mut nodes, Kind::Type, node);
            let accessor = wrap(&mut nodes, Kind::TypeMetadataAccessFunction, ty);
            let global = wrap(&mut nodes, Kind::Global, accessor);
            Some(SwiftFunction { address: at, name: demangle::print_node(&nodes, global, &simplified)? })
        });
        Some(SwiftType {
            address,
            kind,
            name,
            local,
            generic_params: context.generic_params,
            superclass,
            fields,
            metadata_accessor,
        })
    }

    /// The field records of the field descriptor at `address`.
    fn fields(&self, address: u64, owner: &str) -> Vec<SwiftField> {
        let mut fields = Vec::new();
        let (Some(record_size), Some(count)) = (self.u16(address.wrapping_add(10)), self.u32(address.wrapping_add(12)))
        else {
            self.warn(format!("field descriptor of {owner} at {address:#x} is unreadable"));
            return fields;
        };
        let record_size = u64::from(record_size);
        if record_size < 12
            || count > MAX_LIST
            || self.image.bytes(address.wrapping_add(16), u64::from(count) * record_size).is_none()
        {
            self.warn(format!(
                "field descriptor of {owner} at {address:#x} claims {count} records of {record_size} bytes"
            ));
            return fields;
        }
        if !self.spend(u64::from(count)) {
            return fields;
        }
        let simplified = DemangleOptions::simplified();
        for index in 0..u64::from(count) {
            let record = address.wrapping_add(16 + index * record_size);
            let flags = self.u32(record).unwrap_or(0);
            let Some(name) = self.relative(record.wrapping_add(8)).and_then(|at| self.string(at)) else {
                self.warn(format!("field {index} of {owner} at {record:#x} has no readable name"));
                continue;
            };
            let type_name = self.relative(record.wrapping_add(4)).and_then(|at| self.type_name(at, &simplified));
            fields.push(SwiftField {
                name,
                type_name,
                var: flags & FIELD_VAR != 0,
                indirect: flags & FIELD_INDIRECT_CASE != 0,
            });
        }
        fields
    }

    fn protocols(&self) -> BTreeMap<u64, OwnProtocol> {
        let mut protocols = BTreeMap::new();
        // `ProtocolRecord`: an indirectable pointer whose second bit is reserved.
        for (_, target) in self.records("__swift5_protos", 2) {
            let Pointer::Local(address) = target else { continue };
            if protocols.contains_key(&address) {
                continue;
            }
            if let Some(protocol) = self.protocol(address) {
                protocols.insert(address, protocol);
            }
        }
        protocols
    }

    fn protocol(&self, address: u64) -> Option<OwnProtocol> {
        let context = self.context(address)?;
        if context.kind() != KIND_PROTOCOL {
            self.warn(format!("__swift5_protos entry at {address:#x} is a context of kind {}", context.kind()));
            return None;
        }
        let unbound = TreeOptions { bind: false, strict: false };
        let (name, _) = self.context_name(address, unbound, &DemangleOptions::full())?;
        let in_signature = self.u32(address.wrapping_add(12))?;
        let count = self.u32(address.wrapping_add(16))?;
        let associated_types = self
            .relative(address.wrapping_add(20))
            .and_then(|at| self.string(at))
            .map(|names| names.split(' ').filter(|n| !n.is_empty()).map(str::to_owned).collect())
            .unwrap_or_default();
        // Generic requirement descriptors (12 bytes) of the requirement signature, then the requirements (8).
        let requirements_at = address.wrapping_add(24).checked_add(u64::from(in_signature) * 12)?;
        let mut requirements = Vec::new();
        if in_signature > MAX_LIST
            || count > MAX_LIST
            || self.image.bytes(requirements_at, u64::from(count) * 8).is_none()
        {
            self.warn(format!(
                "protocol {name} at {address:#x} claims {count} requirements, more than the image holds"
            ));
        } else if self.spend(u64::from(count)) {
            for index in 0..u64::from(count) {
                let at = requirements_at.wrapping_add(index * 8);
                let flags = self.u32(at).unwrap_or(0);
                requirements.push(SwiftRequirement {
                    kind: REQUIREMENT_KINDS.get((flags & 0xf) as usize).copied().unwrap_or("unknown"),
                    instance: flags & 0x10 != 0,
                    is_async: flags & 0x20 != 0,
                    default_implementation: self
                        .relative(at.wrapping_add(4))
                        .filter(|&target| self.image.is_code(target)),
                });
            }
        }
        Some(OwnProtocol {
            report: SwiftProtocol {
                address,
                name,
                requirements,
                associated_types,
                requirements_address: requirements_at,
            },
            requirements_at,
        })
    }

    fn conformances(&self, protocols: &BTreeMap<u64, OwnProtocol>) -> Vec<SwiftConformance> {
        let mut conformances = Vec::new();
        let mut seen = HashSet::new();
        for (_, target) in self.records("__swift5_proto", 0) {
            let Pointer::Local(address) = target else { continue };
            if seen.insert(address)
                && self.spend(1)
                && let Some(conformance) = self.conformance(address, protocols)
            {
                conformances.push(conformance);
            }
        }
        conformances
    }

    fn conformance(&self, address: u64, protocols: &BTreeMap<u64, OwnProtocol>) -> Option<SwiftConformance> {
        let Some(flags) = self.u32(address.wrapping_add(12)) else {
            self.warn(format!("conformance descriptor at {address:#x} is unreadable"));
            return None;
        };
        let full = DemangleOptions::full();
        let protocol = self.indirectable(address, 0);
        let type_kind = (flags >> 3) & 7;
        let type_ref = self.relative(address.wrapping_add(4));
        let retroactive = flags & CONFORMANCE_RETROACTIVE != 0;
        let conditional_requirements = ((flags >> 8) & 0xff) as u8;
        let pack_shapes = u64::from((flags >> 24) & 0xff);
        let witness_table = self.relative(address.wrapping_add(8));

        // The conforming type, unbound for the report and bound (`Foo<A>`) for witness names.
        let conforming = match (type_kind, type_ref) {
            (0, Some(descriptor)) => Some(Conforming::Local(descriptor)),
            (1, Some(slot)) => match self.image.pointer(slot) {
                Some(Pointer::Local(descriptor)) => Some(Conforming::Local(descriptor)),
                Some(Pointer::Import(symbol)) => Some(Conforming::Import(symbol.to_owned())),
                _ => None,
            },
            (2, Some(name)) => self.string(name).map(Conforming::ObjcClass),
            (3, Some(slot)) => match self.image.pointer(slot) {
                Some(Pointer::Import(symbol)) => Some(Conforming::Import(symbol.to_owned())),
                _ => None,
            },
            _ => None,
        };
        let unbound = TreeOptions { bind: false, strict: false };
        let type_name = match &conforming {
            Some(Conforming::Local(descriptor)) => self.context_name(*descriptor, unbound, &full).map(|(name, _)| name),
            Some(Conforming::Import(symbol)) => {
                let mut nodes = NodeFactory::new();
                self.imported_context(&mut nodes, symbol).and_then(|node| {
                    let ty = wrap(&mut nodes, Kind::Type, node);
                    demangle::print_node(&nodes, ty, &full)
                })
            }
            Some(Conforming::ObjcClass(name)) => Some(format!("__C.{name}")),
            None => None,
        };
        let protocol_name = match protocol {
            Some(Pointer::Local(descriptor)) => self.context_name(descriptor, unbound, &full).map(|(name, _)| name),
            Some(Pointer::Import(symbol)) => {
                let mut nodes = NodeFactory::new();
                self.imported_context(&mut nodes, symbol).and_then(|node| {
                    let ty = wrap(&mut nodes, Kind::Type, node);
                    demangle::print_node(&nodes, ty, &full)
                })
            }
            _ => None,
        };
        if type_name.is_none() || protocol_name.is_none() {
            self.warn(format!("conformance at {address:#x} has an unresolvable type or protocol"));
        }

        // Trailing objects: the retroactive context, conditional requirements (12 bytes each), pack shape
        // descriptors (8 bytes each), then the resilient witnesses.
        let mut trailing = address.wrapping_add(16);
        let retroactive_module = if retroactive {
            let module = self.indirectable(trailing, 0).and_then(|target| match target {
                Pointer::Local(context) => self.context(context).filter(|c| c.kind() == KIND_MODULE)?.name,
                _ => None,
            });
            trailing = trailing.wrapping_add(4);
            module
        } else {
            None
        };
        // Conditions the conformance's mangling rewrites rather than lists leave its witnesses unnamed: a same-type
        // condition substitutes the type's arguments (`Box<Int>`, `Two<A, A>`), and same-conformance, same-shape
        // and invertible-protocol (`T: ~Copyable`) conditions change the signature. Only protocol, base-class and
        // layout conditions remain, which the simplified form does not print.
        let unsupported_conditions = (0..u64::from(conditional_requirements)).any(|index| {
            self.u32(trailing.wrapping_add(index * 12)).is_none_or(|flags| {
                matches!(
                    flags & 0x1f,
                    REQUIREMENT_SAME_TYPE
                        | REQUIREMENT_SAME_CONFORMANCE
                        | REQUIREMENT_SAME_SHAPE
                        | REQUIREMENT_INVERTED
                )
            })
        });
        trailing = trailing.wrapping_add(u64::from(conditional_requirements) * 12 + pack_shapes * 8);

        let mut namer = conforming.as_ref().and_then(|conforming| {
            WitnessNamer::new(self, conforming, protocol, retroactive_module.as_deref(), conditional_requirements > 0)
                .filter(|_| !unsupported_conditions)
        });
        let own_protocol = match protocol {
            Some(Pointer::Local(descriptor)) => protocols.get(&descriptor),
            _ => None,
        };
        let mut witnesses: Vec<SwiftWitness> = Vec::new();
        if flags & CONFORMANCE_RESILIENT_WITNESSES != 0 {
            let count = self.u32(trailing).unwrap_or(0);
            if count > MAX_LIST || self.image.bytes(trailing.wrapping_add(4), u64::from(count) * 8).is_none() {
                self.warn(format!("conformance at {address:#x} claims {count} resilient witnesses"));
            } else if self.spend(u64::from(count)) {
                for index in 0..u64::from(count) {
                    let at = trailing.wrapping_add(4 + index * 8);
                    let Some(implementation) =
                        self.relative(at.wrapping_add(4)).filter(|&target| self.image.is_code(target))
                    else {
                        continue;
                    };
                    let witness = match (self.indirectable(at, 0), namer.as_mut()) {
                        (Some(Pointer::Import(requirement)), Some(namer)) => namer.named(implementation, requirement),
                        (Some(Pointer::Local(requirement)), Some(namer)) => own_protocol.and_then(|own| {
                            let offset = requirement.checked_sub(own.requirements_at)?;
                            let index = offset.is_multiple_of(8).then_some(offset / 8)?;
                            namer.positional(implementation, own, index as usize)
                        }),
                        _ => None,
                    };
                    witnesses.extend(witness);
                }
            }
        }
        // A witness table pattern: entry 0 is the conformance descriptor, entry `n + 1` witnesses requirement `n`.
        if let (Some(table), Some(own), Some(namer)) = (witness_table, own_protocol, namer.as_mut()) {
            let size = self.image.pointer_size();
            let entries = own.report.requirements.len() as u64;
            if self.image.bytes(table, (entries + 1) * size).is_some() && self.spend(entries) {
                for index in 0..entries {
                    let Some(Pointer::Local(implementation)) =
                        self.image.pointer(table.wrapping_add((index + 1) * size))
                    else {
                        continue;
                    };
                    if self.image.is_code(implementation)
                        && !witnesses.iter().any(|witness| witness.address == implementation)
                        && let Some(witness) = namer.positional(implementation, own, index as usize)
                    {
                        witnesses.push(witness);
                    }
                }
            } else {
                self.warn(format!("witness table of conformance at {address:#x} lies outside the image"));
            }
        }
        Some(SwiftConformance {
            address,
            type_name,
            protocol: protocol_name,
            witness_table,
            retroactive,
            conditional_requirements,
            witnesses,
        })
    }
}

/// What a conformance descriptor says conforms.
enum Conforming {
    Local(u64),
    Import(String),
    ObjcClass(String),
}

/// Builds protocol witness names for one conformance: the conformance tree is built once, each witness's
/// requirement is demangled from its method descriptor symbol into the same arena.
struct WitnessNamer {
    nodes: NodeFactory,
    /// `ProtocolConformance` (type, protocol, module).
    conformance: NodeId,
    /// The protocol and type, simplified, for positional names.
    protocol: String,
    type_name: String,
}

impl WitnessNamer {
    fn new(
        reader: &Reader,
        conforming: &Conforming,
        protocol: Option<Pointer>,
        retroactive_module: Option<&str>,
        conditional: bool,
    ) -> Option<Self> {
        let mut nodes = NodeFactory::new();
        let strict = TreeOptions { bind: true, strict: true };
        // The conforming type's generic parameters and requirements (its context signature).
        let (ty, context_params, context_requirements) = match conforming {
            Conforming::Local(descriptor) => {
                let context = reader.context(*descriptor)?;
                if context.generic_flags & GENERIC_CONDITIONAL_INVERSES != 0 {
                    return None;
                }
                let node = reader.tree(&mut nodes, *descriptor, strict)?.node;
                // The context signature's requirements, less inverses, as ASTMangler's contextReqs counts them.
                (node, context.generic_params, context.plain_requirements?)
            }
            Conforming::Import(symbol) => {
                // An imported type's generic parameters are not in this image: only standard library types whose
                // parameter count is known are named.
                let node = reader.imported_context(&mut nodes, symbol)?;
                let bound = match nodes.kind(node) {
                    Kind::Structure => Kind::BoundGenericStructure,
                    Kind::Enum => Kind::BoundGenericEnum,
                    Kind::Class => Kind::BoundGenericClass,
                    _ => return None,
                };
                let (count, requirements) = known_stdlib_parameters(&nodes, node)?;
                let ty = match count {
                    0 => node,
                    count => {
                        let list = nodes.create_node(Kind::TypeList);
                        for index in 0..count {
                            let param = nodes.create_node(Kind::DependentGenericParamType);
                            let depth = nodes.create_index_node(Kind::Index, 0);
                            let index = nodes.create_index_node(Kind::Index, u64::from(index));
                            nodes.add_child(param, depth);
                            nodes.add_child(param, index);
                            let ty = wrap(&mut nodes, Kind::Type, param);
                            nodes.add_child(list, ty);
                        }
                        let unbound = wrap(&mut nodes, Kind::Type, node);
                        let generic = nodes.create_node(bound);
                        nodes.add_child(generic, unbound);
                        nodes.add_child(generic, list);
                        generic
                    }
                };
                (ty, count, requirements)
            }
            Conforming::ObjcClass(_) => return None,
        };
        let protocol_node = match protocol? {
            Pointer::Local(descriptor) => reader.tree(&mut nodes, descriptor, strict)?.node,
            Pointer::Import(symbol) => reader.imported_context(&mut nodes, symbol)?,
            Pointer::Null => return None,
        };
        if nodes.kind(protocol_node) != Kind::Protocol {
            return None;
        }
        let module = match retroactive_module {
            Some(module) => nodes.create_text_node(Kind::Module, module.as_bytes()),
            None => {
                let mut module = None;
                for start in [ty, protocol_node] {
                    let mut current = start;
                    for _ in 0..MAX_PARENT_DEPTH {
                        if nodes.kind(current) == Kind::Module {
                            module = Some(current);
                            break;
                        }
                        let Some(next) = nodes.first_child(current) else { break };
                        current = next;
                    }
                    if module.is_some() {
                        break;
                    }
                }
                module?
            }
        };
        let simplified = DemangleOptions::simplified();
        let mut type_wrapped = wrap(&mut nodes, Kind::Type, ty);
        if conditional {
            // A conditional conformance mangles its generic signature less the type's own (ASTMangler's
            // gatherGenericSignatureParts): no parameter is left, which prints `<> Foo<A, B>`, except that a type of
            // one unconstrained parameter mangles the whole signature, `<A> Foo<A>`. Only parameters print in the
            // simplified form, so the requirements are left out.
            if context_params == 0 {
                return None;
            }
            let signature = nodes.create_node(Kind::DependentGenericSignature);
            if context_params == 1 && context_requirements == 0 {
                let count = nodes.create_index_node(Kind::DependentGenericParamCount, 1);
                nodes.add_child(signature, count);
            }
            let dependent = nodes.create_node(Kind::DependentGenericType);
            nodes.add_child(dependent, signature);
            nodes.add_child(dependent, type_wrapped);
            type_wrapped = wrap(&mut nodes, Kind::Type, dependent);
        }
        let protocol_wrapped = wrap(&mut nodes, Kind::Type, protocol_node);
        let conformance = nodes.create_node(Kind::ProtocolConformance);
        nodes.add_child(conformance, type_wrapped);
        nodes.add_child(conformance, protocol_wrapped);
        nodes.add_child(conformance, module);
        let protocol = demangle::print_node(&nodes, protocol_wrapped, &simplified)?;
        let type_name = demangle::print_node(&nodes, type_wrapped, &simplified)?;
        Some(Self { nodes, conformance, protocol, type_name })
    }

    /// The witness of the requirement whose method descriptor the image imports as `requirement`.
    fn named(&mut self, implementation: u64, requirement: &str) -> Option<SwiftWitness> {
        let root = demangle::demangle_symbol_into(&mut self.nodes, requirement.as_bytes(), None)?;
        let descriptor = self.nodes.first_child(root)?;
        if self.nodes.kind(descriptor) != Kind::MethodDescriptor || self.nodes.num_children(root) != 1 {
            return None;
        }
        let entity = self.nodes.first_child(descriptor)?;
        let simplified = DemangleOptions::simplified();
        let requirement = demangle::print_node(&self.nodes, entity, &simplified)?;
        let witness = self.nodes.create_node(Kind::ProtocolWitness);
        self.nodes.add_child(witness, self.conformance);
        self.nodes.add_child(witness, entity);
        let global = wrap(&mut self.nodes, Kind::Global, witness);
        let name = demangle::print_node(&self.nodes, global, &simplified)?;
        Some(SwiftWitness { address: implementation, name, requirement: Some(requirement) })
    }

    /// The witness of requirement `index` of an own protocol, whose name the image does not hold.
    fn positional(&self, implementation: u64, protocol: &OwnProtocol, index: usize) -> Option<SwiftWitness> {
        let requirement = protocol.report.requirements.get(index)?;
        if !matches!(requirement.kind, "method" | "init" | "getter" | "setter" | "read_coroutine" | "modify_coroutine")
        {
            return None;
        }
        let kind = requirement.kind.replace('_', " ");
        let name =
            format!("protocol witness #{} ({kind}) for {} in conformance {}", index + 1, self.protocol, self.type_name);
        Some(SwiftWitness { address: implementation, name, requirement: None })
    }
}

/// The generic parameter and requirement counts of a standard library type a conformance may name, which an
/// imported descriptor does not say: `None` for any other imported type, whose conformance witnesses are then left
/// unnamed.
fn known_stdlib_parameters(nodes: &NodeFactory, node: NodeId) -> Option<(u16, u16)> {
    // From the declarations in swift-6.4.2-RELEASE stdlib/public/core. Requirements count as ASTMangler's context
    // signature does: invertible-protocol inverses (`~Copyable`) are not requirements.
    const SWIFT: &[(&str, u16, u16)] = &[
        // Bool.swift: `public struct Bool: Sendable`
        ("Bool", 0, 0),
        // Character.swift: `public struct Character: Sendable`
        ("Character", 0, 0),
        // FloatingPointTypes.swift.gyb: `public struct ${Self}` for Float16, Float, Double
        ("Double", 0, 0),
        ("Float", 0, 0),
        ("Float16", 0, 0),
        // IntegerTypes.swift.gyb: `public struct ${Self}` for every all_integer_types() width, signed and unsigned
        ("Int", 0, 0),
        ("Int8", 0, 0),
        ("Int16", 0, 0),
        ("Int32", 0, 0),
        ("Int64", 0, 0),
        ("UInt", 0, 0),
        ("UInt8", 0, 0),
        ("UInt16", 0, 0),
        ("UInt32", 0, 0),
        ("UInt64", 0, 0),
        // String.swift: `public struct String`
        ("String", 0, 0),
        // Substring.swift: `public struct Substring: Sendable`
        ("Substring", 0, 0),
        // Array.swift: `public struct Array<Element>: _DestructorSafeContainer`
        ("Array", 1, 0),
        // ArraySlice.swift: `public struct ArraySlice<Element>: _DestructorSafeContainer`
        ("ArraySlice", 1, 0),
        // ClosedRange.swift: `public struct ClosedRange<Bound: Comparable>`
        ("ClosedRange", 1, 1),
        // ContiguousArray.swift: `public struct ContiguousArray<Element>: _DestructorSafeContainer`
        ("ContiguousArray", 1, 0),
        // Dictionary.swift: `public struct Dictionary<Key: Hashable, Value>`
        ("Dictionary", 2, 1),
        // Optional.swift: `public enum Optional<Wrapped: ~Copyable & ~Escapable>: ~Copyable, ~Escapable`
        ("Optional", 1, 0),
        // Range.swift: `public struct Range<Bound: Comparable>`
        ("Range", 1, 1),
        // Set.swift: `public struct Set<Element: Hashable>`
        ("Set", 1, 1),
    ];
    let (module, name) = (nodes.child(node, 0)?, nodes.child(node, 1)?);
    if nodes.kind(module) != Kind::Module || nodes.text(module) != b"Swift" || nodes.kind(name) != Kind::Identifier {
        return None;
    }
    SWIFT
        .iter()
        .find(|(known, ..)| known.as_bytes() == nodes.text(name))
        .map(|&(_, count, requirements)| (count, requirements))
}

fn wrap(nodes: &mut NodeFactory, kind: Kind, child: NodeId) -> NodeId {
    let node = nodes.create_node(kind);
    nodes.add_child(node, child);
    node
}

/// Resolves a mangled name's symbolic references to the context descriptors they reach.
struct Resolver<'r, 'a> {
    reader: &'r Reader<'a>,
    /// Where the mangled name starts.
    base: u64,
}

impl SymbolicReferenceResolver for Resolver<'_, '_> {
    fn resolve(&mut self, reference: SymbolicReference, nodes: &mut NodeFactory) -> Option<NodeId> {
        if reference.kind != SymbolicReferenceKind::Context {
            return None;
        }
        let at = self.base.checked_add(reference.position as u64)?.checked_add_signed(i64::from(reference.offset))?;
        let unbound = TreeOptions { bind: false, strict: false };
        let node = match reference.directness {
            Directness::Direct => self.reader.tree(nodes, at, unbound)?.node,
            Directness::Indirect => match self.reader.image.pointer(at)? {
                Pointer::Local(descriptor) => self.reader.tree(nodes, descriptor, unbound)?.node,
                Pointer::Import(symbol) => self.reader.imported_context(nodes, symbol)?,
                Pointer::Null => return None,
            },
        };
        Some(wrap(nodes, Kind::Type, node))
    }
}

#[cfg(test)]
#[path = "swift_tests.rs"]
mod tests;
