//! Measurement only: how far stripped decompilation is from C++ class layouts (docs/plans/2026-12-03-cpp-class-layout.md,
//! slice 0).
//!
//! `cargo run --release -p rampage-eval --example class_headroom -- [--path raw|api] OUT.json DEBUG:STRIPPED:OWN...`
//!
//! DEBUG is a `-g` build, STRIPPED its stripped twin and OWN the addresses of the project's own functions, one per
//! line (`tools/cpp-dev/build.sh` writes all three). DEBUG's DWARF gives each own function's parameters and, for a
//! parameter that is a pointer or reference to a class (`this` too), the class and its layout: size, members at
//! their offsets (bases flattened in), which members are pointers, and the vptr. Each such parameter is a
//! *position*. Every own function with a position is decompiled in STRIPPED on `--path` (`raw`: a bare project with
//! parameter evidence off, the decompiler's own answer; `api`, the default: the project the MCP server opens) and
//! scored:
//!
//! - `struct_pointer`: the position was recovered as a pointer to a structure;
//! - `unified`: per class, the positions that carry the class's most common recovered structure, over all its
//!   positions (1.0 when every method and argument of a class shares one type);
//! - field offsets: each distinct `param_N->field_0x<offset>` the C names on a position is a member `start`, `inside`
//!   a member (a nested field), or `outside` every member;
//! - coverage: of a class's members, those some position names (`union`, what one shared type could hold) and the
//!   mean per position of those its C names (`mean_share_per_position`, what a function's own accesses reach) and of
//!   those its recovered pointee type has a field at (`type_mean_share_per_position`, what the type holds: a shared
//!   class type holds its other methods' fields too); `type_field_offsets` places those type fields as above.
//!
//! A function that takes a float (or a small all-float struct) by value is left out: such an argument travels in
//! a vector register and the decompiler's parameter order need not follow the source's, so positions could not be
//! paired. A function returning a class through a hidden pointer has it as the decompiler's first parameter, so
//! its positions are paired one further on.
//!
//! - `field_types`: of the pointer members a position's type holds (at their start), those it declares pointers,
//!   and of those pointing to a class, those declared pointers to that class's most common recovered type; fields
//!   declared pointers at a member that is none; and, per position of a class with a vptr, whether the type
//!   declares one at offset 0 (and how many positions of classes without one do).
//!
//! - `sizes`: of the positions whose recovered type is a structure, those whose structure's size is the class's
//!   `sizeof` (`exact`), `smaller` or `larger`; and the same for the end of the structure's furthest field, the size
//!   a type has from its fields alone.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use gimli::{AttributeValue, Dwarf, EndianSlice, RunTimeEndian, UnitOffset};
use object::{Object, ObjectSection};
use rampage_eval::{ProposedType, SignaturePath, TypeClass};
use serde::Serialize;
use serde_json::json;

type Reader<'a> = EndianSlice<'a, RunTimeEndian>;
type Unit<'a> = gimli::Unit<Reader<'a>>;

const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone, Serialize)]
struct Member {
    name: String,
    offset: u64,
    size: Option<u64>,
    pointer: bool,
    /// The class a pointer member points to.
    points_to: Option<String>,
    /// The class a member held by value is, so its size can come from that class's definition elsewhere.
    #[serde(skip)]
    value_class: Option<String>,
    vptr: bool,
}

#[derive(Debug, Clone, Default)]
struct Layout {
    size: u64,
    members: Vec<Member>,
    /// Base classes and their offsets, flattened into `members` by [`flatten`].
    bases: Vec<(String, u64)>,
}

/// A function's parameters: the class each points to, if any.
#[derive(Debug, Clone)]
struct Function {
    name: String,
    params: Vec<Option<String>>,
    /// Returns a class through a hidden pointer, which the decompiler lists as its first parameter.
    sret: bool,
    /// Takes a float (or a small all-float struct) by value: it travels in a vector register, and the decompiler's
    /// parameter order need not follow the source's, so the function's positions are not scored.
    float: bool,
}

struct Truth {
    layouts: BTreeMap<String, Layout>,
    functions: BTreeMap<u64, Function>,
}

fn attr_name(
    dwarf: &Dwarf<Reader<'_>>,
    unit: &Unit<'_>,
    entry: &gimli::DebuggingInformationEntry<Reader<'_>>,
) -> Option<String> {
    let value = entry.attr_value(gimli::DW_AT_name)?;
    dwarf.attr_string(unit, value).ok().map(|name| name.to_string_lossy().into_owned())
}

/// Strips typedefs and qualifiers.
fn strip<'a>(unit: &Unit<'a>, mut reference: Option<AttributeValue<Reader<'a>>>) -> Option<UnitOffset> {
    for _ in 0..MAX_DEPTH {
        let Some(AttributeValue::UnitRef(offset)) = reference else { return None };
        let entry = unit.entry(offset).ok()?;
        match entry.tag() {
            gimli::DW_TAG_typedef
            | gimli::DW_TAG_const_type
            | gimli::DW_TAG_volatile_type
            | gimli::DW_TAG_restrict_type
            | gimli::DW_TAG_atomic_type => reference = entry.attr_value(gimli::DW_AT_type),
            _ => return Some(offset),
        }
    }
    None
}

fn is_class(tag: gimli::DwTag) -> bool {
    matches!(tag, gimli::DW_TAG_structure_type | gimli::DW_TAG_class_type | gimli::DW_TAG_union_type)
}

/// For a pointer or reference type: the class it points to (its unit offset).
fn pointee_class<'a>(unit: &Unit<'a>, reference: Option<AttributeValue<Reader<'a>>>) -> (bool, Option<UnitOffset>) {
    let Some(offset) = strip(unit, reference) else { return (false, None) };
    let Ok(entry) = unit.entry(offset) else { return (false, None) };
    if !matches!(
        entry.tag(),
        gimli::DW_TAG_pointer_type | gimli::DW_TAG_reference_type | gimli::DW_TAG_rvalue_reference_type
    ) {
        return (false, None);
    }
    let pointee = strip(unit, entry.attr_value(gimli::DW_AT_type));
    let class = pointee.filter(|&offset| unit.entry(offset).is_ok_and(|entry| is_class(entry.tag())));
    (true, class)
}

fn byte_size<'a>(unit: &Unit<'a>, reference: Option<AttributeValue<Reader<'a>>>, address_size: u64) -> Option<u64> {
    let offset = strip(unit, reference)?;
    let entry = unit.entry(offset).ok()?;
    if let Some(size) = entry.attr_value(gimli::DW_AT_byte_size).and_then(|value| value.udata_value()) {
        return Some(size);
    }
    match entry.tag() {
        gimli::DW_TAG_pointer_type | gimli::DW_TAG_reference_type | gimli::DW_TAG_rvalue_reference_type => {
            Some(address_size)
        }
        gimli::DW_TAG_array_type => {
            // The element size times every dimension's count (`DW_AT_count`, or `DW_AT_upper_bound` + 1).
            let element = byte_size(unit, entry.attr_value(gimli::DW_AT_type), address_size)?;
            let mut count = 1u64;
            let mut tree = unit.entries_tree(Some(offset)).ok()?;
            let root = tree.root().ok()?;
            let mut children = root.children();
            while let Ok(Some(child)) = children.next() {
                let child = child.entry();
                if child.tag() != gimli::DW_TAG_subrange_type {
                    continue;
                }
                let dimension = match child.attr_value(gimli::DW_AT_count).and_then(|value| value.udata_value()) {
                    Some(count) => count,
                    None => child.attr_value(gimli::DW_AT_upper_bound).and_then(|value| value.udata_value())? + 1,
                };
                count = count.checked_mul(dimension)?;
            }
            element.checked_mul(count)
        }
        _ => None,
    }
}

fn read_truth(data: &[u8], own: &BTreeSet<u64>) -> Result<Truth, String> {
    let object = object::File::parse(data).map_err(|error| error.to_string())?;
    let endian = if object.is_little_endian() { RunTimeEndian::Little } else { RunTimeEndian::Big };
    let address_size = if object.is_64() { 8 } else { 4 };
    let dwarf = Dwarf::load(|id| -> Result<Reader<'_>, String> {
        let data = match object.section_by_name(id.name()) {
            Some(section) => section.data().map_err(|error| format!("{}: {error}", id.name()))?,
            None => &[],
        };
        Ok(EndianSlice::new(data, endian))
    })?;
    let mut layouts: BTreeMap<String, Layout> = BTreeMap::new();
    let mut functions: BTreeMap<u64, Function> = BTreeMap::new();
    let mut units = dwarf.units();
    while let Some(header) = units.next().map_err(|error| error.to_string())? {
        let unit = dwarf.unit(header).map_err(|error| error.to_string())?;
        // Pass 1: qualified names of classes (and namespaces) by offset.
        let mut names: BTreeMap<UnitOffset, String> = BTreeMap::new();
        let mut scope: Vec<(isize, String)> = Vec::new();
        let mut entries = unit.entries();
        while let Some(entry) = entries.next_dfs().map_err(|error| error.to_string())? {
            let depth = entry.depth();
            while scope.last().is_some_and(|(at, _)| *at >= depth) {
                scope.pop();
            }
            let tag = entry.tag();
            if tag == gimli::DW_TAG_namespace || is_class(tag) {
                // An anonymous class (a lambda's) is its own class: its offset keeps it apart from the others.
                let name = attr_name(&dwarf, &unit, entry).unwrap_or_else(|| {
                    format!(
                        "(anonymous {:#x})",
                        entry.offset().to_debug_info_offset(&unit.header).map_or(0, |offset| offset.0)
                    )
                });
                let qualified = match scope.last() {
                    Some((_, outer)) => format!("{outer}::{name}"),
                    None => name,
                };
                if is_class(tag) {
                    names.insert(entry.offset(), qualified.clone());
                }
                scope.push((depth, qualified));
            }
        }
        // Pass 2: class layouts and own functions.
        // Classes being read, innermost last: a class can define another inside it.
        let mut open_classes: Vec<(isize, String)> = Vec::new();
        let mut open_function: Option<(isize, u64)> = None;
        let mut entries = unit.entries();
        while let Some(entry) = entries.next_dfs().map_err(|error| error.to_string())? {
            let depth = entry.depth();
            while open_classes.last().is_some_and(|(at, _)| depth <= *at) {
                open_classes.pop();
            }
            if open_function.is_some_and(|(at, _)| depth <= at) {
                open_function = None;
            }
            if let Some((at, name)) = open_classes.last()
                && depth == at + 1
            {
                let layout = layouts.get_mut(name).expect("opened with a layout");
                // A bit-field may carry `DW_AT_data_bit_offset` (DWARF 5) instead of a byte location.
                let offset = entry
                    .attr_value(gimli::DW_AT_data_member_location)
                    .and_then(|value| value.udata_value())
                    .or_else(|| {
                        entry
                            .attr_value(gimli::DW_AT_data_bit_offset)
                            .and_then(|value| value.udata_value())
                            .map(|bits| bits / 8)
                    });
                match entry.tag() {
                    gimli::DW_TAG_member if !entry.has_attr(gimli::DW_AT_external) => {
                        if let Some(offset) = offset {
                            let member_name = attr_name(&dwarf, &unit, entry).unwrap_or_default();
                            let (pointer, class) = pointee_class(&unit, entry.attr_value(gimli::DW_AT_type));
                            let value_class = strip(&unit, entry.attr_value(gimli::DW_AT_type))
                                .filter(|&offset| unit.entry(offset).is_ok_and(|entry| is_class(entry.tag())))
                                .and_then(|offset| names.get(&offset).cloned());
                            layout.members.push(Member {
                                vptr: member_name.starts_with("_vptr"),
                                name: member_name,
                                offset,
                                size: byte_size(&unit, entry.attr_value(gimli::DW_AT_type), address_size),
                                pointer,
                                points_to: class.and_then(|class| names.get(&class).cloned()),
                                value_class,
                            });
                        }
                    }
                    gimli::DW_TAG_inheritance => {
                        let base = strip(&unit, entry.attr_value(gimli::DW_AT_type)).and_then(|base| names.get(&base));
                        if let (Some(base), Some(offset)) = (base, offset) {
                            layout.bases.push((base.clone(), offset));
                        }
                    }
                    _ => {}
                }
            }
            if let Some((at, address)) = open_function {
                if depth == at + 1 && entry.tag() == gimli::DW_TAG_formal_parameter {
                    let mut reference = entry.attr_value(gimli::DW_AT_type);
                    if reference.is_none()
                        && let Some(AttributeValue::UnitRef(origin)) = entry.attr_value(gimli::DW_AT_abstract_origin)
                        && let Ok(origin) = unit.entry(origin)
                    {
                        reference = origin.attr_value(gimli::DW_AT_type);
                    }
                    let float = floating(&unit, reference, 0);
                    let (_, class) = pointee_class(&unit, reference);
                    let class = class.and_then(|class| names.get(&class).cloned());
                    if let Some(function) = functions.get_mut(&address) {
                        function.params.push(class);
                        function.float |= float;
                    }
                }
                continue;
            }
            let tag = entry.tag();
            if is_class(tag) && !entry.has_attr(gimli::DW_AT_declaration) {
                let Some(name) = names.get(&entry.offset()).cloned() else { continue };
                let size = entry.attr_value(gimli::DW_AT_byte_size).and_then(|value| value.udata_value());
                // One definition per class: a later unit's copy of the same class is skipped.
                if let (Some(size), false) = (size, layouts.contains_key(&name)) {
                    layouts.insert(name.clone(), Layout { size, ..Layout::default() });
                    open_classes.push((depth, name));
                }
                continue;
            }
            if tag != gimli::DW_TAG_subprogram {
                continue;
            }
            let Some(low_pc) = entry.attr_value(gimli::DW_AT_low_pc) else { continue };
            let Ok(Some(address)) = dwarf.attr_address(&unit, low_pc) else { continue };
            if !own.contains(&address) || functions.contains_key(&address) {
                continue;
            }
            let name = attr_name(&dwarf, &unit, entry)
                .or_else(|| {
                    let origin = match entry
                        .attr_value(gimli::DW_AT_specification)
                        .or_else(|| entry.attr_value(gimli::DW_AT_abstract_origin))
                    {
                        Some(AttributeValue::UnitRef(origin)) => origin,
                        _ => return None,
                    };
                    let origin = unit.entry(origin).ok()?;
                    attr_name(&dwarf, &unit, &origin).or_else(|| {
                        let Some(AttributeValue::UnitRef(spec)) = origin.attr_value(gimli::DW_AT_specification) else {
                            return None;
                        };
                        attr_name(&dwarf, &unit, &unit.entry(spec).ok()?)
                    })
                })
                .unwrap_or_else(|| format!("{address:#x}"));
            let sret = returns_indirectly(&unit, entry.attr_value(gimli::DW_AT_type)).unwrap_or(false) || {
                // A definition with a declaration elsewhere has its return type there.
                let declaration = match entry
                    .attr_value(gimli::DW_AT_specification)
                    .or_else(|| entry.attr_value(gimli::DW_AT_abstract_origin))
                {
                    Some(AttributeValue::UnitRef(origin)) => unit.entry(origin).ok(),
                    _ => None,
                };
                declaration.is_some_and(|declaration| {
                    let direct = declaration.attr_value(gimli::DW_AT_type);
                    let nested = match declaration.attr_value(gimli::DW_AT_specification) {
                        Some(AttributeValue::UnitRef(spec)) => {
                            unit.entry(spec).ok().and_then(|spec| spec.attr_value(gimli::DW_AT_type))
                        }
                        _ => None,
                    };
                    returns_indirectly(&unit, direct.or(nested)).unwrap_or(false)
                })
            };
            functions.insert(address, Function { name, params: Vec::new(), sret, float: false });
            open_function = Some((depth, address));
        }
    }
    flatten(&mut layouts);
    Ok(Truth { layouts, functions })
}

/// A float, or a struct of at most four floats (a homogeneous floating-point aggregate), by value.
fn floating<'a>(unit: &Unit<'a>, reference: Option<AttributeValue<Reader<'a>>>, depth: usize) -> bool {
    let Some(offset) = strip(unit, reference) else { return false };
    let Ok(entry) = unit.entry(offset) else { return false };
    match entry.tag() {
        gimli::DW_TAG_base_type => {
            matches!(entry.attr_value(gimli::DW_AT_encoding), Some(AttributeValue::Encoding(gimli::DW_ATE_float)))
        }
        tag if is_class(tag) && depth < 4 => {
            let size = entry.attr_value(gimli::DW_AT_byte_size).and_then(|value| value.udata_value()).unwrap_or(0);
            if size == 0 || size > 32 {
                return false;
            }
            let Ok(mut tree) = unit.entries_tree(Some(offset)) else { return false };
            let Ok(root) = tree.root() else { return false };
            let mut children = root.children();
            let mut any = false;
            while let Ok(Some(child)) = children.next() {
                let child = child.entry();
                if child.tag() == gimli::DW_TAG_member && !child.has_attr(gimli::DW_AT_external) {
                    if !floating(unit, child.attr_value(gimli::DW_AT_type), depth + 1) {
                        return false;
                    }
                    any = true;
                }
            }
            any
        }
        _ => false,
    }
}

/// A class returned by value travels through a hidden pointer when its ABI says so (`DW_AT_calling_convention`
/// `DW_CC_pass_by_reference`, for a class that is not trivially copyable) or it is wider than two registers.
fn returns_indirectly<'a>(unit: &Unit<'a>, reference: Option<AttributeValue<Reader<'a>>>) -> Option<bool> {
    let offset = strip(unit, reference)?;
    let entry = unit.entry(offset).ok()?;
    if !is_class(entry.tag()) {
        return Some(false);
    }
    let by_reference = matches!(
        entry.attr_value(gimli::DW_AT_calling_convention),
        Some(AttributeValue::CallingConvention(gimli::DW_CC_pass_by_reference))
    );
    let size = entry.attr_value(gimli::DW_AT_byte_size).and_then(|value| value.udata_value()).unwrap_or(0);
    Some(by_reference || size > 16)
}

/// Adds each base's members, at the base's offset, to its derived classes.
fn flatten(layouts: &mut BTreeMap<String, Layout>) {
    fn members(layouts: &BTreeMap<String, Layout>, name: &str, depth: usize) -> Vec<Member> {
        let Some(layout) = layouts.get(name) else { return Vec::new() };
        let mut out = layout.members.clone();
        if depth < MAX_DEPTH {
            for (base, offset) in &layout.bases {
                for mut member in members(layouts, base, depth + 1) {
                    member.offset += offset;
                    out.push(member);
                }
            }
        }
        out.sort_by_key(|member| member.offset);
        out
    }
    let sizes: BTreeMap<String, u64> = layouts.iter().map(|(name, layout)| (name.clone(), layout.size)).collect();
    for layout in layouts.values_mut() {
        for member in &mut layout.members {
            if member.size.is_none() {
                member.size = member.value_class.as_ref().and_then(|class| sizes.get(class).copied());
            }
        }
    }
    let flat: BTreeMap<String, Vec<Member>> =
        layouts.keys().map(|name| (name.clone(), members(layouts, name, 0))).collect();
    for (name, members) in flat {
        layouts.get_mut(&name).expect("same keys").members = members;
    }
}

/// The distinct offsets `param->field_0x<hex>` names in `code`.
fn field_offsets(code: &str, param: &str) -> BTreeSet<u64> {
    let needle = format!("{param}->field_0x");
    let mut out = BTreeSet::new();
    let mut from = 0;
    while let Some(found) = code[from..].find(&needle) {
        let at = from + found;
        from = at + needle.len();
        let boundary = code[..at].chars().next_back().is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'));
        if !boundary {
            continue;
        }
        let digits: String = code[from..].chars().take_while(|c| c.is_ascii_hexdigit()).collect();
        if let Ok(offset) = u64::from_str_radix(&digits, 16) {
            out.insert(offset);
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
enum Place {
    Start,
    Inside,
    Outside,
}

fn place(layout: &Layout, offset: u64) -> (Place, Option<usize>) {
    let mut best = (Place::Outside, None);
    for (index, member) in layout.members.iter().enumerate() {
        if member.offset == offset {
            return (Place::Start, Some(index));
        }
        let end = member.offset + member.size.unwrap_or(1);
        if member.offset < offset && offset < end {
            best = (Place::Inside, Some(index));
        }
    }
    best
}

#[derive(Debug, Serialize)]
struct Position {
    /// The simulated group (pass-through links), within its binary.
    group: String,
    binary: String,
    function: String,
    #[serde(serialize_with = "rampage_arch::hex::address")]
    address: u64,
    index: usize,
    class: String,
    recovered: Option<String>,
    struct_pointer: bool,
    offsets: Vec<(u64, Place)>,
    /// Where the fields of the parameter's recovered pointee type fall in the class.
    type_offsets: Vec<(u64, Place)>,
    /// The recovered pointee type's fields that have a type beyond their bytes.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    type_fields: Vec<TypedField>,
    /// The recovered pointee type's size and its furthest field's end.
    #[serde(skip_serializing_if = "Option::is_none")]
    type_size: Option<(u64, u64)>,
}

/// How a passed parameter is paired with the callee's: by the argument's storage, or by its input slot when the
/// callee's parameter count matches the call's argument count (the second field).
enum Pairing {
    Storage((String, u64, u32)),
    Slot(usize, usize),
}

struct Proposal {
    params: Vec<(String, ProposedType)>,
    code: String,
    /// Direct calls passing one of this function's parameters unchanged: (its index, callee, argument storage).
    links: Vec<(usize, u64, Pairing)>,
    /// Each parameter's storage.
    storages: Vec<(String, u64, u32)>,
    /// Each parameter's pointee structure's field offsets (empty when it points to none).
    fields: Vec<Vec<u64>>,
    /// The same fields' declared types.
    field_types: Vec<Vec<TypedField>>,
    /// Each parameter's pointee structure's size and the end of its furthest field (0 for none).
    sizes: Vec<(Option<u64>, u64)>,
}

/// A recovered type's field and its declared type.
#[derive(Debug, Clone, Serialize)]
struct TypedField {
    offset: u64,
    pointer: bool,
    vtable: bool,
    points_to: Option<String>,
}

/// Scalar `operator new` in DEBUG's symbol table (`_Znwm`, `_Znwj`, and their nothrow forms), by address: a static
/// stripped build leaves the allocator unnamed, where a dynamic one imports it by name.
fn allocators(data: &[u8]) -> Result<Vec<(u64, String)>, String> {
    use object::ObjectSymbol;
    let object = object::File::parse(data).map_err(|error| error.to_string())?;
    Ok(object
        .symbols()
        .filter_map(|symbol| {
            let name = symbol.name().ok()?;
            ["_Znwm", "_Znwj", "_ZnwmRKSt9nothrow_t", "_ZnwjRKSt9nothrow_t"]
                .contains(&name)
                .then(|| (symbol.address(), name.to_owned()))
        })
        .collect())
}

fn decompile(
    path: &std::path::Path,
    signature_path: SignaturePath,
    addresses: &[u64],
    allocators: &[(u64, String)],
) -> Result<BTreeMap<u64, Proposal>, String> {
    let project = match signature_path {
        SignaturePath::Raw => {
            let binary = rampage_loaders::Binary::open(path).map_err(|error| format!("{}: {error}", path.display()))?;
            let project = rampage_api::Project::new(binary);
            project.set_analysis_store(None);
            project.set_parameter_evidence(false);
            std::sync::Arc::new(project)
        }
        SignaturePath::Api => {
            let session = rampage_api::Session::default().with_analysis_store(None);
            let project = session.open(path, None).map_err(|error| format!("{}: {error}", path.display()))?;
            project.set_decompiler_worker(None);
            project
        }
        // `--path classes`: the api project after `recover_classes` with apply, on a copy of the binary in a
        // temporary directory so the annotations it writes stay out of the corpus.
        SignaturePath::Identified => {
            let directory = std::env::temp_dir().join(format!(
                "rampage-class-headroom-{}-{}",
                std::process::id(),
                std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |time| time.as_nanos())
            ));
            std::fs::create_dir(&directory).map_err(|error| format!("{}: {error}", directory.display()))?;
            let copy = directory.join(path.file_name().ok_or("no file name")?);
            std::fs::copy(path, &copy).map_err(|error| format!("{}: {error}", path.display()))?;
            let session = rampage_api::Session::default().with_analysis_store(None);
            let project = session.open(&copy, None).map_err(|error| format!("{}: {error}", copy.display()))?;
            // In a worker, as the MCP server decompiles, so a function that runs long can be cancelled. The worker
            // is the one built next to this example's directory unless RAMPAGE_WORKER names another.
            let executable = std::env::current_exe()
                .ok()
                .and_then(|exe| Some(exe.parent()?.parent()?.join("rampage-worker")))
                .filter(|_| std::env::var_os("RAMPAGE_WORKER").is_none());
            project.set_decompiler_worker(Some(rampage_decompiler::worker::WorkerConfig {
                executable,
                ..Default::default()
            }));
            // Named as an import or a signature database would name it, so allocations size their classes.
            for (address, name) in allocators {
                project.rename(*address, Some(name)).map_err(|error| format!("{}: {error}", path.display()))?;
            }
            let report = project.recover_classes(true).map_err(|error| format!("{}: {error}", path.display()))?;
            eprintln!(
                "{}: recover_classes: {} functions, {} failed, {} over 1,000 instructions skipped, {} timed out, {} vtables, {} \
                 virtual methods linked, {} constructors, {} allocations, {} classes ({} named from RTTI), {} records \
                 changed",
                path.display(),
                report.functions,
                report.failed,
                report.skipped_large,
                report.timed_out,
                report.vtables,
                report.virtual_methods,
                report.constructors,
                report.allocations,
                report.classes_total,
                report.classes.iter().filter(|class| class.rtti).count(),
                report.records_changed
            );
            for warning in &report.warnings {
                eprintln!("  warning: {warning}");
            }
            let out = decompile_all(&project, addresses);
            drop(project);
            let _ = std::fs::remove_dir_all(&directory);
            return Ok(out);
        }
    };
    Ok(decompile_all(&project, addresses))
}

fn decompile_all(project: &rampage_api::Project, addresses: &[u64]) -> BTreeMap<u64, Proposal> {
    let mut out = BTreeMap::new();
    for &address in addresses {
        let Ok(result) = project.decompile(address) else { continue };
        if result.address != address {
            continue;
        }
        let params = result
            .structure
            .signature
            .parameters
            .iter()
            .map(|param| {
                (param.name.clone(), ProposedType::from_decompiler(&param.data_type.name, param.data_type.size))
            })
            .collect();
        let params: Vec<(String, ProposedType)> = params;
        let fields = result
            .structure
            .signature
            .parameters
            .iter()
            .map(|param| param.pointee_fields.iter().map(|field| u64::from(field.offset)).collect())
            .collect();
        let field_types = result
            .structure
            .signature
            .parameters
            .iter()
            .map(|param| {
                param
                    .pointee_fields
                    .iter()
                    .map(|field| TypedField {
                        offset: u64::from(field.offset),
                        pointer: field.pointer,
                        vtable: field.vtable,
                        points_to: field.points_to.clone(),
                    })
                    .collect()
            })
            .collect();
        let sizes = result
            .structure
            .signature
            .parameters
            .iter()
            .map(|param| {
                let furthest = param
                    .pointee_fields
                    .iter()
                    .map(|field| u64::from(field.offset) + u64::from(field.size))
                    .max()
                    .unwrap_or(0);
                (param.pointee_size.map(u64::from), furthest)
            })
            .collect();
        let mut links = Vec::new();
        for call in &result.structure.calls {
            let (Some(target), false) = (call.target, call.indirect) else { continue };
            let arguments = call.arguments.as_deref().unwrap_or_default();
            for argument in arguments {
                let value = &argument.value;
                // Paired with the callee's parameter later, once every function is decompiled: by storage when the
                // call's prototype gives it, else by input slot when the callee kept as many parameters as the
                // call passes (a callee that dropped an unread one would shift every position after it).
                let Some(name) = value.display_name.as_deref() else { continue };
                if value.status != rampage_decompiler::results::CallValueStatus::Variable {
                    continue;
                }
                let pairing = match &argument.parameter_storage {
                    Some(storage) => Pairing::Storage((storage.space.clone(), storage.address, storage.size)),
                    None => match argument.input_index.checked_sub(1) {
                        Some(slot) => Pairing::Slot(slot as usize, arguments.len()),
                        None => continue,
                    },
                };
                if let Some(index) = params.iter().position(|(param, _)| param == name) {
                    links.push((index, target, pairing));
                }
            }
        }
        let storages = result
            .structure
            .signature
            .parameters
            .iter()
            .map(|param| {
                (
                    param.storage.space.clone().unwrap_or_default(),
                    param.storage.address.unwrap_or(u64::MAX),
                    param.storage.size,
                )
            })
            .collect();
        out.insert(address, Proposal { params, code: result.code, links, storages, fields, field_types, sizes });
    }
    out
}

fn main() -> Result<(), String> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut signature_path = SignaturePath::Api;
    if args.first().is_some_and(|arg| arg == "--path") {
        signature_path = match args.get(1).map(String::as_str) {
            Some("raw") => SignaturePath::Raw,
            Some("api") => SignaturePath::Api,
            // Stands for the classes path here (see `decompile`).
            Some("classes") => SignaturePath::Identified,
            other => return Err(format!("--path takes raw, api or classes, not {other:?}")),
        };
        args.drain(..2);
    }
    let (out, inputs) =
        args.split_first().ok_or("usage: class_headroom [--path raw|api] OUT.json DEBUG:STRIPPED:OWN...")?;
    let mut positions: Vec<Position> = Vec::new();
    let mut classes_seen: BTreeMap<String, Layout> = BTreeMap::new();
    let mut summary = BTreeMap::new();
    let mut excluded_float = 0usize;
    for input in inputs {
        let parts: Vec<&str> = input.split(':').collect();
        let [debug, stripped, own] = parts[..] else { return Err(format!("{input}: want DEBUG:STRIPPED:OWN")) };
        let own: BTreeSet<u64> = std::fs::read_to_string(own)
            .map_err(|error| format!("{own}: {error}"))?
            .lines()
            .filter_map(|line| u64::from_str_radix(line.trim().trim_start_matches("0x"), 16).ok())
            .collect();
        let data = std::fs::read(debug).map_err(|error| format!("{debug}: {error}"))?;
        let truth = read_truth(&data, &own)?;
        let binary =
            PathBuf::from(stripped).file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
        let float_positions: usize = truth
            .functions
            .values()
            .filter(|function| function.float)
            .map(|function| function.params.iter().flatten().count())
            .sum();
        excluded_float += float_positions;
        let wanted: Vec<u64> = truth
            .functions
            .iter()
            .filter(|(_, function)| !function.float && function.params.iter().any(Option::is_some))
            .map(|(&address, _)| address)
            .collect();
        let started = std::time::Instant::now();
        // Every own function is decompiled, so pass-through links reach functions without class positions too.
        let every: Vec<u64> = truth.functions.keys().copied().collect();
        let allocators = allocators(&data)?;
        let proposals = decompile(std::path::Path::new(stripped), signature_path, &every, &allocators)?;
        // Simulated grouping: positions linked by pass-through calls, as a whole-binary pass would link them.
        let mut parent: BTreeMap<(u64, usize), (u64, usize)> = BTreeMap::new();
        fn root(parent: &mut BTreeMap<(u64, usize), (u64, usize)>, node: (u64, usize)) -> (u64, usize) {
            let mut at = node;
            while let Some(&up) = parent.get(&at) {
                if up == at {
                    break;
                }
                at = up;
            }
            parent.insert(node, at);
            at
        }
        for (&address, proposal) in &proposals {
            for (index, callee, pairing) in &proposal.links {
                let (index, callee) = (*index, *callee);
                let Some(callee_proposal) = proposals.get(&callee) else { continue };
                let slot = match pairing {
                    Pairing::Storage(storage) => callee_proposal.storages.iter().position(|own| own == storage),
                    Pairing::Slot(slot, count) => (callee_proposal.storages.len() == *count).then_some(*slot),
                };
                let Some(slot) = slot else { continue };
                let a = root(&mut parent, (address, index));
                let b = root(&mut parent, (callee, slot));
                if a != b {
                    parent.insert(a.max(b), a.min(b));
                }
            }
        }
        let before = positions.len();
        for &address in &wanted {
            let function = &truth.functions[&address];
            let proposal = proposals.get(&address);
            for (index, class) in function.params.iter().enumerate() {
                let Some(class) = class else { continue };
                // The hidden return pointer comes first in the decompiler's list, not in DWARF's.
                let recovered = proposal.and_then(|proposal| proposal.params.get(index + usize::from(function.sret)));
                let layout = truth.layouts.get(class);
                if let Some(layout) = layout {
                    classes_seen.entry(class.clone()).or_insert_with(|| layout.clone());
                }
                let offsets = match (recovered, layout, proposal) {
                    (Some((name, _)), Some(layout), Some(proposal)) => field_offsets(&proposal.code, name)
                        .into_iter()
                        .map(|offset| (offset, place(layout, offset).0))
                        .collect(),
                    _ => Vec::new(),
                };
                let proposed_index = index + usize::from(function.sret);
                let type_offsets = match (layout, proposal) {
                    (Some(layout), Some(proposal)) => proposal
                        .fields
                        .get(proposed_index)
                        .into_iter()
                        .flatten()
                        .map(|&offset| (offset, place(layout, offset).0))
                        .collect(),
                    _ => Vec::new(),
                };
                let type_fields = proposal
                    .and_then(|proposal| proposal.field_types.get(proposed_index))
                    .map(|fields| fields.iter().filter(|field| field.pointer || field.vtable).cloned().collect())
                    .unwrap_or_default();
                let type_size = proposal
                    .and_then(|proposal| proposal.sizes.get(proposed_index))
                    .and_then(|(size, furthest)| size.map(|size| (size, *furthest)));
                let group = format!("{binary}:{:x?}", root(&mut parent, (address, proposed_index)));
                positions.push(Position {
                    group,
                    binary: binary.clone(),
                    function: function.name.clone(),
                    address,
                    index,
                    class: class.clone(),
                    struct_pointer: recovered.is_some_and(|(_, ty)| ty.class == TypeClass::StructPointer),
                    recovered: recovered.map(|(_, ty)| ty.raw.clone()),
                    offsets,
                    type_offsets,
                    type_fields,
                    type_size,
                });
            }
        }
        eprintln!(
            "{binary}: {} own functions, {} with class parameters, {} decompiled, {} positions, {:.0}s",
            truth.functions.len(),
            wanted.len(),
            proposals.len(),
            positions.len() - before,
            started.elapsed().as_secs_f64()
        );
        summary.insert(binary, json!({"own": truth.functions.len(), "with_class_parameters": wanted.len(), "decompiled": proposals.len(), "positions": positions.len() - before}));
    }

    // Per class (by binary, since layouts and addresses differ between builds).
    let mut by_class: BTreeMap<(String, String), Vec<&Position>> = BTreeMap::new();
    for position in &positions {
        by_class.entry((position.binary.clone(), position.class.clone())).or_default().push(position);
    }
    let mut unified = 0usize;
    let mut multi_positions = 0usize;
    let mut multi_unified = 0usize;
    let mut members_total = 0usize;
    let mut members_union = 0usize;
    let mut members_mean_sum = 0.0;
    let mut type_members_mean_sum = 0.0;
    let mut covered_positions = 0usize;
    let mut pointer_members_named = 0usize;
    let mut class_rows = Vec::new();
    // Each class's most common recovered pointee type, by name: what a pointer to it should point to.
    let mut recovered_of: BTreeMap<(&str, &str), String> = BTreeMap::new();
    for ((binary, class), members) in &by_class {
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for position in members.iter().filter(|position| position.struct_pointer) {
            *counts.entry(position.recovered.as_deref().unwrap_or("")).or_default() += 1;
        }
        let most = counts.values().copied().max().unwrap_or(0);
        if let Some((name, _)) = counts.iter().filter(|(_, count)| **count == most).min_by_key(|(name, _)| *name) {
            recovered_of.insert((binary, class), name.trim_end_matches('*').trim_end().to_owned());
        }
        unified += most;
        if members.len() >= 2 {
            multi_positions += members.len();
            multi_unified += most;
        }
        let Some(layout) = classes_seen.get(class) else { continue };
        let data_members: Vec<&Member> = layout.members.iter().filter(|member| !member.vptr).collect();
        let mut union: BTreeSet<usize> = BTreeSet::new();
        for position in members {
            let mut named: BTreeSet<usize> = BTreeSet::new();
            for &(offset, _) in &position.offsets {
                if let (Place::Start, Some(index)) = place(layout, offset)
                    && !layout.members[index].vptr
                {
                    named.insert(index);
                }
            }
            let mut held: BTreeSet<usize> = BTreeSet::new();
            for &(offset, _) in &position.type_offsets {
                if let (Place::Start, Some(index)) = place(layout, offset)
                    && !layout.members[index].vptr
                {
                    held.insert(index);
                }
            }
            if !data_members.is_empty() {
                members_mean_sum += named.len() as f64 / data_members.len() as f64;
                type_members_mean_sum += held.len() as f64 / data_members.len() as f64;
                covered_positions += 1;
            }
            union.extend(named);
        }
        members_total += data_members.len();
        members_union += union.len();
        pointer_members_named += union.iter().filter(|&&index| layout.members[index].pointer).count();
        class_rows.push(json!({
            "binary": binary, "class": class, "positions": members.len(), "size": layout.size,
            "vptr": layout.members.iter().any(|member| member.vptr),
            "members": data_members.len(), "members_named": union.len(),
            "recovered_types": counts.len(), "most_common_share": if members.is_empty() { 0.0 } else { most as f64 / members.len() as f64 },
        }));
    }
    // Field types: of the pointer members a position's type holds, those it declares pointers, and pointers to the
    // class's own recovered type; fields declared pointers at a member that is none; the vptr declared.
    let (mut pointer_held, mut pointer_declared, mut to_class_held, mut to_class_right) =
        (0usize, 0usize, 0usize, 0usize);
    let (mut false_pointers, mut vptr_positions, mut vptr_declared, mut false_vptr) = (0usize, 0usize, 0usize, 0usize);
    for position in &positions {
        let Some(layout) = classes_seen.get(&position.class) else { continue };
        let has_vptr = layout.members.iter().any(|member| member.vptr && member.offset == 0);
        let declares_vptr = position.type_fields.iter().any(|field| field.vtable && field.offset == 0);
        if has_vptr {
            vptr_positions += 1;
            vptr_declared += usize::from(declares_vptr);
        } else {
            false_vptr += usize::from(declares_vptr);
        }
        let typed: BTreeMap<u64, &TypedField> =
            position.type_fields.iter().map(|field| (field.offset, field)).collect();
        for &(offset, place_of) in &position.type_offsets {
            let (Place::Start, Some(index)) = (place_of, place(layout, offset).1) else { continue };
            let member = &layout.members[index];
            let field = typed.get(&offset);
            if member.vptr {
                continue;
            }
            if !member.pointer {
                false_pointers += usize::from(field.is_some_and(|field| field.pointer));
                continue;
            }
            pointer_held += 1;
            pointer_declared += usize::from(field.is_some_and(|field| field.pointer));
            if let Some(target) = &member.points_to {
                to_class_held += 1;
                let want = recovered_of.get(&(position.binary.as_str(), target.as_str()));
                to_class_right += usize::from(
                    field.and_then(|field| field.points_to.as_ref()).is_some_and(|name| Some(name) == want),
                );
            }
        }
    }
    // Sizes: of the positions whose type is a structure, those whose structure is the class's `sizeof`, smaller or
    // larger; and the same for the furthest field's end, the size a type has without allocation evidence.
    let mut sizes: BTreeMap<&str, usize> = BTreeMap::new();
    for position in &positions {
        let (Some(layout), Some((size, furthest))) = (classes_seen.get(&position.class), position.type_size) else {
            continue;
        };
        let verdict = |value: u64| match value.cmp(&layout.size) {
            std::cmp::Ordering::Equal => "exact",
            std::cmp::Ordering::Less => "smaller",
            std::cmp::Ordering::Greater => "larger",
        };
        *sizes.entry("positions").or_default() += 1;
        *sizes.entry(verdict(size)).or_default() += 1;
        *sizes
            .entry(match verdict(furthest) {
                "exact" => "furthest_field_exact",
                "smaller" => "furthest_field_smaller",
                _ => "furthest_field_larger",
            })
            .or_default() += 1;
    }
    let mut type_places: BTreeMap<Place, usize> = BTreeMap::new();
    for position in &positions {
        for &(_, place) in &position.type_offsets {
            *type_places.entry(place).or_default() += 1;
        }
    }
    let mut places: BTreeMap<Place, usize> = BTreeMap::new();
    for position in &positions {
        for &(_, place) in &position.offsets {
            *places.entry(place).or_default() += 1;
        }
    }
    let struct_pointer = positions.iter().filter(|position| position.struct_pointer).count();
    let classes_with_vptr: BTreeSet<&String> = classes_seen
        .iter()
        .filter(|(_, layout)| layout.members.iter().any(|member| member.vptr))
        .map(|(name, _)| name)
        .collect();
    // Simulated: a position is typed when its group holds a struct pointer; per class, the positions in its most
    // common typed group; members each position's group names; groups mixing truth classes.
    let mut groups: BTreeMap<&str, Vec<&Position>> = BTreeMap::new();
    for position in &positions {
        groups.entry(position.group.as_str()).or_default().push(position);
    }
    let typed: BTreeSet<&str> = groups
        .iter()
        .filter(|(_, members)| members.iter().any(|position| position.struct_pointer))
        .map(|(group, _)| *group)
        .collect();
    let mut simulated_unified = 0usize;
    let mut simulated_typed = 0usize;
    let mut simulated_share_sum = 0.0;
    let mut simulated_share_count = 0usize;
    for ((_, class), members) in &by_class {
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for position in members.iter().filter(|position| typed.contains(position.group.as_str())) {
            *counts.entry(position.group.as_str()).or_default() += 1;
            simulated_typed += 1;
        }
        simulated_unified += counts.values().copied().max().unwrap_or(0);
        let Some(layout) = classes_seen.get(class) else { continue };
        let data = layout.members.iter().filter(|member| !member.vptr).count();
        if data == 0 {
            continue;
        }
        for position in members {
            let mut named: BTreeSet<usize> = BTreeSet::new();
            for other in &groups[position.group.as_str()] {
                for &(offset, _) in &other.offsets {
                    if let (Place::Start, Some(index)) = place(layout, offset)
                        && !layout.members[index].vptr
                    {
                        named.insert(index);
                    }
                }
            }
            simulated_share_sum += named.len() as f64 / data as f64;
            simulated_share_count += 1;
        }
    }
    let mut mixed_positions = 0usize;
    let mut mixed_examples = Vec::new();
    for (group, members) in &groups {
        let classes: BTreeSet<&str> = members.iter().map(|position| position.class.as_str()).collect();
        if classes.len() > 1 && typed.contains(group) {
            mixed_positions += members.len();
            if mixed_examples.len() < 20 {
                mixed_examples.push(json!({"group": group, "positions": members.len(), "classes": classes}));
            }
        }
    }
    let report = json!({
        "simulated_pass_through": {
            "typed": simulated_typed, "unified": simulated_unified,
            "members_share_per_position": if simulated_share_count == 0 { 0.0 } else { simulated_share_sum / simulated_share_count as f64 },
            "positions_in_mixed_groups": mixed_positions, "mixed_examples": mixed_examples,
        },
        "path": if signature_path == SignaturePath::Identified { "classes" } else { signature_path.tag() },
        "binaries": summary,
        "positions": positions.len(),
        "positions_left_out_for_float_parameters": excluded_float,
        "struct_pointer": struct_pointer,
        "unified": unified,
        "unified_in_classes_with_2_or_more_positions": {"positions": multi_positions, "unified": multi_unified},
        "field_offsets": places,
        "members": {"total": members_total, "named_by_some_position": members_union,
                    "mean_share_per_position": if covered_positions == 0 { 0.0 } else { members_mean_sum / covered_positions as f64 },
                    "type_mean_share_per_position": if covered_positions == 0 { 0.0 } else { type_members_mean_sum / covered_positions as f64 }},
        "type_field_offsets": type_places,
        "pointer_members_named": pointer_members_named,
        "field_types": {
            "pointer_members_held": pointer_held, "declared_pointer": pointer_declared,
            "pointer_to_class_members_held": to_class_held, "declared_pointer_to_the_class": to_class_right,
            "declared_pointer_at_a_non_pointer_member": false_pointers,
            "positions_of_classes_with_vptr": vptr_positions, "vptr_declared": vptr_declared,
            "vptr_declared_without_one": false_vptr,
        },
        "sizes": sizes,
        "classes": classes_seen.len(),
        "classes_with_vptr": classes_with_vptr.len(),
        "class_rows": class_rows,
        "position_rows": positions,
    });
    std::fs::write(out, serde_json::to_string_pretty(&report).map_err(|error| error.to_string())?)
        .map_err(|error| format!("{out}: {error}"))?;
    let summary_only: serde_json::Map<String, serde_json::Value> = report
        .as_object()
        .expect("an object")
        .iter()
        .filter(|(key, _)| !key.ends_with("_rows"))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    println!("{}", serde_json::to_string_pretty(&summary_only).map_err(|error| error.to_string())?);
    Ok(())
}
