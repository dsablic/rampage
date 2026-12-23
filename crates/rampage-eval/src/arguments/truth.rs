//! Builds an [`ArgumentTruth`] from an unstripped corpus build and what clang printed while compiling it.
//!
//! - DWARF: each function's declared prototype, source line and whether the optimiser changed its signature
//!   (`DW_CC_nocall`), and the source position of each call instruction.
//! - The code: every direct call, and jump to another function's start.
//! - clang's syntax tree (`-ast-dump=json`): each call expression's argument types, and parameters the source never
//!   uses.
//! - clang's machine code after instruction selection (`-print-after=finalize-isel`): the argument registers and
//!   stack words each function reads, and which register holds which named parameter, which checks [`abi::assign`].

use std::collections::{BTreeMap, BTreeSet};

use gimli::{AttributeValue, Dwarf, EndianSlice, RunTimeEndian};
use object::{Object, ObjectSection, ObjectSymbol};
use rampage_arch::{Flow, Target};
use rampage_loaders::Binary;
use serde_json::Value;

use super::abi::{self, Layout, ResultPlace, Slot};
use super::value::Constant;
use super::{ArgumentTruth, Build, CallTruth, FunctionTruth, ParameterTruth, Processor, UncodedCall};
use crate::types::{TypeClass, class_of};

type Reader<'a> = EndianSlice<'a, RunTimeEndian>;
type Unit<'a> = gimli::Unit<Reader<'a>>;
type Entry<'a> = gimli::DebuggingInformationEntry<Reader<'a>>;

const MAX_DEPTH: usize = 32;

/// One compiled source: its path as DWARF names it (only the file name is compared), its text, clang's syntax tree
/// and clang's machine code dump.
pub struct SourceUnit {
    pub name: String,
    pub text: String,
    pub tree: Value,
    pub machine: String,
}

/// What was checked and skipped while building a truth, for the build log.
#[derive(Debug, Default)]
pub struct BuildNotes {
    /// Parameters whose computed registers were compared with the ones clang names, all equal.
    pub registers_checked: usize,
    pub notes: Vec<String>,
}

pub fn build(
    build: Build,
    debug: &Binary,
    stripped: &Binary,
    units: &[SourceUnit],
) -> Result<(ArgumentTruth, BuildNotes), String> {
    let data = debug.image_bytes();
    let object = object::File::parse(data).map_err(|error| error.to_string())?;
    let endian = if object.is_little_endian() { RunTimeEndian::Little } else { RunTimeEndian::Big };
    let dwarf = Dwarf::load(|id| -> Result<Reader<'_>, String> {
        let data = match object.section_by_name(id.name()) {
            Some(section) => section.data().map_err(|error| format!("{}: {error}", id.name()))?,
            None => &[],
        };
        Ok(EndianSlice::new(data, endian))
    })?;
    let mut notes = BuildNotes::default();
    let mut trees = BTreeMap::new();
    let mut machines = BTreeMap::new();
    for unit in units {
        let file = base_name(&unit.name).to_owned();
        trees.insert(file, SourceTree::read(unit, build.processor));
        machines.extend(machine_functions(build.processor, &unit.machine));
    }
    let mut declared = Vec::new();
    let mut lines = Vec::new();
    let mut inlined = BTreeSet::new();
    let mut headers = dwarf.units();
    while let Some(header) = headers.next().map_err(text)? {
        let unit = dwarf.unit(header).map_err(text)?;
        read_lines(&dwarf, &unit, &mut lines)?;
        let file = unit.name.map(|name| base_name(&name.to_string_lossy()).to_owned()).unwrap_or_default();
        read_functions(&dwarf, &unit, &file, build.processor, &mut declared, &mut inlined)?;
    }
    lines.sort();
    let mut functions = BTreeMap::new();
    for function in declared {
        let machine = machines.get(&function.symbol);
        let tree =
            trees.get(&function.file).and_then(|tree: &SourceTree| tree.functions.get(&canonical(&function.symbol)));
        let address = function.address;
        let name = function.name.clone();
        check_twin(debug, stripped, &function)?;
        let truth = function_truth(build.processor, function, machine, tree, &mut notes)
            .map_err(|error| format!("{name} at {address:#x}: {error}"))?;
        if functions.insert(address, truth).is_some() {
            return Err(format!("{name} at {address:#x}: two functions share this address"));
        }
    }
    let data_ranges = literal_pools(&object);
    let mut calls = BTreeMap::new();
    // (file, line, callee) -> calls in the code from there.
    let mut coded: BTreeMap<(String, u32, String), usize> = BTreeMap::new();
    let symbols: BTreeMap<u64, String> = object
        .symbols()
        .filter(|symbol| symbol.kind() == object::SymbolKind::Text && symbol.size() > 0)
        .map(|symbol| (symbol.address() & !u64::from(build.processor.thumb()), symbol.name().unwrap_or("").to_owned()))
        .collect();
    for (&address, function) in &functions {
        for (at, to, tail) in direct_calls(debug, build.processor, address, function.size, &data_ranges)? {
            if tail && (to == address || !symbols.contains_key(&to)) || !tail && !symbols.contains_key(&to) {
                if !tail {
                    return Err(format!("the call at {at:#x} goes to {to:#x}, which is no function"));
                }
                continue;
            }
            let position = line_at(&lines, at);
            let callee = functions.get(&to);
            let site = position.and_then(|(file, line, column)| {
                trees
                    .get(file.as_str())
                    .and_then(|tree| tree.calls.get(&(line, column)))
                    .filter(|call| callee.is_some_and(|callee| callee.name == call.callee))
            });
            if let (Some((file, line, _)), Some(callee)) = (position, callee) {
                *coded.entry((file.clone(), line, callee.name.clone())).or_default() += 1;
            }
            let extra = callee.filter(|callee| callee.variadic).and_then(|callee| {
                let arguments = &site?.arguments;
                let extra = arguments.get(callee.parameters.len()..)?;
                extra.iter().map(|name| source_class(name, build.processor)).collect::<Option<Vec<_>>>()
            });
            let constants = callee.zip(site).map(|(callee, site)| {
                // The syntax tree lists no `this`.
                let implicit = usize::from(callee.parameters.first().is_some_and(|first| first.name == "this"));
                let constants = site.constants.iter().enumerate();
                constants.filter_map(|(index, constant)| Some((index + implicit, (*constant)?))).collect()
            });
            calls.insert(
                at,
                CallTruth {
                    caller: address,
                    to,
                    callee: callee.map_or_else(|| symbols[&to].clone(), |callee| callee.name.clone()),
                    site: position.map(|(file, line, column)| format!("{file}:{line}:{column}")).unwrap_or_default(),
                    text: site.map(|site| site.text.clone()).unwrap_or_default(),
                    tail,
                    extra,
                    constants: constants.unwrap_or_default(),
                },
            );
        }
    }
    let uncoded = uncoded_calls(&trees, &functions, &coded, &inlined);
    Ok((ArgumentTruth { build, functions, calls, uncoded }, notes))
}

/// Source calls to the corpus's own functions that no call instruction comes from.
fn uncoded_calls(
    trees: &BTreeMap<String, SourceTree>,
    functions: &BTreeMap<u64, FunctionTruth>,
    coded: &BTreeMap<(String, u32, String), usize>,
    inlined: &BTreeSet<(String, u32)>,
) -> Vec<UncodedCall> {
    let names: BTreeSet<&str> = functions.values().map(|function| function.name.as_str()).collect();
    let mut uncoded = Vec::new();
    for (file, tree) in trees {
        let mut sources: BTreeMap<(u32, &str), Vec<&SourceCall>> = BTreeMap::new();
        for call in tree.calls.values() {
            sources.entry((call.line, &call.callee)).or_default().push(call);
        }
        for ((line, callee), calls) in sources {
            let present = coded.get(&(file.clone(), line, callee.to_owned())).copied().unwrap_or(0);
            for call in calls.iter().skip(present) {
                let reason = if call.is_virtual {
                    "virtual_call"
                } else if inlined.contains(&(callee.to_owned(), line)) {
                    "inlined"
                } else if !names.contains(callee) && !tree.functions.values().any(|function| function.name == callee) {
                    // Declared elsewhere or implicit (a trivial constructor): never a call in this image.
                    continue;
                } else {
                    "merged_or_removed"
                };
                uncoded.push(UncodedCall {
                    caller: call.caller.clone(),
                    callee: callee.to_owned(),
                    site: format!("{file}:{line}"),
                    reason: reason.to_owned(),
                });
            }
        }
    }
    uncoded
}

fn text(error: gimli::Error) -> String {
    format!("DWARF: {error}")
}

fn base_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Complete and base object constructors (`C1`, `C2`) and the destructor variants share one declaration.
fn canonical(symbol: &str) -> String {
    let mut name = symbol.to_owned();
    for (from, to) in [("C1E", "C2E"), ("D1E", "D2E"), ("D0E", "D2E")] {
        if name.starts_with("_ZN") {
            name = name.replace(from, to);
        }
    }
    name
}

struct Declared {
    address: u64,
    size: u64,
    name: String,
    symbol: String,
    file: String,
    line: u64,
    returns: TypeClass,
    result: Layout,
    parameters: Vec<(String, TypeClass, Layout)>,
    variadic: bool,
    signature_changed: bool,
}

fn attribute<'a>(
    unit: &Unit<'a>,
    entry: &Entry<'a>,
    name: gimli::DwAt,
) -> Result<Option<AttributeValue<Reader<'a>>>, String> {
    let mut entry = entry.clone();
    for _ in 0..MAX_DEPTH {
        if let Some(value) = entry.attr_value(name) {
            return Ok(Some(value));
        }
        let origin =
            entry.attr_value(gimli::DW_AT_abstract_origin).or_else(|| entry.attr_value(gimli::DW_AT_specification));
        let Some(AttributeValue::UnitRef(offset)) = origin else { return Ok(None) };
        entry = unit.entry(offset).map_err(text)?;
    }
    Err("DWARF origin chain is too deep".to_owned())
}

fn string_attribute<'a>(
    dwarf: &Dwarf<Reader<'a>>,
    unit: &Unit<'a>,
    entry: &Entry<'a>,
    name: gimli::DwAt,
) -> Result<Option<String>, String> {
    let Some(value) = attribute(unit, entry, name)? else { return Ok(None) };
    Ok(Some(dwarf.attr_string(unit, value).map_err(text)?.to_string_lossy().into_owned()))
}

fn read_functions<'a>(
    dwarf: &Dwarf<Reader<'a>>,
    unit: &Unit<'a>,
    file: &str,
    processor: Processor,
    functions: &mut Vec<Declared>,
    inlined: &mut BTreeSet<(String, u32)>,
) -> Result<(), String> {
    let mut entries = unit.entries();
    let mut offsets = Vec::new();
    while let Some(entry) = entries.next_dfs().map_err(text)? {
        if entry.tag() == gimli::DW_TAG_inlined_subroutine
            && let Some(name) = string_attribute(dwarf, unit, entry, gimli::DW_AT_name)?
            && let Some(line) = entry.attr_value(gimli::DW_AT_call_line).and_then(|value| value.udata_value())
        {
            inlined.insert((name, line as u32));
        }
        if entry.tag() == gimli::DW_TAG_subprogram && entry.has_attr(gimli::DW_AT_low_pc) {
            offsets.push(entry.offset());
        }
    }
    for offset in offsets {
        let entry = unit.entry(offset).map_err(text)?;
        let low = entry.attr_value(gimli::DW_AT_low_pc).expect("collected with one");
        let Some(address) = dwarf.attr_address(unit, low).map_err(text)? else { continue };
        let size = match entry.attr_value(gimli::DW_AT_high_pc) {
            Some(AttributeValue::Udata(size)) => size,
            Some(AttributeValue::Addr(end)) => end - address,
            other => return Err(format!("unsupported DW_AT_high_pc {other:?} at {address:#x}")),
        };
        let name = string_attribute(dwarf, unit, &entry, gimli::DW_AT_name)?.ok_or("a function without a name")?;
        let symbol = string_attribute(dwarf, unit, &entry, gimli::DW_AT_linkage_name)?.unwrap_or_else(|| name.clone());
        let convention = entry.attr_value(gimli::DW_AT_calling_convention);
        let result = attribute(unit, &entry, gimli::DW_AT_type)?;
        let mut function = Declared {
            address,
            size,
            name,
            symbol,
            file: file.to_owned(),
            line: attribute(unit, &entry, gimli::DW_AT_decl_line)?.and_then(|value| value.udata_value()).unwrap_or(0),
            returns: class_of(unit, result)?,
            result: layout(unit, result, processor, 0)?,
            parameters: Vec::new(),
            variadic: false,
            signature_changed: convention == Some(AttributeValue::CallingConvention(gimli::DW_CC_nocall)),
        };
        // An abstract origin lists every declared parameter; the concrete entry may have lost some.
        let source = match entry.attr_value(gimli::DW_AT_abstract_origin) {
            Some(AttributeValue::UnitRef(origin)) => origin,
            _ => offset,
        };
        let mut tree = unit.entries_tree(Some(source)).map_err(text)?;
        let mut children = tree.root().map_err(text)?.children();
        while let Some(child) = children.next().map_err(text)? {
            let child = child.entry();
            match child.tag() {
                gimli::DW_TAG_formal_parameter => {
                    let kind = attribute(unit, child, gimli::DW_AT_type)?;
                    let name = string_attribute(dwarf, unit, child, gimli::DW_AT_name)?.unwrap_or_default();
                    let class = class_of(unit, kind)?;
                    function.parameters.push((name, class, layout(unit, kind, processor, 0)?));
                }
                gimli::DW_TAG_unspecified_parameters => function.variadic = true,
                _ => {}
            }
        }
        functions.push(function);
    }
    Ok(())
}

/// The size, alignment and scalars of a type. No type is `void`: an empty layout.
fn layout<'a>(
    unit: &Unit<'a>,
    reference: Option<AttributeValue<Reader<'a>>>,
    processor: Processor,
    depth: usize,
) -> Result<Layout, String> {
    let Some(value) = reference else { return Ok(Layout::default()) };
    let AttributeValue::UnitRef(offset) = value else { return Err("a type in another unit".to_owned()) };
    if depth > MAX_DEPTH {
        return Err("a type nested too deeply".to_owned());
    }
    let entry = unit.entry(offset).map_err(text)?;
    let size = entry.attr_value(gimli::DW_AT_byte_size).and_then(|value| value.udata_value());
    let inner = |entry: &Entry<'a>| layout(unit, entry.attr_value(gimli::DW_AT_type), processor, depth + 1);
    match entry.tag() {
        gimli::DW_TAG_typedef
        | gimli::DW_TAG_const_type
        | gimli::DW_TAG_volatile_type
        | gimli::DW_TAG_restrict_type
        | gimli::DW_TAG_atomic_type => inner(&entry),
        gimli::DW_TAG_base_type => {
            let float = entry.attr_value(gimli::DW_AT_encoding) == Some(AttributeValue::Encoding(gimli::DW_ATE_float));
            Ok(Layout::scalar(size.ok_or("a base type without a size")?, float))
        }
        gimli::DW_TAG_enumeration_type => Ok(Layout::scalar(size.unwrap_or(4), false)),
        gimli::DW_TAG_pointer_type | gimli::DW_TAG_reference_type | gimli::DW_TAG_rvalue_reference_type => {
            Ok(Layout::scalar(processor.word(), false))
        }
        gimli::DW_TAG_array_type => {
            let element = inner(&entry)?;
            let mut count = 1;
            let mut tree = unit.entries_tree(Some(offset)).map_err(text)?;
            let mut children = tree.root().map_err(text)?.children();
            while let Some(child) = children.next().map_err(text)? {
                count *=
                    child.entry().attr_value(gimli::DW_AT_count).and_then(|value| value.udata_value()).unwrap_or(1);
            }
            let leaves = (0..count)
                .flat_map(|index| {
                    element.leaves.iter().map(move |leaf| (leaf.0 + index * element.size, leaf.1, leaf.2))
                })
                .collect();
            Ok(Layout { size: element.size * count, align: element.align, aggregate: true, leaves })
        }
        gimli::DW_TAG_structure_type | gimli::DW_TAG_class_type | gimli::DW_TAG_union_type => {
            let mut whole = Layout { size: size.unwrap_or(0), align: 1, aggregate: true, leaves: Vec::new() };
            let mut tree = unit.entries_tree(Some(offset)).map_err(text)?;
            let mut children = tree.root().map_err(text)?.children();
            while let Some(child) = children.next().map_err(text)? {
                let child = child.entry();
                let member = child.tag() == gimli::DW_TAG_member || child.tag() == gimli::DW_TAG_inheritance;
                if !member || child.has_attr(gimli::DW_AT_external) {
                    continue;
                }
                let field = inner(child)?;
                let at = child
                    .attr_value(gimli::DW_AT_data_member_location)
                    .and_then(|value| value.udata_value())
                    .unwrap_or(0);
                whole.align = whole.align.max(field.align);
                whole.leaves.extend(field.leaves.iter().map(|leaf| (leaf.0 + at, leaf.1, leaf.2)));
            }
            Ok(whole)
        }
        tag => Err(format!("unsupported type {tag}")),
    }
}

fn check_twin(debug: &Binary, stripped: &Binary, function: &Declared) -> Result<(), String> {
    let original = debug.read(function.address, function.size).filter(|bytes| !bytes.is_empty());
    if original.is_none() || original != stripped.read(function.address, function.size) {
        return Err(format!("not a twin: {} differs at {:#x}", function.name, function.address));
    }
    Ok(())
}

fn function_truth(
    processor: Processor,
    function: Declared,
    machine: Option<&MachineFunction>,
    tree: Option<&SourceFunction>,
    notes: &mut BuildNotes,
) -> Result<FunctionTruth, String> {
    let machine = machine.ok_or("clang printed no machine code for it")?;
    let tree = tree.ok_or("not in the syntax tree")?;
    // The syntax tree lists no `this`.
    let implicit = function.parameters.len().checked_sub(tree.used.len()).filter(|&extra| extra <= 1);
    let implicit = implicit.ok_or("the syntax tree and the DWARF disagree on its parameters")?;
    if implicit == 1 && function.parameters[0].0 != "this" {
        return Err("the syntax tree lacks a parameter that is not `this`".to_owned());
    }
    let layouts: Vec<Layout> = function.parameters.iter().map(|parameter| parameter.2.clone()).collect();
    let (place, slots) = abi::assign(processor, &layouts, &function.result, function.variadic);
    let mut parameters = Vec::new();
    for (index, ((name, class, _), slots)) in function.parameters.into_iter().zip(slots).enumerate() {
        if !function.signature_changed
            && let Some(registers) = machine.named.get(&name)
        {
            if !registers.iter().all(|register| slots.contains(register)) {
                return Err(format!("{name}: computed {slots:?}, but clang has it in {registers:?}"));
            }
            notes.registers_checked += 1;
        }
        let in_source = index.checked_sub(implicit).is_none_or(|index| tree.used[index]);
        let in_code = slots.iter().any(|slot| machine.read.contains(slot));
        parameters.push(ParameterTruth { name, class, slots, unread: !in_source || !in_code });
    }
    let hidden = match place {
        ResultPlace::Hidden(slot) => Some(slot),
        ResultPlace::Registers => None,
    };
    // The 32-bit ARM C++ ABI has constructors and destructors return `this`; the source declares no result.
    let arm = matches!(processor, Processor::ArmHard | Processor::ThumbHard | Processor::ThumbSoft);
    let returns_this = arm && tree.is_structor;
    Ok(FunctionTruth {
        name: function.name,
        size: function.size,
        site: format!("{}:{}", function.file, function.line),
        returns: function.returns,
        parameters,
        variadic: function.variadic,
        hidden,
        returns_this,
        signature_changed: function.signature_changed,
    })
}

type LineRow = (u64, bool, String, u32, u32);

/// Every line table row: address, whether it starts a range (false ends a sequence), file, line, column.
fn read_lines<'a>(dwarf: &Dwarf<Reader<'a>>, unit: &Unit<'a>, lines: &mut Vec<LineRow>) -> Result<(), String> {
    let Some(program) = unit.line_program.clone() else { return Ok(()) };
    let mut rows = program.rows();
    let mut pending: Vec<LineRow> = Vec::new();
    while let Some((header, row)) = rows.next_row().map_err(text)? {
        let file = match row.file(header) {
            Some(file) => {
                let name = dwarf.attr_string(unit, file.path_name()).map_err(text)?;
                base_name(&name.to_string_lossy()).to_owned()
            }
            None => String::new(),
        };
        let line = row.line().map_or(0, |line| line.get() as u32);
        let column = match row.column() {
            gimli::ColumnType::LeftEdge => 0,
            gimli::ColumnType::Column(column) => column.get() as u32,
        };
        // Several rows at one address: the last one describes the instruction.
        pending.retain(|last| last.0 != row.address());
        pending.push((row.address(), !row.end_sequence(), file, line, column));
        if row.end_sequence() {
            // A section the linker dropped keeps its sequence at address zero.
            if pending.first().is_some_and(|first| first.0 != 0) {
                lines.append(&mut pending);
            }
            pending.clear();
        }
    }
    Ok(())
}

/// The source position of the instruction at `address`; none for one the optimiser gave no line.
fn line_at(lines: &[LineRow], address: u64) -> Option<(&String, u32, u32)> {
    let index = lines.partition_point(|row| row.0 <= address).checked_sub(1)?;
    // At one address an end row sorts before the start of the next sequence.
    let (_, starts, file, line, column) = &lines[index];
    (*starts && *line != 0).then_some((file, *line, *column))
}

/// Literal pools in code, from the ARM mapping symbols: `$d` starts data, `$a`, `$t` and `$x` code.
fn literal_pools(object: &object::File<'_>) -> Vec<std::ops::Range<u64>> {
    let mut marks: Vec<(u64, bool)> = object
        .symbols()
        .filter_map(|symbol| {
            let name = symbol.name().ok()?;
            let kind = name.get(..2)?;
            let marks =
                matches!(kind, "$d" | "$a" | "$t" | "$x") && matches!(name.as_bytes().get(2), None | Some(b'.'));
            marks.then(|| (symbol.address(), kind == "$d"))
        })
        .collect();
    marks.sort();
    let ends = marks.iter().skip(1).map(|mark| mark.0).chain([u64::MAX]);
    marks.iter().zip(ends).filter(|(mark, _)| mark.1).map(|(mark, end)| mark.0..end).collect()
}

/// The direct calls and unconditional or conditional jumps out of a function: address, target, whether a jump.
fn direct_calls(
    binary: &Binary,
    processor: Processor,
    start: u64,
    size: u64,
    pools: &[std::ops::Range<u64>],
) -> Result<Vec<(u64, u64, bool)>, String> {
    let mut target = Target::new(binary.arch);
    target.big_endian = binary.big_endian;
    target.data_big_endian = binary.big_endian;
    if processor.thumb() {
        target.thumb = std::iter::once(0..u64::MAX).collect();
        target.m_profile = true;
    }
    let mut decoder = rampage_arch::decoder(&target).map_err(|error| format!("{error:?}"))?;
    let bytes = binary.read(start, size).ok_or("a function's bytes are not in the image")?;
    let mut calls = Vec::new();
    let mut offset = 0;
    while offset < size {
        let address = start + offset;
        if let Some(pool) = pools.iter().find(|pool| pool.contains(&address)) {
            offset = pool.end.saturating_sub(start);
            continue;
        }
        let instruction = decoder.decode(&bytes[offset as usize..], address);
        if instruction.flow == Flow::Invalid || instruction.len == 0 {
            return Err(format!("undecodable instruction at {address:#x}"));
        }
        let outside = |to: u64| !(start..start + size).contains(&to) || to == start;
        match instruction.flow {
            Flow::Call(to) => calls.push((address, to, false)),
            Flow::Jump(to) | Flow::ConditionalJump(to) if outside(to) => calls.push((address, to, true)),
            _ => {}
        }
        offset += u64::from(instruction.len);
    }
    Ok(calls)
}

/// What clang's machine code dump says of one function.
#[derive(Debug, Default)]
struct MachineFunction {
    /// Argument registers and stack words the code reads.
    read: BTreeSet<Slot>,
    /// The registers each named parameter arrives in, where the dump says so (optimised builds).
    named: BTreeMap<String, Vec<Slot>>,
}

fn machine_functions(processor: Processor, dump: &str) -> BTreeMap<String, MachineFunction> {
    let mut functions = BTreeMap::new();
    for block in dump.split("# Machine code for function ").skip(1) {
        let Some((name, body)) = block.split_once(": ") else { continue };
        let body = body.split("# End machine code for function").next().unwrap_or(body);
        let mut function = MachineFunction::default();
        // Fixed stack objects as (id, offset from the stack pointer at entry, size).
        let mut fixed: Vec<(i64, i64, i64)> = Vec::new();
        let mut first_block = false;
        for line in body.lines().map(str::trim_start) {
            if let Some(object) = line.strip_prefix("fi#-") {
                let id = object.split(':').next().and_then(|id| id.parse::<i64>().ok());
                let size = object.split("size=").nth(1).and_then(|rest| rest.split(',').next()?.parse::<i64>().ok());
                let offset = object.split("[SP").nth(1).and_then(|rest| rest.split(']').next());
                let offset = offset.and_then(|offset| if offset.is_empty() { Some(0) } else { offset.parse().ok() });
                if let (Some(id), Some(size), Some(offset)) = (id, size, offset) {
                    fixed.push((id, offset, size));
                }
            } else if let Some(registers) = line.strip_prefix("Function Live Ins: ") {
                for register in registers.split(", ") {
                    let register = register.split(' ').next().unwrap_or("").trim_start_matches('$');
                    function.read.extend(abi::register_slots(processor, register));
                }
            } else if line.starts_with("bb.") {
                first_block = line.starts_with("bb.0");
            } else if line.starts_with("DBG_") {
                let register = line.strip_prefix("DBG_VALUE $").and_then(|rest| rest.split(',').next());
                let name = line.split("!\"").nth(1).and_then(|rest| rest.split('"').next());
                // Only the entry's own description of parameters: a later one may name a call's argument register.
                let at_entry = first_block && line.contains(":0 line no:");
                if let (Some(register), Some(name), true) = (register, name, at_entry) {
                    let slots = abi::register_slots(processor, register);
                    if !slots.is_empty() && !function.named.contains_key(name) {
                        function.named.insert(name.to_owned(), slots);
                    }
                }
            } else {
                for reference in line.split("%fixed-stack.").skip(1) {
                    let digits: String = reference.chars().take_while(char::is_ascii_digit).collect();
                    let Ok(index) = digits.parse::<i64>() else { continue };
                    // `%fixed-stack.0` is the object with the lowest (most negative) id.
                    let count = fixed.iter().map(|object| object.0).max().unwrap_or(0);
                    let Some(object) = fixed.iter().find(|object| object.0 == count - index) else { continue };
                    let base: i64 = if processor == Processor::X86_64 { 8 } else { 0 };
                    let word = processor.word() as i64;
                    let first = (object.1 - base).div_euclid(word).max(0);
                    let last = (object.1 - base + object.2.max(1) - 1).div_euclid(word);
                    function.read.extend((first..=last).map(|index| Slot::stack(index as u32)));
                }
            }
        }
        functions.insert(name.to_owned(), function);
    }
    functions
}

#[derive(Debug)]
struct SourceFunction {
    name: String,
    /// Whether the source uses each declared parameter.
    used: Vec<bool>,
    /// A constructor or destructor.
    is_structor: bool,
}

#[derive(Debug)]
struct SourceCall {
    caller: String,
    callee: String,
    line: u32,
    arguments: Vec<String>,
    /// The arguments that are constants, converted to the parameter's type.
    constants: Vec<Option<Constant>>,
    is_virtual: bool,
    text: String,
}

#[derive(Debug, Default)]
struct SourceTree {
    /// Function definitions by [`canonical`] symbol name.
    functions: BTreeMap<String, SourceFunction>,
    /// Calls by the line and column DWARF gives their instruction.
    calls: BTreeMap<(u32, u32), SourceCall>,
    /// The size of `long`.
    long: u8,
}

impl SourceTree {
    fn read(unit: &SourceUnit, processor: Processor) -> SourceTree {
        let mut tree = SourceTree { long: processor.word() as u8, ..SourceTree::default() };
        let mut virtuals = BTreeSet::new();
        tree.visit(&unit.tree, "", &unit.text, &mut virtuals);
        for call in tree.calls.values_mut() {
            call.is_virtual &= virtuals.contains(&call.callee);
        }
        tree
    }

    fn visit(&mut self, node: &Value, caller: &str, source: &str, virtuals: &mut BTreeSet<String>) {
        let kind = node["kind"].as_str().unwrap_or("");
        let children = node["inner"].as_array().map(Vec::as_slice).unwrap_or(&[]);
        let mut caller = caller;
        match kind {
            "FunctionDecl" | "CXXMethodDecl" | "CXXConstructorDecl" | "CXXDestructorDecl" => {
                caller = node["name"].as_str().unwrap_or("");
                if node["virtual"].as_bool() == Some(true) {
                    virtuals.insert(caller.to_owned());
                }
                if children.iter().any(|child| child["kind"] == "CompoundStmt") {
                    let parameters = children.iter().filter(|child| child["kind"] == "ParmVarDecl");
                    let symbol = node["mangledName"].as_str().unwrap_or(caller);
                    self.functions.insert(
                        canonical(symbol),
                        SourceFunction {
                            name: caller.to_owned(),
                            used: parameters.map(|parameter| parameter["isUsed"].as_bool() == Some(true)).collect(),
                            is_structor: matches!(kind, "CXXConstructorDecl" | "CXXDestructorDecl"),
                        },
                    );
                }
            }
            "CallExpr" | "CXXMemberCallExpr" | "CXXConstructExpr" => self.call(node, kind, children, caller, source),
            _ => {}
        }
        for child in children {
            self.visit(child, caller, source, virtuals);
        }
    }

    fn call(&mut self, node: &Value, kind: &str, children: &[Value], caller: &str, source: &str) {
        let begin = &node["range"]["begin"];
        let end = &node["range"]["end"];
        // Code from an included header or a macro is not in the corpus's own text.
        if begin.get("includedFrom").is_some() {
            return;
        }
        let (Some(mut start), Some(last), Some(length)) =
            (begin["offset"].as_u64(), end["offset"].as_u64(), end["tokLen"].as_u64())
        else {
            return;
        };
        let (callee, arguments) = match kind {
            "CXXConstructExpr" => {
                let name = node["type"]["qualType"].as_str().unwrap_or("");
                // A declaration's initialiser: DWARF points at the variable's name, which starts this range.
                (name.to_owned(), children)
            }
            _ => {
                let Some((function, arguments)) = children.split_first() else { return };
                let Some((name, member)) = called(function) else { return };
                if kind == "CXXMemberCallExpr"
                    && let Some(member) = member
                {
                    start = member;
                }
                (name, arguments)
            }
        };
        let types = arguments.iter().map(|argument| {
            let kind = &argument["type"];
            kind["desugaredQualType"].as_str().or_else(|| kind["qualType"].as_str()).unwrap_or("").to_owned()
        });
        let constants = arguments.iter().map(|argument| constant(argument, self.long)?.encode()).collect();
        let start = start as usize;
        let before = &source[..start];
        let line = before.matches('\n').count() as u32 + 1;
        let column = (start - before.rfind('\n').map_or(0, |at| at + 1)) as u32 + 1;
        let text = source[start..(last + length) as usize].split_whitespace().collect::<Vec<_>>().join(" ");
        self.calls.insert(
            (line, column),
            SourceCall {
                caller: caller.to_owned(),
                callee,
                line,
                arguments: types.collect(),
                constants,
                is_virtual: kind == "CXXMemberCallExpr",
                text,
            },
        );
    }
}

/// A constant expression's value in the type the syntax tree gives it.
#[derive(Debug, Clone, Copy)]
struct Literal {
    value: LiteralValue,
    bytes: u8,
}

#[derive(Debug, Clone, Copy)]
enum LiteralValue {
    Integer(i128),
    Float(f64),
}

impl Literal {
    fn encode(self) -> Option<Constant> {
        let bits = match (self.value, self.bytes) {
            (LiteralValue::Integer(value), _) => value as u64,
            (LiteralValue::Float(value), 4) => u64::from((value as f32).to_bits()),
            (LiteralValue::Float(value), 8) => value.to_bits(),
            _ => return None,
        };
        Some(Constant::new(bits, self.bytes))
    }
}

/// Literals, their signs and the conversions around them. Strings, addresses and `long double` are left out.
fn constant(node: &Value, long: u8) -> Option<Literal> {
    let kind = &node["type"];
    let name = kind["desugaredQualType"].as_str().or_else(|| kind["qualType"].as_str())?;
    let (bytes, signed, float) = match name.trim_start_matches("const ") {
        "bool" | "_Bool" | "unsigned char" => (1, false, false),
        "char" | "signed char" => (1, true, false),
        "short" => (2, true, false),
        "unsigned short" => (2, false, false),
        "int" => (4, true, false),
        "unsigned int" => (4, false, false),
        "long" => (long, true, false),
        "unsigned long" => (long, false, false),
        "long long" => (8, true, false),
        "unsigned long long" => (8, false, false),
        "float" => (4, true, true),
        "double" => (8, true, true),
        pointer if pointer.ends_with('*') => (long, false, false),
        _ => return None,
    };
    let typed = |value: LiteralValue| {
        let value = match value {
            LiteralValue::Integer(value) if float => LiteralValue::Float(value as f64),
            LiteralValue::Float(value) if !float => LiteralValue::Integer(value as i128),
            LiteralValue::Float(value) if bytes == 4 => LiteralValue::Float(f64::from(value as f32)),
            value => value,
        };
        let value = match value {
            LiteralValue::Integer(value) => {
                let width = u32::from(bytes) * 8;
                let low = value & ((1 << width) - 1);
                let negative = signed && low >> (width - 1) != 0;
                LiteralValue::Integer(if negative { low - (1 << width) } else { low })
            }
            value => value,
        };
        Literal { value, bytes }
    };
    let inner = || constant(node["inner"].as_array()?.first()?, long);
    match node["kind"].as_str()? {
        "IntegerLiteral" => Some(typed(LiteralValue::Integer(node["value"].as_str()?.parse().ok()?))),
        "CharacterLiteral" => Some(typed(LiteralValue::Integer(node["value"].as_i64()?.into()))),
        "CXXBoolLiteralExpr" => Some(typed(LiteralValue::Integer(node["value"].as_bool()?.into()))),
        "FloatingLiteral" => Some(typed(LiteralValue::Float(node["value"].as_str()?.parse().ok()?))),
        "ParenExpr"
        | "ConstantExpr"
        | "ImplicitCastExpr"
        | "CStyleCastExpr"
        | "CXXStaticCastExpr"
        | "CXXFunctionalCastExpr" => {
            let value = inner()?.value;
            // `x != 0`, where any other conversion to one byte keeps the low bits.
            if matches!(name, "bool" | "_Bool") {
                let set = match value {
                    LiteralValue::Integer(value) => value != 0,
                    LiteralValue::Float(value) => value != 0.0,
                };
                return Some(typed(LiteralValue::Integer(set.into())));
            }
            Some(typed(value))
        }
        "UnaryOperator" => {
            let value = inner()?.value;
            Some(typed(match (node["opcode"].as_str()?, value) {
                ("-", LiteralValue::Integer(value)) => LiteralValue::Integer(-value),
                ("-", LiteralValue::Float(value)) => LiteralValue::Float(-value),
                ("+", value) => value,
                ("~", LiteralValue::Integer(value)) => LiteralValue::Integer(!value),
                _ => return None,
            }))
        }
        _ => None,
    }
}

/// The function a callee expression names directly, and for a member its name's offset in the source.
fn called(node: &Value) -> Option<(String, Option<u64>)> {
    match node["kind"].as_str()? {
        "DeclRefExpr" => {
            let declared = &node["referencedDecl"];
            let function = matches!(declared["kind"].as_str()?, "FunctionDecl" | "CXXMethodDecl");
            function.then(|| Some((declared["name"].as_str()?.to_owned(), None)))?
        }
        "MemberExpr" => Some((node["name"].as_str()?.to_owned(), node["range"]["end"]["offset"].as_u64())),
        "ImplicitCastExpr" | "ParenExpr" => called(node["inner"].as_array()?.first()?),
        _ => None,
    }
}

/// The class of a promoted variadic argument by its C type name.
fn source_class(name: &str, processor: Processor) -> Option<TypeClass> {
    let name = name.trim_start_matches("const ").trim_start_matches("volatile ");
    Some(match name {
        _ if name.ends_with('*') => TypeClass::Pointer,
        "int" | "unsigned int" => TypeClass::Int32,
        "long" | "unsigned long" if processor.word() == 8 => TypeClass::Int64,
        "long" | "unsigned long" => TypeClass::Int32,
        "long long" | "unsigned long long" => TypeClass::Int64,
        "double" => TypeClass::Float64,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literals_signs_and_conversions_are_constants() {
        let node = |kind: &str, of: &str, value: Value| serde_json::json!({"kind": kind, "type": {"qualType": of}, "value": value});
        let around = |kind: &str, of: &str, inner: Value| serde_json::json!({"kind": kind, "type": {"qualType": of}, "opcode": "-", "inner": [inner]});
        let bits = |node: &Value| constant(node, 4).and_then(Literal::encode);
        let two = node("IntegerLiteral", "int", "2".into());
        assert_eq!(bits(&two), Some(Constant::new(2, 4)));
        assert_eq!(bits(&around("ImplicitCastExpr", "unsigned short", two.clone())), Some(Constant::new(2, 2)));
        let minus = around("UnaryOperator", "int", two);
        assert_eq!(bits(&minus), Some(Constant::new(u64::MAX - 1, 4)));
        assert_eq!(bits(&around("ImplicitCastExpr", "long long", minus.clone())), Some(Constant::new(u64::MAX - 1, 8)));
        assert_eq!(bits(&around("ImplicitCastExpr", "double", minus)), Some(Constant::new((-2.0_f64).to_bits(), 8)));
        let third = node("FloatingLiteral", "float", "0.300000012".into());
        assert_eq!(bits(&third), Some(Constant::new(0.3_f32.to_bits().into(), 4)));
        assert_eq!(
            bits(&around("ImplicitCastExpr", "double", third)),
            Some(Constant::new(f64::from(0.3_f32).to_bits(), 8))
        );
        assert_eq!(bits(&around("ImplicitCastExpr", "int", serde_json::json!({"kind": "DeclRefExpr"}))), None);
    }
}
