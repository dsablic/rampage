//! What a constant structure holds, where decompiled C passes its address: `uart_open((astruct_80001b4_r0 *)
//! 0x80001f8)` says nothing about the baud rate, though the bytes are in the file. Each direct call given the address
//! of read-only data gets the values as a comment after its statement, split into the fields the callee reads through
//! that parameter: `/* 0x80001f8: {0x0: 0x40005400, 0x4: 0x61a80, 0x10: 0x68} */`. A field the callee passes on to
//! another function is followed once more, so a bus descriptor shows the pin descriptors it points at.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use rampage_decompiler::StructuredResult;
use rampage_decompiler::results::{ArgumentStorage, CallArgument, CallValueStatus, PointeeField};
use rampage_loaders::Details;
use serde_json::Value;

use crate::decompile::Ready;
use crate::{ApiError, Project};

/// Functions decompiled for the fields of their parameters, for one function's C.
const MAX_CALLEES: usize = 8;
/// No further callee is decompiled after this long.
const MAX_TIME: Duration = Duration::from_secs(5);
/// Fields shown of one structure.
const MAX_FIELDS: usize = 16;
/// Structures shown in one function's C.
const MAX_STRUCTURES: usize = 24;

/// Functions a pointer is followed through that only pass it on.
const MAX_PASSES: usize = 3;

/// A function's parameter: its storage, the fields the function reads through it, and the direct calls it passes it to
/// unchanged, with the argument and how many the call has.
#[derive(Clone)]
struct Parameter {
    storage: ArgumentStorage,
    fields: Vec<PointeeField>,
    passed: Vec<(u64, CallArgument, usize)>,
}

struct Reader<'a> {
    project: &'a Project,
    ready: &'a Ready<'a>,
    started: Instant,
    /// The parameters of each callee looked at.
    callees: BTreeMap<u64, Vec<Parameter>>,
    /// Callees left out by the limits.
    skipped: BTreeSet<u64>,
}

/// Whether `address` can hold `fields`: file-backed data nothing writes once the program runs, outside every
/// discovered function and the file's own headers and tables, where each field is aligned. A null pointer, a
/// marker (1, 2) and a count passed in an address's place are no addresses.
fn constant(project: &Project, address: u64, fields: &[PointeeField]) -> Result<bool, ApiError> {
    let binary = &project.binary;
    let Some(segment) = binary.segment_containing(address).filter(|segment| segment.perms.read) else {
        return Ok(false);
    };
    let section =
        binary.sections.iter().find(|section| section.address <= address && address - section.address < section.size);
    // Written by the loader only, then made read-only.
    let sealed = section.is_some_and(|section| match &binary.details {
        Details::Elf(elf) => elf.relro != "none" && section.name.starts_with(".data.rel.ro"),
        _ => matches!(segment.name.as_str(), "__DATA_CONST" | "__AUTH_CONST") && section.name == "__const",
    });
    let aligned = fields.iter().all(|field| {
        let size = u64::from(field.size.clamp(1, 8)).next_power_of_two();
        address.wrapping_add(u64::from(field.offset)).is_multiple_of(size)
    });
    Ok(address != 0
        && aligned
        && (sealed || !segment.perms.write)
        && !binary.is_synthetic(segment)
        && (section.is_some() || binary.sections.is_empty())
        && !project.loaded_pointers().metadata.iter().any(|range| range.contains(&address))
        && project.function_containing(address)?.is_none())
}

impl Reader<'_> {
    fn parameters(&mut self, callee: u64) -> &[Parameter] {
        if !self.callees.contains_key(&callee) {
            if self.callees.len() >= MAX_CALLEES || self.started.elapsed() >= MAX_TIME {
                self.skipped.insert(callee);
                return &[];
            }
            // One that does not decompile leaves the C as it is.
            let found = self.ready.decompile(callee).ok().filter(|result| result.address == callee);
            let parameters = found.map_or_else(Vec::new, |result| parameters(&result.structure));
            self.callees.insert(callee, parameters);
        }
        &self.callees[&callee]
    }

    /// The fields read through `argument`, one of `count` a call passes to `callee`: paired with the parameter by the
    /// storage the call passes it in, or by its place when the callee has as many parameters as the call passes.
    fn fields(&mut self, callee: u64, argument: &CallArgument, count: usize) -> Vec<PointeeField> {
        let mut next = Some((callee, argument.clone(), count));
        for _ in 0..=MAX_PASSES {
            let Some((callee, argument, count)) = next.take() else { break };
            let parameters = self.parameters(callee);
            let found = match &argument.parameter_storage {
                Some(storage) => parameters.iter().find(|parameter| parameter.storage == *storage),
                None if parameters.len() == count => {
                    argument.input_index.checked_sub(1).and_then(|slot| parameters.get(slot as usize))
                }
                None => None,
            };
            let Some(parameter) = found else { break };
            if !parameter.fields.is_empty() {
                return parameter.fields.clone();
            }
            next = parameter.passed.first().cloned();
        }
        Vec::new()
    }

    /// The values of `fields` at `address`, `None` when the file does not hold them all.
    fn values(&mut self, address: u64, fields: &[PointeeField], nested: bool) -> Result<Option<String>, ApiError> {
        let binary = &self.project.binary;
        let pointer = binary.stored_pointer_size().map(u32::from);
        let mut shown = Vec::new();
        for field in fields.iter().take(MAX_FIELDS) {
            let at = address.wrapping_add(u64::from(field.offset));
            let Some(bytes) = binary.read(at, u64::from(field.size)) else { return Ok(None) };
            let Some(value) = integer(bytes, binary.target().data_big_endian) else {
                shown.push(format!("{:#x}: {} bytes", field.offset, field.size));
                continue;
            };
            let text = if field.floating {
                crate::call_arguments::float_text(value, field.size).unwrap_or_else(|| format!("{value:#x}"))
            } else if Some(field.size) == pointer {
                self.pointer(at, value, field, nested)?
            } else {
                format!("{value:#x}")
            };
            shown.push(format!("{:#x}: {text}", field.offset));
        }
        if fields.len() > MAX_FIELDS {
            shown.push(format!("{} more fields", fields.len() - MAX_FIELDS));
        }
        Ok(Some(format!("{{{}}}", shown.join(", "))))
    }

    /// The pointer-sized `field` at `at`, stored as `stored`, with what it points at when that is known.
    fn pointer(&mut self, at: u64, stored: u64, field: &PointeeField, nested: bool) -> Result<String, ApiError> {
        if let Some(slot) = self.project.binary.import_slot(at) {
            return Ok(slot.name.replace("*/", "* /"));
        }
        let loaded = self.project.loaded_pointer(at);
        let value = loaded.unwrap_or(stored);
        if loaded.is_none() && self.project.loaded_pointers().exhaustive {
            return Ok(format!("{value:#x}"));
        }
        let label = self.project.pointer_label(value, loaded.is_some())?.unwrap_or_else(|| format!("{value:#x}"));
        for pass in field.usage.iter().flat_map(|usage| &usage.passed).filter(|_| !nested) {
            let parameters = self.parameters(pass.callee);
            let fields = parameters
                .iter()
                .find(|parameter| {
                    let own = &parameter.storage;
                    (&own.space, own.address, own.size) == (&pass.space, pass.offset, pass.size)
                })
                .map(|parameter| parameter.fields.clone())
                .unwrap_or_default();
            if !fields.is_empty()
                && constant(self.project, value, &fields)?
                && let Some(values) = self.values(value, &fields, true)?
            {
                return Ok(format!("{label} {values}"));
            }
        }
        // A small number is as likely a number that happens to be a string's address.
        let pointer = loaded.is_some() || value >= crate::pointer_view::SMALL_VALUE;
        Ok(match crate::listing::string_at(&self.project.binary, value) {
            Some(text) if pointer => crate::inline_strings::quoted(&text),
            _ => label,
        })
    }
}

fn parameters(structure: &StructuredResult) -> Vec<Parameter> {
    let passed = |name: &str| {
        let calls = structure.calls.iter().filter(|call| !call.indirect);
        calls
            .filter_map(|call| Some((call.target?, call.arguments.as_deref()?)))
            .flat_map(|(target, arguments)| arguments.iter().map(move |argument| (target, argument, arguments.len())))
            .filter(|(_, argument, _)| {
                argument.value.status == CallValueStatus::Variable
                    && argument.value.display_name.as_deref() == Some(name)
            })
            .map(|(target, argument, count)| (target, argument.clone(), count))
            .collect()
    };
    // Without every parameter's storage their places would not agree with a call's arguments.
    let all = structure.signature.parameters.iter();
    all.map(|parameter| {
        let storage = &parameter.storage;
        Some(Parameter {
            storage: ArgumentStorage { space: storage.space.clone()?, address: storage.address?, size: storage.size },
            fields: parameter.pointee_fields.clone(),
            passed: passed(&parameter.name),
        })
    })
    .collect::<Option<_>>()
    .unwrap_or_default()
}

fn integer(bytes: &[u8], big_endian: bool) -> Option<u64> {
    if bytes.len() > 8 {
        return None;
    }
    let add = |value: u64, byte: &u8| value << 8 | u64::from(*byte);
    Some(if big_endian { bytes.iter().fold(0, add) } else { bytes.iter().rev().fold(0, add) })
}

/// The constant address `argument` passes.
fn passed_address(argument: &CallArgument) -> Option<u64> {
    match argument.value.status {
        CallValueStatus::Constant => argument.value.raw_storage.as_ref()?.address,
        CallValueStatus::GlobalAddress => argument.value.global_address,
        _ => None,
    }
}

/// Where a comment on the first call to `callee` given the constant `address`, written as one of `spellings`, goes:
/// the end of the line its statement (or condition) ends on.
fn statement_end(code: &str, tokens: &[Value], callee: u64, spellings: &[String]) -> Option<usize> {
    let target = format!("{callee:#x}");
    let calls = tokens.iter().filter(|token| token["kind"] == "function" && token["address"] == target.as_str());
    calls.filter_map(|token| usize::try_from(token["span"].get(1)?.as_u64()?).ok()).find_map(|from| {
        let (arguments, end) = call_extent(code, from)?;
        let mut words = code.get(from..arguments)?.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'));
        words.any(|word| spellings.iter().any(|spelling| spelling == word)).then_some(end)
    })
}

/// The end of the argument list that starts at `from`, and of the line the statement holding it ends on.
fn call_extent(code: &str, from: usize) -> Option<(usize, usize)> {
    let mut depth = 0i32;
    let mut arguments = None;
    let mut quote = None;
    let mut escaped = false;
    for (at, byte) in code.as_bytes().iter().enumerate().skip(from) {
        match (quote, byte) {
            (Some(_), _) if escaped => escaped = false,
            (Some(_), b'\\') => escaped = true,
            (Some(open), _) if open == byte => quote = None,
            (Some(_), _) => {}
            (None, b'"' | b'\'') => quote = Some(byte),
            (None, b'(') => depth += 1,
            (None, b')') => {
                depth -= 1;
                if depth == 0 && arguments.is_none() {
                    arguments = Some(at);
                }
            }
            (None, b'\n') if depth <= 0 => return Some((arguments?, at)),
            _ => {}
        }
    }
    None
}

/// One of the `count` arguments of a direct call to `callee`: the address of data that can be a constant structure.
struct Passed<'a> {
    callee: u64,
    argument: &'a CallArgument,
    count: usize,
    address: u64,
}

fn passed_constants<'a>(project: &Project, structure: &'a StructuredResult) -> Result<Vec<Passed<'a>>, ApiError> {
    let mut found = Vec::new();
    if project.binary.format == rampage_loaders::Format::Snapshot {
        return Ok(found);
    }
    let stubs = std::cell::OnceCell::new();
    // An import's stub reads nothing itself.
    let stub = |callee: u64| {
        let names = stubs.get_or_init(|| rampage_analysis::functions::stub_names(&project.binary));
        names.iter().any(|(address, _)| *address == callee)
    };
    for call in &structure.calls {
        let (Some(callee), false) = (call.target, call.indirect) else { continue };
        // A callee discovery did not reach is a function by this call.
        let elsewhere = project.function_containing(callee)?.is_some_and(|function| function != callee);
        if elsewhere || project.binary.code_from(callee).is_none() {
            continue;
        }
        let arguments = call.arguments.as_deref().unwrap_or_default();
        for argument in arguments {
            let Some(address) = passed_address(argument) else { continue };
            // A string shows as one already.
            if crate::listing::string_at(&project.binary, address).is_none()
                && constant(project, address, &[])?
                && !stub(callee)
            {
                found.push(Passed { callee, argument, count: arguments.len(), address });
            }
        }
    }
    Ok(found)
}

/// The functions decompiled for the values [`annotate`] shows in the C of `structure`'s function, those they pass a
/// pointer on to left out.
pub(crate) fn callees(project: &Project, structure: &StructuredResult) -> Vec<u64> {
    distinct(&passed_constants(project, structure).unwrap_or_default())
}

fn distinct(passed: &[Passed]) -> Vec<u64> {
    let mut callees = Vec::new();
    for passed in passed {
        if callees.len() < MAX_CALLEES && !callees.contains(&passed.callee) {
            callees.push(passed.callee);
        }
    }
    callees
}

/// Adds the values of the constant structures `value`, the JSON of a decompilation with `structure`, passes by
/// address, each once. The callees' decompilations are taken from `ready`.
pub(crate) fn annotate(ready: &Ready, structure: &StructuredResult, value: &mut Value) -> Result<(), ApiError> {
    let project = ready.project();
    let passed = passed_constants(project, structure)?;
    ready.prepare(distinct(&passed));
    let mut reader =
        Reader { project, ready, started: Instant::now(), callees: BTreeMap::new(), skipped: BTreeSet::new() };
    let mut seen = BTreeSet::new();
    let mut inserted: Vec<(usize, String)> = Vec::new();
    let mut omitted = 0;
    for Passed { callee, argument, count, address } in passed {
        if seen.contains(&(address, callee)) {
            continue;
        }
        let fields = reader.fields(callee, argument, count);
        if fields.is_empty() || !constant(project, address, &fields)? {
            continue;
        }
        seen.insert((address, callee));
        if inserted.len() >= MAX_STRUCTURES {
            omitted += 1;
            continue;
        }
        let at = value["code"].as_str().zip(value["tokens"].as_array());
        let spellings: Vec<String> =
            [format!("{address:#x}"), address.to_string()].into_iter().chain(project.name_at(address)).collect();
        let Some(at) = at.and_then(|(code, tokens)| statement_end(code, tokens, callee, &spellings)) else {
            continue;
        };
        if let Some(values) = reader.values(address, &fields, false)? {
            let label = project.pointer_label(address, true)?.unwrap_or_else(|| format!("{address:#x}"));
            let comment = (at, format!(" /* {label}: {values} */"));
            if !inserted.iter().any(|(_, text)| *text == comment.1) {
                inserted.push(comment);
            }
        }
    }
    inserted.sort_by_key(|(at, _)| *at);
    crate::inline_strings::insert_comments(value, &inserted);
    if omitted > 0 || !reader.skipped.is_empty() {
        value["constant_data_note"] = Value::from(format!(
            "not every constant structure passed by address has its values in the C: {} callees were not looked at and \
             {omitted} structures left out; read_data shows the bytes at an address",
            reader.skipped.len()
        ));
    }
    Ok(())
}
