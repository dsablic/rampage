use std::collections::BTreeMap;

use rampage_analysis::functions::{stub_names, thunk_names};
use rampage_decompiler::Decompiler;
use rampage_decompiler::worker::WorkerOperation;
use rampage_loaders::SymbolKind;

use crate::{ApiError, Project, annotations::Annotations, project::PointerTable};

fn canonical(name: &str) -> &str {
    name.strip_suffix("@plt").or_else(|| name.strip_suffix("@got")).unwrap_or(name)
}

/// A non-default function name without the `@<n>` that identification adds to a repeated name: what
/// [`crate::annotations::Field::Identity`] holds for it.
fn given_name(name: &str, address: u64) -> Option<&str> {
    if crate::workflows::is_default_name(name, address) {
        return None;
    }
    let counted =
        name.rsplit_once('@').filter(|(_, count)| !count.is_empty() && count.bytes().all(|b| b.is_ascii_digit()));
    Some(counted.map_or(name, |(base, _)| base))
}

pub(super) fn requires_import_context(operations: &[WorkerOperation]) -> bool {
    operations.iter().any(|operation| {
        matches!(operation,
        WorkerOperation::RuntimePrototype { name, .. }
            if matches!(name.trim_start_matches('_'), "memcpy" | "recv" | "CreateFileW")
                || name.starts_with("_recv@") || name.starts_with("_CreateFileW@"))
    })
}

pub(super) fn specialize_imports(
    annotations: &Annotations,
    options: &rampage_decompiler::DecompilerOptions,
    language_id: &str,
    organization: rampage_decompiler::DataOrganization,
    operations: &mut Vec<WorkerOperation>,
) -> Result<(), ApiError> {
    let posix = posix_context(annotations, options, language_id)?;
    let mut specialized = Vec::with_capacity(operations.len());
    for operation in operations.drain(..) {
        if let WorkerOperation::RuntimePrototype { address, indirect, name, optional, library } = operation {
            let declaration =
                crate::import_types::import_prototype(&name, options.platform, language_id, organization, posix);
            if let Some(prototype) = declaration {
                specialized.push(WorkerOperation::Prototype { address, indirect, declaration: prototype.declaration });
            } else if !matches!(name.trim_start_matches('_'), "recv" | "CreateFileW")
                && !name.starts_with("_recv@")
                && !name.starts_with("_CreateFileW@")
            {
                specialized.push(WorkerOperation::RuntimePrototype { address, indirect, name, optional, library });
            }
        } else {
            specialized.push(operation);
        }
    }
    *operations = specialized;
    Ok(())
}

pub(crate) fn posix_context(
    annotations: &Annotations,
    options: &rampage_decompiler::DecompilerOptions,
    language_id: &str,
) -> Result<Option<crate::import_types::PosixContext>, ApiError> {
    let explicit_posix = crate::type_library::stored_declarations(annotations)?.iter().any(|unit| {
        unit.source.as_ref().is_some_and(|source| source.kind == "profile" && source.identity == "posix-linux")
    });
    Ok(if explicit_posix {
        Some(crate::import_types::PosixContext::PosixLinuxProfile)
    } else if !matches!(language_id.rsplit(':').next(), Some("windows" | "clangwindows"))
        && (options.platform == rampage_decompiler::Platform::Darwin
            || matches!(language_id.rsplit(':').next(), Some("apple" | "macosx")))
    {
        Some(crate::import_types::PosixContext::TargetAssertion)
    } else {
        None
    })
}

fn failure(address: u64, operation: &str, error: impl std::fmt::Display) -> ApiError {
    ApiError::Unavailable(format!("{operation} at {address:#x}: {error}"))
}

/// The cases of every switch discovery followed. Ghidra goes by its own table where it finds one with the same targets.
fn switch_cases(
    binary: &rampage_loaders::Binary,
    functions: &[rampage_analysis::discover::DiscoveredFunction],
) -> Result<Vec<rampage_decompiler::SwitchCases>, ApiError> {
    let mut decoder = binary.decoder()?;
    let mut switches = Vec::new();
    for (index, function) in functions.iter().enumerate() {
        let next = functions.get(index + 1).map(|next| next.address);
        switches.extend(function.switches.iter().map(|switch| {
            let case = |&target: &u64| {
                if only_padding(binary, decoder.as_mut(), target, next) { switch.jump } else { target }
            };
            rampage_decompiler::SwitchCases {
                function: function.address,
                jump: switch.jump,
                bounded: !switch.layout.open_ended,
                targets: switch.table.iter().map(case).collect(),
            }
        }));
    }
    Ok(switches)
}

/// Whether nothing but nops lies between `at` and the next function: where the compiler sends the values of a switch
/// that the source rules out.
fn only_padding(
    binary: &rampage_loaders::Binary,
    decoder: &mut dyn rampage_arch::Disassembler,
    mut at: u64,
    next: Option<u64>,
) -> bool {
    let Some(next) = next.filter(|next| (at..at.saturating_add(16)).contains(next)) else { return false };
    while at < next {
        let Some(bytes) = binary.code_from(at) else { return false };
        let instruction = decoder.decode(bytes, at);
        let text = bytes.get(..instruction.len.into()).map(|bytes| decoder.format(bytes, at)).unwrap_or_default();
        if !text.starts_with("nop") && !text.starts_with("xchg ax, ax") {
            return false;
        }
        at += u64::from(instruction.len);
    }
    at == next
}

pub(super) fn plan(project: &Project, annotations: &Annotations) -> Result<Vec<WorkerOperation>, ApiError> {
    crate::debug_layout_import::validate_replay_source(project, annotations)?;
    let analysis = project.analysis()?;
    crate::debug_layout_import::validate_replay_source(project, annotations)?;
    let enabled = project.parameter_evidence.load(std::sync::atomic::Ordering::SeqCst);
    let mut operations = vec![WorkerOperation::ParameterEvidence { enabled }];
    // Hard-float ARM only: the ELF header is the evidence; raw images (Cortex-M firmware) and soft-float code have
    // none, and their s-registers stay untyped.
    let hard_float =
        project.binary.arch == rampage_arch::Arch::Arm && crate::evaluate::elf_arm_hard_float(&project.binary);
    if hard_float {
        operations.push(WorkerOperation::FloatRegisters { enabled: true });
    }
    operations.extend(super::float_abi::operation(&project.binary));
    if let Some(flags) = mode_flags(project)? {
        operations.push(WorkerOperation::ModeFlags { flags });
    }
    // Parameter evidence across calls: each direct callee's parameters are locked as its own decompilation recovers
    // them, with the types its own use derives, so a parameter passed through to a callee takes the callee's type and
    // a forwarding wrapper keeps the arguments it never reads. Firmware adds register effects below.
    if enabled {
        let inference = rampage_decompiler::CalleeInference { register_effects: false, prototypes: true };
        operations.push(WorkerOperation::CalleeInference { inference });
    }
    // Parameters `recover_classes` grouped into classes take the class's shared structure.
    let classes: Vec<rampage_decompiler::ClassRecord> = annotations
        .class_parameters()
        .values()
        .filter_map(|text| serde_json::from_str::<Vec<rampage_decompiler::ClassRecord>>(text).ok())
        .flatten()
        .collect();
    if !classes.is_empty() {
        operations.push(WorkerOperation::ClassParameters { classes });
    }
    let binary = &project.binary;
    let stubs: BTreeMap<_, _> = stub_names(binary).into_iter().chain(thunk_names(binary)).collect();
    let mut identities: BTreeMap<_, _> = analysis
        .program
        .functions
        .iter()
        .map(|function| {
            let identity = binary
                .symbols
                .iter()
                .find(|symbol| symbol.address == function.address && symbol.kind == SymbolKind::Function)
                .map(|symbol| symbol.name.clone())
                .or_else(|| stubs.get(&function.address).cloned())
                .or_else(|| {
                    binary
                        .exports
                        .iter()
                        .find(|export| export.address == function.address)
                        .map(|export| export.name.clone())
                })
                .unwrap_or_default();
            (function.address, identity)
        })
        .collect();
    identities.extend(stubs.iter().map(|(&address, name)| (address, name.clone())));
    // A relocatable object's function externs are functions of their own. Each slot holds a branch to itself that
    // the decompiler takes as a call to the extern followed by a return, so a jump to one, conditional or not, reads
    // as a tail call to the named import rather than code to follow.
    if let Some(relocated) = binary.relocated() {
        let externs = relocated.externs.iter().filter(|item| item.function);
        for item in externs {
            identities.insert(item.address, item.name.clone());
            operations.push(WorkerOperation::TailCall { site: item.address });
        }
    }
    let targets = super::call_targets::known(project, annotations, &analysis.program, &identities);
    let mut called = super::tail_calls::called_functions(binary, &analysis.program, &identities);
    called.extend(targets.through_registers());
    called.sort_unstable();
    called.dedup();
    operations.extend(targets.operations());
    let separate = super::tail_calls::separate_functions(binary, &called, &identities);
    operations.push(WorkerOperation::CalledFunctions { packed: rampage_decompiler::worker::pack_addresses(&called) });
    operations
        .push(WorkerOperation::SeparateFunctions { packed: rampage_decompiler::worker::pack_addresses(&separate) });
    let far_jumps = binary.target().far_jumps;
    if !far_jumps.is_empty() {
        operations.push(WorkerOperation::FarJumps { packed: rampage_decompiler::worker::pack_addresses(&far_jumps) });
    }
    let resumes = analysis.program.functions.iter().flat_map(|function| &function.resumes);
    // Two functions may share the code.
    let sites: std::collections::BTreeSet<_> = resumes.map(|resume| (resume.save, resume.site, resume.to)).collect();
    if !sites.is_empty() {
        operations.push(WorkerOperation::Resumes { sites: sites.into_iter().collect() });
    }
    if analysis.program.functions.iter().any(|function| !function.switches.is_empty()) {
        let switches = switch_cases(binary, &analysis.program.functions)?;
        operations.push(WorkerOperation::SwitchCases { switches });
    }
    operations.extend(super::system_calls::operation(project)?);
    let handlers = super::handlers::vector_handlers(binary, &analysis.program);
    for (&address, identity) in &identities {
        let display = project.function_name_in(annotations, address);
        // A function with no loader name takes the prototype of the library function identification matched it to,
        // while it still has that name (`strlen`, or `strlen@2` for a second match), so its callers' arguments are
        // typed from it. A name the analyst gave takes none: renaming is not a claim about the calling convention.
        let prototype = if identity.is_empty() {
            annotations
                .identity(address)
                .filter(|&identified| display == identified || given_name(&display, address) == Some(identified))
        } else {
            Some(canonical(identity))
        };
        let prototype = prototype.map(str::to_owned);
        operations.push(WorkerOperation::Symbol { address, name: display });
        // Before a prototype that a library, debug information or the analyst gives, any of which replaces it.
        if handlers.contains(&address) {
            let declaration = super::handlers::PROTOTYPE.to_owned();
            operations.push(WorkerOperation::Prototype { address, indirect: false, declaration });
        }
        if let Some(name) = prototype {
            let library = stubs.contains_key(&address)
                || binary.relocated().is_some_and(|object| object.externs.iter().any(|item| item.address == address))
                || annotations.identity(address).is_some_and(|identified| canonical(identified) == name);
            operations.push(WorkerOperation::RuntimePrototype {
                address,
                indirect: false,
                name,
                optional: true,
                library,
            });
        }
    }
    // A pointer to a function is the address of its descriptor there.
    for (&address, code) in binary.function_descriptors() {
        if identities.contains_key(code) && !identities.contains_key(&address) {
            let name = project.function_name_in(annotations, *code);
            operations.push(WorkerOperation::Symbol { address, name });
        }
    }
    for slot in &binary.import_slots {
        let display = annotations.name(slot.address).unwrap_or(&slot.name).to_owned();
        operations.push(WorkerOperation::Import { slot: slot.address, target: None, name: display });
        operations.push(WorkerOperation::RuntimePrototype {
            address: slot.address,
            indirect: true,
            name: canonical(&slot.name).to_owned(),
            optional: true,
            library: true,
        });
    }
    // Listed and inferred noreturn callees, so decompiled callers stop at calls to them as discovery does.
    let slots: std::collections::BTreeSet<_> = binary.import_slots.iter().map(|slot| slot.address).collect();
    // Functions without a loader name that identification matched to a listed one, as for prototypes above.
    let identified = identities.iter().filter(|&(&address, identity)| {
        identity.is_empty()
            && annotations.identity(address).is_some_and(|name| {
                let display = project.function_name_in(annotations, address);
                rampage_analysis::noreturn::is_noreturn_name(name)
                    && (display == name || given_name(&display, address) == Some(name))
            })
    });
    let noreturn: std::collections::BTreeSet<u64> =
        analysis.program.noreturn.iter().copied().chain(identified.map(|(&address, _)| address)).collect();
    for address in noreturn {
        // Code calls a SPARC import slot itself, which is a function's address and a slot's at once.
        if slots.contains(&address) {
            operations.push(WorkerOperation::NoReturn { address, indirect: true });
        }
        if identities.contains_key(&address) {
            operations.push(WorkerOperation::NoReturn { address, indirect: false });
        }
    }
    for &(address, helper) in binary.target().switch_helpers.iter() {
        if identities.contains_key(&address) {
            operations.push(WorkerOperation::SwitchHelper { address, helper });
        }
    }
    let got_functions = mips_got_functions(project, annotations, &identities, &slots);
    // A GOT entry bound to a function is named as that function only, never also as data.
    let named_slots: std::collections::BTreeSet<u64> = slots
        .iter()
        .copied()
        .chain(got_functions.iter().filter_map(|operation| match operation {
            WorkerOperation::Import { slot, .. } => Some(*slot),
            _ => None,
        }))
        .collect();
    operations.extend(data_names(project, annotations, &identities, &named_slots, &analysis.program));
    operations.extend(got_functions);
    operations.extend(cortex_m_operations(project));
    operations.extend(mips_pic_operations(&project.binary));
    operations.extend(ppc64_operations(&project.binary));
    operations.extend(ppc32_operations(&project.binary));
    if let Some((value, entries)) = rampage_analysis::functions::i386_pic_stubs(binary, stubs.keys().copied()) {
        operations.push(WorkerOperation::StubRegister {
            register: "EBX".to_owned(),
            value,
            packed: rampage_decompiler::worker::pack_addresses(&entries),
        });
    }
    operations.extend(arm_elf_operations(&project.binary));
    operations.extend(offset_table_operations(&project.binary));
    // A relocatable object's read-only data holds its link-time values once relocations are applied (its GOT, literal
    // pools and pointer tables point at the layout's addresses), as a statically linked image's does: it folds. A
    // field whose relocation was left unapplied holds the file's bytes instead, so it never folds.
    if let Some(relocated) = project.binary.relocated() {
        operations.push(WorkerOperation::FoldReadOnly { enabled: true });
        let width = u64::from(project.binary.arch.default_pointer_size().unwrap_or(4));
        let data = relocated.unapplied.iter().filter(|&&site| !project.binary.is_code(site));
        operations.extend(
            data.map(|&site| WorkerOperation::VolatileRange { first: site, last: site.saturating_add(width - 1) }),
        );
    }
    operations.extend(xtensa_operations(&project.binary));
    operations.extend(virtual_tables(project, annotations));
    operations.extend(known_strings(project, &analysis.program));
    operations.extend(pointer_table_names(project, annotations));
    if operations.iter().any(|operation| matches!(operation, WorkerOperation::FoldReadOnly { enabled: true })) {
        // Before the symbols, which take the property of their range when they are added.
        operations.splice(0..0, named_pointers(binary));
    }
    Ok(operations)
}

/// Named constants that hold an address, `FILE *const stdout = &file;`, read by their names where other read-only data
/// folds: the address says less.
fn named_pointers(binary: &rampage_loaders::Binary) -> Vec<WorkerOperation> {
    let Some(width) = binary.stored_pointer_size() else { return Vec::new() };
    let read_only = |address| binary.segment_containing(address).is_some_and(|segment| !segment.perms.write);
    let pointers = binary.symbols.iter().filter(|symbol| {
        symbol.kind == rampage_loaders::SymbolKind::Data
            && symbol.size == u64::from(width)
            && read_only(symbol.address)
            && binary.stored_word(symbol.address, width).is_some_and(|to| binary.segment_containing(to).is_some())
    });
    let range = |symbol: &rampage_loaders::Symbol| WorkerOperation::ReadOnlyRange {
        first: symbol.address,
        last: symbol.address.saturating_add(symbol.size - 1),
        read_only: false,
    };
    pointers.take(MAX_LITERAL_RANGES).map(range).collect()
}

/// Shortest string (in characters) code may point at to read as a literal: a short tag (`"LED"`) is still text
/// where the code points at its first byte.
const MIN_KNOWN_STRING: usize = 2;

/// Longest string registered, its NUL included (the native limit).
const MAX_KNOWN_STRING: usize = 4096;

/// The strings code points at (a data reference to their first byte), so a constant passed to a callee whatever
/// its prototype says (none, a variadic argument, an integer parameter callee inference derived), or stored, reads
/// as the literal where the string's bytes are read-only (flash, `.rodata`, an executable segment or `.rdata`). A
/// headered image registers its read-only strings only, and none in a Go image, whose literals run together
/// unterminated; a Raw image registers those in every region too, a copied RAM region's included, whose strings
/// read by name (`s_ready_20000100`) since their bytes may change. Integer parameters take a string's address only
/// where the image's constants may be addresses ([`Memory::lowest_immediate_address`]).
fn known_strings(project: &Project, program: &rampage_analysis::discover::Program) -> Option<WorkerOperation> {
    use rampage_analysis::memory::Memory;
    let (packed, _) = project.known_strings.get_or_init(|| {
        let (strings, tables) = referenced_strings(project, program);
        (rampage_decompiler::worker::pack_strings(&strings), tables)
    });
    (!packed.is_empty()).then(|| WorkerOperation::Strings {
        packed: packed.clone(),
        integer_floor: project.binary.lowest_immediate_address(),
    })
}

/// The C string at the start of `bytes`: its length in bytes without the NUL, when a NUL ends it within
/// [`MAX_KNOWN_STRING`] bytes and it is text (UTF-8 with no control character but tab, newline and carriage return,
/// at least [`MIN_KNOWN_STRING`] characters and one printable ASCII character that is not a space).
fn c_string(bytes: &[u8]) -> Option<usize> {
    let length = bytes.iter().take(MAX_KNOWN_STRING).position(|&byte| byte == 0)?;
    let text = std::str::from_utf8(&bytes[..length]).ok()?;
    let allowed = |c: char| !c.is_control() || matches!(c, '\t' | '\n' | '\r');
    let shaped = text.chars().all(allowed)
        && text.chars().count() >= MIN_KNOWN_STRING
        && text.bytes().any(|byte| byte.is_ascii_graphic());
    shaped.then_some(length)
}

/// Slots of a code pointer table counted.
const MAX_TABLE_SLOTS: u32 = 1024;

/// The table of pointers at `address`, if one starts there, whose first bytes may only happen to be text: 0x00414240
/// reads "@BA". The words say so, not the text's length. All point to code (a vtable's slot 0, a method or handler
/// table: discovered functions' entries), or all to the start of data (a list of names: strings with a NUL before them,
/// or data symbols). One such word alone is no evidence, since a short string's bytes can equal some such address: it
/// takes two, or a data symbol of that very size, or for code an Itanium vtable's header before it (offset to top, then
/// the type info's address). Where a data symbol covers several words and all point to strings, those need no NUL before
/// them: the first may follow a number.
fn pointer_table(
    binary: &rampage_loaders::Binary,
    program: &rampage_analysis::discover::Program,
    data_symbols: &std::collections::BTreeMap<u64, u64>,
    address: u64,
    width: u64,
) -> Option<PointerTable> {
    if width < 4 || !address.is_multiple_of(width) {
        return None;
    }
    // Any mapped bytes: a Raw image's copied RAM region holds tables too.
    let word = |at: u64| {
        let bytes = binary.read_to_segment_end(at)?.get(..width as usize)?;
        let join = |value: u64, &byte: &u8| value << 8 | u64::from(byte);
        Some(if binary.big_endian { bytes.iter().fold(0, join) } else { bytes.iter().rev().fold(0, join) })
    };
    let entry = |value: u64| {
        // An ARM code pointer's low bit selects Thumb.
        let target = if binary.arch == rampage_arch::Arch::Arm { value & !1 } else { value };
        program.function_at(target).is_some()
    };
    let data = |value: u64, first: bool| {
        let text = || {
            let bytes = binary.read_to_segment_end(value - 1)?;
            ((first || bytes.first() == Some(&0)) && c_string(bytes.get(1..)?).is_some()).then_some(())
        };
        value != 0 && (data_symbols.contains_key(&value) || text().is_some())
    };
    let header = || {
        let Some(top) = address.checked_sub(2 * width).and_then(word) else { return false };
        let Some(info) = word(address - width) else { return false };
        let below = if width == 4 { i64::from(top as u32 as i32) } else { top as i64 };
        (-0x10_0000..=0).contains(&below)
            && below % width as i64 == 0
            && info != 0
            && info.is_multiple_of(width)
            && binary.segment_containing(info).is_some()
    };
    let symbol = data_symbols.get(&address).copied();
    let covered = symbol.filter(|&size| size > width && size.is_multiple_of(width)).is_some_and(|size| {
        (0..size / width)
            .all(|slot| address.checked_add(slot * width).and_then(word).is_some_and(|value| data(value, true)))
    });
    let table = |code: bool| {
        // A symbol's table ends with it.
        let most = symbol.filter(|&size| size >= width).map_or(MAX_TABLE_SLOTS, |size| {
            u32::try_from(size / width).map_or(MAX_TABLE_SLOTS, |slots| slots.min(MAX_TABLE_SLOTS))
        });
        let slots = (0..most)
            .take_while(|&slot| {
                let value = address.checked_add(u64::from(slot) * width).and_then(word);
                value.is_some_and(|value| if code { entry(value) } else { data(value, covered) })
            })
            .count() as u32;
        let backed = symbol == Some(width) || code && header();
        (slots >= 2 || slots == 1 && backed).then_some(PointerTable { address, slots, code })
    };
    table(true).or_else(|| table(false))
}

/// [`known_strings`]' list, `(address, length with the NUL)` by address: each data reference's target that starts a
/// C string ([`c_string`]) in a read-only region (any region of a Raw image), outside discovered instructions where
/// code regions hold constants ([`Project::instruction_spans`]).
/// Then the pointer tables whose first bytes would have read as a string ([`pointer_table`]).
fn referenced_strings(
    project: &Project,
    program: &rampage_analysis::discover::Program,
) -> (Vec<(u64, u64)>, Vec<PointerTable>) {
    use rampage_analysis::discover::XrefKind;
    let binary = &project.binary;
    // Go keeps its literals unterminated and back to back (a length travels with each pointer), so a run of text
    // there is many literals, and a pointer into it no C string.
    if binary.go_table.is_some() {
        return (Vec::new(), Vec::new());
    }
    let raw = binary.raw_code_image().is_some();
    let mut tables = Vec::new();
    let data_symbols: std::collections::BTreeMap<u64, u64> = binary
        .symbols
        .iter()
        .filter(|symbol| symbol.kind == SymbolKind::Data)
        .map(|symbol| (symbol.address, symbol.size))
        .collect();
    let width = u64::from(binary.arch.default_pointer_size().unwrap_or(4));
    let spans = project.instruction_spans();
    // A load of the bytes themselves (`ldr r0, [pc, #8]` of the pool word 0x00636261) reads a constant that only
    // looks like text: a string no longer than a load takes is no string where code loads it.
    let mut decoder = None;
    let mut loads_contents = |address: u64| {
        let decoder = decoder.get_or_insert_with(|| {
            let mut decoder = crate::decoder::project_decoder(project).ok();
            if let Some(decoder) = decoder.as_mut()
                && binary.has_code_modes()
            {
                decoder.set_code_modes(&program.code_modes);
            }
            decoder
        });
        let Some(decoder) = decoder.as_mut() else { return false };
        program.xrefs_to(address).iter().filter(|xref| xref.kind == XrefKind::Data).any(|xref| {
            let Some(code) = binary.read_to_segment_end(xref.from) else { return false };
            let insn = decoder.decode_with_memory(code, xref.from, &|at, size| binary.read_pointer(at, size));
            insn.accesses && insn.data_ref == Some(address)
        })
    };
    let mut targets: Vec<u64> =
        program.xrefs.iter().filter(|xref| xref.kind == XrefKind::Data).map(|xref| xref.to).collect();
    targets.dedup();
    let strings = targets
        .into_iter()
        .filter_map(|address| {
            let segment = binary.segment_containing(address)?;
            if segment.perms.write && !raw {
                return None;
            }
            let bytes = binary.read_to_segment_end(address)?;
            let length = c_string(bytes)?;
            if let Some(table) = pointer_table(binary, program, &data_symbols, address, width) {
                tables.push(table);
                return None;
            }
            let text = std::str::from_utf8(&bytes[..length]).ok()?;
            if let Some(spans) = &spans
                && !crate::project::text_outside_instructions(spans, address, length as u64, text.chars().count())
            {
                return None;
            }
            // The terminator belongs to the string.
            let length = length as u64 + 1;
            let constant = length <= 2 * width && loads_contents(address);
            (!constant).then_some((address, length))
        })
        .collect();
    (strings, tables)
}

/// `vtable_<class>` for an Itanium vtable's symbol.
fn vtable_name(symbol: &str) -> Option<String> {
    let class = rampage_analysis::language::vtable_class(&rampage_analysis::language::demangle(symbol)?)?;
    let class: String = class.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
    Some(format!("vtable_{class}"))
}

/// The flags with which `open` takes a mode on the image's system, where that is certain: a Mach-O image, or a program or
/// library for Linux, on an architecture whose values are checked here. Firmware, and a static program that does not call
/// Linux itself, do not say which system or C library they are for (newlib's `O_CREAT` is not Linux's).
fn mode_flags(project: &Project) -> Result<Option<u32>, ApiError> {
    use rampage_arch::Arch;
    let binary = &project.binary;
    match &binary.details {
        rampage_loaders::Details::MachO(_) => return Ok(Some(0x200)),
        rampage_loaders::Details::Elf(_) => {}
        _ => return Ok(None),
    }
    let create = match binary.arch {
        Arch::Mips | Arch::Mips64 => 0x100,
        Arch::X86 | Arch::X86_64 | Arch::Arm | Arch::Aarch64 | Arch::Riscv32 | Arch::Riscv64 => 0x40,
        Arch::PowerPc | Arch::PowerPc64 => 0x40,
        _ => return Ok(None),
    };
    let linux =
        super::system_calls::names_linux(binary) == Some(true) || super::system_calls::operation(project)?.is_some();
    // `O_TMPFILE` without the `O_DIRECTORY` in it.
    Ok(linux.then_some(create | 0x40_0000))
}

/// The names of the pointer tables that would have read as strings, where one is known: the analyst's, a data
/// symbol's, or `vtable_<class>` for slot 0 of an Itanium vtable, whose symbol (`_ZTV...`) is two words before it.
/// Without one, the constant prints as an address.
fn pointer_table_names(project: &Project, annotations: &Annotations) -> Vec<WorkerOperation> {
    let binary = &project.binary;
    let Some((_, tables)) = project.known_strings.get() else { return Vec::new() };
    let width = u64::from(binary.arch.default_pointer_size().unwrap_or(4));
    let header = 2 * width;
    let symbol = |address: u64| {
        binary.symbols.iter().find(|symbol| symbol.address == address && symbol.kind == SymbolKind::Data)
    };
    tables
        .iter()
        .filter_map(|&PointerTable { address, slots, code }| {
            let vtable = || vtable_name(&symbol(address.checked_sub(header)?)?.name);
            let name = annotations
                .name(address)
                .map(str::to_owned)
                .or_else(|| symbol(address).map(|symbol| symbol.name.clone()))
                .or_else(|| code.then(vtable).flatten())
                .filter(|name| c_identifier(name))?;
            // Tables can lie back to back: one ends where the next starts.
            let next = tables.iter().map(|table| table.address).filter(|&next| next > address).min();
            let room = next.map_or(u64::from(slots), |next| ((next - address) / width).max(1));
            Some(WorkerOperation::PointerTable {
                address,
                code,
                slots: slots.min(room.min(u64::from(MAX_TABLE_SLOTS)) as u32),
                name,
            })
        })
        .collect()
}

/// PowerPC64 code that reaches its data through the table of contents in r2: every function's entry gets the table's
/// address there, and its own in r12, from which the ELFv2 prologues compute the other.
fn ppc64_operations(binary: &rampage_loaders::Binary) -> Option<WorkerOperation> {
    let target = binary.target();
    let table = target.global_pointer.filter(|_| target.arch == rampage_arch::Arch::PowerPc64)?;
    let registers = rampage_decompiler::EntryRegisters {
        address: Some("r12".to_owned()),
        constant: Some(("r2".to_owned(), table)),
    };
    Some(WorkerOperation::EntryRegisters { registers })
}

/// MIPS code that reaches its GOT through `$gp` (position-independent Linux userland, built with `-mabicalls`):
/// every function's entry gets `$t9` as its own address (the PIC calling convention, which `_gp_disp` prologues
/// add to) and `$gp` as the image's global pointer, so GOT loads resolve to their entries and calls through
/// import entries to the imports' names. The local GOT entries (page addresses that the dynamic linker only
/// relocates by the load bias) are made read-only, with read-only folding on, so `lw $a0, %got(page)($gp); addiu
/// $a0, $a0, %lo(s)` reads as the string's address. Ghidra's own MIPS analysis records the same values. Other
/// architectures, and MIPS images with no global pointer, get nothing.
pub(super) fn mips_pic_operations(binary: &rampage_loaders::Binary) -> Vec<WorkerOperation> {
    if !matches!(binary.arch, rampage_arch::Arch::Mips | rampage_arch::Arch::Mips64) {
        return Vec::new();
    }
    let target = binary.target();
    let Some(global_pointer) = target.global_pointer else { return Vec::new() };
    let registers = rampage_decompiler::EntryRegisters {
        address: Some("t9".to_owned()),
        constant: Some(("gp".to_owned(), global_pointer)),
    };
    let mut operations = vec![WorkerOperation::EntryRegisters { registers }];
    let width = u64::from(binary.arch.default_pointer_size().unwrap_or(4));
    // Entries 0 and 1 belong to the dynamic linker (the lazy resolver and the module pointer).
    if let Some(got) = target.got.filter(|got| got.local_entries > 2) {
        let first = got.address.saturating_add(2 * width);
        let last = got.address.saturating_add(got.local_entries as u64 * width).saturating_sub(1);
        // Ghidra folds through one switch for the whole decompile, and the same read-only property makes it print a
        // pointer to `.rodata` text as a string literal, so the read-only mappings stay read-only (and fold) too.
        // A MIPS Linux image's read-only segment holds its code and constants, which neither the dynamic linker nor
        // the program writes (its GOT and relocated data are in the writable segment); folding them changed nothing
        // but string rendering across the MIPS fixtures' 150 functions.
        operations.push(WorkerOperation::FoldReadOnly { enabled: true });
        operations.push(WorkerOperation::ReadOnlyRange { first, last, read_only: true });
    }
    operations
}

/// A 32-bit ARM ELF executable or library (not Cortex-M firmware, which [`cortex_m_operations`] covers, nor a
/// relocatable object): its code reaches every float, double and address constant through a literal pool after the
/// function, in the read-only executable segment, so loads from read-only mappings fold to the values they hold.
/// Without it a pool float read as `fRam002437f8` rather than `0.97f`. As for MIPS, a Linux image's read-only segments
/// hold code and constants that neither the dynamic linker nor the program writes (relocated data, `.data.rel.ro`
/// and the GOT are in the writable segment); a text relocation would only rebase a pool word by the load bias, and
/// rampage shows link-time addresses.
pub(super) fn arm_elf_operations(binary: &rampage_loaders::Binary) -> Vec<WorkerOperation> {
    let arm_elf = binary.arch == rampage_arch::Arch::Arm
        && binary.format == rampage_loaders::Format::Elf
        && binary.relocated().is_none()
        && !cortex_m_firmware(binary);
    if arm_elf { vec![WorkerOperation::FoldReadOnly { enabled: true }] } else { Vec::new() }
}

/// An ELF executable or library for ARM, AArch64 or RISC-V, whose code loads the addresses of its own variables from
/// the global offset table. The table is in writable memory, but only the dynamic linker writes the words that it fills
/// with an address the file gives ([`rampage_loaders::Binary::relocated_segment`]): loads of them fold, and read-only
/// data with them, as on MIPS.
pub(super) fn offset_table_operations(binary: &rampage_loaders::Binary) -> Vec<WorkerOperation> {
    use rampage_arch::Arch::{Aarch64, Arm, Riscv32, Riscv64};
    if !matches!(binary.arch, Arm | Aarch64 | Riscv32 | Riscv64) {
        return Vec::new();
    }
    let Some(width) = binary.stored_pointer_size().map(u64::from) else { return Vec::new() };
    let mut ranges = Vec::new();
    for (address, _) in binary.offset_table_words() {
        extend_ranges(&mut ranges, address, width);
    }
    if ranges.is_empty() { Vec::new() } else { fold_ranges(ranges) }
}

/// Adds the word at `address` to inclusive `ranges` in ascending order, to the last one where it follows that.
fn extend_ranges(ranges: &mut Vec<(u64, u64)>, address: u64, width: u64) {
    let end = address.saturating_add(width - 1);
    match ranges.last_mut() {
        Some((_, last)) if last.checked_add(1) == Some(address) => *last = end,
        _ => ranges.push((address, end)),
    }
}

/// Loads from read-only mappings and from `ranges` fold to the values they hold.
fn fold_ranges(ranges: Vec<(u64, u64)>) -> Vec<WorkerOperation> {
    let table = ranges.into_iter().take(MAX_LITERAL_RANGES);
    let table = table.map(|(first, last)| WorkerOperation::ReadOnlyRange { first, last, read_only: true });
    std::iter::once(WorkerOperation::FoldReadOnly { enabled: true }).chain(table).collect()
}

/// A 32-bit PowerPC ELF executable or library: position-independent code finds its table of addresses (`.got2`) by a
/// word before the function, the distance to it (`bl 1f; 1: mflr r30; lwz r0, -36(r30); add r30, r0, r30`), so loads
/// from read-only mappings fold, as for ARM. The table's words are in writable memory, but only the dynamic linker
/// writes them: those it fills with an address the file gives are read-only here, and so are all others it then seals.
pub(super) fn ppc32_operations(binary: &rampage_loaders::Binary) -> Vec<WorkerOperation> {
    if binary.arch != rampage_arch::Arch::PowerPc
        || binary.format != rampage_loaders::Format::Elf
        || binary.relocated().is_some()
    {
        return Vec::new();
    }
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    if !binary.has_dynamic_section() {
        // The linker has filled the table in.
        let tables = binary.sections.iter().filter(|section| section.name == ".got2" && section.size > 0);
        ranges.extend(tables.map(|section| (section.address, section.address.saturating_add(section.size - 1))));
    }
    let sealed = binary.sealed_range().unwrap_or_default();
    for (address, _) in binary.loaded_pointers().words {
        if !binary.in_global_offset_table(address) && !sealed.contains(&address) {
            continue;
        }
        extend_ranges(&mut ranges, address, 4);
    }
    fold_ranges(ranges)
}

/// A MIPS image's global GOT entries for functions it defines: a shared library calls its exported functions
/// through `lw $t9, %call16(f)($gp); jalr $t9` like imports. The dynamic linker fills each entry from its dynamic
/// symbol (`DT_MIPS_GOTSYM` on), so the target is the symbol's, never the entry's stored bytes; an entry is bound
/// only when the symbol is a defined function rampage discovered and the stored value agrees with it (a file whose
/// bytes and symbols disagree gets no name there). The call then renders by name rather than as `(*pcRam...)()`.
fn mips_got_functions(
    project: &Project,
    annotations: &Annotations,
    functions: &BTreeMap<u64, String>,
    imports: &std::collections::BTreeSet<u64>,
) -> Vec<WorkerOperation> {
    let binary = &project.binary;
    // A relocatable object's synthetic GOT entries are bound by the loader that filled them, on every architecture.
    let relocatable = binary.relocated().is_some();
    if !relocatable && !matches!(binary.arch, rampage_arch::Arch::Mips | rampage_arch::Arch::Mips64) {
        return Vec::new();
    }
    let Some(got) = binary.target().got else { return Vec::new() };
    let width = binary.arch.default_pointer_size().unwrap_or(4);
    binary
        .got_functions
        .iter()
        .filter(|entry| !imports.contains(&entry.slot) && functions.contains_key(&entry.address))
        .filter(|entry| relocatable || got.entry(entry.slot, width) == Some(entry.address))
        .map(|entry| WorkerOperation::Import {
            slot: entry.slot,
            target: Some(entry.address),
            name: project.function_name_in(annotations, entry.address),
        })
        .collect()
}

/// Memory-mapped peripherals of the ESP chips: ESP32's DPORT and APB peripherals, and the ESP8266's, ESP32-S2's and
/// ESP32-S3's peripheral window.
const XTENSA_DEVICE_RANGES: [(u64, u64); 2] = [(0x3ff0_0000, 0x3ff7_ffff), (0x6000_0000, 0x600f_ffff)];

/// Xtensa firmware (ESP32, ESP8266): code reaches every constant and address through an `l32r` literal pool in its
/// read-only code mapping (flash-mapped IROM, or IRAM the bootloader loaded and nothing writes), so loads from
/// read-only mappings fold to the values they hold and a literal reads as the string, global or function it points
/// at, in firmware (a Raw image or a statically linked executable). DRAM is writable and never folds. Peripheral windows are volatile. Code built for the call0 ABI (the
/// ESP8266) gets the cspec's `__call0` model as its default, so a12-a15 survive calls.
pub(super) fn xtensa_operations(binary: &rampage_loaders::Binary) -> Vec<WorkerOperation> {
    if binary.arch != rampage_arch::Arch::Xtensa {
        return Vec::new();
    }
    let mut operations = Vec::new();
    // Firmware only: a Raw image, or a statically linked executable, whose literal pools hold their run-time values
    // (a dynamic loader may rewrite another image's read-only data). Xtensa relocations are not applied, so an
    // Xtensa relocatable object's pools hold zeros and never fold.
    if binary.raw_code_image().is_some() || rampage_signatures::firmware_like(binary) {
        operations.push(WorkerOperation::FoldReadOnly { enabled: true });
    }
    operations.extend(XTENSA_DEVICE_RANGES.iter().map(|&(first, last)| WorkerOperation::VolatileRange { first, last }));
    if binary.xtensa_call0() {
        operations.push(WorkerOperation::DefaultPrototype { model: "__call0".to_owned() });
    }
    operations
}

/// The MSVC vftables of a PE, so virtual calls through them decompile with their slot's targets named. Each table
/// serves the type names of the classes whose vfptr it is (from RTTI): the class name with every run of characters
/// outside C identifiers made one `_` (`geo::Shape` is `geo_Shape`, `Box<int>` is `Box_int`), and its last
/// component alone (`Shape`) when no other class shares it. A pointer typed with one of these names, or the `this`
/// of a function in a table's slots, resolves calls through its vfptr.
fn virtual_tables(project: &Project, annotations: &Annotations) -> Option<WorkerOperation> {
    let metadata = project.binary.msvc_metadata()?;
    if metadata.vftables.is_empty() {
        return None;
    }
    let tables = virtual_table_records(&metadata.vftables);
    let targets: std::collections::BTreeSet<u64> =
        tables.iter().flat_map(|table| table.slots.iter().copied()).collect();
    // Target names past 16 MiB are left out; those targets are named by address.
    const MAX_NAME_BYTES: usize = 16 << 20;
    let mut name_bytes = 0usize;
    let names = targets
        .into_iter()
        .map(|address| (address, project.function_name_in(annotations, address)))
        .filter(|(_, name)| !name.contains('\0'))
        .take_while(|(_, name)| {
            name_bytes += name.len();
            name_bytes <= MAX_NAME_BYTES
        })
        .collect();
    Some(WorkerOperation::VirtualTables { tables, names })
}

/// The engine's records of `vftables`, bounded to its limits and to a supervised worker request (at most 128 MiB):
/// tables past the 65,536th or past a million slots are left out, so calls through them stay unresolved, and a
/// table keeps at most 1024 slots, the rest marked truncated.
fn virtual_table_records(vftables: &[rampage_loaders::msvc::Vftable]) -> Vec<rampage_decompiler::VirtualTable> {
    let mut type_names: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    let mut short: BTreeMap<String, std::collections::BTreeSet<u64>> = BTreeMap::new();
    for (descriptor, mangled) in vftables.iter().flat_map(|table| &table.subobjects) {
        if type_names.contains_key(descriptor) {
            continue;
        }
        let Some(name) = rampage_analysis::language::msvc_type_name(mangled) else { continue };
        let names = class_type_names(&name);
        if let Some(last) = names.get(1) {
            short.entry(last.clone()).or_default().insert(*descriptor);
        }
        type_names.insert(*descriptor, names);
    }
    for names in type_names.values_mut() {
        if names.len() > 1 && short.get(&names[1]).is_some_and(|owners| owners.len() > 1) {
            names.truncate(1);
        }
    }
    const MAX_TABLES: usize = 65_536;
    const MAX_TABLE_SLOTS: usize = 1024;
    const MAX_SLOTS: usize = 1 << 20;
    let mut slots = 0usize;
    vftables
        .iter()
        .take(MAX_TABLES)
        .take_while(|table| {
            slots += table.slots.len().min(MAX_TABLE_SLOTS);
            slots <= MAX_SLOTS
        })
        .map(|table| {
            let mut types: Vec<String> = table
                .subobjects
                .iter()
                .flat_map(|(descriptor, _)| type_names.get(descriptor).into_iter().flatten().cloned())
                .collect();
            types.sort();
            types.dedup();
            rampage_decompiler::VirtualTable {
                address: table.address,
                complete: table.type_descriptor,
                offset: i64::from(table.offset),
                slots: table.slots.iter().copied().take(MAX_TABLE_SLOTS).collect(),
                truncated: table.truncated || table.slots.len() > MAX_TABLE_SLOTS,
                types,
            }
        })
        .collect()
}

/// The C type names a class serves: its whole name as an identifier, then its last component when that differs.
fn class_type_names(name: &str) -> Vec<String> {
    let identifier = |text: &str| {
        let mut result = String::new();
        for character in text.chars() {
            if character.is_ascii_alphanumeric() || character == '_' {
                result.push(character);
            } else if !result.ends_with('_') {
                result.push('_');
            }
        }
        result.trim_matches('_').to_owned()
    };
    let mut names = Vec::new();
    let whole = identifier(name);
    if whole.is_empty() || whole.starts_with(|character: char| character.is_ascii_digit()) {
        return names;
    }
    names.push(whole);
    let mut depth = 0i32;
    let mut last = 0;
    let bytes = name.as_bytes();
    for (index, &byte) in bytes.iter().enumerate() {
        match byte {
            b'<' => depth += 1,
            b'>' => depth -= 1,
            b':' if depth == 0 && bytes.get(index + 1) == Some(&b':') => last = index + 2,
            _ => {}
        }
    }
    let tail = identifier(&name[last..]);
    if last != 0 && !tail.is_empty() && !tail.starts_with(|character: char| character.is_ascii_digit()) {
        names.push(tail);
    }
    names
}

/// Cortex-M firmware only ([`cortex_m_firmware`]): a Cortex-M Raw image or an M-profile ELF executable. Their
/// read-only mapping is flash, and their code is often built with interprocedural register allocation; callee
/// inference never overrides a locked (library or analyst) prototype. Other headered images keep Ghidra's defaults
/// (a PE's `.rdata` can be rewritten at run time by its pseudo-relocator, and a Linux ELF's by its dynamic loader),
/// and so do the other Raw profiles, whose image is often RAM that the program writes (`lda counter` would fold to
/// its load-time byte). The engine keeps what callee inference derives, each verdict a property of the callee
/// alone, so a cached engine is fast and gives the same C whatever was decompiled before.
///
/// Loads from the flash mapping fold into the values they read, so a literal-pool word reads as the address or
/// constant it holds. Flash the code reads or writes at an address it forms itself (`mov r1, #0xc80; ldr r1, [r1]`)
/// is not known to be constant: a pairing token, a version word or option bytes are written by a programmer or a
/// bootloader, not the compiler, so those words stay reads. The peripheral, device and system ranges are volatile, so
/// a store to a memory-mapped register (`SCB.AIRCR = 0x5fa0004` before a wait loop) is never removed as dead.
///
/// A Raw code region the program writes (an image that runs from RAM, [`rampage_loaders::RawRegionInfo::writable`],
/// or a decoded primary region that [`CodeDataAccesses::stores_writable`] shows code storing into) is writable for the
/// decompiler, so its globals stay reads and stores. What the code does not write is made read-only again: discovered
/// function bodies (with the switch tables and pools between their blocks), the literal-pool words the code loads
/// PC-relative and the strings they or an `adr` point at, so pools still fold into the addresses and constants they
/// hold, `tbb`/`tbh` switches are recovered and text still reads as string literals.
pub(super) fn cortex_m_operations(project: &Project) -> Vec<WorkerOperation> {
    let binary = &project.binary;
    if !cortex_m_firmware(binary) {
        return Vec::new();
    }
    let inference = rampage_decompiler::CalleeInference { register_effects: true, prototypes: true };
    let mut operations =
        vec![WorkerOperation::FoldReadOnly { enabled: true }, WorkerOperation::CalleeInference { inference }];
    operations
        .extend(CORTEX_M_DEVICE_RANGES.iter().map(|&(first, last)| WorkerOperation::VolatileRange { first, last }));
    let accesses = project.code_data_accesses();
    let writable = |first, last| WorkerOperation::ReadOnlyRange { first, last, read_only: false };
    // The region admission left read-only is made writable here, before its literal pools are made read-only.
    operations.extend(accesses.stores_writable.clone().map(|range| writable(range.start, range.end - 1)));
    operations.extend(accesses.flash.iter().map(|&(first, last)| writable(first, last)));
    operations.extend(accesses.literals.iter().map(|&(first, last)| WorkerOperation::ReadOnlyRange {
        first,
        last,
        read_only: true,
    }));
    operations
}

/// An M-profile image whose read-only mappings are flash at their run addresses: a Cortex-M Raw image, or a
/// statically linked M-profile ELF executable ([`rampage_signatures::firmware_like`]: `ET_EXEC`, no interpreter,
/// no needed libraries, no `.dynamic`). An M-profile relocatable object is not: it folds its relocated read-only
/// data from `plan`, but its sections sit at the layout's addresses, not in flash, so the Cortex-M memory map's
/// regions and peripheral ranges do not describe it. Nor is a dynamically linked one, whose loader can write its
/// read-only pages.
pub(super) fn cortex_m_firmware(binary: &rampage_loaders::Binary) -> bool {
    binary.m_profile() && rampage_signatures::firmware_like(binary)
}

/// The ARMv6-M/ARMv7-M ranges with Device or Strongly-ordered memory: peripherals, external devices, the private
/// peripheral bus (SCB, NVIC, SysTick) and the vendor system range.
const CORTEX_M_DEVICE_RANGES: [(u64, u64); 3] =
    [(0x4000_0000, 0x5fff_ffff), (0xa000_0000, 0xdfff_ffff), (0xe000_0000, 0xffff_ffff)];

/// Most flash words [`CodeDataAccesses::flash`] lists.
const MAX_FLASH_ACCESSES: usize = 4096;
/// Most read-only ranges [`CodeDataAccesses::literals`] lists (adjacent ones merged); past them the rest of a writable
/// region stays writable, so its loads read as globals rather than fold.
const MAX_LITERAL_RANGES: usize = 1 << 16;
/// Functions that must store into a decoded primary region, outside every function body, through addresses they form,
/// before the region counts as RAM the image runs from. One routine storing can be flash programming writing the
/// image's own flash; an application in RAM updates its globals from many functions.
const MIN_STORING_FUNCTIONS: usize = 2;

/// What the code of a Cortex-M firmware image reads and writes in its own mappings, from one scan of every
/// discovered block plus discovery's field references (bases carried across blocks and loops).
#[derive(Debug, Default)]
pub(crate) struct CodeDataAccesses {
    /// Byte ranges (inclusive) of read-only mappings the code loads from or stores to through an address it forms
    /// itself, not relative to the PC as a literal-pool load is: at most [`MAX_FLASH_ACCESSES`].
    pub flash: Vec<(u64, u64)>,
    /// Byte ranges (inclusive, adjacent ones merged) of writable Raw code regions the code does not write, made
    /// read-only again: function bodies and literal-pool words no formed address reaches, and string literals no
    /// formed store reaches.
    pub literals: Vec<(u64, u64)>,
    /// The primary Raw region, when admission left it read-only but it holds decoded bytes and at least
    /// [`MIN_STORING_FUNCTIONS`] functions store into it outside every function body: the image was decoded into the
    /// memory it runs from.
    pub stores_writable: Option<std::ops::Range<u64>>,
}

/// Whether a Raw project's primary region is a candidate for [`CodeDataAccesses::stores_writable`]: Cortex-M, decoded,
/// left read-only by admission and with no `writable` stated.
pub(crate) fn stores_candidate(binary: &rampage_loaders::Binary) -> Option<std::ops::Range<u64>> {
    let raw = binary.raw_code_image().filter(|raw| raw.profile().m_profile())?;
    let primary = raw.regions().first()?;
    let decoded = matches!(primary.source, Some(rampage_loaders::RawRegionSource::Decoded { .. }));
    (decoded && !primary.writable && primary.writable_reason.is_none()).then(|| primary.range())
}

/// Whether `stores` (storing function, stored address) show a program writing its own image: at least
/// [`MIN_STORING_FUNCTIONS`] distinct functions store outside every function body.
fn stores_make_writable(stores: &[(u64, u64)], in_body: impl Fn(u64) -> bool) -> bool {
    let functions: std::collections::BTreeSet<u64> =
        stores.iter().filter(|&&(_, address)| !in_body(address)).map(|&(function, _)| function).collect();
    functions.len() >= MIN_STORING_FUNCTIONS
}

/// Longest string [`literal_text`] makes read-only, its NUL included.
const MAX_LITERAL_TEXT: u64 = 256;

/// The bytes (inclusive, NUL included) of a string literal at `target`: at least four printable ASCII bytes and a
/// NUL, laid out as a compiler lays out literals, with the next string or alignment padding within the four bytes
/// after the NUL. An initialised char array (`char name[16] = "default"`) is followed by its own zero padding
/// instead, and the program may write it, so it is not one.
fn literal_text(binary: &rampage_loaders::Binary, target: u64) -> Option<(u64, u64)> {
    let bytes = binary.read_to_segment_end(target)?;
    let bytes = &bytes[..bytes.len().min(MAX_LITERAL_TEXT as usize + 4)];
    let end = bytes.iter().position(|&byte| byte == 0).filter(|&end| end < MAX_LITERAL_TEXT as usize)?;
    let printable = bytes[..end].iter().all(|&byte| byte == b'\t' || byte == b'\n' || (0x20..0x7f).contains(&byte));
    let after = bytes.get(end + 1..end + 5)?;
    (end >= 4 && printable && after.iter().any(|&byte| byte != 0)).then(|| (target, target + end as u64))
}

/// Whether the inclusive range `first..=last` overlaps an access in `accesses`, each at most 8 bytes long.
fn overlaps(accesses: &std::collections::BTreeSet<(u64, u64)>, (first, last): (u64, u64)) -> bool {
    accesses.range((first.saturating_sub(7), 0)..=(last, u64::MAX)).any(|&(start, end)| start <= last && first <= end)
}

/// `range` (inclusive) without the bytes of `holes` (each at most 8 bytes long).
fn without(range: (u64, u64), holes: &std::collections::BTreeSet<(u64, u64)>) -> Vec<(u64, u64)> {
    let mut pieces = Vec::new();
    let mut start = range.0;
    for &(hole_start, hole_end) in holes.range((range.0.saturating_sub(7), 0)..=(range.1, u64::MAX)) {
        if hole_end < start || hole_start > range.1 {
            continue;
        }
        if hole_start > start {
            pieces.push((start, hole_start - 1));
        }
        start = start.max(hole_end.saturating_add(1));
    }
    if start <= range.1 {
        pieces.push((start, range.1));
    }
    pieces
}

/// Scans every discovered block of `project` once ([`CodeDataAccesses`]).
pub(crate) fn code_data_accesses(project: &Project) -> CodeDataAccesses {
    use std::collections::BTreeSet;
    let binary = &project.binary;
    let read_only =
        |address: u64| binary.segments.iter().any(|segment| segment.contains(address) && !segment.perms.write);
    let mut writable_code: Vec<std::ops::Range<u64>> = binary
        .raw_code_image()
        .map(|raw| raw.regions().iter().filter(|region| region.writable_code()).map(|region| region.range()).collect())
        .unwrap_or_default();
    let candidate = stores_candidate(binary);
    // Decoded here rather than through a listing, which reads annotations the caller may hold.
    let Ok(analysis) = project.analysis() else { return CodeDataAccesses::default() };
    let (Ok(mut decoder), Ok(mut alone)) =
        (crate::decoder::project_decoder(project), crate::decoder::project_decoder(project))
    else {
        return CodeDataAccesses::default();
    };
    decoder.set_code_modes(&analysis.program.code_modes);
    alone.set_code_modes(&analysis.program.code_modes);
    let program = &analysis.program;
    // Every byte formed addresses reach (`formed`), those they store to (`stored`, with the storing function), and
    // literal-pool words and strings the code addresses PC-relative.
    let mut formed = BTreeSet::new();
    let mut stored = BTreeSet::new();
    let mut stores: Vec<(u64, u64)> = Vec::new();
    let mut pool_words = BTreeSet::new();
    let mut texts = BTreeSet::new();
    // Literal pools and strings are collected only where a writable code region is, or may turn out to be.
    let in_pool_area =
        |address: u64| writable_code.iter().chain(candidate.iter()).any(|range| range.contains(&address));
    let collect_pools = !writable_code.is_empty() || candidate.is_some();
    let add_text = |texts: &mut BTreeSet<(u64, u64)>, target: u64| {
        if in_pool_area(target)
            && texts.len() < MAX_LITERAL_RANGES
            && let Some(text) = literal_text(binary, target)
        {
            texts.insert(text);
        }
    };
    'functions: for function in &program.functions {
        for block in &function.blocks {
            let Some(code) = binary.read_to_segment_end(block.start) else { continue };
            let code =
                &code[..usize::try_from(block.end.saturating_sub(block.start)).unwrap_or(usize::MAX).min(code.len())];
            decoder.reset();
            let mut offset = 0;
            while offset < code.len() {
                let address = block.start + offset as u64;
                let memory = |at, size| binary.read_pointer(at, size);
                let insn = decoder.decode_with_memory(&code[offset..], address, &memory);
                let length = usize::from(insn.len.max(1));
                let pc_relative = |alone: &mut Box<dyn rampage_arch::Disassembler>, target: u64, accesses: bool| {
                    alone.reset();
                    let lone = alone.decode_with_memory(&code[offset..], address, &memory);
                    lone.accesses == accesses && lone.data_ref == Some(target)
                };
                // An address formed PC-relative (`adr r0, text`) that names a string keeps it a string literal.
                if collect_pools
                    && !insn.accesses
                    && let Some(target) = insn.data_ref.filter(|&target| in_pool_area(target))
                    && pc_relative(&mut alone, target, false)
                {
                    add_text(&mut texts, target);
                }
                let Some(accessed) = insn.data_ref.filter(|&accessed| insn.accesses && read_only(accessed)) else {
                    offset += length;
                    continue;
                };
                let text = decoder.format(&code[offset..(offset + length).min(code.len())], address);
                let mnemonic = text.split_whitespace().next().unwrap_or_default();
                let size = if mnemonic.starts_with("ldrd") || mnemonic.starts_with("strd") {
                    8
                } else if mnemonic.starts_with("ldrb") || mnemonic.starts_with("ldrsb") || mnemonic.starts_with("strb")
                {
                    1
                } else if mnemonic.starts_with("ldrh") || mnemonic.starts_with("ldrsh") || mnemonic.starts_with("strh")
                {
                    2
                } else if mnemonic.starts_with("vldr") || mnemonic.starts_with("vstr") {
                    if text.contains(" d") { 8 } else { 4 }
                } else {
                    4
                };
                let range = (accessed, accessed + size - 1);
                // An access the instruction resolves without any register value is PC-relative: a literal pool.
                if pc_relative(&mut alone, accessed, true) {
                    offset += length;
                    if collect_pools && in_pool_area(accessed) && pool_words.len() < 4 * MAX_LITERAL_RANGES {
                        pool_words.insert(range);
                        // Text a pool word points at stays a string literal rather than a writable char array.
                        if let Some(target) = binary.read_pointer(accessed, 4) {
                            add_text(&mut texts, target);
                        }
                    }
                    continue;
                }
                offset += length;
                if mnemonic.starts_with("str") || mnemonic.starts_with("vstr") {
                    stored.insert(range);
                    stores.push((function.address, accessed));
                }
                formed.insert(range);
                // With no writable code region the scan serves only `flash`, which is full.
                if !collect_pools && formed.len() == MAX_FLASH_ACCESSES {
                    break 'functions;
                }
            }
        }
    }
    let flash_candidates = formed.clone();
    if collect_pools {
        // Discovery's field references carry bases across blocks and loops, which the scan above does not.
        let mut blocks: Vec<(u64, u64, u64)> = program
            .functions
            .iter()
            .flat_map(|function| function.blocks.iter().map(|block| (block.start, block.end, function.address)))
            .collect();
        blocks.sort_unstable();
        let owner = |from: u64| {
            let index = blocks.partition_point(|&(start, _, _)| start <= from).checked_sub(1)?;
            let (_, end, function) = blocks[index];
            (from < end).then_some(function)
        };
        for field in &program.field_refs {
            let range = (field.to, field.to.saturating_add(u64::from(field.width.clamp(1, 8)) - 1));
            formed.insert(range);
            if field.write {
                stored.insert(range);
                if let Some(function) = owner(field.from) {
                    stores.push((function, field.to));
                }
            }
        }
    }
    let bodies: Vec<(u64, u64)> = program
        .functions
        .iter()
        .filter(|function| function.end() > function.address)
        .map(|function| (function.address, function.end() - 1))
        .collect();
    let stores_writable = candidate.filter(|primary| {
        let in_primary: Vec<(u64, u64)> =
            stores.iter().copied().filter(|&(_, address)| primary.contains(&address)).collect();
        let in_body = |address: u64| bodies.iter().any(|&(first, last)| (first..=last).contains(&address));
        stores_make_writable(&in_primary, in_body)
    });
    writable_code.extend(stores_writable.clone());
    let in_writable = |&(first, _): &(u64, u64)| writable_code.iter().any(|range| range.contains(&first));
    let flash: Vec<(u64, u64)> =
        flash_candidates.iter().copied().filter(|access| !in_writable(access)).take(MAX_FLASH_ACCESSES).collect();
    // Function bodies (instructions, and the `tbb`/`tbh` tables and pools between blocks, which Ghidra recovers only
    // from read-only bytes) and pool words are read-only except where an address the code forms reaches them: such a
    // word is data sharing the code's bytes. Code reads strings through the pointers it forms (`ldrb r3, [r0]` in a
    // copy loop), so only a store keeps a string writable.
    let code = bodies.into_iter().chain(pool_words).filter(|range| in_writable(range));
    let code = code.flat_map(|range| without(range, &formed));
    let texts = texts.into_iter().filter(|&range| in_writable(&range) && !overlaps(&stored, range));
    let ranges: BTreeSet<(u64, u64)> = code.chain(texts).collect();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for range in ranges {
        let full = merged.len() == MAX_LITERAL_RANGES;
        match merged.last_mut() {
            Some(last) if range.0 <= last.1.saturating_add(1) => last.1 = last.1.max(range.1),
            _ if full => break,
            _ => merged.push(range),
        }
    }
    CodeDataAccesses { flash, literals: merged, stores_writable }
}

/// The architectural ARMv6-M/ARMv7-M system address map: every M-profile core decodes these ranges the same way,
/// whatever the device. A global in one with no other name reads `ram_20000004`, `periph_40021000` and so on.
const CORTEX_M_REGIONS: [(u64, u64, &str); 7] = [
    (0x0000_0000, 0x1fff_ffff, "code"),
    (rampage_loaders::CORTEX_M_SRAM.start, rampage_loaders::CORTEX_M_SRAM.end - 1, "ram"),
    (0x4000_0000, 0x5fff_ffff, "periph"),
    (0x6000_0000, 0x9fff_ffff, "extram"),
    (0xa000_0000, 0xdfff_ffff, "extdev"),
    (0xe000_0000, 0xe00f_ffff, "ppb"),
    (0xe010_0000, 0xffff_ffff, "vendor_sys"),
];

/// Mirrors the shim's `identifier()` check (shim.cc), which refuses any other name and with it the whole engine.
fn c_identifier(name: &str) -> bool {
    let mut characters = name.chars();
    characters.next().is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && characters.all(|character| character.is_ascii_alphanumeric() || character == '_')
        && name.len() <= 256
}

/// Names for globals the decompiler would otherwise call `iRam…`/`uRam…`: the analyst's name for a data address,
/// else the binary's data symbol (when that name is unique), and on Cortex-M firmware the architectural region of
/// the address. Names only; typed globals (`set_global`) keep their own symbols.
fn data_names(
    project: &Project,
    annotations: &Annotations,
    functions: &BTreeMap<u64, String>,
    slots: &std::collections::BTreeSet<u64>,
    program: &rampage_analysis::discover::Program,
) -> Vec<WorkerOperation> {
    // The decompiler refuses a name beyond its data space (and with it the whole engine), so such names are left
    // out: an analyst may name any address. The data space is as wide as a pointer; the Raw profiles with a C
    // model but no native width (MSP430, AVR8) have 16-bit data spaces.
    let highest = match project.binary.arch.default_pointer_size() {
        Some(size) if size < 8 => (1u64 << (8 * u32::from(size))) - 1,
        Some(_) => u64::MAX,
        None => u64::from(u16::MAX),
    };
    // Addresses inside a peripheral typed as a struct global are named by that global instead.
    let typed: Vec<(u64, u64)> = super::peripheral_typing(&project.binary, annotations)
        .iter()
        .map(|typed| (typed.base, typed.base.saturating_add(typed.size)))
        .collect();
    let data = |address: &u64| {
        *address <= highest
            && !functions.contains_key(address)
            && !slots.contains(address)
            && !typed.iter().any(|&(start, end)| (start..end).contains(address))
    };
    let mut names: BTreeMap<u64, String> = BTreeMap::new();
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for symbol in &project.binary.symbols {
        if symbol.kind == SymbolKind::Data {
            *counts.entry(symbol.name.as_str()).or_default() += 1;
        }
    }
    for symbol in &project.binary.symbols {
        if symbol.kind == SymbolKind::Data
            && counts.get(symbol.name.as_str()) == Some(&1)
            && c_identifier(&symbol.name)
            && data(&symbol.address)
        {
            names.entry(symbol.address).or_insert_with(|| symbol.name.clone());
        }
    }
    for (address, name) in annotations.names() {
        if data(address) && c_identifier(name) {
            names.insert(*address, name.clone());
        }
    }
    let mut operations: Vec<_> = {
        let data = program.xrefs.iter().filter(|xref| xref.kind == rampage_analysis::discover::XrefKind::Data);
        let referenced: std::collections::BTreeSet<u64> = data.map(|xref| xref.to).collect();
        let named =
            |(address, name)| WorkerOperation::DataName { address, name, addressed: referenced.contains(&address) };
        names.into_iter().map(named).collect()
    };
    if cortex_m_firmware(&project.binary) {
        operations.extend(CORTEX_M_REGIONS.iter().map(|&(first, last, prefix)| WorkerOperation::DataRegion {
            first,
            last,
            prefix: prefix.to_owned(),
        }));
    }
    operations
}

pub(super) fn apply(operations: Vec<WorkerOperation>, engine: &mut Decompiler) -> Result<(), ApiError> {
    let mut protected = BTreeMap::new();
    for operation in operations {
        let checks_types = matches!(
            &operation,
            WorkerOperation::TypeLibrary { .. }
                | WorkerOperation::ParseTypes { .. }
                | WorkerOperation::Global { .. }
                | WorkerOperation::Prototype { .. }
                | WorkerOperation::LocalVariables { .. }
                | WorkerOperation::TypeHints { .. }
        );
        match operation {
            WorkerOperation::TypeHints { address, hints } => {
                engine
                    .set_type_hints(address, &hints)
                    .map_err(|error| failure(address, "apply soft type hints", error))?;
            }
            WorkerOperation::LocalVariables { address, overrides } => {
                engine
                    .set_variable_overrides(address, &overrides)
                    .map_err(|error| failure(address, "apply variable overrides", error))?;
            }
            WorkerOperation::Symbol { address, name } => {
                engine.set_symbol(address, &name).map_err(|error| failure(address, "register symbol", error))?
            }
            WorkerOperation::Import { slot, target, name } => {
                engine.add_import(slot, target, &name).map_err(|error| failure(slot, "register import", error))?
            }
            WorkerOperation::RuntimePrototype { address, indirect, name, library, .. } => {
                if let Some(prototype) = engine.runtime_prototype(&name, library) {
                    let applied = if library {
                        engine.apply_runtime_prototype(address, indirect, &prototype)
                    } else {
                        engine.apply_prototype(address, indirect, &prototype)
                    };
                    applied.map_err(|error| failure(address, "apply runtime prototype", error))?;
                }
            }
            WorkerOperation::ParseTypes { declarations } => {
                engine.parse_c(&declarations).map_err(|error| ApiError::Invalid(error.to_string()))?
            }
            WorkerOperation::TypeLibrary { declarations, packing } => {
                let before = engine.type_inventory().map_err(|error| ApiError::Invalid(error.to_string()))?;
                let declared = engine
                    .parse_type_library(&declarations, packing)
                    .map_err(|error| ApiError::Invalid(error.to_string()))?;
                verify_library_types(engine, &protected)?;
                for ty in declared {
                    protected.insert(ty.name.clone(), ty);
                }
                for ty in engine.type_inventory().map_err(|error| ApiError::Invalid(error.to_string()))? {
                    if !before.iter().any(|prior| prior.name == ty.name) {
                        protected.insert(ty.name.clone(), ty);
                    }
                }
            }
            WorkerOperation::AssertPlainStructLayout { layout, expected_context } => {
                let current = crate::debug_layout_import::current_specification_digest()?;
                if expected_context.as_deref() != Some(current.as_str()) {
                    return Err(ApiError::Invalid(
                        "native assertion context does not match the pinned manifest".to_owned(),
                    ));
                }
                engine
                    .verify_bundled_plain_struct_counterpart(&layout)
                    .map_err(|error| ApiError::Invalid(error.to_string()))?
            }
            WorkerOperation::AssertNamedTypes { language_id, organization, types, expected_context } => {
                if expected_context.as_deref()
                    != Some(crate::debug_layout_import::current_specification_digest()?.as_str())
                {
                    return Err(ApiError::Invalid("named type assertion specification context changed".into()));
                }
                engine
                    .verify_bundled_named_types_counterpart(&language_id, organization, &types)
                    .map_err(|error| ApiError::Invalid(error.to_string()))?;
            }
            WorkerOperation::Global { address, declaration } => {
                engine.add_global(address, &declaration).map_err(|error| failure(address, "apply global", error))?
            }
            WorkerOperation::Prototype { address, indirect, declaration } => engine
                .apply_prototype(address, indirect, &declaration)
                .map_err(|error| failure(address, "apply signature", error))?,
            WorkerOperation::NoReturn { address, indirect } => {
                engine.set_noreturn(address, indirect).map_err(|error| failure(address, "mark noreturn", error))?
            }
            WorkerOperation::TailCall { site } => {
                engine.add_tail_call(site).map_err(|error| failure(site, "mark tail call", error))?
            }
            WorkerOperation::CalledFunctions { packed } => {
                let entries = rampage_decompiler::worker::unpack_addresses(&packed);
                engine.set_called_functions(&entries).map_err(|error| failure(0, "set called functions", error))?
            }
            WorkerOperation::SeparateFunctions { packed } => {
                let entries = rampage_decompiler::worker::unpack_addresses(&packed);
                engine.set_separate_functions(&entries).map_err(|error| failure(0, "set separate functions", error))?
            }
            WorkerOperation::FarJumps { packed } => {
                let sites = rampage_decompiler::worker::unpack_addresses(&packed);
                engine.set_far_jumps(&sites).map_err(|error| failure(0, "set far jumps", error))?
            }
            WorkerOperation::FinalCalls { packed } => {
                let sites = rampage_decompiler::worker::unpack_addresses(&packed);
                engine.set_final_calls(&sites).map_err(|error| failure(0, "set calls that never return", error))?
            }
            WorkerOperation::SlotJumps { sites } => {
                engine.set_slot_jumps(&sites).map_err(|error| failure(0, "set jumps through slots", error))?
            }
            WorkerOperation::SwitchHelper { address, helper } => engine
                .set_switch_helper(address, helper)
                .map_err(|error| failure(address, "mark a switch helper", error))?,
            WorkerOperation::CallTargets { stubs, sites } => {
                engine.set_call_targets(&stubs, &sites).map_err(|error| failure(0, "set call targets", error))?
            }
            WorkerOperation::Resumes { sites } => {
                engine.set_resumes(&sites).map_err(|error| failure(0, "set where functions resume", error))?
            }
            WorkerOperation::SwitchCases { switches } => {
                engine.set_switch_cases(&switches).map_err(|error| failure(0, "set switch cases", error))?
            }
            WorkerOperation::SystemCalls { registers, calls } => {
                engine.set_system_calls(&registers, &calls).map_err(|error| failure(0, "set system calls", error))?
            }
            WorkerOperation::DataName { address, name, addressed } => {
                engine.set_data_name(address, &name, addressed).map_err(|error| failure(address, "name data", error))?
            }
            WorkerOperation::DataRegion { first, last, prefix } => engine
                .add_data_region(first, last, &prefix)
                .map_err(|error| failure(first, "name data region", error))?,
            WorkerOperation::PointerTable { address, slots, code, name } => engine
                .add_pointer_table(address, slots, code, &name)
                .map_err(|error| failure(address, "name a pointer table", error))?,
            WorkerOperation::Strings { packed, integer_floor } => {
                let strings = rampage_decompiler::worker::unpack_strings(&packed)
                    .map_err(|error| failure(0, "add strings", error))?;
                engine
                    .add_strings(&strings, integer_floor)
                    .map_err(|error| failure(strings.first().map_or(0, |string| string.0), "add strings", error))?
            }
            WorkerOperation::VolatileRange { first, last } => {
                engine.add_volatile_range(first, last).map_err(|error| failure(first, "mark volatile range", error))?
            }
            WorkerOperation::ReadOnlyRange { first, last, read_only } => engine
                .set_read_only_range(first, last, read_only)
                .map_err(|error| failure(first, "set read-only range", error))?,
            WorkerOperation::CalleeInference { inference } => engine
                .set_callee_inference(inference)
                .map_err(|error| ApiError::Unavailable(format!("callee inference: {error}")))?,
            WorkerOperation::FoldReadOnly { enabled } => engine
                .set_read_only_folding(enabled)
                .map_err(|error| ApiError::Unavailable(format!("read-only folding: {error}")))?,
            WorkerOperation::ParameterEvidence { enabled } => engine
                .set_parameter_evidence(enabled)
                .map_err(|error| ApiError::Unavailable(format!("parameter evidence: {error}")))?,
            WorkerOperation::FloatAbi { abi } => engine
                .set_float_abi(abi)
                .map_err(|error| ApiError::Unavailable(format!("float convention: {error}")))?,
            WorkerOperation::ModeFlags { flags } => engine.set_mode_flags(flags),
            WorkerOperation::ResultRegister { address, register } => engine
                .set_result_register(address, &register)
                .map_err(|error| failure(address, "record the result register", error))?,
            WorkerOperation::IgnoredResult { address, register } => engine
                .set_ignored_result(address, &register)
                .map_err(|error| failure(address, "record the ignored result", error))?,
            WorkerOperation::FloatRegisters { enabled } => engine
                .set_float_register_typing(enabled)
                .map_err(|error| ApiError::Unavailable(format!("float registers: {error}")))?,
            WorkerOperation::DefaultPrototype { model } => engine
                .set_default_prototype(&model)
                .map_err(|error| ApiError::Unavailable(format!("default prototype: {error}")))?,
            WorkerOperation::EntryRegisters { registers } => engine
                .set_entry_registers(&registers)
                .map_err(|error| ApiError::Unavailable(format!("entry registers: {error}")))?,
            WorkerOperation::StubRegister { register, value, packed } => engine
                .set_stub_register(&register, value, &rampage_decompiler::worker::unpack_addresses(&packed))
                .map_err(|error| ApiError::Unavailable(format!("stub register: {error}")))?,
            WorkerOperation::VirtualTables { tables, names } => engine
                .add_virtual_tables(&tables, &names)
                .map_err(|error| ApiError::Unavailable(format!("virtual tables: {error}")))?,
            WorkerOperation::ClassParameters { classes } => classes
                .iter()
                .try_for_each(|record| engine.add_class(record))
                .map_err(|error| ApiError::Unavailable(format!("class parameters: {error}")))?,
            WorkerOperation::Mode { .. } => unreachable!(),
        }
        if checks_types {
            verify_library_types(engine, &protected)?;
        }
    }
    Ok(())
}

fn verify_library_types(
    engine: &Decompiler,
    protected: &BTreeMap<String, rampage_decompiler::NamedType>,
) -> Result<(), ApiError> {
    for (name, expected) in protected {
        let actual = engine.get_type(name).map_err(|error| ApiError::Invalid(error.to_string()))?;
        if actual != *expected {
            return Err(ApiError::Invalid(format!("annotation replay redefines library type {name:?}")));
        }
    }
    Ok(())
}

pub(crate) fn stub_targets(project: &Project, slot: u64) -> Vec<u64> {
    let binary = &project.binary;
    let mut result = Vec::new();
    for (start, _) in stub_names(binary).into_iter().chain(thunk_names(binary)) {
        let Ok(mut decoder) = binary.decoder() else { break };
        let mut at = start;
        for _ in 0..8 {
            let Some(bytes) = binary.code_from(at) else { break };
            let instruction = decoder.decode(bytes, at);
            if instruction.data_ref == Some(slot) {
                result.push(start);
                break;
            }
            if instruction.len == 0
                || matches!(
                    instruction.flow,
                    rampage_arch::Flow::Return
                        | rampage_arch::Flow::Halt
                        | rampage_arch::Flow::Invalid
                        | rampage_arch::Flow::IndirectJump
                        | rampage_arch::Flow::Jump(_)
                )
            {
                break;
            }
            at += u64::from(instruction.len);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One storing function is not enough (a flash-programming routine writes the image's own flash), nor are stores
    /// into function bodies; two functions storing outside every body are.
    #[test]
    fn a_decoded_image_is_written_by_two_functions_storing_outside_every_body() {
        let body = |address: u64| (0x1000..0x1100).contains(&address);
        assert!(!stores_make_writable(&[], body));
        assert!(!stores_make_writable(&[(0x1000, 0x2000), (0x1000, 0x2004), (0x1000, 0x2008)], body));
        assert!(!stores_make_writable(&[(0x1000, 0x2000), (0x1040, 0x1080)], body));
        assert!(stores_make_writable(&[(0x1000, 0x2000), (0x1040, 0x2000)], body));
        assert!(stores_make_writable(&[(0x1000, 0x2000), (0x1040, 0x2010), (0x1040, 0x1080)], body));
    }

    #[test]
    fn holes_split_a_read_only_range() {
        let holes: std::collections::BTreeSet<(u64, u64)> = [(0x10, 0x13), (0x20, 0x27), (0x3e, 0x41)].into();
        assert_eq!(without((0x10, 0x3f), &holes), [(0x14, 0x1f), (0x28, 0x3d)]);
        assert_eq!(without((0x14, 0x1f), &holes), [(0x14, 0x1f)]);
        assert!(without((0x20, 0x27), &holes).is_empty());
        assert!(overlaps(&holes, (0x41, 0x50)) && !overlaps(&holes, (0x42, 0x50)));
    }

    #[test]
    fn virtual_tables_stay_within_the_engine_limits() {
        let table = |index: u64, slots: usize| rampage_loaders::msvc::Vftable {
            address: 0x1000 + index * 8,
            locator: 0,
            type_descriptor: index,
            mangled: String::new(),
            offset: 0,
            slots: vec![0x40_0000; slots],
            truncated: false,
            subobjects: Vec::new(),
        };
        let many: Vec<_> = (0..70_000).map(|index| table(index, 1)).collect();
        let records = virtual_table_records(&many);
        assert_eq!(records.len(), 65_536);
        let wide = virtual_table_records(&[table(0, 1500)]);
        assert_eq!((wide[0].slots.len(), wide[0].truncated), (1024, true));
        let mut engine = Decompiler::open(
            rampage_arch::Arch::X86,
            false,
            &[rampage_decompiler::Segment { base: 0x40_0000, bytes: &[0xc3], writable: false }],
        )
        .unwrap();
        engine.add_virtual_tables(&records, &[]).unwrap();
    }

    #[test]
    fn class_type_names_are_identifiers_with_the_last_component_after() {
        assert_eq!(class_type_names("geo::Shape"), ["geo_Shape", "Shape"]);
        assert_eq!(class_type_names("Shape"), ["Shape"]);
        assert_eq!(class_type_names("Box<int>"), ["Box_int"]);
        assert_eq!(class_type_names("FixedStack<int,4>"), ["FixedStack_int_4"]);
        // A template argument's `::` is not a scope of the class.
        assert_eq!(class_type_names("ns::Box<std::string>"), ["ns_Box_std_string", "Box_std_string"]);
        assert_eq!(class_type_names("`anonymous namespace'::Impl"), ["anonymous_namespace_Impl", "Impl"]);
        assert_eq!(class_type_names("<lambda_1>"), ["lambda_1"]);
        assert!(class_type_names("<>").is_empty());
    }
    use rampage_decompiler::{DataOrganization, DecompilerOptions, Platform};

    /// Review: Xtensa folds literal pools only in firmware; a relocatable object's pools hold zeros until linked.
    #[test]
    fn xtensa_folding_is_for_firmware() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/xtensa/esp32-app.elf");
        let folds = |binary: &rampage_loaders::Binary| {
            xtensa_operations(binary).iter().any(|operation| matches!(operation, WorkerOperation::FoldReadOnly { .. }))
        };
        assert!(folds(&rampage_loaders::Binary::open(path).unwrap()));
        let mut bytes = std::fs::read(path).unwrap();
        bytes[16] = 1; // ET_REL
        let file = std::env::temp_dir().join(format!("rampage-xtensa-rel-{}.o", std::process::id()));
        std::fs::write(&file, bytes).unwrap();
        let relocatable = rampage_loaders::Binary::open(&file);
        std::fs::remove_file(&file).unwrap();
        assert!(!folds(&relocatable.unwrap()));
    }

    /// Folding and callee inference are for Cortex-M images, whose mapping is flash. An MSP430/AVR8 Raw image is
    /// often RAM the program writes, where folding would read a variable as its load-time byte.
    #[test]
    fn raw_image_inference_is_for_cortex_m_only() {
        let raw = |profile| {
            let options = rampage_loaders::RawCodeOptions {
                profile,
                base: 0x1000,
                entry: None,
                seeds: vec![],
                vector_table: None,
                pointer_tables: false,
                vector_table_search: false,
            };
            Project::new(rampage_loaders::Binary::from_raw_code(vec![0; 4], options).unwrap())
        };
        for profile in [rampage_loaders::RawProfile::Msp430, rampage_loaders::RawProfile::Avr8] {
            assert!(cortex_m_operations(&raw(profile)).is_empty(), "{profile:?}");
        }
        let operations = cortex_m_operations(&raw(rampage_loaders::RawProfile::CortexM));
        assert!(matches!(
            operations[..],
            [
                WorkerOperation::FoldReadOnly { enabled: true },
                WorkerOperation::CalleeInference { .. },
                WorkerOperation::VolatileRange { first: 0x4000_0000, last: 0x5fff_ffff },
                WorkerOperation::VolatileRange { first: 0xa000_0000, last: 0xdfff_ffff },
                WorkerOperation::VolatileRange { first: 0xe000_0000, last: 0xffff_ffff },
            ]
        ));
    }

    /// Headered images register the C strings their code references in read-only memory, newlines included, and
    /// none in a Go image; the PE fixture's error message reads as a literal through a callee without a prototype.
    #[test]
    fn headered_images_register_their_referenced_read_only_strings() {
        let open = |path: &str| {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures").join(path);
            Project::new(rampage_loaders::Binary::open(path).unwrap())
        };
        let registered = |project: &Project| referenced_strings(project, &project.analysis().unwrap().program).0;
        for path in ["bin/hello-x64.elf", "bin/hello-x64.exe", "bin/hello-arm.elf"] {
            let project = open(path);
            let strings = registered(&project);
            assert!(!strings.is_empty(), "{path}");
            for &(address, length) in &strings {
                let segment = project.binary.segment_containing(address).unwrap();
                assert!(!segment.perms.write, "{path} {address:#x}");
                assert_eq!(project.binary.read(address + length - 1, 1), Some(&[0][..]), "{path} {address:#x}");
            }
        }
        let pe = open("bin/hello-x64.exe");
        let strings = registered(&pe);
        let text = |address: u64| {
            let &(_, length) = strings.iter().find(|string| string.0 == address).unwrap();
            String::from_utf8(pe.binary.read(address, length - 1).unwrap().to_vec()).unwrap()
        };
        // A runtime message ends in a newline, which the printable-run scan stops at.
        assert_eq!(text(0x1_4002_935b), "Mingw-w64 runtime failure:\n");
        assert_eq!(text(0x1_4002_92e3), "Address %p has no image-section");
        let code = pe.decompile(0x1_4000_1b80).unwrap().code;
        assert!(code.contains("(\"Address %p has no image-section\","), "{code}");
        assert!(registered(&open("bin/hello-go-x64.elf")).is_empty());
    }

    #[test]
    fn a_vtable_symbol_names_its_first_slot() {
        assert_eq!(vtable_name("_ZTV5Stage").as_deref(), Some("vtable_Stage"));
        assert_eq!(vtable_name("_ZTVN3amp5StageE").as_deref(), Some("vtable_amp__Stage"));
        assert_eq!(vtable_name("_ZTI5Stage"), None);
        assert_eq!(vtable_name("plain_methods"), None);
    }

    /// Code pointer tables whose bytes read as text are told apart by their words: two entries, or one after an
    /// Itanium vtable's header. A real string, and one entry with nothing to back it, are no table.
    #[test]
    fn pointer_tables_are_known_by_their_words() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin/passed-args-arm.elf");
        let bytes = std::fs::read(path).unwrap();
        let slots = |bytes: Vec<u8>, address: u64| {
            let binary = rampage_loaders::Binary::from_owned_native_bytes(bytes, rampage_arch::Arch::Arm).unwrap();
            let project = Project::new(binary);
            let program = &project.analysis().unwrap().program;
            let table = |symbols: &[(u64, u64)]| {
                pointer_table(&project.binary, program, &symbols.iter().copied().collect(), address, 4)
                    .map(|table| (table.slots, table.code))
            };
            (table(&[]), table(&[(address, 4)]), table(&[(address, 8)]))
        };
        // The table's two words, then "LED".
        let (table, label) = (0x42471c_u64, 0x424724_u64);
        let words = [0x414240_u32, 0x41424c].map(u32::to_le_bytes).concat();
        let at = bytes.windows(8).position(|window| window == words).unwrap();
        assert_eq!(&bytes[at + 8..at + 12], b"LED\0");
        assert_eq!(slots(bytes.clone(), table).0, Some((2, true)));
        assert_eq!(slots(bytes.clone(), label), (None, None, None));
        let patched = |values: [u32; 3]| {
            let mut bytes = bytes.clone();
            bytes[at..at + 12].copy_from_slice(&values.map(u32::to_le_bytes).concat());
            bytes
        };
        assert_eq!(slots(patched([0, table as u32, 0x414240]), label).0, Some((1, true)));
        // One entry alone: a symbol of its size makes it a table, a longer one (`char s[8] = "@BA"`) does not.
        let entry = (None, Some((1, true)), None);
        assert_eq!(slots(patched([0, 0, 0x414240]), label), entry);
        assert_eq!(slots(patched([0x4141_4141, table as u32, 0x414240]), label), entry);
        // Pointers to text: here to the "LED" after them.
        assert_eq!(slots(patched([label as u32, label as u32, 0x0044_454c]), table).0, Some((2, false)));
        let one = slots(patched([label as u32, 0, 0x0044_454c]), table);
        assert_eq!(one, (None, Some((1, false)), None));
        // Into the text, not to its start.
        assert_eq!(slots(patched([label as u32 + 1, label as u32 + 1, 0x0044_454c]), table).0, None);
    }

    /// M-profile ELF executables get the Cortex-M settings by their build attributes; A-profile ARM Linux
    /// programs do not, whatever their load address.
    #[test]
    fn cortex_m_settings_follow_the_elf_build_attributes() {
        let elf = |path: &str| {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures").join(path);
            Project::new(rampage_loaders::Binary::open(path).unwrap())
        };
        for path in ["firmware/raw-cortex-m-decompile.elf", "firmware/tail-calls-stripped.elf"] {
            let operations = cortex_m_operations(&elf(path));
            assert!(matches!(operations[..2], [WorkerOperation::FoldReadOnly { enabled: true }, _]), "{path}");
        }
        for path in ["bin/hello-arm.elf", "bin/hello-thumb.elf", "bench-v3/bin/semantics-arm32.elf"] {
            assert!(cortex_m_operations(&elf(path)).is_empty(), "{path}");
        }
        // A dynamically linked executable (PT_INTERP, DT_NEEDED) is not firmware even when its attributes say M.
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin/hello-arm.elf");
        let mut bytes = std::fs::read(path).unwrap();
        let aeabi = bytes.windows(6).position(|window| window == b"aeabi\0").unwrap();
        let profile = aeabi + bytes[aeabi..].windows(2).position(|window| window == [7, b'A']).unwrap();
        bytes[profile + 1] = b'M';
        let binary = rampage_loaders::Binary::from_owned_native_bytes(bytes, rampage_arch::Arch::Arm).unwrap();
        assert!(binary.m_profile());
        assert!(cortex_m_operations(&Project::new(binary)).is_empty());
    }

    #[test]
    fn selected_windows_recv_replaces_generic_catalog_before_the_analyst_signature() {
        let mut operations = vec![
            WorkerOperation::RuntimePrototype {
                address: 0x1000,
                indirect: false,
                name: "recv".into(),
                optional: true,
                library: false,
            },
            WorkerOperation::RuntimePrototype {
                address: 0x2000,
                indirect: true,
                name: "recv".into(),
                optional: true,
                library: false,
            },
            WorkerOperation::Prototype {
                address: 0x1000,
                indirect: false,
                declaration: "int4 analyst_recv(void *socket);".into(),
            },
        ];
        specialize_imports(
            &Annotations::in_memory(),
            &DecompilerOptions { platform: Platform::Windows, ..Default::default() },
            "x86:LE:64:default:windows",
            DataOrganization { pointer: 8, int: 4, long: 4 },
            &mut operations,
        )
        .unwrap();
        assert_eq!(operations.len(), 3);
        for operation in &operations[..2] {
            let WorkerOperation::Prototype { declaration, .. } = operation else { panic!("target-bound prototype") };
            assert!(declaration.contains("int4 recv(uint8 s, char *buf, int4 len, int4 flags)"), "{declaration}");
        }
        assert!(matches!(&operations[2], WorkerOperation::Prototype { declaration, .. }
            if declaration == "int4 analyst_recv(void *socket);"));
    }

    #[test]
    fn default_model_does_not_promote_recv_to_a_posix_source_but_keeps_portable_memcpy() {
        let mut operations = vec![
            WorkerOperation::RuntimePrototype {
                address: 0x1000,
                indirect: false,
                name: "recv".into(),
                optional: true,
                library: false,
            },
            WorkerOperation::RuntimePrototype {
                address: 0x2000,
                indirect: false,
                name: "memcpy".into(),
                optional: true,
                library: false,
            },
        ];
        specialize_imports(
            &Annotations::in_memory(),
            &DecompilerOptions::default(),
            "x86:LE:64:default:gcc",
            DataOrganization { pointer: 8, int: 4, long: 8 },
            &mut operations,
        )
        .unwrap();
        let [WorkerOperation::Prototype { address, declaration, .. }] = operations.as_slice() else {
            panic!("only the portable source is admitted")
        };
        assert_eq!(*address, 0x2000);
        assert!(declaration.contains("memcpy"));
    }
}

#[cfg(test)]
mod given_name_tests {
    use super::*;

    #[test]
    fn a_given_name_drops_the_repeat_counter_and_defaults_give_none() {
        assert_eq!(given_name("strlen", 0x1020), Some("strlen"));
        assert_eq!(given_name("strlen@2", 0x1020), Some("strlen"));
        assert_eq!(given_name("a@b", 0x1020), Some("a@b"));
        assert_eq!(given_name("strlen@", 0x1020), Some("strlen@"));
        assert_eq!(given_name("sub_1020", 0x1020), None);
    }

    /// A stripped callee identified as a library function that never returns ends its callers' code; the same name
    /// given by an analyst says nothing about that.
    #[test]
    fn a_callee_identified_as_never_returning_ends_the_path() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/bin/no-return-arm.elf");
        let open = || {
            let mut binary = rampage_loaders::Binary::open(path).unwrap();
            let address = |name: &str| binary.symbols.iter().find(|symbol| symbol.name == name).unwrap().address;
            let (caller, callee) = (address("two_pads_resume"), address("resume"));
            binary.symbols.retain(|symbol| symbol.name != "resume");
            binary.exports.retain(|export| export.name != "resume");
            (Project::new(binary), caller, callee)
        };
        let code = |project: &Project, caller| project.decompile(caller).unwrap().code.clone();
        let (project, caller, callee) = open();
        assert!(code(&project, caller).contains("while( true )"), "nothing else says it");
        assert!(project.rename_identified(callee, "_Unwind_Resume", "_Unwind_Resume").unwrap());
        let ended = code(&project, caller);
        assert!(ended.contains("_Unwind_Resume(param_1);") && !ended.contains("while"), "{ended}");

        let (project, caller, callee) = open();
        project.rename(callee, Some("_Unwind_Resume")).unwrap();
        assert!(code(&project, caller).contains("while( true )"));
    }

    /// A stripped callee identified as `strlen` (`identify_functions` with `apply`) types the argument its caller
    /// passes: here the caller's own first parameter, which it never reads itself. An analyst's rename does not, and
    /// a rename after identification takes the prototype away again.
    #[test]
    fn an_identified_library_callee_types_its_callers_argument() {
        // 0x1000: call 0x1020; ret.  0x1020: xor eax, eax; ret.
        let mut code = vec![0xe8, 0x1b, 0x00, 0x00, 0x00, 0xc3];
        code.resize(0x20, 0xcc);
        code.extend([0x31, 0xc0, 0xc3]);
        let input = serde_json::json!({
            "format": "rampage-snapshot-v1",
            "arch": "x86_64",
            "provenance": "library prototype synthetic input",
            "regions": [{"name": ".text", "address": "0x1000", "permissions": "r-x",
                         "bytes": rampage_arch::hex::bytes(&code)}],
        });
        let path = std::env::temp_dir().join(format!("rampage-given-name-{}.json", std::process::id()));
        std::fs::write(&path, serde_json::to_vec(&input).unwrap()).unwrap();
        let mut binary = rampage_loaders::Binary::open(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        let symbol = |name: &str, address, size| rampage_loaders::Symbol {
            name: name.to_owned(),
            address,
            size,
            kind: SymbolKind::Function,
        };
        binary.symbols.push(symbol("caller", 0x1000, 6));
        let project = Project::new(binary);
        project.set_analysis_store(None);
        let before = project.decompile(0x1000).unwrap().code;
        assert!(!before.contains("char *"), "{before}");
        project.rename(0x1020, Some("strlen")).unwrap();
        assert_eq!(
            project.decompile(0x1000).unwrap().code.replace("sub_1020", "strlen"),
            before.replace("sub_1020", "strlen")
        );
        project.rename(0x1020, None).unwrap();
        assert!(project.rename_identified(0x1020, "strlen", "strlen").unwrap());
        let after = project.decompile(0x1000).unwrap().code;
        assert!(after.contains("caller(char *param_1)") && after.contains("strlen(param_1)"), "{after}");
        project.undo().unwrap();
        assert_eq!(project.decompile(0x1000).unwrap().code, before);
        project.redo().unwrap();
        assert_eq!(project.decompile(0x1000).unwrap().code, after);
        project.rename(0x1020, Some("my_length")).unwrap();
        assert!(!project.decompile(0x1000).unwrap().code.contains("char *"));
    }
}
