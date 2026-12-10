//! Shared class types from stripped code (docs/plans/2026-12-03-cpp-class-layout.md, slice 1).
//!
//! Each function's decompilation types a parameter it reads at constant offsets as a pointer to a structure of its
//! own (`astruct_<entry>_<register>`), so no two functions agree on a class and a method sees only the fields it
//! touches. [`Project::recover_classes`] decompiles every function once and groups parameters that hold the same
//! object: a parameter passed unchanged to a direct callee is the callee's parameter too. Each group with fields
//! becomes one class (`aclass_<entry>_<register>`, after its lowest parameter) whose fields are those its members
//! read and write. Applied, the groups are written as one undoable annotation batch ([`Field::ClassParameters`]), and
//! decompilation types every grouped parameter with its class's structure, as evidence rather than a lock.
//!
//! What links parameters: an argument whose value is the caller's parameter itself, paired with the callee's
//! parameter by the storage the call passes it in, or, when the call's prototype gives none, by its input slot
//! when the callee kept as many parameters as the call passes (a callee that dropped an unread parameter would
//! shift every position after it).
//!
//! Virtual methods link too: the methods a class's vtable lists (found through its RTTI) all take the object as
//! `this`, so their first parameters share the class, and the class is named after its RTTI name
//! (`tinyxml2::XMLNode`). A method listed by several classes' vtables (inherited, not overridden) belongs to the
//! base they all derive from; one listed by unrelated classes (`__cxa_pure_virtual`) links nothing. A constructor or
//! destructor storing a class's vtable in its object's first word takes the object as that class's `this`.
//!
//! Call links never join two such classes: a derived constructor passing `this` to its base's keeps them apart. A
//! group of no class that several classes reach (a base's non-virtual method its derived classes call) goes to the
//! closest class they all are or derive from, and stays apart when they are unrelated. Under single inheritance a
//! derived class takes its bases' pointer fields at the same offsets. A class's size is the one `operator new`
//! most often allocates for its objects (scalar forms, when the allocator is named), unless a field reaches further.

use std::collections::{BTreeMap, BTreeSet};

use rampage_decompiler::results::{CallValueStatus, PointeeField};
use rampage_decompiler::{ClassLayout, ClassMember, ClassRecord};
use serde::Serialize;

use crate::annotations::Field;
use crate::{ApiError, Project};

/// Functions past this many are not decompiled; their parameters stay as they are.
const MAX_FUNCTIONS: usize = 50_000;
/// Functions with more instructions than this are not decompiled for evidence: in the corpus they are runtime
/// library code (formatting, locales) that takes most of the time and links no class.
const MAX_INSTRUCTIONS: usize = 1_000;
/// How long one function's decompilation may take before it fails and is counted in `timed_out`. Some runtime
/// library functions (libc++'s money-pattern setup, for one) keep the decompiler busy for minutes.
const PER_FUNCTION: std::time::Duration = std::time::Duration::from_secs(5);
/// Distinct decompilation errors a report quotes.
const QUOTED_ERRORS: usize = 3;
/// Classes listed in a report; the rest are counted.
const MAX_LISTED: usize = 200;

/// A parameter's place: its function's entry and its storage (address space name, offset, size).
type Position = (u64, String, u64, u32);

/// How a passed parameter is paired with the callee's.
enum Pairing {
    Storage(String, u64, u32),
    /// The input slot, and how many arguments the call passes.
    Slot(usize, usize),
}

#[derive(Default)]
struct Evidence {
    /// Each parameter's storage and the fields its pointee structure has (empty when it has none).
    parameters: Vec<(Position, Vec<PointeeField>)>,
    /// Parameters passed unchanged to a direct callee: the parameter's index, the callee, the pairing.
    links: Vec<(usize, u64, Pairing)>,
    /// Each parameter as a class name suffix: the register its per-function structure is named after
    /// (`astruct_<entry>_<register>`), else its place among the parameters (`param_1` first).
    labels: Vec<String>,
    /// Parameters of the return value's own pointer type: a method returning a class by value takes the return
    /// slot's address first (before `this`, except on AArch64 and Windows) and hands it back.
    returned: BTreeSet<usize>,
    /// Parameters whose first word this function reads and calls a slot through: a vtable pointer.
    vtables: BTreeSet<usize>,
    /// Constant addresses each parameter's first word is given (by index): a constructor's vtable pointer.
    first_words: BTreeMap<usize, Vec<u64>>,
    /// Objects `operator new` returns here: their size, where they go, what their first word is given.
    objects: Vec<rampage_decompiler::results::NewObject>,
}

/// One class `recover_classes` found.
#[derive(Debug, Clone, Serialize)]
pub struct RecoveredClass {
    pub name: String,
    pub size: u32,
    pub fields: Vec<PointeeField>,
    /// Parameters typed with the class.
    pub parameters: usize,
    /// Functions with such a parameter.
    pub functions: usize,
    /// Whether the name comes from the class's RTTI.
    pub rtti: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClassRecoveryReport {
    /// Functions decompiled for evidence, and those whose decompilation failed.
    pub functions: usize,
    pub failed: usize,
    /// Functions left out for having more than 1,000 instructions.
    pub skipped_large: usize,
    /// Functions whose decompilation ran past five seconds and was stopped (counted in `failed` too).
    pub timed_out: usize,
    /// Primary vtables found through RTTI, and the methods they list whose `this` joined its class.
    pub vtables: usize,
    pub virtual_methods: usize,
    /// Parameters whose first word a function gives a class's vtable (constructors and destructors) that joined
    /// the class, besides its virtual methods.
    pub constructors: usize,
    /// Objects `operator new` returns that became a class's parameter: each votes for its class's size.
    pub allocations: usize,
    pub classes_total: usize,
    /// The classes with the most parameters first, at most 200.
    pub classes: Vec<RecoveredClass>,
    /// Whether the classes were written; when they were, how many annotation entries (one per function some class
    /// is stored under, its lowest) changed.
    pub applied: bool,
    pub records_changed: usize,
    pub warnings: Vec<String>,
}

impl Project {
    /// Groups parameters that hold the same object across the whole binary into classes (see the module docs), and
    /// with `apply` writes them as one undoable annotation batch, replacing any earlier groups.
    pub fn recover_classes(&self, apply: bool) -> Result<ClassRecoveryReport, ApiError> {
        let analysis = self.analysis()?;
        let entries: BTreeSet<u64> = analysis.program.functions.iter().map(|function| function.address).collect();
        let sizes: Vec<(u64, usize)> =
            analysis.program.functions.iter().map(|function| (function.address, function.instruction_count)).collect();
        let skipped_large = sizes.iter().filter(|(_, count)| *count > MAX_INSTRUCTIONS).count();
        let addresses: Vec<u64> =
            sizes.into_iter().filter_map(|(address, count)| (count <= MAX_INSTRUCTIONS).then_some(address)).collect();
        let mut warnings = Vec::new();
        if addresses.len() > MAX_FUNCTIONS {
            warnings.push(format!(
                "{} functions; only the first {MAX_FUNCTIONS} by address were decompiled for evidence",
                addresses.len()
            ));
        }
        let limit = addresses.len().min(MAX_FUNCTIONS);
        let mut evidence: BTreeMap<u64, Evidence> = BTreeMap::new();
        let (mut failed, mut timed_out) = (0usize, 0usize);
        let mut errors: BTreeSet<String> = BTreeSet::new();
        for (address, outcome) in self.decompile_structures(&addresses[..limit], PER_FUNCTION)? {
            match outcome {
                Ok(structure) => {
                    evidence.insert(address, gather(address, &structure));
                }
                Err(error) => {
                    failed += 1;
                    if error.contains("Decompilation time limit passed") {
                        timed_out += 1;
                    } else if errors.len() < QUOTED_ERRORS {
                        errors.insert(error);
                    }
                }
            }
        }
        warnings.extend(errors.into_iter().map(|error| format!("a decompilation failed: {error}")));
        let virtuals = virtual_methods(&self.binary, &entries);
        let mut receivers = receivers(&evidence, &virtuals.owners, this_storage(&self.binary));
        let virtual_methods = receivers.values().map(Vec::len).sum();
        // A vtable slot is stronger evidence than a vtable store: a destructor that stores only its base's vtable
        // stays its own class's.
        let mut constructors = 0;
        let listed: BTreeSet<Position> = receivers.values().flatten().cloned().collect();
        for (class, positions) in constructed(&evidence, &virtuals.points, &virtuals.ancestors) {
            for position in positions {
                if listed.contains(&position) {
                    continue;
                }
                let members = receivers.entry(class.clone()).or_default();
                if !members.contains(&position) {
                    members.push(position);
                    constructors += 1;
                }
            }
        }
        let objects = allocations(&evidence, &virtuals.points, &virtuals.ancestors, &receivers);
        let groups = group(&evidence, &receivers, &virtuals.ancestors);
        let classes = layouts(&evidence, &groups, &receivers, &virtuals.ancestors, &virtuals.names, &objects);
        let grouped: BTreeSet<&Position> = classes.iter().flat_map(|(members, _, _)| members).collect();
        let allocated = objects
            .iter()
            .filter(|(_, positions, _)| positions.iter().any(|position| grouped.contains(position)))
            .count();
        // Stored once per class, under its lowest member's function entry (classes sharing one are listed together).
        let mut by_root: BTreeMap<u64, Vec<ClassRecord>> = BTreeMap::new();
        let mut listed: Vec<RecoveredClass> = Vec::new();
        for (members, layout, rtti) in &classes {
            let functions: BTreeSet<u64> = members.iter().map(|position| position.0).collect();
            let members_out: Vec<ClassMember> = members
                .iter()
                .map(|(entry, space, offset, size)| ClassMember {
                    entry: *entry,
                    space: space.clone(),
                    offset: *offset,
                    size: *size,
                })
                .collect();
            let root = members_out.iter().map(|member| member.entry).min().unwrap_or_default();
            by_root.entry(root).or_default().push(ClassRecord { class: layout.clone(), members: members_out });
            listed.push(RecoveredClass {
                name: layout.name.clone(),
                size: layout.size,
                fields: layout.fields.clone(),
                parameters: members.len(),
                functions: functions.len(),
                rtti: *rtti,
            });
        }
        listed.sort_by(|a, b| b.parameters.cmp(&a.parameters).then_with(|| a.name.cmp(&b.name)));
        let classes_total = listed.len();
        listed.truncate(MAX_LISTED);
        let records_changed = if apply { self.write_class_parameters(&by_root)? } else { 0 };
        Ok(ClassRecoveryReport {
            functions: evidence.len() + failed,
            failed,
            skipped_large,
            timed_out,
            vtables: virtuals.tables,
            virtual_methods,
            constructors,
            allocations: allocated,
            classes_total,
            classes: listed,
            applied: apply,
            records_changed,
            warnings,
        })
    }

    /// Replaces every [`Field::ClassParameters`] entry with `by_root` in one undoable batch; returns how many
    /// entries changed.
    fn write_class_parameters(&self, by_root: &BTreeMap<u64, Vec<ClassRecord>>) -> Result<usize, ApiError> {
        let state = self.decompiler.lock().unwrap_or_else(|poison| poison.into_inner());
        let options = state.options.clone().unwrap_or_else(|| crate::decompile::default_options(&self.binary));
        self.annotations.write().expect("annotations lock").locked_staged_checked(|current| {
            self.validate_patch_context(current)?;
            let mut changes: Vec<(Field, u64, Option<String>)> = Vec::new();
            for (&entry, records) in by_root {
                let text = serde_json::to_string(records).map_err(|error| ApiError::Invalid(error.to_string()))?;
                if current.class_parameters().get(&entry) != Some(&text) {
                    changes.push((Field::ClassParameters, entry, Some(text)));
                }
            }
            for &entry in current.class_parameters().keys() {
                if !by_root.contains_key(&entry) {
                    changes.push((Field::ClassParameters, entry, None));
                }
            }
            if changes.is_empty() {
                return Ok(0);
            }
            current
                .set_batch_validated(&changes, |candidate| {
                    self.validate_annotation_snapshot(&state, &options, candidate)
                })
                .map(|changed| changed.iter().filter(|&&changed| changed).count())
                .map_err(ApiError::Invalid)
        })
    }
}

fn gather(entry: u64, structure: &rampage_decompiler::StructuredResult) -> Evidence {
    let signature = &structure.signature;
    let parameters: Vec<(Position, Vec<PointeeField>)> = signature
        .parameters
        .iter()
        .filter_map(|parameter| {
            let storage = &parameter.storage;
            let position = (entry, storage.space.clone()?, storage.address?, storage.size);
            Some((position, parameter.pointee_fields.clone()))
        })
        .collect();
    let labels = signature
        .parameters
        .iter()
        .filter(|parameter| parameter.storage.space.is_some() && parameter.storage.address.is_some())
        .enumerate()
        .map(|(index, parameter)| {
            let own = format!("astruct_{entry:x}_");
            parameter
                .data_type
                .name
                .strip_prefix(&own)
                .and_then(|rest| rest.strip_suffix(" *").or(Some(rest)))
                .filter(|label| !label.is_empty() && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
                .map(str::to_owned)
                .unwrap_or_else(|| format!("param_{}", index + 1))
        })
        .collect();
    let mut links = Vec::new();
    for call in &structure.calls {
        let (Some(target), false) = (call.target, call.indirect) else { continue };
        let arguments = call.arguments.as_deref().unwrap_or_default();
        for argument in arguments {
            let value = &argument.value;
            let Some(name) = value.display_name.as_deref() else { continue };
            if value.status != CallValueStatus::Variable {
                continue;
            }
            // The parameter list `parameters` was built from, filtered the same way, so indexes agree.
            let Some(index) = signature
                .parameters
                .iter()
                .filter(|parameter| parameter.storage.space.is_some() && parameter.storage.address.is_some())
                .position(|parameter| parameter.name == name)
            else {
                continue;
            };
            let pairing = match &argument.parameter_storage {
                Some(storage) => Pairing::Storage(storage.space.clone(), storage.address, storage.size),
                None => match argument.input_index.checked_sub(1) {
                    Some(slot) => Pairing::Slot(slot as usize, arguments.len()),
                    None => continue,
                },
            };
            links.push((index, target, pairing));
        }
    }
    let returns = &signature.return_type.name;
    let returned = signature
        .parameters
        .iter()
        .filter(|parameter| parameter.storage.space.is_some() && parameter.storage.address.is_some())
        .enumerate()
        .filter(|(_, parameter)| returns.ends_with('*') && parameter.data_type.name == *returns)
        .map(|(index, _)| index)
        .collect();
    let vtables = signature
        .parameters
        .iter()
        .filter(|parameter| parameter.storage.space.is_some() && parameter.storage.address.is_some())
        .enumerate()
        .filter(|(_, parameter)| parameter.vtable)
        .map(|(index, _)| index)
        .collect();
    let first_words = signature
        .parameters
        .iter()
        .filter(|parameter| parameter.storage.space.is_some() && parameter.storage.address.is_some())
        .enumerate()
        .filter(|(_, parameter)| !parameter.first_word.is_empty())
        .map(|(index, parameter)| (index, parameter.first_word.clone()))
        .collect();
    let objects = structure
        .calls
        .iter()
        .filter(|call| call.name.as_deref().is_some_and(crate::evaluate::allocates_object))
        .filter_map(|call| call.object.clone())
        .collect();
    Evidence { parameters, links, labels, returned, vtables, first_words, objects }
}

/// Virtual methods from the binary's vtables.
struct VirtualMethods {
    /// Primary vtables found.
    tables: usize,
    /// Each method's class: the one class every vtable listing it derives from (or is).
    owners: BTreeMap<u64, String>,
    /// Each class's bases, direct and indirect.
    ancestors: BTreeMap<String, BTreeSet<String>>,
    /// Each class's name. Classes are keyed by identity, not name: two anonymous-namespace classes of different
    /// units share a name (and an Itanium mangled name) but not a typeinfo.
    names: BTreeMap<String, String>,
    /// Each primary vtable's address point (where an object's vtable pointer points), to its class.
    points: BTreeMap<u64, String>,
}

/// Most classes a vtable-listed function may be listed by before it is taken as a runtime stub and skipped.
const MAX_LISTING_CLASSES: usize = 64;

fn virtual_methods(binary: &rampage_loaders::Binary, entries: &BTreeSet<u64>) -> VirtualMethods {
    // A Thumb function's pointer has bit 0 set; its entry does not.
    let arm = binary.arch == rampage_arch::Arch::Arm;
    let code = |word: u64| {
        let entry = if arm { word & !1 } else { word };
        entries.contains(&entry).then_some(entry)
    };
    let pe = binary.format == rampage_loaders::Format::Pe;
    let classes = rampage_analysis::rtti::recover(binary).unwrap_or_default();
    // Itanium classes by typeinfo; MSVC ones by decorated name, which tells anonymous namespaces apart.
    let key = |class: &rampage_analysis::rtti::RttiClass| {
        if pe { class.mangled.clone() } else { format!("{:x}", class.type_info) }
    };
    let names: BTreeMap<String, String> = classes.iter().map(|class| (key(class), class.name.clone())).collect();
    // Base edges name their base; a name two classes share is no edge.
    let mut by_name: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for class in &classes {
        by_name.entry(class.name.as_str()).or_default().push(key(class));
    }
    let bases: BTreeMap<String, Vec<String>> = classes
        .iter()
        .map(|class| {
            let bases = class
                .bases
                .iter()
                .filter_map(|base| match by_name.get(base.as_str()).map(Vec::as_slice) {
                    Some([only]) => Some(only.clone()),
                    _ => None,
                })
                .collect();
            (key(class), bases)
        })
        .collect();
    let found: Vec<(String, u64, Vec<u64>)> = if pe {
        rampage_analysis::classes::msvc_vftables(binary)
            .into_iter()
            // The primary table (a later one's slots adjust `this`); of a long one, its first 64 slots.
            .filter(|table| table.offset == 0 && names.contains_key(&table.mangled))
            .map(|table| (table.mangled, table.address, table.slots.into_iter().map_while(code).collect()))
            .collect()
    } else {
        rampage_analysis::rtti::itanium_vtables(binary, &classes, &code)
            .into_iter()
            .map(|table| (format!("{:x}", table.type_info), table.address, table.slots))
            .collect()
    };
    let points = found.iter().map(|(class, address, _)| (*address, class.clone())).collect();
    let tables: Vec<(String, Vec<u64>)> = found.into_iter().map(|(class, _, slots)| (class, slots)).collect();
    let ancestors = ancestors(&bases);
    let owners = owners(&tables, &ancestors);
    VirtualMethods { tables: tables.len(), owners, ancestors, names, points }
}

/// Each class's bases, direct and indirect, from its direct ones.
fn ancestors(bases: &BTreeMap<String, Vec<String>>) -> BTreeMap<String, BTreeSet<String>> {
    let mut ancestors: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for class in bases.keys() {
        let mut seen = BTreeSet::new();
        let mut pending: Vec<&String> = bases.get(class).into_iter().flatten().collect();
        while let Some(base) = pending.pop() {
            if base != class && seen.insert(base.clone()) {
                pending.extend(bases.get(base).into_iter().flatten());
            }
        }
        ancestors.insert(class.clone(), seen);
    }
    ancestors
}

/// Each listed method's class: the one every table listing it belongs to or derives from.
fn owners(tables: &[(String, Vec<u64>)], ancestors: &BTreeMap<String, BTreeSet<String>>) -> BTreeMap<u64, String> {
    let mut listing: BTreeMap<u64, BTreeSet<&str>> = BTreeMap::new();
    for (class, slots) in tables {
        for &slot in slots {
            listing.entry(slot).or_default().insert(class.as_str());
        }
    }
    listing
        .into_iter()
        .filter(|(_, classes)| classes.len() <= MAX_LISTING_CLASSES)
        .filter_map(|(method, classes)| {
            let base = classes.iter().find(|candidate| {
                classes.iter().all(|other| {
                    other == *candidate || ancestors.get(*other).is_some_and(|bases| bases.contains(**candidate))
                })
            })?;
            Some((method, (*base).to_owned()))
        })
        .collect()
}

/// Where a method's `this` arrives: the first integer argument register of the target's C++ ABI (space name,
/// offset, size), or `None` where it arrives on the stack (32-bit x86 Itanium) or is not modelled here.
fn this_storage(binary: &rampage_loaders::Binary) -> Option<(String, u64, u32)> {
    use rampage_arch::Arch;
    let pe = binary.format == rampage_loaders::Format::Pe;
    let register = match binary.arch {
        Arch::X86_64 if pe => "RCX",
        Arch::X86_64 => "RDI",
        Arch::X86 if pe => "ECX",
        Arch::Aarch64 => "x0",
        Arch::Arm => "r0",
        Arch::Mips | Arch::Mips64 | Arch::Riscv32 | Arch::Riscv64 => "a0",
        Arch::PowerPc | Arch::PowerPc64 => "r3",
        _ => return None,
    };
    let decoder = rampage_decompiler::sleigh_decode::SleighDecoder::for_emulation(&binary.target()).ok()?;
    let storage = decoder.register(register)?;
    let space = decoder.metadata().spaces.iter().find(|space| space.id == storage.space)?.name.clone();
    Some((space, storage.offset, storage.size))
}

/// Each class's methods' `this` parameters (those its vtable owns, see [`VirtualMethods::owners`]).
fn receivers(
    evidence: &BTreeMap<u64, Evidence>,
    owners: &BTreeMap<u64, String>,
    this: Option<(String, u64, u32)>,
) -> BTreeMap<String, Vec<Position>> {
    let Some((space, offset, size)) = this else { return BTreeMap::new() };
    let mut out: BTreeMap<String, Vec<Position>> = BTreeMap::new();
    for (method, class) in owners {
        let Some(function) = evidence.get(method) else { continue };
        let found = function.parameters.iter().enumerate().find(|(_, ((_, own_space, own_offset, own_size), _))| {
            *own_space == space && *own_offset == offset && *own_size == size
        });
        if let Some((index, (position, _))) = found {
            if function.returned.contains(&index) {
                continue;
            }
            out.entry(class.clone()).or_default().push(position.clone());
        }
    }
    out
}

/// `name` as a structure name, when it is a plain (namespaced) identifier: template arguments and operators
/// would need quoting wherever the type is written.
fn type_name(name: &str) -> Option<&str> {
    let plain = !name.is_empty()
        && name.len() <= 256
        && !name.starts_with(|c: char| c.is_ascii_digit() || c == ':')
        && !name.ends_with(':')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
        && name.split("::").all(|part| !part.is_empty() && !part.contains(':'));
    plain.then_some(name)
}

/// Union-find over parameters: each group's members, keyed by its root.
fn group(
    evidence: &BTreeMap<u64, Evidence>,
    receivers: &BTreeMap<String, Vec<Position>>,
    ancestors: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeMap<Position, Vec<Position>> {
    fn root(parent: &mut BTreeMap<Position, Position>, node: &Position) -> Position {
        let mut at = node.clone();
        while let Some(up) = parent.get(&at) {
            if *up == at {
                break;
            }
            at = up.clone();
        }
        parent.insert(node.clone(), at.clone());
        at
    }
    fn join(parent: &mut BTreeMap<Position, Position>, a: &Position, b: &Position) {
        let (a, b) = (root(parent, a), root(parent, b));
        if a != b {
            // The smaller root wins, so groups and their names do not depend on the order links are seen in.
            let (low, high) = if a < b { (a, b) } else { (b, a) };
            parent.insert(high, low);
        }
    }
    // A callee parameter joins its callers' class only when it is an object itself: its function reads or writes
    // fields through it, or passes it on. `free`, `operator delete` or `memset` do neither, and would otherwise
    // merge every class whose methods call them.
    let forwarded: BTreeSet<&Position> = evidence
        .values()
        .flat_map(|function| function.links.iter().filter_map(|(index, _, _)| function.parameters.get(*index)))
        .map(|(position, _)| position)
        .collect();
    // Each call link: the caller's parameter and the callee's that holds the same object.
    let mut links: Vec<(Position, Position)> = Vec::new();
    for function in evidence.values() {
        for (index, callee, pairing) in &function.links {
            let Some((caller, _)) = function.parameters.get(*index) else { continue };
            let Some(callee) = evidence.get(callee) else { continue };
            let target = match pairing {
                Pairing::Storage(space, offset, size) => callee
                    .parameters
                    .iter()
                    .find(|((_, own_space, own_offset, own_size), _)| {
                        own_space == space && own_offset == offset && own_size == size
                    })
                    .map(|(position, fields)| (position, fields)),
                Pairing::Slot(slot, count) => (callee.parameters.len() == *count)
                    .then(|| callee.parameters.get(*slot).map(|(position, fields)| (position, fields)))
                    .flatten(),
            };
            let Some((target, fields)) = target else { continue };
            // A pointer passed in a narrower slot is no object of the callee's.
            if target.3 != caller.3 || (fields.is_empty() && !forwarded.contains(target)) {
                continue;
            }
            links.push((caller.clone(), target.clone()));
        }
    }
    // A class's methods (and constructors) all take the object itself. A position is one class's.
    let mut parent: BTreeMap<Position, Position> = BTreeMap::new();
    let mut class_of: BTreeMap<&Position, &String> = BTreeMap::new();
    for (class, members) in receivers {
        for position in members {
            class_of.entry(position).or_insert(class);
        }
        for pair in members.windows(2) {
            join(&mut parent, &pair[0], &pair[1]);
        }
    }
    // Call links join positions of no class into components, and never join two classes: a derived class's
    // constructor or method passing `this` to its base's keeps the two apart.
    let mut reaching: Vec<(&Position, &String)> = Vec::new();
    for (caller, target) in &links {
        match (class_of.get(caller), class_of.get(target)) {
            (None, None) => join(&mut parent, caller, target),
            (Some(class), None) => reaching.push((target, class)),
            (None, Some(class)) => reaching.push((caller, class)),
            (Some(_), Some(_)) => {}
        }
    }
    // A component the methods of several classes reach (a base class's non-virtual method its derived classes
    // call) belongs to the closest class every one of them is or derives from, when that class has methods here;
    // one unrelated classes reach (or only a diamond's top) stays apart.
    let mut reached: BTreeMap<Position, BTreeSet<&String>> = BTreeMap::new();
    for (position, class) in reaching {
        let top = root(&mut parent, position);
        reached.entry(top).or_default().insert(class);
    }
    let is_or_derives =
        |class: &String, base: &String| class == base || ancestors.get(class).is_some_and(|bases| bases.contains(base));
    for (top, classes) in reached {
        let candidates: BTreeSet<&String> = classes
            .iter()
            .flat_map(|class| std::iter::once(*class).chain(ancestors.get(*class).into_iter().flatten()))
            .collect();
        let common: Vec<&String> =
            candidates.into_iter().filter(|base| classes.iter().all(|class| is_or_derives(class, base))).collect();
        let closest = common.iter().find(|candidate| common.iter().all(|other| is_or_derives(candidate, other)));
        if let Some(member) = closest.and_then(|class| receivers.get(*class)).and_then(|members| members.first()) {
            join(&mut parent, &top, member);
        }
    }
    let mut groups: BTreeMap<Position, Vec<Position>> = BTreeMap::new();
    for function in evidence.values() {
        for (position, _) in &function.parameters {
            let top = root(&mut parent, position);
            groups.entry(top).or_default().push(position.clone());
        }
    }
    groups
}

/// The one class of `addresses` (vtable address points stored in an object's first word) every other derives
/// from: an inlined base constructor stores its own vtable before the derived one's.
fn most_derived(
    addresses: &[u64],
    points: &BTreeMap<u64, String>,
    ancestors: &BTreeMap<String, BTreeSet<String>>,
) -> Option<String> {
    let classes: BTreeSet<&String> = addresses.iter().filter_map(|address| points.get(address)).collect();
    classes
        .iter()
        .find(|candidate| {
            classes.iter().all(|other| {
                other == *candidate || ancestors.get(**candidate).is_some_and(|bases| bases.contains(*other))
            })
        })
        .map(|class| (*class).clone())
}

/// Parameters whose first word a function gives a class's vtable: constructors' and destructors' `this`, by class.
fn constructed(
    evidence: &BTreeMap<u64, Evidence>,
    points: &BTreeMap<u64, String>,
    ancestors: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeMap<String, Vec<Position>> {
    let mut out: BTreeMap<String, Vec<Position>> = BTreeMap::new();
    for function in evidence.values() {
        // A vtable stored in the first word proves the class even for a parameter the function returns (MSVC and
        // ARM constructors return `this`).
        for (index, addresses) in &function.first_words {
            let Some((position, _)) = function.parameters.get(*index) else { continue };
            if let Some(class) = most_derived(addresses, points, ancestors) {
                out.entry(class).or_default().push(position.clone());
            }
        }
    }
    out
}

/// Each object `operator new` returns: its size, the parameters it is known to become, and its class when known.
/// A first word given a class's vtable names the class (its first constructor is the parameter); a callee's
/// parameter it is passed to counts when that parameter is the same class's (or no class's, and reads or writes
/// the object's fields): an inlined derived constructor passing the object to its base's constructor does not size
/// the base, and neither does `memset`.
fn allocations(
    evidence: &BTreeMap<u64, Evidence>,
    points: &BTreeMap<u64, String>,
    ancestors: &BTreeMap<String, BTreeSet<String>>,
    receivers: &BTreeMap<String, Vec<Position>>,
) -> Vec<(u64, Vec<Position>, Option<String>)> {
    let class_of: BTreeMap<&Position, &str> = receivers
        .iter()
        .flat_map(|(class, members)| members.iter().map(move |position| (position, class.as_str())))
        .collect();
    let has_fields: BTreeSet<&Position> = evidence
        .values()
        .flat_map(|function| function.parameters.iter())
        .filter(|(_, fields)| !fields.is_empty())
        .map(|(position, _)| position)
        .collect();
    let mut out = Vec::new();
    for function in evidence.values() {
        for object in &function.objects {
            let mut class = most_derived(&object.first_word, points, ancestors);
            let mut positions: Vec<Position> = Vec::new();
            for pass in &object.passed {
                let position = (pass.callee, pass.space.clone(), pass.offset, pass.size);
                let keep = match (class_of.get(&position), class.as_deref()) {
                    (Some(own), Some(known)) => *own == known,
                    (Some(_), None) => true,
                    (None, _) => has_fields.contains(&position),
                };
                if keep {
                    positions.push(position);
                }
            }
            // Passed to one class's methods only: the object is that class's.
            if class.is_none() {
                let classes: BTreeSet<&str> =
                    positions.iter().filter_map(|position| class_of.get(position).copied()).collect();
                if let [only] = classes.into_iter().collect::<Vec<_>>().as_slice() {
                    class = Some((*only).to_owned());
                }
            }
            // Its first word names the class: the class's first member stands for it.
            let named = if object.first_word.is_empty() { None } else { class.as_ref() };
            if let Some(first) = named.and_then(|class| receivers.get(class)).and_then(|members| members.first()) {
                positions.push(first.clone());
            }
            if !positions.is_empty() {
                out.push((object.size, positions, class));
            }
        }
    }
    out
}

/// The classes: each group of two or more parameters where some parameter's pointee has fields, with the fields
/// most of its parameters agree on (overlaps resolved to the more common field, then the wider) and named after
/// the group's lowest parameter (`aclass_<entry>_<register>`, or `_param_<n>` when that parameter has no structure).
/// A group holding a class's methods' `this` (`group` keeps classes apart, so at most one) is named after the class
/// instead; a name two groups would share (anonymous-namespace classes) goes to the larger. The flag says the name is
/// a class's. Under single inheritance a class takes its bases' pointer fields at the same offset and size.
fn layouts(
    evidence: &BTreeMap<u64, Evidence>,
    groups: &BTreeMap<Position, Vec<Position>>,
    receivers: &BTreeMap<String, Vec<Position>>,
    ancestors: &BTreeMap<String, BTreeSet<String>>,
    names: &BTreeMap<String, String>,
    objects: &[(u64, Vec<Position>, Option<String>)],
) -> Vec<(Vec<Position>, ClassLayout, bool)> {
    let class_of: BTreeMap<&Position, &str> = receivers
        .iter()
        .flat_map(|(class, members)| members.iter().map(move |position| (position, class.as_str())))
        .collect();
    let fields_of: BTreeMap<&Position, &Vec<PointeeField>> = evidence
        .values()
        .flat_map(|function| function.parameters.iter().map(|(position, fields)| (position, fields)))
        .collect();
    let labels: BTreeMap<&Position, &str> = evidence
        .values()
        .flat_map(|function| {
            function.parameters.iter().zip(&function.labels).map(|((position, _), label)| (position, label.as_str()))
        })
        .collect();
    let vtable_users: BTreeSet<&Position> = evidence
        .values()
        .flat_map(|function| function.vtables.iter().filter_map(|index| function.parameters.get(*index)))
        .map(|(position, _)| position)
        .collect();
    // Only groups that become classes (two or more members, some field) are targets a field can point to.
    let root_of: BTreeMap<&Position, &Position> = groups
        .iter()
        .filter(|(_, members)| {
            members.len() >= 2 && members.iter().any(|member| fields_of.get(member).is_some_and(|f| !f.is_empty()))
        })
        .flat_map(|(root, members)| members.iter().map(move |member| (member, root)))
        .collect();
    // Each group: its members, layout, the class it is named after, and the group each pointer field points to.
    type Draft = (Vec<Position>, ClassLayout, Option<String>, Vec<(usize, Position)>);
    let mut out: Vec<Draft> = Vec::new();
    // Each draft's class key (the one it is named after).
    let mut owns: Vec<Option<String>> = Vec::new();
    for (root, members) in groups {
        if members.len() < 2 {
            continue;
        }
        let mut counts: BTreeMap<(u32, u32), usize> = BTreeMap::new();
        for member in members {
            for field in fields_of.get(member).copied().into_iter().flatten() {
                *counts.entry((field.offset, field.size)).or_default() += 1;
            }
        }
        if counts.is_empty() {
            continue;
        }
        let mut candidates: Vec<((u32, u32), usize)> = counts.into_iter().collect();
        candidates.sort_by(|((a_offset, a_size), a_count), ((b_offset, b_size), b_count)| {
            b_count.cmp(a_count).then(b_size.cmp(a_size)).then(a_offset.cmp(b_offset))
        });
        let mut kept: Vec<PointeeField> = Vec::new();
        for ((offset, size), _) in candidates {
            let end = offset.saturating_add(size);
            if kept.iter().all(|field| end <= field.offset || field.offset.saturating_add(field.size) <= offset) {
                kept.push(PointeeField::plain(offset, size));
            }
        }
        kept.sort_by_key(|field| field.offset);
        // A member that calls through its object's first word, or a virtual method's receiver (its class has a
        // primary vtable): the vtable pointer, at offset 0 when no other field holds it.
        if members.iter().any(|member| vtable_users.contains(member) || class_of.contains_key(member)) {
            let pointer_size = root.3;
            match kept.first_mut() {
                Some(first) if first.offset == 0 && first.size == pointer_size => {
                    first.vtable = true;
                    first.pointer = false;
                }
                Some(first) if first.offset < pointer_size => {}
                _ => kept.insert(0, PointeeField { vtable: true, ..PointeeField::plain(0, pointer_size) }),
            }
        }
        let targets = field_types(&mut kept, members, &fields_of, &root_of);
        // After the group's lowest parameter, as its per-function structure is named, so a rerun that finds the
        // same group names it the same.
        let label = labels.get(root).copied().unwrap_or("param");
        let name = format!("aclass_{:x}_{label}", root.0);
        // `group` never joins two classes, so the group's members name at most one.
        let own = members.iter().find_map(|member| class_of.get(member).copied());
        let class = own.and_then(|class| type_name(names.get(class).map_or(class, String::as_str))).map(str::to_owned);
        // The size `operator new` most often allocates for an object of the group (the larger on a tie), unless a
        // field reaches past it. Objects known to be the group's class vote first, before those whose class is
        // unknown.
        let furthest = kept.iter().map(|field| field.offset.saturating_add(field.size)).max().unwrap_or(0);
        let member_set: BTreeSet<&Position> = members.iter().collect();
        let touching: Vec<&(u64, Vec<Position>, Option<String>)> = objects
            .iter()
            .filter(|(_, positions, _)| positions.iter().any(|position| member_set.contains(position)))
            .collect();
        let of_own: Vec<_> =
            touching.iter().filter(|(_, _, class)| own.is_some() && class.as_deref() == own).copied().collect();
        let voters = if of_own.is_empty() { touching } else { of_own };
        let mut allocated: BTreeMap<u64, usize> = BTreeMap::new();
        for (size, _, _) in voters {
            *allocated.entry(*size).or_default() += 1;
        }
        let common = allocated.into_iter().max_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0))).map(|(size, _)| size);
        let size = common.and_then(|size| u32::try_from(size).ok()).map_or(furthest, |size| size.max(furthest));
        out.push((members.clone(), ClassLayout { name, size, fields: kept }, class, targets));
        owns.push(own.map(str::to_owned));
    }
    // A derived class's methods may only pass a field its base's methods dereference: under single inheritance the
    // base is at offset 0, so the base's pointer fields are the derived class's at the same offset and size.
    let group_of: BTreeMap<&str, usize> =
        owns.iter().enumerate().filter_map(|(index, own)| own.as_deref().map(|own| (own, index))).collect();
    let related = |a: &String, b: &String| {
        ancestors.get(a).is_some_and(|bases| bases.contains(b))
            || ancestors.get(b).is_some_and(|bases| bases.contains(a))
    };
    let mut inherited: Vec<(usize, usize)> = Vec::new();
    for (index, own) in owns.iter().enumerate() {
        let Some(bases) = own.as_ref().and_then(|own| ancestors.get(own)) else { continue };
        if !bases.iter().all(|a| bases.iter().all(|b| a == b || related(a, b))) {
            continue;
        }
        for base in bases {
            let Some(&from) = group_of.get(base.as_str()) else { continue };
            for (at, field) in out[index].1.fields.iter().enumerate() {
                let plain = !field.pointer && !field.vtable;
                if plain
                    && out[from]
                        .1
                        .fields
                        .iter()
                        .any(|other| other.offset == field.offset && other.size == field.size && other.pointer)
                {
                    inherited.push((index, at));
                }
            }
        }
    }
    for (index, at) in inherited {
        out[index].1.fields[at].pointer = true;
    }
    // A class name goes to its largest group (then the lowest), the others keep their own.
    let mut owner: BTreeMap<&str, usize> = BTreeMap::new();
    for (index, (members, _, class, _)) in out.iter().enumerate() {
        if let Some(class) = class {
            let held = owner.entry(class).or_insert(index);
            if out[*held].0.len() < members.len() {
                *held = index;
            }
        }
    }
    let owner: BTreeMap<String, usize> = owner.into_iter().map(|(class, index)| (class.to_owned(), index)).collect();
    let named: Vec<bool> = out
        .iter_mut()
        .enumerate()
        .map(|(index, (_, layout, class, _))| match class.take().filter(|class| owner.get(class) == Some(&index)) {
            Some(class) => {
                layout.name = class;
                true
            }
            None => false,
        })
        .collect();
    // A pointer field points to the class of the group its value is passed to, under that class's final name.
    let class_names: BTreeMap<Position, String> = out
        .iter()
        .filter_map(|(members, layout, _, _)| {
            Some((root_of.get(members.first()?)?.to_owned().clone(), layout.name.clone()))
        })
        .collect();
    out.into_iter()
        .zip(named)
        .map(|((members, mut layout, _, targets), named)| {
            for (index, target) in targets {
                layout.fields[index].points_to = class_names.get(&target).cloned();
            }
            (members, layout, named)
        })
        .collect()
}

/// Types `kept` (a class's fields) from its members' evidence, and returns the group each pointer field's value is
/// passed to (the most common, then the lowest), by field index: a pointer-sized field whose value some member
/// dereferences or calls is a pointer; the one at offset 0 whose value has a slot read and called is the vtable
/// pointer; one passed unchanged to a grouped parameter points to that parameter's class; a 4- or 8-byte field some
/// member types as a float (it loads or stores it as one) and none as a pointer is a float or double.
fn field_types(
    kept: &mut [PointeeField],
    members: &[Position],
    fields_of: &BTreeMap<&Position, &Vec<PointeeField>>,
    root_of: &BTreeMap<&Position, &Position>,
) -> Vec<(usize, Position)> {
    let Some(pointer_size) = members.first().map(|member| member.3) else { return Vec::new() };
    let mut targets = Vec::new();
    for (index, field) in kept.iter_mut().enumerate() {
        if field.size != pointer_size {
            continue;
        }
        let mut passed: BTreeMap<&Position, usize> = BTreeMap::new();
        for member in members {
            let found = fields_of.get(member).into_iter().flat_map(|fields| fields.iter());
            for usage in found.filter(|own| own.offset == field.offset && own.size == field.size) {
                let Some(usage) = &usage.usage else { continue };
                field.pointer |= usage.pointer;
                field.vtable |= usage.vtable && field.offset == 0;
                for pass in &usage.passed {
                    let callee = (pass.callee, pass.space.clone(), pass.offset, pass.size);
                    if let Some(root) = root_of.get(&callee) {
                        *passed.entry(*root).or_default() += 1;
                    }
                }
            }
        }
        if field.vtable {
            field.pointer = false;
        } else if let Some((root, _)) = passed.into_iter().max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(a.0))) {
            field.pointer = true;
            targets.push((index, root.clone()));
        }
    }
    // A float or double some member's own view types as one, where no member's makes it a pointer.
    for field in kept.iter_mut().filter(|field| !field.pointer && !field.vtable && matches!(field.size, 4 | 8)) {
        let views = members
            .iter()
            .filter_map(|member| fields_of.get(member))
            .flat_map(|fields| fields.iter())
            .filter(|own| own.offset == field.offset && own.size == field.size);
        let (mut floating, mut pointer) = (false, false);
        for own in views {
            floating |= own.floating;
            pointer |= own.pointer || own.vtable;
        }
        field.floating = floating && !pointer;
    }
    targets
}

#[cfg(test)]
mod tests {
    use super::*;

    fn position(entry: u64, offset: u64) -> Position {
        (entry, "register".to_owned(), offset, 8)
    }

    fn field(offset: u32, size: u32) -> PointeeField {
        PointeeField::plain(offset, size)
    }

    fn none() -> BTreeMap<String, Vec<Position>> {
        BTreeMap::new()
    }

    #[test]
    fn a_method_belongs_to_the_base_every_listing_class_derives_from_and_unrelated_listings_link_nothing() {
        let bases: BTreeMap<String, Vec<String>> = [
            ("Node".to_owned(), vec![]),
            ("Element".to_owned(), vec!["Node".to_owned()]),
            ("Text".to_owned(), vec!["Node".to_owned()]),
            ("Other".to_owned(), vec![]),
        ]
        .into_iter()
        .collect();
        let ancestors = ancestors(&bases);
        let tables = vec![
            ("Node".to_owned(), vec![0x100, 0x900]),
            ("Element".to_owned(), vec![0x100, 0x200, 0x900]),
            ("Text".to_owned(), vec![0x100, 0x300]),
            ("Other".to_owned(), vec![0x400, 0x900]),
        ];
        let owners = owners(&tables, &ancestors);
        assert_eq!(owners.get(&0x100).map(String::as_str), Some("Node"), "inherited by both");
        assert_eq!(owners.get(&0x200).map(String::as_str), Some("Element"));
        assert_eq!(owners.get(&0x300).map(String::as_str), Some("Text"));
        assert_eq!(owners.get(&0x900), None, "listed by unrelated classes, as `__cxa_pure_virtual` is");
    }

    #[test]
    fn fields_become_pointers_to_the_class_their_value_is_passed_to_and_the_vtable_pointer() {
        use rampage_decompiler::results::{FieldPass, FieldUse};
        let pass = |callee| FieldUse {
            pointer: false,
            vtable: false,
            passed: vec![FieldPass { callee, space: "register".to_owned(), offset: 0x38, size: 8 }],
        };
        let with = |offset, usage| PointeeField { usage: Some(usage), ..field(offset, 8) };
        let mut evidence = BTreeMap::new();
        // 0x100 and 0x200 are one class (0x100 passes its object on); 0x100 passes the value at 8 to 0x999, no
        // class (so it stays plain), and the value at 0x10 to 0x300,
        // another class (0x300 passes its object to 0x400); 0x200 dereferences the value at 0x18 and calls through
        // its own first word.
        evidence.insert(
            0x100,
            Evidence {
                parameters: vec![(position(0x100, 0x38), vec![with(8, pass(0x999)), with(0x10, pass(0x300))])],
                links: vec![(0, 0x200, Pairing::Storage("register".to_owned(), 0x38, 8))],
                ..Default::default()
            },
        );
        evidence.insert(
            0x200,
            Evidence {
                parameters: vec![(
                    position(0x200, 0x38),
                    vec![with(0x18, FieldUse { pointer: true, vtable: false, passed: vec![] })],
                )],
                vtables: [0].into_iter().collect(),
                ..Default::default()
            },
        );
        evidence.insert(
            0x300,
            Evidence {
                parameters: vec![(position(0x300, 0x38), vec![field(0, 4)])],
                links: vec![(0, 0x400, Pairing::Storage("register".to_owned(), 0x38, 8))],
                ..Default::default()
            },
        );
        evidence.insert(
            0x400,
            Evidence { parameters: vec![(position(0x400, 0x38), vec![field(4, 4)])], ..Default::default() },
        );
        // 0x999 is decompiled but its parameter is a group of one: no class.
        evidence.insert(
            0x999,
            Evidence { parameters: vec![(position(0x999, 0x38), vec![field(0, 8)])], ..Default::default() },
        );
        let classes = layouts(
            &evidence,
            &group(&evidence, &none(), &BTreeMap::new()),
            &none(),
            &BTreeMap::new(),
            &BTreeMap::new(),
            &[],
        );
        assert_eq!(classes.len(), 2);
        let (_, outer, _) = classes.iter().find(|(members, _, _)| members[0].0 == 0x100).unwrap();
        let inner = &classes.iter().find(|(members, _, _)| members[0].0 == 0x300).unwrap().1.name;
        assert_eq!(
            outer.fields,
            vec![
                PointeeField { vtable: true, ..field(0, 8) },
                field(8, 8),
                PointeeField { pointer: true, points_to: Some(inner.clone()), ..field(0x10, 8) },
                PointeeField { pointer: true, ..field(0x18, 8) },
            ]
        );
    }

    #[test]
    fn a_classs_methods_share_one_type_named_after_the_class() {
        // Two virtual methods of `ns::Node` that never call each other; a third function is unrelated.
        let mut evidence = BTreeMap::new();
        for (entry, offset) in [(0x100, 8), (0x200, 0x10), (0x300, 0x18)] {
            evidence.insert(
                entry,
                Evidence {
                    parameters: vec![(position(entry, 0x38), vec![field(offset, 8)])],
                    links: vec![],
                    labels: vec!["RDI".to_owned()],
                    ..Default::default()
                },
            );
        }
        let owners: BTreeMap<u64, String> =
            [(0x100, "ns::Node".to_owned()), (0x200, "ns::Node".to_owned())].into_iter().collect();
        let receivers = receivers(&evidence, &owners, Some(("register".to_owned(), 0x38, 8)));
        let classes = layouts(
            &evidence,
            &group(&evidence, &receivers, &BTreeMap::new()),
            &receivers,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &[],
        );
        assert_eq!(classes.len(), 1);
        let (members, layout, rtti) = &classes[0];
        assert_eq!(members, &vec![position(0x100, 0x38), position(0x200, 0x38)]);
        assert_eq!(layout.name, "ns::Node");
        assert!(rtti);
        // Virtual methods' class has a primary vtable: its pointer is at offset 0.
        assert_eq!(layout.fields, vec![PointeeField { vtable: true, ..field(0, 8) }, field(8, 8), field(0x10, 8)]);
        // A method returning a class by value takes the return slot's address first and returns it: that
        // parameter is no `this`.
        evidence.get_mut(&0x200).unwrap().returned.insert(0);
        let skipped = super::receivers(&evidence, &owners, Some(("register".to_owned(), 0x38, 8)));
        assert_eq!(skipped["ns::Node"], vec![position(0x100, 0x38)]);
        assert_eq!(type_name("std::basic_string<char>"), None);
        assert_eq!(type_name("a::::b"), None);
    }

    #[test]
    fn a_parameter_passed_through_shares_its_callees_class_and_fields_merge() {
        let mut evidence = BTreeMap::new();
        // 0x100(p in 0x38) calls 0x200(q in 0x38) with p; each reads different fields.
        evidence.insert(
            0x100,
            Evidence {
                parameters: vec![(position(0x100, 0x38), vec![field(8, 8)])],
                links: vec![(0, 0x200, Pairing::Storage("register".to_owned(), 0x38, 8))],
                labels: vec!["RDI".to_owned()],
                ..Default::default()
            },
        );
        evidence.insert(
            0x200,
            Evidence {
                parameters: vec![(position(0x200, 0x38), vec![field(0x10, 4), field(8, 8)])],
                links: vec![],
                labels: vec![],
                ..Default::default()
            },
        );
        evidence.insert(
            0x300,
            Evidence {
                parameters: vec![(position(0x300, 0x38), vec![field(0, 8)])],
                links: vec![],
                labels: vec![],
                ..Default::default()
            },
        );
        let classes = layouts(
            &evidence,
            &group(&evidence, &none(), &BTreeMap::new()),
            &none(),
            &BTreeMap::new(),
            &BTreeMap::new(),
            &[],
        );
        assert_eq!(classes.len(), 1, "a lone parameter is no class");
        let (members, layout, _) = &classes[0];
        assert_eq!(members, &vec![position(0x100, 0x38), position(0x200, 0x38)]);
        assert_eq!(layout.name, "aclass_100_RDI");
        assert_eq!(layout.fields, vec![field(8, 8), field(0x10, 4)]);
        assert_eq!(layout.size, 0x14);
    }

    /// Seventh field run: a constructor stored `field_0x8 = 0x2e158899;`, a float another method reads as one.
    #[test]
    fn a_field_one_member_reads_as_a_float_is_a_float_for_every_member() {
        let floating = |offset, size| PointeeField { floating: true, ..field(offset, size) };
        let mut evidence = BTreeMap::new();
        evidence.insert(
            0x100,
            Evidence {
                parameters: vec![(position(0x100, 0x38), vec![field(8, 4), field(0xc, 4)])],
                links: vec![(0, 0x200, Pairing::Storage("register".to_owned(), 0x38, 8))],
                labels: vec!["RDI".to_owned()],
                ..Default::default()
            },
        );
        evidence.insert(
            0x200,
            Evidence {
                parameters: vec![(
                    position(0x200, 0x38),
                    vec![floating(8, 4), PointeeField { pointer: true, ..floating(0xc, 4) }, floating(0x10, 2)],
                )],
                links: vec![],
                labels: vec![],
                ..Default::default()
            },
        );
        let classes = layouts(
            &evidence,
            &group(&evidence, &none(), &BTreeMap::new()),
            &none(),
            &BTreeMap::new(),
            &BTreeMap::new(),
            &[],
        );
        let (_, layout, _) = &classes[0];
        // A field some member reads as a pointer, or a 2-byte one, stays as it was.
        assert_eq!(layout.fields, vec![floating(8, 4), field(0xc, 4), field(0x10, 2)]);
    }

    #[test]
    fn a_slot_pairs_only_when_the_callee_kept_every_parameter() {
        let mut evidence = BTreeMap::new();
        // The call passes two arguments; the callee dropped its unread first parameter, so slot 1 must not pair
        // with the callee's parameter 1 (it has none) or 0 (a different argument).
        evidence.insert(
            0x100,
            Evidence {
                parameters: vec![
                    (position(0x100, 0x38), vec![field(8, 8)]),
                    (position(0x100, 0x30), vec![field(8, 4)]),
                ],
                links: vec![(1, 0x200, Pairing::Slot(1, 2))],
                labels: vec![],
                ..Default::default()
            },
        );
        evidence.insert(
            0x200,
            Evidence {
                parameters: vec![(position(0x200, 0x30), vec![field(8, 4)])],
                links: vec![],
                labels: vec![],
                ..Default::default()
            },
        );
        assert!(
            layouts(
                &evidence,
                &group(&evidence, &none(), &BTreeMap::new()),
                &none(),
                &BTreeMap::new(),
                &BTreeMap::new(),
                &[]
            )
            .is_empty()
        );
    }

    #[test]
    fn overlapping_fields_keep_the_more_common_one() {
        let mut evidence = BTreeMap::new();
        let link = |callee| vec![(0, callee, Pairing::Storage("register".to_owned(), 0x38, 8))];
        evidence.insert(
            0x100,
            Evidence {
                parameters: vec![(position(0x100, 0x38), vec![field(8, 4)])],
                links: link(0x200),
                labels: vec![],
                ..Default::default()
            },
        );
        evidence.insert(
            0x200,
            Evidence {
                parameters: vec![(position(0x200, 0x38), vec![field(8, 8)])],
                links: link(0x300),
                labels: vec![],
                ..Default::default()
            },
        );
        evidence.insert(
            0x300,
            Evidence {
                parameters: vec![(position(0x300, 0x38), vec![field(8, 4)])],
                links: vec![],
                labels: vec![],
                ..Default::default()
            },
        );
        let classes = layouts(
            &evidence,
            &group(&evidence, &none(), &BTreeMap::new()),
            &none(),
            &BTreeMap::new(),
            &BTreeMap::new(),
            &[],
        );
        assert_eq!(classes[0].1.fields, vec![field(8, 4)]);
    }

    #[test]
    fn a_callee_that_neither_reads_fields_nor_passes_the_pointer_on_links_no_classes() {
        // 0x100 and 0x200 each pass their object to 0x900 (`free`-like: no fields, passes nothing on).
        let mut evidence = BTreeMap::new();
        let link = || vec![(0, 0x900, Pairing::Storage("register".to_owned(), 0x38, 8))];
        evidence.insert(
            0x100,
            Evidence {
                parameters: vec![(position(0x100, 0x38), vec![field(8, 8)])],
                links: link(),
                labels: vec![],
                ..Default::default()
            },
        );
        evidence.insert(
            0x200,
            Evidence {
                parameters: vec![(position(0x200, 0x38), vec![field(0x20, 4)])],
                links: link(),
                labels: vec![],
                ..Default::default()
            },
        );
        evidence.insert(
            0x900,
            Evidence {
                parameters: vec![(position(0x900, 0x38), vec![])],
                links: vec![],
                labels: vec![],
                ..Default::default()
            },
        );
        assert!(
            layouts(
                &evidence,
                &group(&evidence, &none(), &BTreeMap::new()),
                &none(),
                &BTreeMap::new(),
                &BTreeMap::new(),
                &[]
            )
            .is_empty(),
            "the two classes stay apart"
        );
    }

    #[test]
    fn constructors_join_the_class_whose_vtable_they_store_and_operator_new_sizes_it() {
        use rampage_decompiler::results::{FieldPass, NewObject};
        let points: BTreeMap<u64, String> =
            [(0x5000, "Base".to_owned()), (0x6000, "Derived".to_owned()), (0x7000, "Other".to_owned())]
                .into_iter()
                .collect();
        let ancestors: BTreeMap<String, BTreeSet<String>> = [
            ("Base".to_owned(), BTreeSet::new()),
            ("Derived".to_owned(), ["Base".to_owned()].into_iter().collect()),
            ("Other".to_owned(), BTreeSet::new()),
        ]
        .into_iter()
        .collect();
        // An inlined base constructor stores the base's vtable before the derived one's.
        assert_eq!(most_derived(&[0x5000, 0x6000], &points, &ancestors), Some("Derived".to_owned()));
        assert_eq!(most_derived(&[0x5000, 0x7000], &points, &ancestors), None);
        assert_eq!(most_derived(&[0x1234], &points, &ancestors), None);
        let mut evidence = BTreeMap::new();
        // 0x100 constructs a Derived; 0x200 is Derived's virtual method; 0x300 allocates 48 bytes and passes the
        // object to 0x100, twice, and 32 bytes once; nothing reads past offset 0x10.
        evidence.insert(
            0x100,
            Evidence {
                parameters: vec![(position(0x100, 0x38), vec![field(8, 8)])],
                first_words: [(0, vec![0x5000, 0x6000])].into_iter().collect(),
                ..Default::default()
            },
        );
        evidence.insert(
            0x200,
            Evidence { parameters: vec![(position(0x200, 0x38), vec![field(0x10, 8)])], ..Default::default() },
        );
        let pass = |size| NewObject {
            size,
            passed: vec![FieldPass { callee: 0x100, space: "register".to_owned(), offset: 0x38, size: 8 }],
            first_word: vec![],
        };
        evidence.insert(0x300, Evidence { objects: vec![pass(48), pass(48), pass(32)], ..Default::default() });
        let built = constructed(&evidence, &points, &ancestors);
        assert_eq!(built["Derived"], vec![position(0x100, 0x38)]);
        let mut receivers: BTreeMap<String, Vec<Position>> =
            [("Derived".to_owned(), vec![position(0x200, 0x38)])].into_iter().collect();
        receivers.get_mut("Derived").unwrap().extend(built["Derived"].iter().cloned());
        let objects = allocations(&evidence, &points, &ancestors, &receivers);
        assert_eq!(objects.len(), 3);
        assert_eq!(objects[0].2.as_deref(), Some("Derived"), "passed to Derived's constructor only");
        // A Derived (its first word says so) passed to Base's constructor sizes Derived, not Base.
        let mut with_base = receivers.clone();
        with_base.insert("Base".to_owned(), vec![position(0x400, 0x38)]);
        let mut derived = evidence.get(&0x300).unwrap().objects[0].clone();
        derived.passed[0].callee = 0x400;
        derived.first_word = vec![0x6000];
        evidence.insert(0x500, Evidence { objects: vec![derived], ..Default::default() });
        let found = allocations(&evidence, &points, &ancestors, &with_base);
        assert_eq!(found.len(), 4);
        assert!(found.iter().all(|(_, positions, _)| !positions.contains(&position(0x400, 0x38))), "{found:?}");
        evidence.remove(&0x500);
        let classes = layouts(
            &evidence,
            &group(&evidence, &receivers, &ancestors),
            &receivers,
            &ancestors,
            &BTreeMap::new(),
            &objects,
        );
        assert_eq!(classes.len(), 1);
        assert_eq!(classes[0].1.size, 48, "the size most allocations give, past the last field");
    }

    #[test]
    fn a_derived_class_takes_its_single_bases_pointer_fields() {
        use rampage_decompiler::results::FieldUse;
        let deref =
            PointeeField { usage: Some(FieldUse { pointer: true, vtable: false, passed: vec![] }), ..field(0x10, 8) };
        let mut evidence = BTreeMap::new();
        // Base's methods 0x100 and 0x200 dereference the value at 0x10; Derived's 0x300 and 0x400 only read it.
        for (entry, fields) in [
            (0x100, vec![deref.clone()]),
            (0x200, vec![deref.clone()]),
            (0x300, vec![field(0x10, 8), field(0x20, 8)]),
            (0x400, vec![field(0x10, 8)]),
        ] {
            evidence
                .insert(entry, Evidence { parameters: vec![(position(entry, 0x38), fields)], ..Default::default() });
        }
        let receivers: BTreeMap<String, Vec<Position>> = [
            ("Base".to_owned(), vec![position(0x100, 0x38), position(0x200, 0x38)]),
            ("Derived".to_owned(), vec![position(0x300, 0x38), position(0x400, 0x38)]),
        ]
        .into_iter()
        .collect();
        let pointer_at = |ancestors: &BTreeMap<String, BTreeSet<String>>| {
            let classes = layouts(
                &evidence,
                &group(&evidence, &receivers, ancestors),
                &receivers,
                ancestors,
                &BTreeMap::new(),
                &[],
            );
            assert_eq!(classes.len(), 2);
            let derived = classes.iter().find(|(members, _, _)| members.contains(&position(0x300, 0x38))).unwrap();
            derived.1.fields.iter().find(|field| field.offset == 0x10).unwrap().pointer
        };
        let ancestors: BTreeMap<String, BTreeSet<String>> =
            [("Base".to_owned(), BTreeSet::new()), ("Derived".to_owned(), ["Base".to_owned()].into_iter().collect())]
                .into_iter()
                .collect();
        assert!(pointer_at(&ancestors));
        assert!(!pointer_at(&BTreeMap::new()), "unrelated classes share nothing");
        // A second, unrelated base: Base need not be at offset 0.
        let multiple: BTreeMap<String, BTreeSet<String>> = [
            ("Base".to_owned(), BTreeSet::new()),
            ("Other".to_owned(), BTreeSet::new()),
            ("Derived".to_owned(), ["Base".to_owned(), "Other".to_owned()].into_iter().collect()),
        ]
        .into_iter()
        .collect();
        assert!(!pointer_at(&multiple));
    }

    #[test]
    fn a_helper_goes_to_the_closest_class_with_methods_every_caller_is_or_derives_from() {
        let link = |callee| (0, callee, Pairing::Storage("register".to_owned(), 0x38, 8));
        let one = |entry, links| Evidence {
            parameters: vec![(position(entry, 0x38), vec![field(8, 8)])],
            links,
            ..Default::default()
        };
        // D1 (0x100) and D2 (0x200) derive from M, M from B; both call the helper 0x600; 0x700 is only D1's.
        let mut evidence = BTreeMap::new();
        evidence.insert(0x100, one(0x100, vec![link(0x600), link(0x700)]));
        evidence.insert(0x200, one(0x200, vec![link(0x600)]));
        evidence.insert(0x300, one(0x300, vec![]));
        evidence.insert(0x400, one(0x400, vec![]));
        evidence.insert(0x600, one(0x600, vec![]));
        evidence.insert(0x700, one(0x700, vec![]));
        let set = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect::<BTreeSet<String>>();
        let ancestors: BTreeMap<String, BTreeSet<String>> = [
            ("B".to_owned(), set(&[])),
            ("M".to_owned(), set(&["B"])),
            ("D1".to_owned(), set(&["M", "B"])),
            ("D2".to_owned(), set(&["M", "B"])),
        ]
        .into_iter()
        .collect();
        let mut receivers: BTreeMap<String, Vec<Position>> = [
            ("D1".to_owned(), vec![position(0x100, 0x38)]),
            ("D2".to_owned(), vec![position(0x200, 0x38)]),
            ("M".to_owned(), vec![position(0x300, 0x38)]),
            ("B".to_owned(), vec![position(0x400, 0x38)]),
        ]
        .into_iter()
        .collect();
        let top = |groups: &BTreeMap<Position, Vec<Position>>, at: u64| {
            groups.iter().find(|(_, members)| members.contains(&position(at, 0x38))).map(|(top, _)| top.clone())
        };
        let groups = group(&evidence, &receivers, &ancestors);
        assert_eq!(top(&groups, 0x600), top(&groups, 0x300), "M, not B: {groups:?}");
        assert_eq!(top(&groups, 0x700), top(&groups, 0x100), "reached by D1 alone");
        // M has no methods here: the helper is not pushed up to B, whose layout would take M's fields.
        receivers.remove("M");
        let groups = group(&evidence, &receivers, &ancestors);
        assert_ne!(top(&groups, 0x600), top(&groups, 0x400), "{groups:?}");
        assert_ne!(top(&groups, 0x600), top(&groups, 0x100), "{groups:?}");
    }

    #[test]
    fn a_derived_constructor_calling_its_bases_keeps_the_two_classes_apart() {
        let link = |callee| (0, callee, Pairing::Storage("register".to_owned(), 0x38, 8));
        let mut evidence = BTreeMap::new();
        // 0x100 is Derived's constructor and calls Base's (0x400) and a helper (0x600); 0x400 calls the helper too.
        evidence.insert(
            0x100,
            Evidence {
                parameters: vec![(position(0x100, 0x38), vec![field(0x10, 8)])],
                links: vec![link(0x400), link(0x600)],
                ..Default::default()
            },
        );
        evidence.insert(
            0x400,
            Evidence {
                parameters: vec![(position(0x400, 0x38), vec![field(8, 8)])],
                links: vec![link(0x600)],
                ..Default::default()
            },
        );
        evidence.insert(
            0x600,
            Evidence { parameters: vec![(position(0x600, 0x38), vec![field(8, 4)])], ..Default::default() },
        );
        let receivers: BTreeMap<String, Vec<Position>> =
            [("Base".to_owned(), vec![position(0x400, 0x38)]), ("Derived".to_owned(), vec![position(0x100, 0x38)])]
                .into_iter()
                .collect();
        let ancestors: BTreeMap<String, BTreeSet<String>> =
            [("Base".to_owned(), BTreeSet::new()), ("Derived".to_owned(), ["Base".to_owned()].into_iter().collect())]
                .into_iter()
                .collect();
        let groups = group(&evidence, &receivers, &ancestors);
        let of = |at: u64| groups.iter().find(|(_, members)| members.contains(&position(at, 0x38))).map(|(top, _)| top);
        assert_ne!(of(0x100), of(0x400), "{groups:?}");
        assert_eq!(of(0x600), of(0x400), "a helper both reach is the base's");
        // Reached by unrelated classes, it stays apart.
        let groups = group(&evidence, &receivers, &BTreeMap::new());
        let of = |at: u64| groups.iter().find(|(_, members)| members.contains(&position(at, 0x38))).map(|(top, _)| top);
        assert_ne!(of(0x600), of(0x100), "{groups:?}");
        assert_ne!(of(0x600), of(0x400), "{groups:?}");
        // Without classes the call links join all three, as before.
        let groups = group(&evidence, &none(), &BTreeMap::new());
        assert_eq!(groups.len(), 1, "{groups:?}");
    }
}
