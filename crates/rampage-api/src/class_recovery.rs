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
//! shift every position after it). A derived class's method passing `this` to its base class's method links the
//! two classes: one structure then serves the hierarchy.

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

struct Evidence {
    /// Each parameter's storage and the fields its pointee structure has (empty when it has none).
    parameters: Vec<(Position, Vec<PointeeField>)>,
    /// Parameters passed unchanged to a direct callee: the parameter's index, the callee, the pairing.
    links: Vec<(usize, u64, Pairing)>,
    /// Each parameter as a class name suffix: the register its per-function structure is named after
    /// (`astruct_<entry>_<register>`), else its place among the parameters (`param_1` first).
    labels: Vec<String>,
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
        let groups = group(&evidence);
        let classes = layouts(&evidence, &groups);
        // Stored once per class, under its lowest member's function entry (classes sharing one are listed together).
        let mut by_root: BTreeMap<u64, Vec<ClassRecord>> = BTreeMap::new();
        let mut listed: Vec<RecoveredClass> = Vec::new();
        for (members, layout) in &classes {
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
    Evidence { parameters, links, labels }
}

/// Union-find over parameters: each group's members, keyed by its root.
fn group(evidence: &BTreeMap<u64, Evidence>) -> BTreeMap<Position, Vec<Position>> {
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
    // A callee parameter joins its callers' class only when it is an object itself: its function reads or writes
    // fields through it, or passes it on. `free`, `operator delete` or `memset` do neither, and would otherwise
    // merge every class whose methods call them.
    let forwarded: BTreeSet<&Position> = evidence
        .values()
        .flat_map(|function| function.links.iter().filter_map(|(index, _, _)| function.parameters.get(*index)))
        .map(|(position, _)| position)
        .collect();
    let mut parent: BTreeMap<Position, Position> = BTreeMap::new();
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
            let (a, b) = (root(&mut parent, caller), root(&mut parent, target));
            if a != b {
                // The smaller root wins, so groups and their names do not depend on the order links are seen in.
                let (low, high) = if a < b { (a, b) } else { (b, a) };
                parent.insert(high, low);
            }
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

/// The classes: each group of two or more parameters where some parameter's pointee has fields, with the fields
/// most of its parameters agree on (overlaps resolved to the more common field, then the wider) and named after
/// the group's lowest parameter (`aclass_<entry>_<register>`, or `_param_<n>` when that parameter has no structure).
fn layouts(
    evidence: &BTreeMap<u64, Evidence>,
    groups: &BTreeMap<Position, Vec<Position>>,
) -> Vec<(Vec<Position>, ClassLayout)> {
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
    let mut out = Vec::new();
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
                kept.push(PointeeField { offset, size });
            }
        }
        kept.sort_by_key(|field| field.offset);
        let size = kept.iter().map(|field| field.offset.saturating_add(field.size)).max().unwrap_or(0);
        // After the group's lowest parameter, as its per-function structure is named, so a rerun that finds the
        // same group names it the same.
        let label = labels.get(root).copied().unwrap_or("param");
        let name = format!("aclass_{:x}_{label}", root.0);
        out.push((members.clone(), ClassLayout { name, size, fields: kept }));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn position(entry: u64, offset: u64) -> Position {
        (entry, "register".to_owned(), offset, 8)
    }

    fn field(offset: u32, size: u32) -> PointeeField {
        PointeeField { offset, size }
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
            },
        );
        evidence.insert(
            0x200,
            Evidence {
                parameters: vec![(position(0x200, 0x38), vec![field(0x10, 4), field(8, 8)])],
                links: vec![],
                labels: vec![],
            },
        );
        evidence.insert(
            0x300,
            Evidence { parameters: vec![(position(0x300, 0x38), vec![field(0, 8)])], links: vec![], labels: vec![] },
        );
        let classes = layouts(&evidence, &group(&evidence));
        assert_eq!(classes.len(), 1, "a lone parameter is no class");
        let (members, layout) = &classes[0];
        assert_eq!(members, &vec![position(0x100, 0x38), position(0x200, 0x38)]);
        assert_eq!(layout.name, "aclass_100_RDI");
        assert_eq!(layout.fields, vec![field(8, 8), field(0x10, 4)]);
        assert_eq!(layout.size, 0x14);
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
            },
        );
        evidence.insert(
            0x200,
            Evidence { parameters: vec![(position(0x200, 0x30), vec![field(8, 4)])], links: vec![], labels: vec![] },
        );
        assert!(layouts(&evidence, &group(&evidence)).is_empty());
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
            },
        );
        evidence.insert(
            0x200,
            Evidence {
                parameters: vec![(position(0x200, 0x38), vec![field(8, 8)])],
                links: link(0x300),
                labels: vec![],
            },
        );
        evidence.insert(
            0x300,
            Evidence { parameters: vec![(position(0x300, 0x38), vec![field(8, 4)])], links: vec![], labels: vec![] },
        );
        let classes = layouts(&evidence, &group(&evidence));
        assert_eq!(classes[0].1.fields, vec![field(8, 4)]);
    }

    #[test]
    fn a_callee_that_neither_reads_fields_nor_passes_the_pointer_on_links_no_classes() {
        // 0x100 and 0x200 each pass their object to 0x900 (`free`-like: no fields, passes nothing on).
        let mut evidence = BTreeMap::new();
        let link = || vec![(0, 0x900, Pairing::Storage("register".to_owned(), 0x38, 8))];
        evidence.insert(
            0x100,
            Evidence { parameters: vec![(position(0x100, 0x38), vec![field(8, 8)])], links: link(), labels: vec![] },
        );
        evidence.insert(
            0x200,
            Evidence { parameters: vec![(position(0x200, 0x38), vec![field(0x20, 4)])], links: link(), labels: vec![] },
        );
        evidence.insert(
            0x900,
            Evidence { parameters: vec![(position(0x900, 0x38), vec![])], links: vec![], labels: vec![] },
        );
        assert!(layouts(&evidence, &group(&evidence)).is_empty(), "the two classes stay apart");
    }
}
