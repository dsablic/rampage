//! Scores rampage's Swift metadata reader (docs/plans/2026-12-05-swift-metadata.md, slice 2) on a stripped build
//! against its unstripped twin.
//!
//! `cargo run --release -p rampage-eval --example swift_metadata_check -- BINARY...`
//!
//! BINARY is an unstripped executable with `BINARY.stripped` beside it (tools/swift-corpus/build.sh). The truth is
//! the unstripped build's defined Swift symbols, demangled simplified by `rampage-swift-demangle`. On the stripped
//! build: every function name rampage's loader gives is checked at its address. A type metadata accessor name is
//! right when it equals the truth symbol's simplified demangling; a witness name too, or, for a positional
//! (`protocol witness #n ...`) name, when the truth symbol is a witness for the same protocol in a conformance of the
//! same type, of the requirement whose method descriptor (`...Tq`) sits at index `n - 1` of the protocol's
//! requirements in the unstripped build. Types are checked against the truth's nominal type descriptors (`Mn`) by address and name,
//! conformances against its conformance descriptors (`Mc`) by address. Prints one JSON line per binary and a total.

use std::collections::{BTreeMap, HashMap};

use rampage_loaders::Binary;
use rampage_swift_demangle::{self as demangle, DemangleOptions, Kind, NodeFactory};
use serde_json::{Value, json};

/// Defined Swift symbols of the unstripped build by address (the first by name where several share one).
fn truth(binary: &Binary) -> HashMap<u64, Vec<String>> {
    let mut symbols: HashMap<u64, Vec<String>> = HashMap::new();
    for symbol in &binary.symbols {
        if demangle::is_swift_symbol(symbol.name.as_bytes()) {
            symbols.entry(symbol.address).or_default().push(symbol.name.clone());
        }
    }
    symbols
}

/// A witness symbol's protocol, conforming type and requirement (the witnessed entity), simplified.
fn witness_parts(symbol: &str) -> Option<(String, String, String)> {
    let mut nodes = NodeFactory::new();
    let root = demangle::demangle_symbol_into(&mut nodes, symbol.as_bytes(), None)?;
    let witness = nodes.first_child(root)?;
    if nodes.kind(witness) != Kind::ProtocolWitness {
        return None;
    }
    let conformance = nodes.first_child(witness)?;
    let options = DemangleOptions::simplified();
    let ty = demangle::print_node(&nodes, nodes.child(conformance, 0)?, &options)?;
    let protocol = demangle::print_node(&nodes, nodes.child(conformance, 1)?, &options)?;
    let requirement = demangle::print_node(&nodes, nodes.child(witness, 1)?, &options)?;
    Some((protocol, ty, requirement))
}

/// A method descriptor symbol's requirement (`...Tq`, `method descriptor for X`), simplified as a witness prints it.
fn method_descriptor_requirement(symbol: &str) -> Option<String> {
    let mut nodes = NodeFactory::new();
    let root = demangle::demangle_symbol_into(&mut nodes, symbol.as_bytes(), None)?;
    let descriptor = nodes.first_child(root)?;
    if nodes.kind(descriptor) != Kind::MethodDescriptor {
        return None;
    }
    demangle::print_node(&nodes, nodes.first_child(descriptor)?, &DemangleOptions::simplified())
}

/// A positional witness name's requirement index (from 0), kind, protocol and type:
/// `protocol witness #n (kind) for P in conformance T`.
fn positional_parts(name: &str) -> Option<(usize, String, String, String)> {
    let rest = name.strip_prefix("protocol witness #")?;
    let (number, rest) = rest.split_once(" (")?;
    let index = number.parse::<usize>().ok()?.checked_sub(1)?;
    let (kind, rest) = rest.split_once(") for ")?;
    let (protocol, ty) = rest.split_once(" in conformance ")?;
    Some((index, kind.to_owned(), protocol.to_owned(), ty.to_owned()))
}

/// The requirement kind a positional name gives, as read from a witnessed entity's simplified text.
fn requirement_kind(requirement: &str) -> &'static str {
    let last = requirement.rsplit('.').next().unwrap_or_default();
    match last {
        "getter" => "getter",
        "setter" => "setter",
        "modify" => "modify coroutine",
        "read" => "read coroutine",
        _ if requirement.contains(".init(") || requirement.starts_with("init(") => "init",
        _ => "method",
    }
}

/// A witness table symbol's protocol and conforming type, simplified.
fn witness_table_parts(symbol: &str) -> Option<(String, String)> {
    let mut nodes = NodeFactory::new();
    let root = demangle::demangle_symbol_into(&mut nodes, symbol.as_bytes(), None)?;
    let table = nodes.first_child(root)?;
    if !matches!(nodes.kind(table), Kind::ProtocolWitnessTable | Kind::ProtocolWitnessTablePattern) {
        return None;
    }
    let conformance = nodes.first_child(table)?;
    let options = DemangleOptions::simplified();
    let ty = demangle::print_node(&nodes, nodes.child(conformance, 0)?, &options)?;
    let protocol = demangle::print_node(&nodes, nodes.child(conformance, 1)?, &options)?;
    Some((protocol, ty))
}

/// A full demangling without private discriminators, which the metadata does not hold.
fn full_name(symbol: &str, prefix: &str) -> Option<String> {
    let options = DemangleOptions { show_private_discriminators: false, ..DemangleOptions::full() };
    let printed = demangle::demangle_symbol(symbol.as_bytes(), &options, None)?;
    printed.strip_prefix(prefix).map(str::to_owned)
}

fn check(path: &str) -> Result<Value, String> {
    let unstripped = Binary::open(path).map_err(|error| format!("{path}: {error}"))?;
    let stripped_path = format!("{path}.stripped");
    let stripped = Binary::open(&stripped_path).map_err(|error| format!("{stripped_path}: {error}"))?;
    let truth = truth(&unstripped);
    let report = rampage_loaders::swift::parse(&stripped);
    // A positional name's index is checked against the unstripped build, independently of the loader: by the
    // requirement's method descriptor symbol (`...Tq`, emitted for resilient protocols) inside its protocol's
    // requirement list when there is one, else by the conformance's witness table symbol (`...WP`/`...Wp`), whose
    // entry `n` must hold the witness, with the requirement's accessor kind matching the name's.
    let unstripped_report = rampage_loaders::swift::parse(&unstripped);
    let mut descriptors: HashMap<String, Vec<u64>> = HashMap::new();
    let mut tables: HashMap<(String, String), Vec<u64>> = HashMap::new();
    for symbol in &unstripped.symbols {
        if symbol.name.ends_with("Tq")
            && let Some(requirement) = method_descriptor_requirement(&symbol.name)
        {
            descriptors.entry(requirement).or_default().push(symbol.address);
        } else if (symbol.name.ends_with("WP") || symbol.name.ends_with("Wp"))
            && let Some(parts) = witness_table_parts(&symbol.name)
        {
            tables.entry(parts).or_default().push(symbol.address);
        }
    }
    let descriptor_indices = |requirement: &str| -> Option<Vec<usize>> {
        let addresses = descriptors.get(requirement)?;
        Some(
            addresses
                .iter()
                .filter_map(|&address| {
                    unstripped_report.protocols.iter().find_map(|protocol| {
                        let offset = address.checked_sub(protocol.requirements_address)?;
                        let index = usize::try_from(offset / 8).ok()?;
                        (offset % 8 == 0 && index < protocol.requirements.len()).then_some(index)
                    })
                })
                .collect(),
        )
    };
    let table_holds = |protocol: &str, ty: &str, index: usize, witness: u64| -> bool {
        let Some(addresses) = tables.get(&(protocol.to_owned(), ty.to_owned())) else { return false };
        addresses.iter().any(|&table| {
            let slot = table + (index as u64 + 1) * 8;
            let target = unstripped.rebase_target(slot).or_else(|| {
                let bytes = unstripped.read(slot, 8)?;
                Some(u64::from_le_bytes(bytes.try_into().ok()?))
            });
            target == Some(witness)
        })
    };
    let names: BTreeMap<u64, &str> =
        stripped.symbols.iter().map(|symbol| (symbol.address, symbol.name.as_str())).collect();
    let simplified = |symbol: &str| demangle::demangle(symbol);
    let text =
        |address: u64| -> Vec<&String> { truth.get(&address).map(|names| names.iter().collect()).unwrap_or_default() };
    let own_text = |suffix: &str| -> Vec<u64> {
        let mut addresses: Vec<u64> = unstripped
            .symbols
            .iter()
            .filter(|s| {
                s.name.ends_with(suffix)
                    && demangle::is_swift_symbol(s.name.as_bytes())
                    && unstripped.is_code(s.address)
            })
            .map(|s| s.address)
            .collect();
        addresses.sort_unstable();
        addresses.dedup();
        addresses
    };
    let mut counts: BTreeMap<&str, u64> = BTreeMap::new();
    let mut examples: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let note = |examples: &mut BTreeMap<&str, Vec<String>>, key: &'static str, line: String| {
        let list = examples.entry(key).or_default();
        if list.len() < 8 {
            list.push(line);
        }
    };
    *counts.entry("truth_accessors").or_default() = own_text("Ma").len() as u64;
    *counts.entry("truth_witnesses").or_default() = own_text("TW").len() as u64;
    for (&address, &name) in &names {
        let accessor = name.starts_with("type metadata accessor for ");
        let witness = name.starts_with("protocol witness ");
        if !accessor && !witness {
            continue;
        }
        let kind = if accessor { "accessors" } else { "witnesses" };
        let positional = name.starts_with("protocol witness #");
        *counts.entry(if accessor { "accessors_named" } else { "witnesses_named" }).or_default() += 1;
        if positional {
            *counts.entry("witnesses_positional").or_default() += 1;
        }
        let candidates = text(address);
        let right = candidates.iter().any(|symbol| {
            if positional {
                positional_parts(name).is_some_and(|(index, kind, protocol, ty)| {
                    witness_parts(symbol).is_some_and(|(truth_protocol, truth_type, requirement)| {
                        (&truth_protocol, &truth_type) == (&protocol, &ty)
                            && match descriptor_indices(&requirement) {
                                Some(indices) => indices.contains(&index),
                                None => {
                                    requirement_kind(&requirement) == kind
                                        && table_holds(&protocol, &ty, index, address)
                                }
                            }
                    })
                })
            } else {
                simplified(symbol).as_deref() == Some(name)
            }
        });
        let key = match (kind, right) {
            ("accessors", true) => "accessors_right",
            ("accessors", false) => "accessors_wrong",
            (_, true) => "witnesses_right",
            _ => "witnesses_wrong",
        };
        *counts.entry(key).or_default() += 1;
        if !right {
            let truth_names: Vec<String> =
                candidates.iter().map(|s| simplified(s).unwrap_or_else(|| (*s).clone())).collect();
            note(&mut examples, key, format!("{address:#x} {name} | truth {truth_names:?}"));
        }
    }
    // Witnesses the truth has that rampage left unnamed, by why: a sample.
    for address in own_text("TW") {
        if !names.get(&address).is_some_and(|name| name.starts_with("protocol witness ")) {
            let truth_name = text(address).first().and_then(|s| simplified(s)).unwrap_or_default();
            note(&mut examples, "witnesses_missed", format!("{address:#x} {truth_name}"));
        }
    }
    for address in own_text("Ma") {
        if !names.get(&address).is_some_and(|name| name.starts_with("type metadata accessor for ")) {
            let truth_name = text(address).first().and_then(|s| simplified(s)).unwrap_or_default();
            *counts.entry("accessors_missed").or_default() += 1;
            note(&mut examples, "accessors_missed", format!("{address:#x} {truth_name}"));
        }
    }

    let types: HashMap<u64, &str> = report.types.iter().map(|ty| (ty.address, ty.name.as_str())).collect();
    let conformances: HashMap<u64, _> = report.conformances.iter().map(|c| (c.address, c)).collect();
    for symbol in &unstripped.symbols {
        if !demangle::is_swift_symbol(symbol.name.as_bytes()) {
            continue;
        }
        if symbol.name.ends_with("Mn") {
            let Some(name) = full_name(&symbol.name, "nominal type descriptor for ") else { continue };
            *counts.entry("truth_types").or_default() += 1;
            match types.get(&symbol.address) {
                Some(&reported) if reported == name => *counts.entry("types_right").or_default() += 1,
                Some(&reported) => {
                    *counts.entry("types_misnamed").or_default() += 1;
                    note(&mut examples, "types_misnamed", format!("{reported} | truth {name}"));
                }
                None => {
                    *counts.entry("types_missed").or_default() += 1;
                    note(&mut examples, "types_missed", name);
                }
            }
        } else if symbol.name.ends_with("Mc") {
            *counts.entry("truth_conformances").or_default() += 1;
            match conformances.get(&symbol.address) {
                Some(conformance) if conformance.type_name.is_some() && conformance.protocol.is_some() => {
                    *counts.entry("conformances_listed").or_default() += 1;
                }
                Some(_) => *counts.entry("conformances_unresolved").or_default() += 1,
                None => {
                    *counts.entry("conformances_missed").or_default() += 1;
                    note(&mut examples, "conformances_missed", simplified(&symbol.name).unwrap_or_default());
                }
            }
        }
    }
    *counts.entry("reported_types").or_default() = report.types.len() as u64;
    *counts.entry("reported_conformances").or_default() = report.conformances.len() as u64;
    *counts.entry("reported_protocols").or_default() = report.protocols.len() as u64;
    *counts.entry("warnings").or_default() = report.warnings.len() as u64;
    if !report.warnings.is_empty() {
        examples.insert("warnings", report.warnings.iter().take(8).cloned().collect());
    }
    Ok(json!({ "binary": path.rsplit('/').next().unwrap_or(path), "counts": counts, "examples": examples }))
}

fn main() {
    let binaries: Vec<String> = std::env::args().skip(1).collect();
    if binaries.is_empty() {
        eprintln!("usage: swift_metadata_check BINARY...");
        std::process::exit(2);
    }
    let mut total: BTreeMap<String, u64> = BTreeMap::new();
    for binary in &binaries {
        match check(binary) {
            Ok(result) => {
                for (key, value) in result["counts"].as_object().into_iter().flatten() {
                    *total.entry(key.clone()).or_default() += value.as_u64().unwrap_or(0);
                }
                println!("{result}");
            }
            Err(error) => {
                eprintln!("{error}");
                std::process::exit(1);
            }
        }
    }
    println!("{}", json!({ "binary": "total", "counts": total }));
}
