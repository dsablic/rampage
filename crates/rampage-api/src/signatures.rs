//! Library-function identification: build a signature database from a binary whose functions are named, and
//! apply one to name the matching functions of another binary (see `rampage-signatures`).

use std::collections::{BTreeMap, HashSet};

use rampage_analysis::discover::{DiscoveredFunction, Program};
use rampage_loaders::Binary;
use rampage_signatures::{CallGraph, MaskContext, SignatureDb, identify_program_sources};
use serde::Serialize;

use crate::packs::BUILTIN_PACK;
use crate::workflows::is_default_name;
use crate::{ApiError, Project};

/// The [`SignatureMatch::source`] of a match from a database the caller supplied (`--db`, `database`).
pub const USER_SIGNATURES: &str = "user database";

/// The [`SignatureMatch::source`] of a name the bundled call graph gave: where an already-named caller calls the
/// function, as training builds of the same library do (`rampage_signatures::callgraph`). Firmware that gets the
/// embedded signature set propagates with the embedded firmware call graph instead of the host-library one
/// (`rampage_signatures::bundled_call_graph_for`).
pub const CALL_GRAPH: &str = "rampage-builtin call graph";

/// The [`SignatureMatch::source`] of a name the bundled embedded firmware set gave (newlib, libgcc, compiler-rt,
/// FreeRTOS, STM32F4 HAL), consulted for firmware-like Thumb targets only (`rampage_signatures::firmware_like`).
pub const EMBEDDED_SIGNATURES: &str = "rampage-builtin embedded";

/// The [`SignatureMatch::source`] of a name the embedded set's operand tier gave
/// (`rampage_signatures::bundled_embedded_operands_for`): a coarser match than [`EMBEDDED_SIGNATURES`], equal to a
/// library body up to load/store offsets and stack adjustments, consulted only where the embedded set has no answer.
pub const EMBEDDED_OPERAND_SIGNATURES: &str = "rampage-builtin embedded operands";

#[derive(Debug, Serialize)]
pub struct SignatureMatch {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    /// The name the signature database proposes.
    pub name: String,
    /// Whether the function is currently unnamed (a `sub_<hex>` default), so naming it adds information.
    pub unnamed: bool,
    /// The database that named it: [`USER_SIGNATURES`], the name of the data pack that holds it,
    /// [`BUILTIN_PACK`] for the corpus bundled with rampage, [`EMBEDDED_SIGNATURES`] for the bundled embedded
    /// firmware set, or [`CALL_GRAPH`] for a name the bundled call graph gave from an already-named caller.
    pub source: String,
}

impl SignatureApplication {
    /// How many functions each database named, for prose, the largest first.
    pub fn by_origin(&self) -> Vec<(String, usize)> {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for found in &self.matches {
            *counts.entry(found.origin()).or_default() += 1;
        }
        let mut counts: Vec<_> = counts.into_iter().collect();
        counts.sort_by_key(|&(_, count)| std::cmp::Reverse(count));
        counts
    }
}

impl SignatureMatch {
    /// The database that named the function, for prose: "the bundled signature corpus", "data pack `x`".
    pub fn origin(&self) -> String {
        signature_origin(&self.source)
    }
}

/// [`SignatureMatch::origin`] for a match `source`.
pub(crate) fn signature_origin(source: &str) -> String {
    match source {
        BUILTIN_PACK => "the bundled signature corpus".to_owned(),
        EMBEDDED_SIGNATURES => "the bundled embedded firmware signatures".to_owned(),
        EMBEDDED_OPERAND_SIGNATURES => {
            "the bundled embedded firmware signatures' operand tier (equal up to structure offsets and stack slots)"
                .to_owned()
        }
        CALL_GRAPH => "the bundled call graph (from an already-named caller)".to_owned(),
        USER_SIGNATURES => "the user-supplied database".to_owned(),
        pack => format!("data pack `{pack}`"),
    }
}

#[derive(Debug, Serialize)]
pub struct SignatureApplication {
    pub matched: usize,
    pub applied: usize,
    pub matches: Vec<SignatureMatch>,
    /// Data-pack problems bearing on signatures (a rejected pack, a signature database that did not load), so that
    /// a partly loaded set of databases is not taken for a complete one.
    pub warnings: Vec<String>,
}

impl Project {
    /// Builds a signature database from this binary's named functions, over both their symbol sizes and the
    /// extents discovery finds for them here. Identification hashes the extents discovery finds in a stripped
    /// target, which match these only where discovery cuts both copies of a function short in the same place.
    pub fn build_signatures(&self) -> SignatureDb {
        let extents = match self.analysis() {
            Ok(analysis) => {
                analysis.program.functions.iter().map(|function| (function.address, function.end())).collect()
            }
            Err(_) => BTreeMap::new(),
        };
        let object = renamed_coff_object(&self.binary);
        let binary = object.as_ref().unwrap_or(&self.binary);
        let mut database = new_database(binary, &extents);
        database.record_callees(binary, &extents);
        database
    }

    /// Identifies discovered functions against `database`. When `apply` is set, matches for functions that are
    /// still unnamed are saved as user names (existing names and user edits are never overwritten).
    pub fn apply_signatures(&self, database: &SignatureDb, apply: bool) -> Result<SignatureApplication, ApiError> {
        self.apply_layered_signatures(&[(USER_SIGNATURES, database)], apply)
    }

    /// Identifies discovered functions against each database in order; the first that names a function wins.
    /// Layering instead of merging lets databases built with different hash schemes coexist.
    fn apply_layered_signatures(
        &self,
        databases: &[(&str, &SignatureDb)],
        apply: bool,
    ) -> Result<SignatureApplication, ApiError> {
        self.apply_layered_signatures_with_preflight(databases, None, apply, Vec::new(), |_| Ok(()))
    }

    fn apply_layered_signatures_with_preflight(
        &self,
        databases: &[(&str, &SignatureDb)],
        call_graph: Option<&CallGraph>,
        apply: bool,
        warnings: Vec<String>,
        preflight: impl FnOnce(&SignatureApplication) -> Result<(), ApiError>,
    ) -> Result<SignatureApplication, ApiError> {
        for (_, database) in databases {
            database.ensure_byte_matching_supported().map_err(|error| ApiError::Invalid(error.to_string()))?;
        }
        if databases.is_empty() {
            let application = SignatureApplication { matched: 0, applied: 0, matches: Vec::new(), warnings };
            preflight(&application)?;
            return Ok(application);
        }
        let analysis = self.analysis()?;
        let bodies: Vec<(u64, &[u8])> = analysis
            .program
            .functions
            .iter()
            .filter_map(|function| Some((function.address, function.body(&self.binary)?)))
            .collect();
        // The context carries the image's imports, so no database answers with a runtime library's name for code
        // the image reaches through that library's DLL.
        let image = MaskContext::from_binary(&self.binary);
        let only: Vec<&SignatureDb> = databases.iter().map(|&(_, database)| database).collect();
        let names = identify_program_sources(&only, &self.binary.target(), &image, &bodies);
        let mut found: BTreeMap<u64, (String, String)> = names
            .into_iter()
            .map(|(address, (index, name))| (address, (name.into_owned(), databases[index].0.to_owned())))
            .collect();
        if let Some(graph) = call_graph {
            let named: BTreeMap<u64, String> =
                found.iter().map(|(address, (name, _))| (*address, name.clone())).collect();
            let existing = self.existing_names(&analysis.program);
            let calls = call_sequences(&self.binary, &analysis.program);
            let arch = self.binary.arch.to_string();
            // Propagation starts from the names above, so an answer held back for this image's imports never
            // names its callees. It does not refuse such names itself: the graph's names come from its own
            // training corpus, so a refused name could only be another library's (a static MinGW `strlen`).
            for (address, name) in call_graph_names(graph, &arch, &calls, &named, &existing) {
                found.entry(address).or_insert((name, CALL_GRAPH.to_owned()));
            }
        }
        let mut matches = Vec::new();
        for (address, (name, source)) in found {
            let current = self.function_name(address);
            matches.push(SignatureMatch { address, name, unnamed: is_default_name(&current, address), source });
        }

        let mut application = SignatureApplication { matched: matches.len(), applied: 0, matches, warnings };
        preflight(&application)?;
        if apply {
            // Several matches can share a name: instances of one generic Zig declaration, once their counters
            // are dropped (`canonical_name`). Each later one is applied as `name@2`, `name@3`, in address order.
            let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
            for candidate in application.matches.iter().filter(|candidate| candidate.unnamed) {
                let count = seen.entry(candidate.name.as_str()).or_insert(0);
                *count += 1;
                let name = match *count {
                    1 => candidate.name.clone(),
                    count => format!("{}@{count}", candidate.name),
                };
                // Skip a name already in use elsewhere, so renaming cannot collide.
                if self.rename_identified(candidate.address, &name, &candidate.name).unwrap_or(false) {
                    application.applied += 1;
                }
            }
            // A function an earlier apply named before identities were recorded keeps its name and gains the
            // identity, so it takes the library's prototype as a newly named one does.
            for candidate in application.matches.iter().filter(|candidate| !candidate.unnamed) {
                let _ = self.record_identity(candidate.address, &candidate.name);
            }
        }
        Ok(application)
    }

    /// Every discovered function's current name that is not a `sub_<hex>` default (loader symbols, exports, the
    /// analyst's), as identification reports names (`canonical_name`): what call-graph propagation starts from
    /// besides the signature matches.
    pub(crate) fn existing_names(&self, program: &Program) -> BTreeMap<u64, String> {
        program
            .functions
            .iter()
            .map(|function| (function.address, self.function_name(function.address)))
            .filter(|(address, name)| !is_default_name(name, *address))
            .map(|(address, name)| (address, rampage_signatures::canonical_name(&name).into_owned()))
            .collect()
    }

    /// Each discovered function's body extent as identification hashes it (address to length in bytes): the extent
    /// from its start to its last block's end. Functions whose extent is empty or not fully mapped are left out.
    pub fn identification_extents(&self) -> Result<BTreeMap<u64, u64>, ApiError> {
        let analysis = self.analysis()?;
        Ok(analysis
            .program
            .functions
            .iter()
            .filter_map(|function| Some((function.address, function.body(&self.binary)?.len() as u64)))
            .collect())
    }

    /// The starter signature database bundled for this binary's architecture, or `None` when none ships for it.
    pub fn bundled_signatures(&self) -> Option<SignatureDb> {
        rampage_signatures::bundled(self.binary.arch)
    }

    /// Identifies functions against an optional `user` database first, then the data packs' databases for this
    /// architecture in pack order, then the bundled databases (so user names win). With no database,
    /// nothing matches.
    pub fn apply_signatures_default(
        &self,
        user: Option<&SignatureDb>,
        apply: bool,
    ) -> Result<SignatureApplication, ApiError> {
        self.identify_functions(user, true, apply)
    }

    /// Identifies functions against an optional `user` database first, then the data packs' databases for this
    /// architecture in pack order, then, with `bundled`, the bundled corpus and, for firmware, the embedded set. Leaving out the bundled
    /// database needs a `user` or pack one, so that the request is never silently empty.
    pub fn identify_functions(
        &self,
        user: Option<&SignatureDb>,
        bundled: bool,
        apply: bool,
    ) -> Result<SignatureApplication, ApiError> {
        self.identify_functions_with_preflight(user, bundled, apply, |_| Ok(()))
    }

    /// Plans the full identification, including pack warnings, then calls `preflight` once before any rename.
    /// A rejected preflight writes nothing. The callback never restricts which matches an apply considers.
    pub fn identify_functions_with_preflight(
        &self,
        user: Option<&SignatureDb>,
        bundled: bool,
        apply: bool,
        preflight: impl FnOnce(&SignatureApplication) -> Result<(), ApiError>,
    ) -> Result<SignatureApplication, ApiError> {
        let packs = self.packs();
        let packed: Vec<(&str, &SignatureDb)> = packs.signatures_for(self.binary.arch).collect();
        if !bundled && user.is_none() && packed.is_empty() {
            return Err(ApiError::Invalid(
                "leaving out the bundled signatures needs a signature database or a pack with one for this \
                 architecture"
                    .to_owned(),
            ));
        }
        let call_graph = if bundled { rampage_signatures::bundled_call_graph_for(&self.binary) } else { None };
        // The corpus, then (firmware) the embedded set and its operand tier: different hash schemes, so layered.
        let corpus = bundled.then(|| rampage_signatures::bundled_ref(self.binary.arch)).flatten();
        let embedded = bundled.then(|| rampage_signatures::bundled_embedded_for(&self.binary)).flatten();
        // Its operand tier (scheme 4) answers only where the embedded set has no answer.
        let operands = bundled.then(|| rampage_signatures::bundled_embedded_operands_for(&self.binary)).flatten();
        let user = user.map(|database| (USER_SIGNATURES, database));
        let bundled = corpus
            .map(|database| (BUILTIN_PACK, database))
            .into_iter()
            .chain(embedded.map(|database| (EMBEDDED_SIGNATURES, database)))
            .chain(operands.map(|database| (EMBEDDED_OPERAND_SIGNATURES, database)));
        let databases: Vec<(&str, &SignatureDb)> = user.into_iter().chain(packed).chain(bundled).collect();
        self.apply_layered_signatures_with_preflight(
            &databases,
            call_graph,
            apply,
            packs.problems_for("signatures"),
            preflight,
        )
    }
}

/// The names the call graph gives one binary, as identification reports them: new names, seeded with the signature
/// names and every name the binary already has (which are never handed out again); and, so a report is the same
/// after its names are applied, the names propagation from the signature names alone gives that a function already
/// has.
pub fn call_graph_names(
    graph: &CallGraph,
    arch: &str,
    calls: &BTreeMap<u64, Vec<u64>>,
    signatures: &BTreeMap<u64, String>,
    existing: &BTreeMap<u64, String>,
) -> BTreeMap<u64, String> {
    call_graph_names_excluding(graph, arch, calls, signatures, existing, None)
}

/// [`call_graph_names`] without the sequences seen only in the build `exclude`: a training binary measured leaving
/// its own build out of a graph made from the training split.
pub fn call_graph_names_excluding(
    graph: &CallGraph,
    arch: &str,
    calls: &BTreeMap<u64, Vec<u64>>,
    signatures: &BTreeMap<u64, String>,
    existing: &BTreeMap<u64, String>,
    exclude: Option<&str>,
) -> BTreeMap<u64, String> {
    let mut seeds = signatures.clone();
    seeds.extend(existing.iter().map(|(address, name)| (*address, name.clone())));
    let mut names = graph.propagate(arch, calls, &seeds, exclude);
    for (address, name) in graph.propagate(arch, calls, signatures, exclude) {
        if existing.get(&address) == Some(&name) {
            names.entry(address).or_insert(name);
        }
    }
    names
}

/// Each discovered function's direct call and unconditional tail-jump targets that start another discovered function,
/// in call-site order: the call sequences call-graph propagation compares with training.
pub fn call_sequences(binary: &Binary, program: &Program) -> BTreeMap<u64, Vec<u64>> {
    let starts: HashSet<u64> = program.functions.iter().map(|function| function.address).collect();
    // Every function is decoded whole, and on its own: a thread for each few hundred of them.
    let threads = std::thread::available_parallelism().map_or(1, usize::from).min(program.functions.len() / 256).max(1);
    let part = program.functions.len().div_ceil(threads).max(1);
    std::thread::scope(|scope| {
        let mut parts = program.functions.chunks(part);
        let first = parts.next().unwrap_or_default();
        let (program, starts) = (program, &starts);
        let others: Vec<_> =
            parts.map(|part| scope.spawn(move || sequences_of(binary, program, part, starts))).collect();
        let mut calls = sequences_of(binary, program, first, starts);
        for other in others {
            calls.append(&mut other.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic)));
        }
        calls
    })
}

/// [`call_sequences`] of some of the program's functions.
fn sequences_of(
    binary: &Binary,
    program: &Program,
    functions: &[DiscoveredFunction],
    starts: &HashSet<u64>,
) -> BTreeMap<u64, Vec<u64>> {
    let mut calls = BTreeMap::new();
    let Ok(mut decoder) = binary.decoder() else { return calls };
    decoder.set_code_modes(&program.code_modes);
    for function in functions {
        let mut targets = Vec::new();
        for block in &function.blocks {
            let Some(bytes) = block.end.checked_sub(block.start).and_then(|size| binary.read(block.start, size)) else {
                continue;
            };
            decoder.begin_run();
            let mut offset = 0usize;
            while offset < bytes.len() {
                let instruction = decoder.decode(&bytes[offset..], block.start + offset as u64);
                let size = usize::from(instruction.len);
                if size == 0 || size > bytes.len() - offset {
                    break;
                }
                match instruction.flow {
                    rampage_arch::Flow::Call(target) if starts.contains(&target) => targets.push(target),
                    rampage_arch::Flow::Jump(target)
                        if target != function.address && starts.contains(&target) && !function.contains(target) =>
                    {
                        targets.push(target)
                    }
                    _ => {}
                }
                offset += size;
            }
        }
        calls.insert(function.address, targets);
    }
    calls
}

#[cfg(test)]
mod call_graph_tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;

    use rampage_signatures::CallGraph;

    use super::call_sequences;
    use crate::Project;
    use crate::workflows::is_default_name;

    fn open(name: &str) -> Project {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/flywheel").join(name);
        Project::new(rampage_loaders::Binary::open(&path).unwrap())
    }

    #[test]
    fn call_sequences_name_callees_through_a_training_call_graph() {
        let twin = open("v1-a.twin.elf");
        let program = &twin.analysis().unwrap().program;
        let calls = call_sequences(&twin.binary, program);
        let starts: BTreeSet<u64> = program.functions.iter().map(|function| function.address).collect();
        assert_eq!(calls.keys().copied().collect::<BTreeSet<_>>(), starts);
        assert!(calls.values().flatten().all(|target| starts.contains(target)));
        assert!(calls.values().any(|targets| !targets.is_empty()));

        let names: BTreeMap<u64, String> = starts
            .iter()
            .map(|&address| (address, twin.function_name(address)))
            .filter(|(address, name)| !is_default_name(name, *address))
            .collect();
        let arch = twin.binary.arch.to_string();
        let mut graph = CallGraph::new("test", "MIT");
        for (caller, targets) in &calls {
            if let Some(name) = names.get(caller) {
                graph.insert(&arch, name, targets.iter().map(|target| names.get(target).cloned()).collect(), None);
            }
        }

        // The stripped copy has the same layout: name each caller alone and propagate from it.
        let stripped = open("v1-a.elf");
        let stripped_calls = call_sequences(&stripped.binary, &stripped.analysis().unwrap().program);
        assert_eq!(stripped_calls, calls);
        let mut total = 0;
        for caller in calls.keys().filter(|caller| names.contains_key(caller)) {
            let known = BTreeMap::from([(*caller, names[caller].clone())]);
            for (address, name) in graph.propagate(&arch, &stripped_calls, &known, None) {
                assert_eq!(names.get(&address), Some(&name), "{address:#x}");
                total += 1;
            }
        }
        assert!(total > 0, "propagation named nothing");
    }
}

/// The most members of a static library a signature database is built from; later ones are left out, counted.
pub const MAX_LIBRARY_MEMBERS: usize = 16_384;

/// What building signatures from a static library did.
#[derive(Debug, Serialize)]
pub struct LibrarySignatureReport {
    pub arch: Option<String>,
    pub members: usize,
    /// Members whose functions went into the database.
    pub members_used: usize,
    /// Members left out, counted by why (an import object, another architecture, not an object file, ...).
    pub skipped: BTreeMap<String, usize>,
    /// Named functions read from the members.
    pub functions: usize,
    /// Hash answers, callee keys and relocation-exact pattern records in the database.
    pub signatures: usize,
    pub callee_keys: usize,
    pub pat_records: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// A database built from a static library, and the report of how.
pub struct LibrarySignatures {
    pub database: SignatureDb,
    pub report: LibrarySignatureReport,
}

/// The bytes of a relocation's field within a function body that a pattern leaves out: what the relocation patched,
/// narrowed to a MIPS instruction's 16-bit immediate for the `%hi`/`%lo`/GOT and GP-relative types.
fn relocated_bytes(site: &rampage_loaders::relocatable::RelocationSite, big_endian: bool) -> std::ops::Range<u64> {
    let mips_immediate = matches!(
        site.kind.as_str(),
        "R_MIPS_HI16"
            | "R_MIPS_LO16"
            | "R_MIPS_GOT16"
            | "R_MIPS_CALL16"
            | "R_MIPS_GPREL16"
            | "R_MIPS_GOT_DISP"
            | "R_MIPS_GOT_PAGE"
            | "R_MIPS_GOT_OFST"
            | "R_MIPS_GOT_HI16"
            | "R_MIPS_GOT_LO16"
            | "R_MIPS_CALL_HI16"
            | "R_MIPS_CALL_LO16"
            | "R_MIPS_PC16"
    );
    if mips_immediate {
        let start = if big_endian { site.address + 2 } else { site.address };
        return start..start + 2;
    }
    let width = if site.field == 0 { 4 } else { u64::from(site.field) };
    site.address..site.address.saturating_add(width)
}

/// Spells the symbols of a 32-bit x86 COFF object as identification and the flywheel's PDB truth spell them: C
/// names without MSVC's decoration (`_f`, `_f@4`, `@f@8` and `f@@8` read as `f`), static functions' included, and
/// C++ names decorated (`?f@@YAHH@Z`). x64 and ELF objects keep their names. Done before anything ranks aliases or
/// names a row, so the rows, their callee keys and the choice among aliases all see one spelling.
fn undecorate_x86_coff(binary: &mut Binary) {
    if binary.format != rampage_loaders::Format::Pe
        || binary.arch != rampage_arch::Arch::X86
        || binary.relocated().is_none()
    {
        return;
    }
    for symbol in &mut binary.symbols {
        let plain = rampage_loaders::pdb::undecorated_linkage_name(&symbol.name, true);
        if plain.len() != symbol.name.len() {
            symbol.name = plain.to_owned();
        }
    }
}

/// Names a COFF object's static C++ functions as a PDB linked from it does: by the procedure name of the object's
/// own CodeView record, whitespace written `_` (`` `anonymous_namespace'::hidden ``, `tail<unsigned_char_*>`), not
/// by their decorated symbol (`?hidden@?A0x1f@@YAHH@Z`). No public record names a static function, so the PDB's
/// procedure record is the only name a linked image's truth has for it; global C++ functions keep their decorated
/// names, which their public records carry. `object_bytes` are the object's own bytes.
fn name_static_cpp_as_procedures(binary: &mut Binary, object_bytes: &[u8]) {
    if binary.format != rampage_loaders::Format::Pe
        || binary.relocated().is_none()
        || !binary.symbols.iter().any(|symbol| symbol.name.starts_with('?'))
    {
        return;
    }
    let procedures = rampage_loaders::pdb::coff_local_procedure_names(object_bytes);
    for symbol in &mut binary.symbols {
        if symbol.name.starts_with('?')
            && let Some(procedure) = procedures.get(&symbol.name)
        {
            symbol.name = procedure_spelling(procedure);
        }
    }
}

/// Names the functions of a COFF object as rows do: C functions without their x86 decoration
/// ([`undecorate_x86_coff`]), static C++ ones by their procedure name ([`name_static_cpp_as_procedures`]). In this
/// order, since a procedure name has no decoration: an underscore it starts with (`__scrt_common_main_seh`) is its own.
fn name_as_rows_do(binary: &mut Binary, object_bytes: &[u8]) {
    undecorate_x86_coff(binary);
    name_static_cpp_as_procedures(binary, object_bytes);
}

/// A COFF object loaded again with its symbols named as a library member's are ([`name_as_rows_do`]), so a single
/// `.obj` and a `.lib` holding it give the same names; `None` for anything else, or an object neither changes (x64
/// without C++ symbols).
fn renamed_coff_object(binary: &Binary) -> Option<Binary> {
    if binary.format != rampage_loaders::Format::Pe || binary.relocated().is_none() {
        return None;
    }
    let cpp = binary.symbols.iter().any(|symbol| symbol.name.starts_with('?'));
    if binary.arch != rampage_arch::Arch::X86 && !cpp {
        return None;
    }
    let bytes = binary.image_bytes();
    let mut object = Binary::from_owned_native_bytes(bytes.to_vec(), binary.arch).ok()?;
    name_as_rows_do(&mut object, bytes);
    Some(object)
}

/// A procedure name as rows and PDB truth spell it: each run of whitespace written `_`, since no row name may hold
/// whitespace (`` `anonymous namespace'::f `` reads as `` `anonymous_namespace'::f ``).
pub fn procedure_spelling(name: &str) -> String {
    name.split_whitespace().collect::<Vec<_>>().join("_")
}

/// One function body of a relocatable object, as rows are made from it: its name, start, the body with every byte
/// a relocation patched (or left unapplied) a wildcard, and the raw bytes.
struct ObjectBody {
    name: String,
    address: u64,
    pattern: Vec<Option<u8>>,
    bytes: Vec<u8>,
}

/// The named functions of `binary`, a relocatable object, each over its symbol size and over the extent discovery
/// found for it, with the relocated fields left out: relocation-exact bodies. Also returns how many named
/// functions the object has.
fn object_bodies(binary: &Binary, extents: &BTreeMap<u64, u64>) -> (usize, Vec<ObjectBody>) {
    let Some(relocated) = binary.relocated() else { return (0, Vec::new()) };
    let functions = rampage_signatures::canonical_functions(binary);
    let big_endian = binary.target().big_endian;
    let mut bodies = Vec::new();
    for symbol in functions.values() {
        let end = symbol.address.saturating_add(symbol.size);
        let discovered = extents.get(&symbol.address).copied().filter(|&found| found != end);
        for end in std::iter::once(end).chain(discovered) {
            let Some(length) = end.checked_sub(symbol.address).filter(|&length| length > 0) else { continue };
            let Some(bytes) = binary.read(symbol.address, length) else { continue };
            let mut body: Vec<Option<u8>> = bytes.iter().copied().map(Some).collect();
            for site in relocated.sites_in(symbol.address.saturating_sub(8)..end) {
                for address in relocated_bytes(site, big_endian) {
                    if let Some(index) = address.checked_sub(symbol.address).filter(|&index| index < length) {
                        body[index as usize] = None;
                    }
                }
            }
            // A field left unapplied holds the object's bytes, which a linked copy does not.
            for &(address, width) in &relocated.unapplied_widths {
                for byte in address..address.saturating_add(u64::from(width)) {
                    if let Some(index) = byte.checked_sub(symbol.address).filter(|&index| index < length) {
                        body[index as usize] = None;
                    }
                }
            }
            bodies.push(ObjectBody {
                name: symbol.name.clone(),
                address: symbol.address,
                pattern: body,
                bytes: bytes.to_vec(),
            });
        }
    }
    (functions.len(), bodies)
}

/// Relocation-exact pattern records for the named functions of `binary`, a relocatable object: each function's
/// bytes with the relocated fields left out, over its symbol size and over the extent discovery found for it.
fn object_patterns(binary: &Binary, extents: &BTreeMap<u64, u64>, lines: &mut Vec<String>) -> usize {
    let (functions, bodies) = object_bodies(binary, extents);
    lines.extend(bodies.iter().filter_map(|body| rampage_signatures::pat_record(&body.name, &body.pattern)));
    functions
}

/// Why a library member's bytes are no object to build signatures from, judged by its format before loading it.
fn member_skip_reason(bytes: &[u8]) -> Option<&'static str> {
    match object::FileKind::parse(bytes) {
        Ok(object::FileKind::CoffImport) => Some("short import object"),
        Ok(
            object::FileKind::Coff | object::FileKind::CoffBig | object::FileKind::MachO64 | object::FileKind::MachO32,
        ) => None,
        Ok(object::FileKind::Elf32 | object::FileKind::Elf64) => None,
        Ok(_) => Some("not an object file"),
        Err(_) if bytes.starts_with(&[0, 0]) && object::read::coff::CoffFile::<&[u8]>::parse(bytes).is_ok() => {
            Some("machine-independent COFF object (aliases only)")
        }
        Err(_) => Some("not an object file"),
    }
}

/// A new database of the named functions of `binary`, under the hash scheme for its architecture.
fn new_database(binary: &Binary, extents: &BTreeMap<u64, u64>) -> SignatureDb {
    SignatureDb::from_binary_with_extents_in_scheme(binary, extents, rampage_signatures::build_scheme(binary.arch))
}

/// A fresh report for a library of `members` members.
fn library_report(members: usize) -> LibrarySignatureReport {
    LibrarySignatureReport {
        arch: None,
        members,
        members_used: 0,
        skipped: BTreeMap::new(),
        functions: 0,
        signatures: 0,
        callee_keys: 0,
        pat_records: 0,
        warnings: Vec::new(),
    }
}

/// What [`each_library_object`] hands its visitor for one member: the analysed object, its discovered extents and
/// the member's selector.
type MemberVisitor<'a> = dyn FnMut(&Project, &BTreeMap<u64, u64>, &str, &[u8]) -> Result<usize, ApiError> + 'a;

/// Loads every relocatable object of the static library at `path` in archive order, named as rows name functions
/// ([`name_as_rows_do`]), analyses it and passes it to `visit`, which
/// returns how many named functions it took (with the member's own bytes); a member giving none is counted as skipped. Members of another
/// architecture than the first one loaded are skipped. Fills `report` and returns the architecture.
fn each_library_object(
    path: &std::path::Path,
    arch: Option<rampage_arch::Arch>,
    cancelled: &dyn Fn() -> bool,
    report: &mut LibrarySignatureReport,
    visit: &mut MemberVisitor<'_>,
) -> Result<Option<rampage_arch::Arch>, ApiError> {
    let load = |source| ApiError::Load { path: path.to_owned(), source };
    let data = rampage_loaders::ar::map(path).map_err(load)?;
    let library = rampage_loaders::ar::read_library(&data, arch).map_err(load)?;
    *report = library_report(library.archive.members.len());
    let mut skipped: BTreeMap<String, usize> = BTreeMap::new();
    let mut skip = |reason: &str| *skipped.entry(reason.to_owned()).or_insert(0) += 1;
    let wanted = arch.or(library.arch);
    let mut chosen: Option<rampage_arch::Arch> = None;
    let mut load_errors = Vec::new();
    for member in library.archive.members.iter().take(MAX_LIBRARY_MEMBERS) {
        if cancelled() {
            return Err(ApiError::Invalid("signature build cancelled; nothing was written".to_owned()));
        }
        let start = usize::try_from(member.offset).unwrap_or(usize::MAX);
        let bytes = data.get(start..start.saturating_add(usize::try_from(member.size).unwrap_or(usize::MAX)));
        let Some(bytes) = bytes else {
            skip("truncated");
            continue;
        };
        if let Some(reason) = member_skip_reason(bytes) {
            skip(reason);
            continue;
        }
        let mut binary = match Binary::open_member(path, member.clone(), wanted) {
            Ok(binary) => binary,
            Err(error) => {
                skip("failed to load");
                if load_errors.len() < 4 {
                    load_errors.push(format!("{}: {error}", member.selector()));
                }
                continue;
            }
        };
        if binary.relocated().is_none() {
            skip("not a relocatable object");
            continue;
        }
        name_as_rows_do(&mut binary, bytes);
        if chosen.is_some_and(|chosen| chosen != binary.arch) {
            skip("another architecture");
            continue;
        }
        chosen = Some(binary.arch);
        let project = Project::new(binary);
        let extents: BTreeMap<u64, u64> = match project.analysis() {
            Ok(analysis) => {
                analysis.program.functions.iter().map(|function| (function.address, function.end())).collect()
            }
            Err(_) => BTreeMap::new(),
        };
        let named = visit(&project, &extents, &member.selector(), bytes)?;
        if named == 0 {
            skip("no named functions");
            continue;
        }
        report.functions += named;
        report.members_used += 1;
    }
    report.skipped = skipped;
    report.warnings.extend(load_errors.into_iter().map(|error| format!("member not loaded: {error}")));
    if library.archive.members.len() > MAX_LIBRARY_MEMBERS {
        report.warnings.push(format!(
            "{} members past the first {MAX_LIBRARY_MEMBERS} were left out",
            library.archive.members.len() - MAX_LIBRARY_MEMBERS
        ));
    }
    Ok(chosen)
}

/// Builds a signature database from every relocatable object in the static library at `path` (an `ar` archive,
/// an MSVC `.lib`, or the `arch` slice of a universal library): masked-hash signatures as for a binary, plus
/// relocation-exact patterns, which leave out exactly the bytes a relocation patched, where the hashes can only
/// mask what an instruction's form says may move (MIPS `%hi`/`%lo` pairs they keep). Members are read in archive
/// order and the result is the same for the same library.
pub fn build_library_signatures(
    path: &std::path::Path,
    arch: Option<rampage_arch::Arch>,
    cancelled: &dyn Fn() -> bool,
) -> Result<LibrarySignatures, ApiError> {
    let mut report = library_report(0);
    let mut database: Option<SignatureDb> = None;
    let mut lines = Vec::new();
    each_library_object(path, arch, cancelled, &mut report, &mut |project, extents, _, _| {
        match &mut database {
            Some(database) => database
                .try_extend_from_binary_with_extents(&project.binary, extents)
                .map_err(|error| ApiError::Invalid(error.to_string()))?,
            None => database = Some(new_database(&project.binary, extents)),
        }
        Ok(object_patterns(&project.binary, extents, &mut lines))
    })?;
    let summary = report.skipped.iter().map(|(reason, count)| format!("{count} {reason}")).collect::<Vec<_>>();
    let Some(mut database) = database else {
        return Err(ApiError::Invalid(format!(
            "no member of {} is a relocatable object rampage loads, so no signatures were built ({} members: {})",
            path.display(),
            report.members,
            summary.join(", ")
        )));
    };
    if report.functions == 0 {
        return Err(ApiError::Invalid(format!(
            "the objects of {} hold no named function with a size, so no signatures were built ({} members: {})",
            path.display(),
            report.members,
            summary.join(", ")
        )));
    }
    // Patterns within the PAT namespace's own bounds, in archive order.
    let mut text = String::new();
    let mut kept = 0;
    for line in &lines {
        if text.len() + line.len() + 8 > rampage_signatures::MAX_PAT_BYTES
            || kept + 2 > rampage_signatures::MAX_PAT_LINES
        {
            report
                .warnings
                .push(format!("{} pattern records past the PAT size bounds were left out", lines.len() - kept));
            break;
        }
        text.push_str(line);
        text.push('\n');
        kept += 1;
    }
    if kept > 0 {
        text.push_str("---\n");
        match rampage_signatures::PatternDb::parse(database.arch(), text.as_bytes()) {
            Ok(patterns) => {
                if let Err(error) = database.set_patterns(Some(patterns)) {
                    report.warnings.push(format!("pattern records not kept: {error}"));
                }
            }
            Err(error) => report.warnings.push(format!("pattern records not kept: {error}")),
        }
    }
    report.arch = Some(database.arch().to_string());
    report.signatures = database.len();
    report.callee_keys = database.callee_keys();
    report.pat_records = database.pat_records();
    Ok(LibrarySignatures { database, report })
}

/// One function body of a static library's member, as the flywheel's deterministic arm takes it (docs/flywheel.md,
/// "The deterministic arm"): named as [`build_library_signatures`] names its rows, with every byte a relocation
/// patched a wildcard.
#[derive(Debug, Clone)]
pub struct LibraryBody {
    /// The member's selector (`library.lib(member.obj)`).
    pub member: String,
    pub name: String,
    /// The function's start within the member's loaded object.
    pub address: u64,
    /// The relocation-exact body: the object's bytes, each byte of a relocated field a wildcard.
    pub pattern: Vec<Option<u8>>,
    /// Each byte's operand class ([`rampage_signatures::operand_classes`] on the object), when the architecture has
    /// them.
    pub classes: Option<Vec<Option<rampage_signatures::OperandClass>>>,
}

/// Every function body of the static library at `path` (see [`LibraryBody`]), over its symbol size and over the
/// extent discovery found for it, in archive order; with the library's architecture and the report of the read.
pub fn library_bodies(
    path: &std::path::Path,
    arch: Option<rampage_arch::Arch>,
    cancelled: &dyn Fn() -> bool,
) -> Result<(Option<rampage_arch::Arch>, Vec<LibraryBody>, LibrarySignatureReport), ApiError> {
    let mut report = library_report(0);
    let mut out = Vec::new();
    let chosen = each_library_object(path, arch, cancelled, &mut report, &mut |project, extents, member, _| {
        let (functions, bodies) = object_bodies(&project.binary, extents);
        let target = project.binary.target();
        let image = rampage_signatures::MaskContext::from_binary(&project.binary);
        for body in bodies {
            let classes = rampage_signatures::operand_classes(&target, &image, &body.bytes, body.address);
            out.push(LibraryBody {
                member: member.to_owned(),
                name: body.name,
                address: body.address,
                pattern: body.pattern,
                classes,
            });
        }
        Ok(functions)
    })?;
    report.arch = chosen.map(|arch| arch.to_string());
    report.pat_records = out.len();
    Ok((chosen, out, report))
}

/// One function body of a static library's member, hashed as the flywheel's hashed arm takes it (docs/flywheel.md,
/// "Hashed rows"): named as [`build_library_signatures`] names its rows, over its symbol size or over the extent
/// discovery found for it.
#[derive(Debug, Clone)]
pub struct LibraryBodyHashes {
    pub name: String,
    /// Scheme 2 over the object as loaded, relocations applied in the loader's layout, with its own image as the
    /// mask context and its own function names for the callee key: what `function build-signatures` records.
    pub loaded: Option<rampage_signatures::BodyHashes>,
    /// Scheme 2 over the object's bytes with every relocated field zero and an empty mask context. A linked copy
    /// hashes the same exactly where scheme 2 masks (zeroes) every field a relocation patched, and its other bytes
    /// are the object's.
    pub zeroed: Option<rampage_signatures::BodyHashes>,
    /// A row of the given PAT namespace names the body, as loaded or zeroed (each with the mask context it is hashed
    /// with).
    pub pattern_named: bool,
    /// The object defines the function as header code: in a COMDAT section any duplicate may satisfy
    /// (`IMAGE_COMDAT_SELECT_ANY`), as compilers emit inline functions and template instances, which every program
    /// compiled with the same header holds too. A `/Gy` function of the library's own source is a COMDAT that
    /// allows no duplicate.
    pub header: bool,
    /// The names of the functions the loaded body branches to, in its callee key's order: empty when it branches to
    /// none or one of them has no name (and so it has no callee key).
    pub callees: Vec<String>,
}

/// The names of the functions a COFF object defines as header code ([`LibraryBodyHashes::header`]), as its
/// symbol table spells them; empty for anything else.
fn coff_header_functions(object_bytes: &[u8]) -> std::collections::BTreeSet<String> {
    use object::{Object, ObjectComdat};
    let Ok(file) = object::File::parse(object_bytes) else { return Default::default() };
    if !matches!(file.format(), object::BinaryFormat::Coff) {
        return Default::default();
    }
    file.comdats()
        .filter(|comdat| comdat.kind() == object::ComdatKind::Any)
        .filter_map(|comdat| comdat.name().ok().map(str::to_owned))
        .collect()
}

/// The external symbols the static library at `path` defines (its archive symbol index), spelled as its members'
/// functions are named: x86 COFF names undecorated ([`undecorate_x86_coff`]), and canonical.
pub fn library_external_names(
    path: &std::path::Path,
    arch: Option<rampage_arch::Arch>,
) -> Result<std::collections::BTreeSet<String>, ApiError> {
    let load = |source| ApiError::Load { path: path.to_owned(), source };
    let data = rampage_loaders::ar::map(path).map_err(load)?;
    let library = rampage_loaders::ar::read_library(&data, arch).map_err(load)?;
    let x86 = arch.or(library.arch) == Some(rampage_arch::Arch::X86);
    Ok(library
        .archive
        .symbols
        .iter()
        .map(|(name, _)| {
            let name = if x86 { rampage_loaders::pdb::undecorated_linkage_name(name, true) } else { name.as_str() };
            rampage_signatures::canonical_name(name).into_owned()
        })
        .collect())
}

/// Every function body of the static library at `path`, hashed both ways [`LibraryBodyHashes`] describes, in archive
/// order; with the library's architecture. `patterns`, when given, is matched against each body
/// ([`LibraryBodyHashes::pattern_named`]).
pub fn library_body_hashes(
    path: &std::path::Path,
    arch: Option<rampage_arch::Arch>,
    patterns: Option<&rampage_signatures::PatternDb>,
    cancelled: &dyn Fn() -> bool,
) -> Result<(Option<rampage_arch::Arch>, Vec<LibraryBodyHashes>), ApiError> {
    let mut report = library_report(0);
    let mut out = Vec::new();
    let chosen = each_library_object(path, arch, cancelled, &mut report, &mut |project, extents, _, bytes| {
        let binary = &project.binary;
        let (functions, bodies) = object_bodies(binary, extents);
        let target = binary.target();
        let image = MaskContext::from_binary(binary);
        let named = rampage_signatures::canonical_functions(binary);
        // Calls to another member's function reach its slot in the `extern` segment, named as the rows name it.
        let externs: BTreeMap<u64, &str> = binary
            .symbols
            .iter()
            .filter(|symbol| symbol.kind == rampage_loaders::SymbolKind::Function && symbol.size == 0)
            .map(|symbol| (symbol.address, symbol.name.as_str()))
            .collect();
        let callee = |address: u64| {
            named.get(&address).map(|symbol| symbol.name.as_str()).or_else(|| externs.get(&address).copied())
        };
        let x86 = binary.arch == rampage_arch::Arch::X86;
        // Spelled as the member's functions are named: a local C++ function by its procedure name, x86 C names
        // undecorated.
        let procedures = rampage_loaders::pdb::coff_local_procedure_names(bytes);
        let header: std::collections::BTreeSet<String> = coff_header_functions(bytes)
            .iter()
            .map(|name| match procedures.get(name).filter(|_| name.starts_with('?')) {
                Some(procedure) => procedure_spelling(procedure),
                None if x86 => rampage_loaders::pdb::undecorated_linkage_name(name, true).to_owned(),
                None => name.clone(),
            })
            .collect();
        let scheme = rampage_signatures::CURRENT_SCHEME;
        for body in bodies {
            let called = std::cell::RefCell::new(Vec::new());
            let recording = |address: u64| {
                let name = callee(address);
                called.borrow_mut().extend(name.map(str::to_owned));
                name
            };
            let loaded = rampage_signatures::body_hashes(scheme, &target, &image, &body.bytes, body.address, recording);
            let callees =
                if loaded.is_some_and(|loaded| loaded.callees.is_some()) { called.into_inner() } else { Vec::new() };
            let zeroed_bytes: Vec<u8> = body.pattern.iter().map(|byte| byte.unwrap_or(0)).collect();
            let empty = MaskContext::default();
            // A zeroed call lands on the next instruction, inside the body: the branches out are the loaded body's.
            let zeroed =
                rampage_signatures::body_hashes(scheme, &target, &empty, &zeroed_bytes, body.address, |_| None).map(
                    |hashes| rampage_signatures::BodyHashes {
                        external_branches: loaded.map_or(hashes.external_branches, |loaded| loaded.external_branches),
                        ..hashes
                    },
                );
            let named = |context: &MaskContext, bytes: &[u8]| {
                patterns.is_some_and(|patterns| {
                    matches!(
                        patterns.match_in(&target, context, bytes, body.address),
                        rampage_signatures::PatternMatch::Unique { .. }
                    )
                })
            };
            let pattern_named = named(&image, &body.bytes) || named(&empty, &zeroed_bytes);
            let header = header.contains(&body.name);
            out.push(LibraryBodyHashes { name: body.name, loaded, zeroed, pattern_named, header, callees });
        }
        Ok(functions)
    })?;
    Ok((chosen, out))
}

#[cfg(test)]
mod x86_coff_tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;

    use rampage_loaders::Binary;
    use rampage_loaders::pdb::{matched_function_records, undecorated_linkage_name};
    use rampage_signatures::{MaskContext, PatternDb};

    use super::{object_patterns, undecorate_x86_coff};

    fn fixture(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/flywheel/pe").join(name)
    }

    /// Rows built from the x86 program object name its functions as the PDB truth of the linked image does, and
    /// match there: `pe_entry` and the static `prog_helper`, not `_pe_entry` and `_prog_helper`.
    #[test]
    fn rows_from_an_x86_object_are_spelled_and_found_as_the_pdb_truth() {
        let mut object = Binary::open(fixture("peprog-x86.obj")).unwrap();
        assert!(object.symbols.iter().any(|symbol| symbol.name == "_pe_entry"));
        undecorate_x86_coff(&mut object);
        let mut lines = Vec::new();
        object_patterns(&object, &BTreeMap::new(), &mut lines);
        let mut text = lines.join("\n");
        text.push_str("\n---\n");
        let patterns = PatternDb::parse(object.arch, text.as_bytes()).unwrap();
        let rows: BTreeSet<&str> =
            patterns.records().iter().flat_map(|record| record.names()).map(|name| name.name.as_str()).collect();
        assert_eq!(rows, BTreeSet::from(["pe_entry", "prog_helper"]));

        let image = Binary::open(fixture("pe-x86.exe")).unwrap();
        let (records, _) = matched_function_records(&image, &fixture("pe-x86.pdb")).unwrap();
        let truth: BTreeMap<&str, u64> = records
            .iter()
            .flat_map(|record| {
                let publics = record.publics.iter().map(|name| undecorated_linkage_name(name, true));
                record.procedures.iter().map(String::as_str).chain(publics).map(|name| (name, record.address))
            })
            .collect();
        for row in &rows {
            assert!(truth.contains_key(row), "{row} is no name the PDB gives");
        }
        let context = MaskContext::from_binary(&image);
        let target = image.target();
        let entry = records.iter().find(|record| record.address == truth["pe_entry"]).unwrap();
        let body = image.read(entry.address, entry.size.unwrap()).unwrap();
        assert_eq!(patterns.identify_in(&target, &context, body, entry.address), Some("pe_entry"));
    }

    const HIDDEN: &str = "`anonymous_namespace'::hidden_scale";

    /// Every name a database answers with, from its JSON (hash entries) and its pattern records.
    fn database_names(database: &rampage_signatures::SignatureDb) -> (String, BTreeSet<String>) {
        let rows = database
            .patterns()
            .map(|patterns| {
                patterns.records().iter().flat_map(|record| record.names()).map(|name| name.name.clone()).collect()
            })
            .unwrap_or_default();
        (database.to_json(), rows)
    }

    /// A `.lib` names its anonymous-namespace function by the procedure name and makes a pattern row for it; the
    /// same member as a single `.obj` gives the same name, as does the x86 program object its undecorated C names.
    #[test]
    fn libraries_and_single_objects_name_static_cpp_functions_by_their_procedure() {
        for arch in ["x64", "x86"] {
            let built =
                super::build_library_signatures(&fixture(&format!("pelib-{arch}.lib")), None, &|| false).unwrap();
            let (json, rows) = database_names(&built.database);
            assert!(json.contains(HIDDEN), "{arch}: no hash entry names it");
            assert!(rows.contains(HIDDEN), "{arch}: no pattern row names it: {rows:?}");
            assert!(!json.contains("?hidden_scale@"), "{arch}: the decorated name is gone");

            let object = crate::Project::new(Binary::open(fixture(&format!("pelibxx-{arch}.obj"))).unwrap());
            let json = object.build_signatures().to_json();
            assert!(json.contains(HIDDEN) && !json.contains("?hidden_scale@"), "{arch}: the single object");
            assert!(json.contains("?scale@pe@@"), "{arch}: global C++ names stay decorated");
        }
        let program = crate::Project::new(Binary::open(fixture("peprog-x86.obj")).unwrap());
        let json = program.build_signatures().to_json();
        assert!(json.contains("\"pe_entry\"") && !json.contains("_pe_entry"), "x86 C names are undecorated");
    }

    /// A static C++ function's procedure name is taken as it is, its own underscores with it; a C function's symbol
    /// loses the one x86 adds.
    #[test]
    fn a_static_function_keeps_the_underscores_of_its_own_name() {
        let object = crate::Project::new(Binary::open(fixture("pestatic-x86.obj")).unwrap());
        let json = object.build_signatures().to_json();
        for name in ["\"__own_underscores\"", "\"__c_underscores\"", "\"pe_static\""] {
            assert!(json.contains(name), "{name} is missing: {json}");
        }
    }

    /// Without CodeView a static C++ function has no procedure name to take, and keeps its decorated symbol.
    #[test]
    fn a_library_without_codeview_keeps_decorated_static_names() {
        for arch in ["x64", "x86"] {
            let built =
                super::build_library_signatures(&fixture(&format!("pelibxx-nodebug-{arch}.lib")), None, &|| false)
                    .unwrap();
            let (json, _) = database_names(&built.database);
            assert!(json.contains("?hidden_scale@?A0x"), "{arch}");
            assert!(!json.contains(HIDDEN), "{arch}");
        }
    }

    #[test]
    fn x64_objects_keep_their_names() {
        let mut object = Binary::open(fixture("peprog-x64.obj")).unwrap();
        let before: Vec<String> = object.symbols.iter().map(|symbol| symbol.name.clone()).collect();
        undecorate_x86_coff(&mut object);
        assert_eq!(object.symbols.iter().map(|symbol| symbol.name.clone()).collect::<Vec<_>>(), before);
    }
}
