//! `rampage-eval pe-names`: one PE's PDB truth beside the names rampage's identification gives it, for the Windows
//! corpus acceptance (docs/plans/2026-12-06-windows-corpus.md, slice 4; `tools/flywheel/msvc_acceptance.py` reads
//! the output). The PE is analysed as it is: rampage opens no PDB unless named, so the PE stands in for its stripped
//! copy, and its PDB is read only for truth.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use rampage_api::flywheel::pdb_record_truth;
use rampage_api::{FunctionsQuery, Packs, Project};
use rampage_arch::Arch;
use rampage_loaders::Binary;
use rampage_loaders::pdb::PdbPlacement;
use serde::Serialize;

#[derive(Serialize)]
struct Report {
    arch: String,
    /// Imported DLLs, lower case: the runtime the PE links (`/MD` imports `vcruntime140.dll` and the UCRT).
    dlls: Vec<String>,
    /// Whether the PE has a CLR (.NET) header: managed code, which these rows never cover.
    clr: bool,
    /// Every function the PDB names, with what rampage named it.
    functions: Vec<Function>,
    /// Names identification gave where the PDB has no function.
    spurious: Vec<Named>,
    /// Functions discovery found.
    discovered: usize,
    warnings: Vec<String>,
}

#[derive(Serialize)]
struct Function {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    address: u64,
    /// The longest procedure record's length; `None` when only public records name the function.
    size: Option<u64>,
    /// The length of the function discovery found here, if any.
    discovered_size: Option<u64>,
    /// Truth's canonical name and its other public names (any of them is correct), as the flywheel's PDB truth
    /// spells them.
    name: String,
    aliases: Vec<String>,
    /// Whether procedure (debug) records name it; public-only functions are assembly or linker thunks.
    procedure: bool,
    /// File names (lower case) the function's modules were linked from: an object, or the archive it is a member
    /// of; for a function only publics name, the file of the section contribution holding it.
    objects: Vec<String>,
    /// Module names of the function's procedure records, or of its section contribution.
    modules: Vec<String>,
    discovered: bool,
    /// The name identification gave it, if any.
    got: Option<String>,
    correct: bool,
    /// With `--explain`: how the name was given.
    #[serde(skip_serializing_if = "Option::is_none")]
    explain: Option<Explained>,
}

/// How identification gave one name (`pe-names --explain`).
#[derive(Serialize, Clone)]
struct Explained {
    /// The database that named it (`rampage-builtin`, or the call graph).
    source: String,
    /// For the bundled corpus database: `masked`, `callees` or `unknown` (a PAT row, or a name the lookup could not
    /// attribute).
    #[serde(skip_serializing_if = "Option::is_none")]
    via: Option<rampage_signatures::MatchVia>,
    /// The body's masked hash and callee key (lowercase hex), if it has them.
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    callee_key: Option<String>,
    /// The length of the body identification hashed.
    #[serde(skip_serializing_if = "Option::is_none")]
    hashed_size: Option<u64>,
    /// How many direct branches and calls the body makes to targets outside itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    external_branches: Option<usize>,
}

#[derive(Serialize)]
struct Named {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    address: u64,
    name: String,
    /// The module and file (lower case) of the section contribution holding the address, if any.
    module: Option<String>,
    object: Option<String>,
    /// Code labels (`S_LABEL32`) the PDB gives the address, such as an exception funclet's name.
    labels: Vec<String>,
    /// Whether the name is one of `labels` (see `label_names`).
    correct: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    explain: Option<Explained>,
}

fn file_name(path: &str) -> String {
    path.rsplit(['/', '\\']).next().unwrap_or(path).to_ascii_lowercase()
}

fn has_clr_header(binary: &Binary) -> bool {
    use object::read::pe::{ImageNtHeaders, PeFile32, PeFile64};
    fn clr<H: ImageNtHeaders>(file: &object::read::pe::PeFile<'_, H>) -> bool {
        file.data_directory(object::pe::IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR)
            .is_some_and(|directory| directory.virtual_address.get(object::LittleEndian) != 0)
    }
    let bytes = binary.image_bytes();
    PeFile64::parse(bytes)
        .map(|file| clr(&file))
        .or_else(|_| PeFile32::parse(bytes).map(|file| clr(&file)))
        .unwrap_or(false)
}

/// Whether a code label is `name`: a funclet label ends in its index (`$0`), which identification's names lack, and
/// x86 labels carry the C leading underscore (`__ehhandler$f` for `_ehhandler$f`).
fn label_names(label: &str, name: &str, x86: bool) -> bool {
    fn without_index(text: &str) -> &str {
        match text.rsplit_once('$') {
            Some((head, index)) if !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit()) => head,
            _ => text,
        }
    }
    let (label, name) = (without_index(label), without_index(name));
    label == name || (x86 && label.strip_prefix('_') == Some(name))
}

/// The module and file the placement gives `address`, file name lower case.
fn placed(placement: &PdbPlacement, address: u64) -> Option<(String, String)> {
    placement.module_at(address).map(|(module, object)| (module.clone(), file_name(object)))
}

/// The bundled database of `binary`'s architecture with `entry`'s hash rows in place of the bundled hashed arm's.
fn with_hash_entry(binary: &Binary, entry: &Path) -> Result<rampage_signatures::SignatureDb, String> {
    let repo = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let source = crate::bundle::load_source(&repo)?;
    let text = std::fs::read_to_string(entry).map_err(|error| format!("{}: {error}", entry.display()))?;
    let entry: crate::bundle::BundledEntry =
        serde_json::from_str(&text).map_err(|error| format!("{}: {error}", entry.display()))?;
    let arch = binary.arch.to_string();
    let mut database = rampage_signatures::bundled_ref(binary.arch).ok_or("no bundled database")?.clone();
    database.remove_hash_rows(&source.hashes(&arch)?)?;
    if let Some(rows) = entry.hashes.get(&arch) {
        database.insert_hash_rows(&database.absent_hash_rows(rows))?;
    }
    Ok(database)
}

pub fn run(pe: &Path, pdb: &Path, explain: bool, hash_entry: Option<&Path>) -> Result<ExitCode, String> {
    let binary = Binary::open(pe).map_err(|error| format!("{}: {error}", pe.display()))?;
    let (records, placement, _) = rampage_loaders::pdb::matched_function_records_and_placement(&binary, pdb)
        .map_err(|error| format!("{}: {error}", pdb.display()))?;
    let x86 = binary.arch == Arch::X86;
    let arch = binary.arch.to_string();
    let clr = has_clr_header(&binary);
    let mut dlls: Vec<String> =
        binary.imports.iter().filter_map(|import| import.library.as_deref()).map(str::to_ascii_lowercase).collect();
    dlls.sort();
    dlls.dedup();
    let project = Project::new(binary);
    // Only the bundled databases: never a pack from the environment.
    project.set_packs(Arc::new(Packs::default()));
    let mut extents: BTreeMap<u64, u64> = BTreeMap::new();
    loop {
        let query = FunctionsQuery { offset: Some(extents.len()), limit: Some(10_000), ..FunctionsQuery::default() };
        let page = project.functions(&query).map_err(|error| format!("{}: {error}", pe.display()))?;
        let done = page.items.is_empty() || extents.len() + page.items.len() >= page.total;
        extents.extend(page.items.iter().map(|row| (row.address, row.size)));
        if done {
            break;
        }
    }
    let custom = hash_entry.map(|entry| with_hash_entry(&project.binary, entry)).transpose()?;
    let application = project
        .identify_functions(custom.as_ref(), custom.is_none(), false)
        .map_err(|error| format!("{}: {error}", pe.display()))?;
    let explained =
        if explain { explanations(&project, &application.matches, custom.as_ref())? } else { BTreeMap::new() };
    let mut names: BTreeMap<u64, String> =
        application.matches.into_iter().map(|matched| (matched.address, matched.name)).collect();
    let mut functions = Vec::new();
    for record in &records {
        let Some(truth) = pdb_record_truth(record, String::new(), x86) else {
            continue;
        };
        let got = names.remove(&record.address);
        let correct = got.as_deref().is_some_and(|got| truth.is_named(got));
        let mut objects: Vec<String> = record.objects.iter().map(|object| file_name(object)).collect();
        let mut modules: Vec<String> = record.modules.iter().cloned().collect();
        if record.procedures.is_empty()
            && let Some((module, object)) = placed(&placement, record.address)
        {
            objects.push(object);
            modules.push(module);
        }
        objects.sort();
        objects.dedup();
        functions.push(Function {
            address: record.address,
            size: record.size,
            discovered_size: extents.get(&record.address).copied(),
            name: truth.name,
            aliases: truth.aliases,
            procedure: !record.procedures.is_empty(),
            objects,
            modules,
            discovered: extents.contains_key(&record.address),
            got,
            correct,
            explain: explained.get(&record.address).cloned(),
        });
    }
    let spurious = names
        .into_iter()
        .map(|(address, name)| {
            let holder = placed(&placement, address);
            let labels: Vec<String> =
                placement.labels.get(&address).map(|labels| labels.iter().cloned().collect()).unwrap_or_default();
            let correct = labels.iter().any(|label| label_names(label, &name, x86));
            Named {
                address,
                name,
                module: holder.as_ref().map(|(module, _)| module.clone()),
                object: holder.map(|(_, object)| object),
                labels,
                correct,
                explain: explained.get(&address).cloned(),
            }
        })
        .collect();
    let report =
        Report { arch, dlls, clr, functions, spurious, discovered: extents.len(), warnings: application.warnings };
    println!("{}", serde_json::to_string(&report).map_err(|error| error.to_string())?);
    Ok(ExitCode::SUCCESS)
}

/// For each match, how it was given ([`Explained`]): the bundled corpus database's lookup explained with every name
/// identification gave as the callee names.
fn explanations(
    project: &Project,
    matches: &[rampage_api::SignatureMatch],
    custom: Option<&rampage_signatures::SignatureDb>,
) -> Result<BTreeMap<u64, Explained>, String> {
    let binary = &project.binary;
    let extents = project.identification_extents().map_err(|error| error.to_string())?;
    let (database, source) = match custom {
        Some(custom) => (Some(custom), rampage_api::USER_SIGNATURES),
        None => (rampage_signatures::bundled_ref(binary.arch), rampage_api::packs::BUILTIN_PACK),
    };
    let target = binary.target();
    let image = rampage_signatures::MaskContext::from_binary(binary);
    let callees: BTreeMap<u64, String> =
        matches.iter().map(|matched| (matched.address, matched.name.clone())).collect();
    let mut out = BTreeMap::new();
    for matched in matches {
        let mut explained = Explained {
            source: matched.source.clone(),
            via: None,
            key: None,
            callee_key: None,
            hashed_size: None,
            external_branches: None,
        };
        let body = extents.get(&matched.address).and_then(|&size| binary.read(matched.address, size));
        if let (Some(database), Some(body)) = (database.filter(|_| matched.source == source), body) {
            let diagnostics = database.explain_in(&target, &image, body, matched.address, &callees);
            explained.via = Some(diagnostics.via);
            explained.key = diagnostics.body_hash;
            explained.callee_key = diagnostics.callee_key;
            explained.hashed_size = Some(body.len() as u64);
            explained.external_branches = Some(diagnostics.external_target_count);
        }
        out.insert(matched.address, explained);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::label_names;

    #[test]
    fn funclet_labels_match_without_index_or_x86_underscore() {
        assert!(label_names("__unwindfunclet$?f@@YAXXZ$0", "_unwindfunclet$?f@@YAXXZ", true));
        assert!(label_names("__ehhandler$_wmain", "_ehhandler$_wmain", true));
        assert!(label_names("_ehhandler$f", "_ehhandler$f", false));
        // Only x86 decorates C names with an underscore.
        assert!(!label_names("__ehhandler$f", "_ehhandler$f", false));
        // Another function's handler is wrong.
        assert!(!label_names("__ehhandler$_wmain", "_ehhandler$?getDecoratedName@UnDecorator@@CA?AVDName@@XZ", true));
        // A `$` that ends no index stays.
        assert!(!label_names("f$a", "f", true));
    }
}
