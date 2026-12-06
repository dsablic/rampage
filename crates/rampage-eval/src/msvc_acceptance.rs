//! `rampage-eval pe-names`: one PE's PDB truth beside the names rampage's identification gives it, for the Windows
//! corpus acceptance (docs/plans/2026-12-06-windows-corpus.md, slice 4; `tools/flywheel/msvc_acceptance.py` reads
//! the output). The PE is analysed as it is: rampage opens no PDB unless named, so the PE stands in for its stripped
//! copy, and its PDB is read only for truth.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use rampage_api::flywheel::{TruthFunction, pdb_record_truth};
use rampage_api::{FunctionsQuery, Packs, Project};
use rampage_arch::Arch;
use rampage_loaders::Binary;
use serde::Serialize;

#[derive(Serialize)]
struct Report {
    arch: String,
    /// Imported DLLs, lower case: the runtime the PE links (`/MD` imports `vcruntime140.dll` and the UCRT).
    dlls: Vec<String>,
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
    size: Option<u64>,
    /// Truth's canonical name and its other public names (any of them is correct), as the flywheel's PDB truth
    /// spells them.
    name: String,
    aliases: Vec<String>,
    /// Whether procedure (debug) records name it; public-only functions are assembly or linker thunks.
    procedure: bool,
    /// File names (lower case) the function's modules were linked from: an object, or the archive it is a member of.
    objects: Vec<String>,
    /// Module names of the function's procedure records, or of its section contribution.
    modules: Vec<String>,
    discovered: bool,
    /// The name identification gave it, if any.
    got: Option<String>,
    correct: bool,
}

#[derive(Serialize)]
struct Named {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    address: u64,
    name: String,
    /// The module and file (lower case) of the section contribution holding the address, if any: a runtime
    /// archive for an exception-handling funclet of runtime code, which the PDB lists as no function.
    module: Option<String>,
    object: Option<String>,
}

fn file_name(path: &str) -> String {
    path.rsplit(['/', '\\']).next().unwrap_or(path).to_ascii_lowercase()
}

pub fn run(pe: &Path, pdb: &Path) -> Result<ExitCode, String> {
    let binary = Binary::open(pe).map_err(|error| format!("{}: {error}", pe.display()))?;
    let (records, mut contributions, _) =
        rampage_loaders::pdb::matched_function_records_and_contributions(&binary, pdb)
            .map_err(|error| format!("{}: {error}", pdb.display()))?;
    let x86 = binary.arch == Arch::X86;
    let arch = binary.arch.to_string();
    let mut dlls: Vec<String> =
        binary.imports.iter().filter_map(|import| import.library.as_deref()).map(str::to_ascii_lowercase).collect();
    dlls.sort();
    dlls.dedup();
    let project = Project::new(binary);
    // Only the bundled databases: never a pack from the environment.
    project.set_packs(Arc::new(Packs::default()));
    let mut starts: Vec<u64> = Vec::new();
    loop {
        let query = FunctionsQuery { name_contains: None, offset: Some(starts.len()), limit: Some(10_000) };
        let page = project.functions(&query).map_err(|error| format!("{}: {error}", pe.display()))?;
        let done = page.items.is_empty() || starts.len() + page.items.len() >= page.total;
        starts.extend(page.items.iter().map(|row| row.address));
        if done {
            break;
        }
    }
    starts.sort_unstable();
    starts.dedup();
    let application =
        project.identify_functions(None, true, false).map_err(|error| format!("{}: {error}", pe.display()))?;
    let mut names: BTreeMap<u64, String> =
        application.matches.into_iter().map(|matched| (matched.address, matched.name)).collect();
    contributions.sort_by_key(|contribution| contribution.address);
    let mut functions = Vec::new();
    for record in &records {
        let Some(TruthFunction { name, aliases, .. }) = pdb_record_truth(record, String::new(), x86) else {
            continue;
        };
        let got = names.remove(&record.address);
        let correct = got.as_deref().is_some_and(|got| got == name || aliases.iter().any(|alias| alias == got));
        let mut objects: Vec<String> = record.objects.iter().map(|object| file_name(object)).collect();
        let mut modules: Vec<String> = record.modules.iter().cloned().collect();
        if let Some((module, object)) = &record.contributor
            && record.procedures.is_empty()
        {
            objects.push(file_name(object));
            modules.push(module.clone());
        }
        objects.sort();
        objects.dedup();
        functions.push(Function {
            address: record.address,
            size: record.size,
            name,
            aliases,
            procedure: !record.procedures.is_empty(),
            objects,
            modules,
            discovered: starts.binary_search(&record.address).is_ok(),
            got,
            correct,
        });
    }
    let report = Report {
        arch,
        dlls,
        functions,
        spurious: names
            .into_iter()
            .map(|(address, name)| {
                let holder = contributions
                    .partition_point(|contribution| contribution.address <= address)
                    .checked_sub(1)
                    .map(|index| &contributions[index])
                    .filter(|contribution| address < contribution.address + contribution.size);
                Named {
                    address,
                    name,
                    module: holder.map(|contribution| contribution.module.clone()),
                    object: holder.map(|contribution| file_name(&contribution.object)),
                }
            })
            .collect(),
        discovered: starts.len(),
        warnings: application.warnings,
    };
    println!("{}", serde_json::to_string(&report).map_err(|error| error.to_string())?);
    Ok(ExitCode::SUCCESS)
}
