//! `diff_builds`: compares this binary with another build of the same architecture. Functions are paired by the matcher
//! `transfer_annotations` uses ([`crate::build_match`]); what it leaves is paired by a name given here that is a symbol
//! there, and by the same address where the body is the same too. Then imports and strings are diffed.
//! Hash equality is signature-level (same instructions after masking addresses), not semantic equivalence.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use rampage_loaders::{Binary, ImageAt};
use rampage_signatures::FunctionHash;
use serde_json::{Value, json};

use super::registry::{Workflow, WorkflowOptions};
use super::{
    Confidence, Finding, ReportLimits, ReportTarget, Section, WorkflowReport, classify, is_default_name, quote,
};
use crate::build_match::{Ambiguity, MatchMethod, Side, match_sides};
use crate::tools::Group;
use crate::{ApiError, FileOffset, Project};

/// Strings shorter than this are too common to be worth diffing.
const MIN_DIFF_STRING: usize = 6;
/// Changed functions suggested for side-by-side decompilation.
const SUGGESTED_FUNCTIONS: usize = 2;

struct Function {
    address: u64,
    name: String,
    hash: Option<FunctionHash>,
    size: u64,
}

impl Function {
    fn named(&self) -> bool {
        !is_default_name(&self.name, self.address)
    }
}

/// Every discovered function, in the order `side` has them.
fn inventory(project: &Project, side: &Side) -> Vec<Function> {
    side.functions
        .iter()
        .map(|function| Function {
            address: function.address,
            name: project.function_name(function.address),
            hash: function.masked,
            size: function.size,
        })
        .collect()
}

/// What paired two functions.
#[derive(Clone, Copy)]
enum PairedBy {
    Matcher(MatchMethod),
    /// The name an analyst gave one of them, which is a symbol of the other build.
    Name,
    /// The same address, with the same masked hash or the same bytes.
    Address,
}

impl PairedBy {
    fn name(self) -> &'static str {
        match self {
            PairedBy::Matcher(method) => method.name(),
            PairedBy::Name => "given_name",
            PairedBy::Address => "same_address",
        }
    }

    /// How sure it is that these are two versions of one function.
    fn confidence(self) -> f64 {
        match self {
            PairedBy::Matcher(method) => method.confidence(),
            PairedBy::Name => MatchMethod::SymbolName.confidence(),
            PairedBy::Address => MatchMethod::MaskedHash.confidence(),
        }
    }

    /// What the two have in common, to follow "`a` and `b` share".
    fn shared(self) -> &'static str {
        match self {
            PairedBy::Matcher(MatchMethod::ExactBytes) => "bytes found once in each build",
            PairedBy::Matcher(MatchMethod::SymbolName) | PairedBy::Name => "a name found once in each build",
            PairedBy::Matcher(MatchMethod::MaskedHash) => "a masked hash found once in each build",
            PairedBy::Matcher(MatchMethod::UniqueString) => "a string no other function uses",
            PairedBy::Matcher(MatchMethod::CallGraph) => "their place in the call graph",
            PairedBy::Matcher(MatchMethod::CallPosition) => "their position among a matched caller's calls",
            PairedBy::Matcher(MatchMethod::Neighbourhood) => "the same matched callers and callees",
            PairedBy::Address => "their address",
        }
    }
}

/// Two functions taken for one, by their places in the inventories.
struct Pair {
    base: usize,
    new: usize,
    by: PairedBy,
    /// Their bytes or masked hashes are the same.
    unchanged: bool,
}

/// Names that occur exactly once, so a name pairs exactly one function per side.
fn unique_names<'a>(functions: &'a [Function], paired: &BTreeSet<usize>) -> HashMap<&'a str, usize> {
    let mut counts: HashMap<&str, (usize, usize)> = HashMap::new();
    let unpaired = functions.iter().enumerate().filter(|(index, _)| !paired.contains(index));
    for (index, function) in unpaired.filter(|(_, function)| function.named()) {
        counts.entry(&function.name).or_insert((0, index)).0 += 1;
    }
    counts.into_iter().filter(|(_, (count, _))| *count == 1).map(|(name, (_, index))| (name, index)).collect()
}

/// Adds the pairs the matcher does not look for to `pairs`, those it made. Sorted by their place here.
fn pair_up(here: &Project, other: &Project, base: &[Function], new: &[Function], mut pairs: Vec<Pair>) -> Vec<Pair> {
    let mut paired_base: BTreeSet<usize> = pairs.iter().map(|pair| pair.base).collect();
    let mut paired_new: BTreeSet<usize> = pairs.iter().map(|pair| pair.new).collect();

    let new_names = unique_names(new, &paired_new);
    let named: Vec<(usize, usize)> = unique_names(base, &paired_base)
        .into_iter()
        .filter_map(|(name, index)| new_names.get(name).map(|&other| (index, other)))
        .collect();
    for (index, other_index) in named {
        paired_base.insert(index);
        paired_new.insert(other_index);
        let unchanged = base[index].hash.is_some() && base[index].hash == new[other_index].hash;
        pairs.push(Pair { base: index, new: other_index, by: PairedBy::Name, unchanged });
    }

    // Bodies too small to match on their own, or that recur (small stubs), still pair when the same address holds the
    // same one on both sides; without this, diffing a file against itself would report added and removed functions.
    let new_by_address: HashMap<u64, usize> = new
        .iter()
        .enumerate()
        .filter(|(index, _)| !paired_new.contains(index))
        .map(|(index, function)| (function.address, index))
        .collect();
    for (index, function) in base.iter().enumerate().filter(|(index, _)| !paired_base.contains(index)) {
        let Some(&other_index) = new_by_address.get(&function.address) else { continue };
        let counterpart = &new[other_index];
        let same_hash = function.hash.is_some() && function.hash == counterpart.hash;
        if same_hash || same_bytes(here, other, function, counterpart) {
            pairs.push(Pair { base: index, new: other_index, by: PairedBy::Address, unchanged: true });
        }
    }
    pairs.sort_unstable_by_key(|pair| pair.base);
    pairs
}

fn same_bytes(here: &Project, other: &Project, a: &Function, b: &Function) -> bool {
    a.size != 0
        && a.size == b.size
        && here.binary.read(a.address, a.size).is_some_and(|bytes| other.binary.read(b.address, b.size) == Some(bytes))
}

/// The ambiguity each unpaired function was left in, by address.
fn left_ambiguous(ambiguities: &[Ambiguity], here: impl Fn(&Ambiguity) -> &[u64]) -> HashMap<u64, &Ambiguity> {
    let mut found = HashMap::new();
    for ambiguity in ambiguities {
        for &address in here(ambiguity) {
            found.entry(address).or_insert(ambiguity);
        }
    }
    found
}

/// How often each name occurs.
fn name_counts(functions: &[Function]) -> HashMap<&str, usize> {
    let mut counts = HashMap::new();
    for function in functions {
        *counts.entry(function.name.as_str()).or_default() += 1;
    }
    counts
}

/// Why `function` stayed unpaired, given how often its name occurs on its own side (`here`) and the other (`there`).
fn unpaired(
    function: &Function,
    here: usize,
    there: usize,
    fits: Option<(usize, usize, &str)>,
) -> (Confidence, String) {
    let name = &function.name;
    if let Some((on_this_side, on_the_other, reason)) = fits {
        let observation = format!(
            "`{name}` is one of {on_this_side} functions that could be any of {on_the_other} in the other build \
             ({reason}), so none was picked"
        );
        return (Confidence::Low, observation);
    }
    if !function.named() {
        let observation = format!("unnamed `{name}` has no counterpart; it may be a changed function");
        return (Confidence::Low, observation);
    }
    if there == 0 {
        return (Confidence::Medium, format!("`{name}` has no counterpart by name, body or calls"));
    }
    let times = |count: usize| if count == 1 { "once".to_owned() } else { format!("{count} times") };
    let observation = format!(
        "`{name}` occurs {} here and {} in the other build, so the name cannot pair it, and nothing else \
         did",
        times(here),
        times(there)
    );
    (Confidence::Low, observation)
}

fn imports(binary: &Binary) -> BTreeSet<(String, String)> {
    binary
        .imports
        .iter()
        .map(|import| (import.library.as_deref().unwrap_or("").to_ascii_lowercase(), import.name.clone()))
        .collect()
}

fn strings(project: &Project) -> BTreeMap<String, u64> {
    project
        .scanned_strings()
        .iter()
        .filter(|found| found.text.chars().count() >= MIN_DIFF_STRING)
        .map(|found| (found.text.clone(), found.address))
        .collect()
}

#[derive(serde::Deserialize, schemars::JsonSchema)]
struct DiffBuildsArgs {
    /// File path of the other build to compare with (same architecture); "added" means only in that build.
    other: String,
    /// File offset of an embedded image in `other`, as image_offset is for `path`.
    #[serde(default)]
    other_image_offset: Option<FileOffset>,
    /// With other_image_offset, the embedded image's length in bytes; defaults to the extent its headers give.
    #[serde(default)]
    other_image_length: Option<FileOffset>,
    /// Findings per report section (default 25, at most 200); a cut section says so.
    max_per_section: Option<usize>,
}

pub struct DiffBuilds;

impl Workflow for DiffBuilds {
    fn name(&self) -> &'static str {
        "diff_builds"
    }

    fn summary(&self) -> &'static str {
        "Compare with another build (--other): matched, changed, added and removed functions"
    }

    fn description(&self) -> &'static str {
        "Compare this binary with another build of the same architecture: functions paired by name, bytes, masked \
         hash, strings and calls (stripped builds too) into identical, changed, hash-matched, not compared, added \
         and removed, plus import and string differences. Hash equality is signature-level, not semantic \
         equivalence. image_offset picks an embedded image in `path`, other_image_offset one in `other`."
    }

    fn group(&self) -> Group {
        Group::Core
    }

    fn input_schema(&self) -> Value {
        crate::tools::schema::<DiffBuildsArgs>()
    }

    fn options(&self, input: Value) -> Result<WorkflowOptions, String> {
        let args: DiffBuildsArgs = crate::tools::arguments(input)?;
        let offset = args.other_image_offset.map(|offset| offset.0);
        let length = args.other_image_length.map(|length| length.0);
        let other_image = match (offset, length) {
            (Some(offset), length) => Some(ImageAt::new(offset, length)),
            (None, Some(_)) => return Err("`other_image_length` needs `other_image_offset`".to_owned()),
            (None, None) => None,
        };
        Ok(WorkflowOptions {
            limits: ReportLimits::checked(args.max_per_section)?,
            other: Some(args.other.into()),
            other_image,
            ..WorkflowOptions::default()
        })
    }

    fn compares(&self) -> bool {
        true
    }

    fn run(&self, project: &Project, options: &WorkflowOptions) -> Result<WorkflowReport, ApiError> {
        let other =
            options.other.as_deref().ok_or_else(|| ApiError::Invalid("diff_builds needs `other`".to_owned()))?;
        project.diff_builds_image(other, options.other_image, options.limits)
    }
}

impl Project {
    /// Compares this binary (the base) with the build at `other_path` (the new one): "added" means present only
    /// in the other build, "removed" only in this one.
    pub fn diff_builds(&self, other_path: &Path, limits: ReportLimits) -> Result<WorkflowReport, ApiError> {
        self.diff_builds_image(other_path, None, limits)
    }

    /// [`Project::diff_builds`] against the executable embedded in `other_path` at `other_image`, or the whole
    /// file without one.
    pub fn diff_builds_image(
        &self,
        other_path: &Path,
        other_image: Option<ImageAt>,
        limits: ReportLimits,
    ) -> Result<WorkflowReport, ApiError> {
        let other = self.open_peer_image(other_path, other_image)?;
        // Suggested steps on the other build name its image too, so they open what was compared.
        let mut other_target = json!({ "path": other_path.display().to_string() });
        if let Some(image) = other_image.filter(|image| !image.is_whole_file()) {
            other_target["image_offset"] = json!(format!("{:#x}", image.offset()));
            if let Some(length) = image.length() {
                other_target["image_length"] = json!(length);
            }
        }
        let on_other = |at: &str| {
            let mut arguments = other_target.clone();
            arguments["at"] = json!(at);
            arguments
        };
        let mut report = WorkflowReport::new("diff_builds", self);
        let other_target = ReportTarget::of(&other);
        if report.target.as_ref().is_some_and(|target| target.sha256 == other_target.sha256) {
            report.summary.push("The two images are byte-identical (same SHA-256).".to_owned());
        }
        report.other = Some(other_target);

        let (base_side, new_side) = (Side::of(self)?, Side::of(&other)?);
        let matching = match_sides(&base_side, &new_side);
        let base = inventory(self, &base_side);
        let new = inventory(&other, &new_side);
        let hashed = base.iter().chain(&new).filter(|function| function.hash.is_some()).count();
        if hashed == 0 {
            report.limitation(format!(
                "Masked hashing does not support {}; functions are paired without it, and only identical bytes show a \
                 body as unchanged.",
                self.binary.arch
            ));
        }
        if matching.round_limited {
            report.limitation("Matching stopped at its round limit; some functions may be left unpaired.");
        }

        let places = |functions: &[Function]| -> HashMap<u64, usize> {
            functions.iter().enumerate().map(|(index, function)| (function.address, index)).collect()
        };
        let (base_places, new_places) = (places(&base), places(&new));
        let matched = matching
            .matches
            .iter()
            .map(|pair| Pair {
                base: base_places[&pair.old],
                new: new_places[&pair.new],
                by: PairedBy::Matcher(pair.method),
                unchanged: !pair.changed,
            })
            .collect();
        let pairs = pair_up(self, &other, &base, &new, matched);
        let paired_base: BTreeSet<usize> = pairs.iter().map(|pair| pair.base).collect();
        let paired_new: BTreeSet<usize> = pairs.iter().map(|pair| pair.new).collect();

        let mut identical = Section::new("Identical functions", limits);
        let mut changed = Section::new("Changed functions", limits);
        let mut rehomed = Section::new("Functions matched by hash", limits);
        let mut uncompared = Section::new("Functions matched, bodies not compared", limits);
        let mut changed_pairs = Vec::new();
        for pair in &pairs {
            let (a, b) = (&base[pair.base], &new[pair.new]);
            let place = format!("{:#x} -> {:#x}", a.address, b.address);
            let paired_by = format!("paired by {} (confidence {})", pair.by.name(), pair.by.confidence());
            if pair.unchanged || same_bytes(self, &other, a, b) {
                let evidence = [place, format!("{} bytes", b.size), paired_by];
                if a.name == b.name {
                    let (confidence, what) = if same_bytes(self, &other, a, b) {
                        (Confidence::Observed, "is byte-identical")
                    } else {
                        (Confidence::High, "has the same masked hash")
                    };
                    let observation = format!("`{}` {what}", a.name);
                    identical.push(
                        Finding::new("identify_functions", confidence, observation).at(a.address).evidence(evidence),
                    );
                } else {
                    let observation = format!("`{}` and `{}` share {}", a.name, b.name, pair.by.shared());
                    rehomed.push(
                        Finding::new("identify_functions", Confidence::Medium, observation)
                            .at(a.address)
                            .evidence(evidence),
                    );
                }
            } else if a.hash.is_some() && b.hash.is_some() || a.size != b.size {
                changed_pairs.push(pair);
            } else {
                let observation = format!(
                    "`{}` and `{}` share {}; too small or undecodable to hash, so their bodies were not compared",
                    a.name,
                    b.name,
                    pair.by.shared()
                );
                uncompared.push(
                    Finding::new("list_functions", Confidence::Low, observation)
                        .at(a.address)
                        .evidence([place, paired_by]),
                );
            }
        }
        // The surest pairs first, as a cut section keeps its start.
        changed_pairs.sort_by(|a, b| b.by.confidence().total_cmp(&a.by.confidence()));
        for pair in &changed_pairs {
            let (a, b) = (&base[pair.base], &new[pair.new]);
            let observation = if a.name == b.name && a.named() {
                format!("`{}` is named in both builds but its body differs", a.name)
            } else {
                format!("`{}` and `{}` share {}, but their bodies differ", a.name, b.name, pair.by.shared())
            };
            let sure = pair.by.confidence() >= MatchMethod::CallGraph.confidence();
            changed.push(
                Finding::new(
                    "identify_functions",
                    if sure { Confidence::Medium } else { Confidence::Low },
                    observation,
                )
                .at(a.address)
                .evidence([
                    format!("{:#x} -> {:#x}", a.address, b.address),
                    format!("size {} -> {} bytes", a.size, b.size),
                    format!("paired by {} (confidence {})", pair.by.name(), pair.by.confidence()),
                ]),
            );
        }

        let (base_names, new_names) = (name_counts(&base), name_counts(&new));
        let leftover = |functions: &[Function],
                        paired: &BTreeSet<usize>,
                        names: &HashMap<&str, usize>,
                        other_names: &HashMap<&str, usize>,
                        ambiguous: &dyn Fn(u64) -> Option<(usize, usize, &'static str)>,
                        label: &str| {
            let mut section = Section::new(label, limits);
            for (_, function) in functions.iter().enumerate().filter(|(index, _)| !paired.contains(index)) {
                let count = |counts: &HashMap<&str, usize>| counts.get(function.name.as_str()).copied().unwrap_or(0);
                let (confidence, observation) =
                    unpaired(function, count(names), count(other_names), ambiguous(function.address));
                section.push(
                    Finding::new("list_functions", confidence, observation)
                        .at(function.address)
                        .evidence([format!("{} bytes", function.size)]),
                );
            }
            section
        };
        let base_ambiguous = left_ambiguous(&matching.ambiguities, |ambiguity| &ambiguity.old);
        let new_ambiguous = left_ambiguous(&matching.ambiguities, |ambiguity| &ambiguity.new);
        let in_base =
            |address: u64| base_ambiguous.get(&address).map(|found| (found.old.len(), found.new.len(), found.reason));
        let in_new =
            |address: u64| new_ambiguous.get(&address).map(|found| (found.new.len(), found.old.len(), found.reason));
        let added = leftover(&new, &paired_new, &new_names, &base_names, &in_new, "Added functions");
        let removed = leftover(&base, &paired_base, &base_names, &new_names, &in_base, "Removed functions");

        let (base_imports, new_imports) = (imports(&self.binary), imports(&other.binary));
        let mut import_changes = Section::new("Import differences", limits);
        for (change, set, against) in [("added", &new_imports, &base_imports), ("removed", &base_imports, &new_imports)]
        {
            for (library, name) in set.difference(against) {
                let from = if library.is_empty() { String::new() } else { format!(" from {library}") };
                import_changes.push(Finding::new(
                    "list_imports",
                    Confidence::Observed,
                    format!("{change}: `{name}`{from}"),
                ));
            }
        }

        let (base_strings, new_strings) = (strings(self), strings(&other));
        let mut string_changes = Section::new("String differences", limits);
        let mut differences: Vec<(bool, &str, &str, u64)> = Vec::new();
        for (change, set, against) in [("added", &new_strings, &base_strings), ("removed", &base_strings, &new_strings)]
        {
            for (text, &address) in set.iter().filter(|(text, _)| !against.contains_key(*text)) {
                differences.push((classify(text).is_none(), change, text, address));
            }
        }
        // Notable strings (URLs, paths, keys) first: they say most about a behavioral change.
        differences.sort_by_key(|&(plain, change, text, _)| (plain, change, text));
        for (plain, change, text, address) in differences {
            let kind = if plain { String::new() } else { " (notable)".to_owned() };
            string_changes.push(
                Finding::new("list_strings", Confidence::Observed, format!("{change}{kind}: {}", quote(text)))
                    .evidence([format!(
                        "at {address:#x} in the {} build",
                        if change == "added" { "other" } else { "base" }
                    )]),
            );
        }

        report.summary.push(format!(
            "{} functions here, {} in the other build: {} identical (the same name, and the same bytes or masked \
             hash), {} the same under another name, {} changed, {} paired without comparing bodies, {} added, {} \
             removed.",
            base.len(),
            new.len(),
            identical.total,
            rehomed.total,
            changed.total,
            uncompared.total,
            added.total,
            removed.total
        ));
        report.summary.push(format!(
            "{} import differences and {} string differences (strings of at least {MIN_DIFF_STRING} characters).",
            import_changes.total, string_changes.total
        ));
        for pair in changed_pairs.iter().take(SUGGESTED_FUNCTIONS) {
            let (a, b) = (&base[pair.base], &new[pair.new]);
            let at = |function: &Function| {
                if matches!(pair.by, PairedBy::Matcher(MatchMethod::SymbolName)) {
                    function.name.clone()
                } else {
                    format!("{:#x}", function.address)
                }
            };
            report.step("decompile", json!({ "at": at(a) }), format!("Read `{}` as it is in this build.", a.name));
            report.step("decompile", on_other(&at(b)), format!("Read `{}` in the other build and compare.", b.name));
        }
        let first_added =
            new.iter().enumerate().find(|(index, function)| !paired_new.contains(index) && function.named());
        if let Some((_, function)) = first_added {
            report.step(
                "decompile",
                on_other(&function.name),
                format!("`{}` appears only in the other build.", function.name),
            );
        }
        report.sections.extend([
            changed,
            rehomed,
            added,
            removed,
            import_changes,
            string_changes,
            identical,
            uncompared,
        ]);

        report.limitation(
            "Hash matching is signature-level: equal masked hashes mean the same instructions once addresses and \
             relative offsets are masked, not proven semantic equivalence; a differing hash can come from \
             compiler or layout changes as well as from logic changes.",
        );
        report.limitation(
            "Pairing uses evidence found once in each build: symbol names, bytes and masked hashes first, then strings \
             only one function uses and the calls of functions already paired. A pair made by its calls alone \
             (confidence 0.6) can be wrong. Where the evidence fits several functions, such as identical small stubs, \
             none is picked, and they show as added or removed.",
        );
        report.limitation(
            "Only discovered functions are compared; code that analysis did not reach, and data changes other than \
             readable strings, are not covered.",
        );
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn function(name: &str) -> Function {
        Function { address: 0x1000, name: name.to_owned(), hash: None, size: 4 }
    }

    #[test]
    fn unpaired_functions_say_why() {
        assert_eq!(unpaired(&function("gone"), 1, 0, None).1, "`gone` has no counterpart by name, body or calls");
        let (confidence, observation) = unpaired(&function("dup"), 1, 2, None);
        assert_eq!(confidence, Confidence::Low);
        assert!(observation.contains("occurs once here and 2 times in the other build"), "{observation}");
        assert!(unpaired(&function("sub_1000"), 1, 1, None).1.starts_with("unnamed"));
        let (_, observation) =
            unpaired(&function("sub_1000"), 1, 1, Some((2, 3, "identical bytes occur more than once")));
        assert!(observation.contains("one of 2 functions that could be any of 3"), "{observation}");
    }
}
