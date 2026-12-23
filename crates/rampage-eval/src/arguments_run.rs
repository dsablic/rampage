//! `rampage-eval arguments` and `argument-truth`: see [`rampage_eval::arguments`].

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use rampage_eval::arguments::truth::{self, SourceUnit};
use rampage_eval::arguments::{
    ArgumentTruth, Build, Case, CaseKind, Counts, Processor, Score, Shown, read_shown, score,
};
use rampage_loaders::Binary;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const SCHEMA: &str = "rampage-arguments-v3";

#[derive(clap::Args)]
pub struct ArgumentsArgs {
    /// The rampage executable to measure; every function is decompiled by its own
    /// `rampage --json function decompile`, with the persistent analysis store off.
    #[arg(long)]
    rampage: PathBuf,
    /// The corpus directory, holding <build>.elf and <build>.json.
    #[arg(long, default_value = "tests/fixtures/arguments")]
    corpus: PathBuf,
    /// Score only these builds, such as arm-hard-O2; repeatable.
    #[arg(long)]
    build: Vec<String>,
    /// Decompilations at once.
    #[arg(long, default_value_t = 6, value_parser = clap::value_parser!(u64).range(1..=64))]
    jobs: u64,
    /// Write the full result here: counts, every wrong case and what was not scored.
    #[arg(long)]
    json: Option<PathBuf>,
    /// An earlier result to compare with: prints how each build's wrong counts changed, and the new cases.
    #[arg(long)]
    baseline: Option<PathBuf>,
    /// Write every judgement here, right and unscored ones included, one line each: to check the scorer by hand.
    #[arg(long)]
    trace: Option<PathBuf>,
    /// How many of the worst cases to print, the same mistake in several builds counted once.
    #[arg(long, default_value_t = 20)]
    worst: usize,
}

#[derive(clap::Args)]
pub struct ArgumentTruthArgs {
    /// The unstripped build, with DWARF.
    debug: PathBuf,
    /// Its stripped twin; every function's bytes must be identical in it.
    #[arg(long)]
    stripped: PathBuf,
    #[arg(long)]
    processor: String,
    /// The optimisation level: O0, O2 or Os.
    #[arg(long)]
    level: String,
    #[arg(long)]
    compiler: String,
    /// One compiled source as SOURCE=AST=MIR: clang's -ast-dump=json and -print-after=finalize-isel outputs.
    #[arg(long, required = true)]
    unit: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct Report {
    schema: String,
    rampage: RampageIdentity,
    corpus_compiler: String,
    elapsed_seconds: f64,
    total: Counts,
    builds: BTreeMap<String, BuildReport>,
}

#[derive(Serialize, Deserialize)]
struct RampageIdentity {
    version: String,
    sha256: String,
    /// The `rampage-worker` beside it, which holds the decompiler; none when there is none and it decompiles itself.
    worker_sha256: Option<String>,
}

#[derive(Default, Serialize, Deserialize)]
struct BuildReport {
    /// Of the build's image and its truth.
    corpus_sha256: String,
    counts: Counts,
    cases: Vec<Case>,
    /// Functions rampage gave no usable C for, with its message.
    errors: BTreeMap<String, String>,
}

fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))
}

pub fn build_truth(args: ArgumentTruthArgs) -> Result<ExitCode, String> {
    let processor = Processor::parse(&args.processor).ok_or_else(|| format!("unknown processor {}", args.processor))?;
    let open = |path: &Path| Binary::open(path).map_err(|error| format!("{}: {error}", path.display()));
    let mut units = Vec::new();
    for unit in &args.unit {
        let [source, tree, machine] = unit.split('=').collect::<Vec<_>>()[..] else {
            return Err(format!("--unit {unit}: expected SOURCE=AST=MIR"));
        };
        units.push(SourceUnit {
            name: source.to_owned(),
            text: read(Path::new(source))?,
            tree: serde_json::from_str(&read(Path::new(tree))?).map_err(|error| format!("{tree}: {error}"))?,
            machine: read(Path::new(machine))?,
        });
    }
    let build = Build { processor, level: args.level, compiler: args.compiler };
    let name = build.name();
    let (truth, notes) = truth::build(build, &open(&args.debug)?, &open(&args.stripped)?, &units)?;
    for note in &notes.notes {
        eprintln!("{name}: {note}");
    }
    eprintln!(
        "{name}: {} functions, {} calls, {} source calls without code; {} parameters' registers agree with clang's",
        truth.functions.len(),
        truth.calls.len(),
        truth.uncoded.len(),
        notes.registers_checked
    );
    print!("{}", truth.to_json());
    Ok(ExitCode::SUCCESS)
}

pub fn run(args: ArgumentsArgs) -> Result<ExitCode, String> {
    let started = Instant::now();
    let rampage =
        std::fs::canonicalize(&args.rampage).map_err(|error| format!("{}: {error}", args.rampage.display()))?;
    let baseline = args.baseline.as_deref().map(read_report).transpose()?;
    let names = build_names(&args)?;
    let mut truths = Vec::new();
    for name in &names {
        let path = args.corpus.join(format!("{name}.json"));
        let truth = ArgumentTruth::from_json(&read(&path)?).map_err(|error| format!("{}: {error}", path.display()))?;
        let image = args.corpus.join(format!("{name}.elf"));
        let binary = Binary::open(&image).map_err(|error| format!("{}: {error}", image.display()))?;
        let corpus = digest(&[&image, &path])?;
        truths.push((image, binary, truth, corpus));
    }
    let work: Vec<(usize, u64)> = truths
        .iter()
        .enumerate()
        .flat_map(|(index, (_, _, truth, _))| truth.functions.keys().map(move |&address| (index, address)))
        .collect();
    let shown: Mutex<Vec<BTreeMap<u64, Result<Shown, String>>>> = Mutex::new(vec![BTreeMap::new(); truths.len()]);
    let next = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..args.jobs {
            scope.spawn(|| {
                while let Some(&(index, address)) = work.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let (image, binary, truth, _) = &truths[index];
                    let result = decompile(&rampage, image, binary, truth.build.processor, address);
                    shown.lock().expect("no worker panics")[index].insert(address, result);
                }
            });
        }
    });
    let shown = shown.into_inner().expect("no worker panics");
    let mut report = Report {
        schema: SCHEMA.to_owned(),
        rampage: identity(&rampage)?,
        corpus_compiler: truths.first().map(|(_, _, truth, _)| truth.build.compiler.clone()).unwrap_or_default(),
        elapsed_seconds: 0.0,
        total: Counts::default(),
        builds: BTreeMap::new(),
    };
    let mut trace = String::new();
    for ((_, binary, truth, corpus), shown) in truths.iter().zip(&shown) {
        let Score { counts, cases, trace: judgements } =
            score(truth, shown, &|address, size| binary.read_constant(address, size));
        trace.extend(judgements.iter().map(|line| format!("{} {line}\n", truth.build.name())));
        report.total.add(&counts);
        let errors = shown.iter().filter_map(|(address, result)| {
            result.as_ref().err().map(|error| (format!("{address:#x}"), error.clone()))
        });
        let errors = errors.collect();
        report.builds.insert(truth.build.name(), BuildReport { corpus_sha256: corpus.clone(), counts, cases, errors });
    }
    report.elapsed_seconds = (started.elapsed().as_secs_f64() * 10.0).round() / 10.0;
    print_table(&names, &report);
    print_worst(&report, args.worst);
    if let Some(baseline) = &baseline {
        print_changes(&names, baseline, &report);
    }
    if let Some(path) = &args.json {
        std::fs::write(path, render(&report)).map_err(|error| format!("{}: {error}", path.display()))?;
    }
    if let Some(path) = &args.trace {
        std::fs::write(path, trace).map_err(|error| format!("{}: {error}", path.display()))?;
    }
    let errors: Vec<&String> = report.builds.values().flat_map(|build| build.errors.values()).collect();
    let Some(first) = errors.first() else { return Ok(ExitCode::SUCCESS) };
    let count = errors.len();
    Err(format!("{count} functions gave no usable C, so the counts are not comparable; first: {first}"))
}

fn build_names(args: &ArgumentsArgs) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    for processor in Processor::ALL {
        for level in ["O0", "O2", "Os"] {
            let name = format!("{}-{level}", processor.tag());
            if args.build.is_empty() || args.build.contains(&name) {
                names.push(name);
            }
        }
    }
    match args.build.iter().find(|build| !names.contains(build)) {
        Some(unknown) => Err(format!("unknown build {unknown}")),
        None => Ok(names),
    }
}

fn identity(rampage: &Path) -> Result<RampageIdentity, String> {
    let failed = |error: std::io::Error| format!("{}: {error}", rampage.display());
    let output = Command::new(rampage).arg("--version").env_remove("RAMPAGE_WORKER").output().map_err(failed)?;
    let worker = rampage.with_file_name(if cfg!(windows) { "rampage-worker.exe" } else { "rampage-worker" });
    Ok(RampageIdentity {
        version: String::from_utf8_lossy(&output.stdout).trim().to_owned(),
        sha256: digest(&[rampage])?,
        worker_sha256: if worker.exists() { Some(digest(&[&worker])?) } else { None },
    })
}

/// The SHA-256 of the files' contents, one after the other.
fn digest(paths: &[&Path]) -> Result<String, String> {
    let mut hash = Sha256::new();
    for path in paths {
        hash.update(std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?);
    }
    Ok(hash.finalize().iter().map(|byte| format!("{byte:02x}")).collect())
}

/// One function through the command line. A result too large to print whole is read again as the code view, which has
/// the signature but no calls.
fn decompile(
    rampage: &Path,
    image: &Path,
    binary: &Binary,
    processor: Processor,
    address: u64,
) -> Result<Shown, String> {
    let run = |view: &[&str]| -> Result<serde_json::Value, String> {
        let output = Command::new(rampage)
            .args(["--json", "function", "decompile"])
            .arg(image)
            .args(["--at", &format!("{address:#x}")])
            .args(view)
            .env("RAMPAGE_ANALYSIS_CACHE", "off")
            .env_remove("RAMPAGE_PACKS")
            // The decompiler to measure is the one beside this rampage, which the report names.
            .env_remove("RAMPAGE_WORKER")
            .stdin(Stdio::null())
            .output()
            .map_err(|error| format!("{}: {error}", rampage.display()))?;
        if !output.status.success() {
            return Err(String::from_utf8_lossy(&output.stderr).trim().to_owned());
        }
        serde_json::from_slice(&output.stdout).map_err(|error| format!("not JSON: {error}"))
    };
    let result = match run(&[]) {
        Err(error) if error.contains("byte budget") => run(&["--view", "code"])?,
        result => result?,
    };
    read_shown(processor, &result, &|address, size| binary.read_constant(address, size))
}

fn read_report(path: &Path) -> Result<Report, String> {
    let report: Report = serde_json::from_str(&read(path)?).map_err(|error| format!("{}: {error}", path.display()))?;
    if report.schema != SCHEMA {
        return Err(format!("{}: schema {} is not {SCHEMA}", path.display(), report.schema));
    }
    Ok(report)
}

/// The report with one case per line, so two results diff.
fn render(report: &Report) -> String {
    fn json(value: &impl Serialize) -> String {
        serde_json::to_string(value).expect("a report serializes")
    }
    let builds = report.builds.iter().map(|(name, build)| {
        let cases = build.cases.iter().map(json).collect::<Vec<_>>().join(",\n");
        format!(
            "{}: {{\"corpus_sha256\": {},\n\"counts\": {},\n\"errors\": {},\n\"cases\": [\n{cases}\n]}}",
            json(name),
            json(&build.corpus_sha256),
            json(&build.counts),
            json(&build.errors)
        )
    });
    format!(
        "{{\"schema\": {},\n\"rampage\": {},\n\"corpus_compiler\": {},\n\"elapsed_seconds\": {},\n\"total\": {},\n\"builds\": {{\n{}\n}}}}\n",
        json(&report.schema),
        json(&report.rampage),
        json(&report.corpus_compiler),
        report.elapsed_seconds,
        json(&report.total),
        builds.collect::<Vec<_>>().join(",\n")
    )
}

fn row(name: &str, counts: &Counts) -> String {
    let Counts { parameters, results, calls, variadic, values, .. } = counts;
    format!(
        "{name:<15}|{:>5}{:>5}{:>5}{:>5}{:>5} |{:>5}{:>5}{:>7}{:>7}{:>5} |{:>5}{:>5}{:>5}{:>5}{:>5} |{:>5}{:>5}{:>5}{:>5} |{:>5}{:>6}{:>5}{:>5} |{:>5}{:>6}",
        parameters.scored,
        parameters.equal,
        parameters.missing_parameters,
        parameters.invented_parameters,
        parameters.halved,
        results.scored,
        results.equal,
        results.value_as_void,
        results.void_as_value,
        results.halved,
        calls.scored,
        calls.equal,
        calls.missing_arguments,
        calls.invented_arguments,
        calls.halved,
        variadic.scored,
        variadic.extra_equal,
        variadic.missing_arguments,
        variadic.invented_arguments,
        values.right,
        values.wrong,
        values.leftover,
        values.not_judged.values().sum::<usize>(),
        counts.unscored_functions.values().sum::<usize>(),
        counts.unscored_calls.values().sum::<usize>(),
    )
}

fn print_table(names: &[String], report: &Report) {
    println!("{} against debug info, {:.1} s", report.rampage.version, report.elapsed_seconds);
    println!(
        "{:<15}|{:^26}|{:^30}|{:^26}|{:^21}|{:^22}|{:^11}",
        "", "parameters", "results", "calls", "variadic calls", "values", "unscored"
    );
    println!(
        "{:<15}|{:>5}{:>5}{:>5}{:>5}{:>5} |{:>5}{:>5}{:>7}{:>7}{:>5} |{:>5}{:>5}{:>5}{:>5}{:>5} |{:>5}{:>5}{:>5}{:>5} |{:>5}{:>6}{:>5}{:>5} |{:>5}{:>6}",
        "build",
        "fns",
        "ok",
        "miss",
        "inv",
        "half",
        "fns",
        "ok",
        "v>void",
        "void>v",
        "half",
        "all",
        "ok",
        "miss",
        "inv",
        "half",
        "all",
        "ok",
        "miss",
        "inv",
        "ok",
        "WRONG",
        "left",
        "n/j",
        "fns",
        "calls"
    );
    for name in names {
        println!("{}", row(name, &report.builds[name].counts));
    }
    println!("{}", row("total", &report.total));
    let Counts { parameters, results, calls, variadic, values, unscored_functions, unscored_calls } = &report.total;
    println!(
        "\nNot errors, counted apart: {} unread parameters absent, {} shown in pieces, {} x8 result pointers not shown, \
         {} variadic registers shown as parameters; calls: {} without an unread argument, {} with an argument in \
         pieces, {} without the x8 result pointer; {} calls compared by count \
         only (argument storage unknown); {} variadic calls scored on their fixed arguments only",
        parameters.unread_absent,
        parameters.split,
        parameters.hidden_absent,
        parameters.variadic_registers,
        calls.unread_absent,
        calls.split,
        calls.hidden_absent,
        calls.by_count,
        variadic.extra_unscored,
    );
    println!(
        "Constant arguments: {} shown right, {} with a wrong value, {} not shown (counted as missing)",
        values.right, values.wrong, values.absent
    );
    println!("Other arguments shown as a register nothing sets: {}", values.leftover);
    let reasons: Vec<String> = values.not_judged.iter().map(|(reason, count)| format!("{reason} {count}")).collect();
    println!("Values not judged: {}", if reasons.is_empty() { "none".to_owned() } else { reasons.join(", ") });
    for (what, reasons) in
        [("functions", unscored_functions), ("results", &results.unscored), ("calls", unscored_calls)]
    {
        let reasons: Vec<String> = reasons.iter().map(|(reason, count)| format!("{reason} {count}")).collect();
        println!("Unscored {what}: {}", if reasons.is_empty() { "none".to_owned() } else { reasons.join(", ") });
    }
}

/// What makes two cases the same mistake: its kind, the function and the callee.
type Mistake<'a> = (&'a str, String, Option<&'a str>);

/// The worst cases: wrong values first, as they read as facts, then most wrong arguments, then those in most builds.
/// One mistake (kind, function, callee) in several builds is one row, shown as its worst build has it.
fn print_worst(report: &Report, limit: usize) {
    let mut groups: BTreeMap<Mistake, Vec<(&str, &Case)>> = BTreeMap::new();
    for (build, result) in &report.builds {
        for case in &result.cases {
            let key = (case.kind.tag(), case.function.clone(), case.callee.as_deref());
            groups.entry(key).or_default().push((build, case));
        }
    }
    let mut groups: Vec<_> = groups.into_values().collect();
    let distinct = |group: &[(&str, &Case)]| {
        let mut builds: Vec<&str> = group.iter().map(|entry| entry.0).collect();
        builds.dedup();
        builds.len()
    };
    let worst = |group: &[(&str, &Case)]| group.iter().map(|entry| entry.1.count).max().unwrap_or(0);
    groups.sort_by_key(|group| {
        let value = group[0].1.kind == CaseKind::ValueWrong;
        std::cmp::Reverse((value, worst(group), distinct(group)))
    });
    if limit > 0 && !groups.is_empty() {
        println!("\nWorst cases ({} distinct mistakes)", groups.len());
    }
    for (index, group) in groups.iter().take(limit).enumerate() {
        let most = worst(group);
        let (build, case) = group.iter().find(|entry| entry.1.count == most).expect("the maximum is an entry");
        println!(
            "{:>2}. {} ({}) in {} build(s), here {build} {} at {:#x}, {}",
            index + 1,
            case.kind,
            case.count,
            distinct(group),
            case.function,
            case.address,
            case.site
        );
        println!("    C:     {}", case.c);
        println!("    truth: {}", case.truth);
    }
}

fn print_changes(names: &[String], baseline: &Report, report: &Report) {
    println!("\nAgainst {} ({}...)", baseline.rampage.version, baseline.rampage.sha256.get(..12).unwrap_or("?"));
    if baseline.rampage.worker_sha256 != report.rampage.worker_sha256 {
        let worker =
            |hash: &Option<String>| hash.as_deref().map_or("none", |hash| &hash[..12.min(hash.len())]).to_owned();
        println!(
            "decompiler worker {} -> {}",
            worker(&baseline.rampage.worker_sha256),
            worker(&report.rampage.worker_sha256)
        );
    }
    print!("{}", changes(names, &baseline.builds, &report.builds));
}

/// What makes a case the same one in two results: its place, and which parameters or values are wrong.
fn same_case(old: &Case, new: &Case) -> bool {
    let value = |case: &Case| (case.kind == CaseKind::ValueWrong).then(|| case.truth.clone());
    let key = |case: &Case| (case.kind, case.address, case.count, case.slots.clone(), value(case));
    key(old) == key(new)
}

/// One number of a build's counts.
type Count = fn(&Counts) -> usize;

fn changes(
    names: &[String],
    baseline: &BTreeMap<String, BuildReport>,
    report: &BTreeMap<String, BuildReport>,
) -> String {
    let mut text = String::new();
    macro_rules! say {
        ($($part:tt)*) => { text += &(format!($($part)*) + "\n") };
    }
    let mut changed = false;
    for name in names {
        let Some(before) = baseline.get(name) else {
            say!("{name}: not in the baseline");
            continue;
        };
        let after = &report[name];
        if before.corpus_sha256 != after.corpus_sha256 {
            changed = true;
            say!("{name}: WARNING: the baseline was measured on another corpus, so its counts are not comparable");
        }
        let mut new: Vec<&Case> =
            after.cases.iter().filter(|case| !before.cases.iter().any(|old| same_case(old, case))).collect();
        let gone = before.cases.iter().filter(|old| !after.cases.iter().any(|case| same_case(old, case))).count();
        if new.is_empty() && gone == 0 && before.counts == after.counts {
            continue;
        }
        changed = true;
        new.sort_by_key(|case| case.kind != CaseKind::ValueWrong);
        let wrong = new.iter().filter(|case| case.kind == CaseKind::ValueWrong).count();
        let counted: [(&str, Count); 11] = [
            ("wrong values", |counts| counts.values.all_wrong()),
            ("missing", Counts::missing),
            ("invented", Counts::invented),
            ("halved", Counts::halved),
            ("wrong results", |counts| counts.results.value_as_void + counts.results.void_as_value),
            ("halved results", |counts| counts.results.halved),
            ("right parameters and results", |counts| counts.parameters.equal + counts.results.equal),
            ("right calls", |counts| counts.calls.equal + counts.variadic.extra_equal),
            ("right constants", |counts| counts.values.right),
            ("values not judged", |counts| counts.values.not_judged.values().sum()),
            // A mistake that is no longer scored is not a mistake corrected.
            ("scored", Counts::scored),
        ];
        let counted =
            counted.map(|(what, count)| format!("{what} {} -> {}", count(&before.counts), count(&after.counts)));
        say!("{name}: {gone} case(s) gone, {} new; {}", new.len(), counted.join(", "));
        let listed = wrong.max(10);
        for case in new.iter().take(listed) {
            say!("  new: {} ({}) {} at {:#x}: {}", case.kind, case.count, case.function, case.address, case.c);
            say!("       truth: {}", case.truth);
        }
        if new.len() > listed {
            say!("  and {} more new cases (--json lists all)", new.len() - listed);
        }
    }
    if !changed {
        say!("no change");
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build(cases: Vec<Case>, change: impl FnOnce(&mut Counts)) -> BTreeMap<String, BuildReport> {
        let mut counts = Counts::default();
        counts.values.right = 5;
        change(&mut counts);
        let corpus_sha256 = "c".to_owned();
        [("b".to_owned(), BuildReport { corpus_sha256, counts, cases, errors: BTreeMap::new() })].into()
    }

    fn missing(slot: &str) -> Case {
        Case {
            kind: CaseKind::ParameterMissing,
            count: 1,
            function: "f".to_owned(),
            address: 0x100,
            callee: None,
            slots: vec![slot.parse().unwrap()],
            c: "void f(int a)".to_owned(),
            truth: String::new(),
            site: String::new(),
        }
    }

    #[test]
    fn a_change_that_leaves_the_error_counts_alone_is_shown() {
        let names = ["b".to_owned()];
        let compare = |before, after| changes(&names, &before, &after);
        let before = || build(vec![missing("r1")], |_| ());
        assert_eq!(compare(before(), before()), "no change\n");
        // Another parameter is the missing one now.
        let moved = compare(before(), build(vec![missing("r2")], |_| ()));
        assert!(moved.contains("1 case(s) gone, 1 new"), "{moved}");
        // A right constant is no longer judged.
        let unjudged = build(vec![missing("r1")], |counts| {
            counts.values.right = 4;
            counts.values.not_judged.insert("value_not_plain".to_owned(), 1);
        });
        let unjudged = compare(before(), unjudged);
        assert!(unjudged.contains("right constants 5 -> 4, values not judged 0 -> 1"), "{unjudged}");
        let halved = compare(before(), build(vec![missing("r1")], |counts| counts.results.halved = 1));
        assert!(halved.contains("halved results 0 -> 1"), "{halved}");
        let mut other = before();
        other.get_mut("b").unwrap().corpus_sha256 = "d".to_owned();
        assert!(compare(before(), other).contains("WARNING"));
    }
}
