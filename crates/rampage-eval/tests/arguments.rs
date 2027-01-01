//! The argument corpus's truth files, and the gate on wrong arguments (docs/benchmarks.md, "Arguments and results
//! against debug info").

use std::collections::BTreeMap;
use std::ops::Range;
use std::path::PathBuf;

use rampage_eval::TypeClass;
use rampage_eval::arguments::{ArgumentTruth, Case, CaseKind, Processor, Score, read_shown, score};
use serde_json::Value;

fn corpus() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/arguments")
}

fn truth(name: &str) -> ArgumentTruth {
    let path = corpus().join(format!("{name}.json"));
    ArgumentTruth::from_json(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// What rampage gives for each function of a build: its decompilation as JSON, or an error.
type Decompiled = BTreeMap<u64, Result<Value, String>>;

/// Decompiles a build in this process, as `rampage function decompile` does.
fn decompile(name: &str) -> Decompiled {
    let session = rampage_api::Session::default().with_analysis_store(None);
    let project = session.open(&corpus().join(format!("{name}.elf")), None).unwrap();
    project.set_decompiler_worker(None);
    let json = |address| {
        let result = project.decompile(address).map_err(|error| error.to_string())?;
        serde_json::to_value(result).map_err(|error| error.to_string())
    };
    truth(name).functions.keys().map(|&address| (address, json(address))).collect()
}

fn measure(name: &str, decompiled: &Decompiled) -> Score {
    let truth = truth(name);
    let image = rampage_loaders::Binary::open(corpus().join(format!("{name}.elf"))).unwrap();
    let memory = |address, size| image.read_constant(address, size);
    let shown = decompiled.iter().map(|(&address, result)| {
        let shown = result.as_ref().map_err(Clone::clone);
        (address, shown.and_then(|result| read_shown(truth.build.processor, result, &memory)))
    });
    score(&truth, &shown.collect(), &memory)
}

/// What a build must keep to: the baseline. Everything else the score reports is measured by `rampage-eval arguments`,
/// not gated.
struct Gate {
    build: &'static str,
    /// Parameters and arguments the C may invent. Lower it when the decompiler improves.
    invented: usize,
    /// Parameters and arguments the source has and the C lacks.
    missing: usize,
    /// Arguments that may be shown as a register nothing sets. Lower it when the decompiler improves. A constant may
    /// never be shown with another value.
    leftover: usize,
    /// Functions, results and calls that must be scored, and constants that must be shown right: a mistake that is no
    /// longer looked at is not a mistake corrected. Raise them when they grow.
    scored: usize,
    right_constants: usize,
}

// One of the invented arguments is the second one of `as_die("negative mode")`: `as_die` takes variable arguments and
// reads one whatever the format says.
const GATES: [Gate; 4] = [
    Gate { build: "x86_64-O2", invented: 11, missing: 11, leftover: 0, scored: 425, right_constants: 66 },
    Gate { build: "aarch64-O2", invented: 7, missing: 7, leftover: 0, scored: 425, right_constants: 67 },
    Gate { build: "arm-hard-O2", invented: 14, missing: 12, leftover: 0, scored: 417, right_constants: 71 },
    Gate { build: "thumb-hard-O2", invented: 14, missing: 12, leftover: 0, scored: 426, right_constants: 73 },
];

/// Everything in which a build is worse than its gate allows, with the cases; empty when it passes.
fn worse(gate: &Gate, score: &Score) -> String {
    let Gate { build, .. } = gate;
    let counts = &score.counts;
    let mut text = String::new();
    let failed = counts.unscored_functions.get("decompiler_error").copied().unwrap_or(0);
    if failed > 0 {
        text += &format!("{build}: {failed} functions gave no usable C\n");
    }
    let listed = |wanted: fn(CaseKind) -> bool| {
        let cases = score.cases.iter().filter(move |case| wanted(case.kind));
        cases.map(|case| {
            let Case { kind, count, function, address, c, truth, .. } = case;
            format!("  {kind} ({count}) {function} at {address:#x}: {c}\n    truth: {truth}\n")
        })
    };
    let is_value = |kind| kind == CaseKind::ValueWrong;
    for (what, found, allowed, cases) in [
        ("constant arguments shown with a wrong value", counts.values.wrong, 0, is_value as fn(CaseKind) -> bool),
        ("arguments shown as a register nothing sets", counts.values.leftover, gate.leftover, is_value),
        ("invented parameters and arguments", counts.invented(), gate.invented, CaseKind::is_invented),
    ] {
        if found > allowed {
            text += &format!("{build}: {found} {what}, baseline {allowed}\n");
            text.extend(listed(cases));
        }
    }
    if counts.missing() > gate.missing {
        text += &format!("{build}: {} arguments missing, baseline {}\n", counts.missing(), gate.missing);
    }
    for (what, found, wanted) in [
        ("functions, results and calls scored", counts.scored(), gate.scored),
        ("constant arguments shown right", counts.values.right, gate.right_constants),
    ] {
        if found < wanted {
            text += &format!("{build}: only {found} {what}, baseline {wanted}: {counts:?}\n");
        }
    }
    text
}

#[test]
fn decompiled_c_shows_arguments_no_worse_than_the_baseline() {
    let results: Vec<(&Gate, Score)> = std::thread::scope(|scope| {
        let builds =
            GATES.each_ref().map(|gate| scope.spawn(move || (gate, measure(gate.build, &decompile(gate.build)))));
        builds.into_iter().map(|build| build.join().unwrap()).collect()
    });
    for (gate, score) in &results {
        let (counts, build) = (&score.counts, gate.build);
        println!(
            "{build}: invented {}, leftover {}, scored {}, right constants {}; missing {}, halved {}",
            counts.invented(),
            counts.values.leftover,
            counts.scored(),
            counts.values.right,
            counts.missing(),
            counts.halved()
        );
    }
    let worse: String = results.iter().map(|(gate, score)| worse(gate, score)).collect();
    assert!(worse.is_empty(), "worse than the baseline:\n{worse}");
}

/// The place after each printed call's `(`, and its arguments, in the order of the C.
fn printed_arguments(result: &Value) -> Vec<(Range<usize>, Vec<String>)> {
    let code = result["code"].as_str().unwrap();
    let body = code.find("\n{").unwrap();
    let names = result["tokens"].as_array().unwrap().iter().filter(|token| token["kind"] == "function");
    let ends = names.map(|token| token["span"][1].as_u64().unwrap() as usize).filter(|&end| end > body);
    let mut calls = Vec::new();
    for open in ends.filter(|&end| code[end..].starts_with('(')) {
        let (mut depth, mut quoted, mut parts) = (0, false, vec![String::new()]);
        for (at, c) in code[open..].char_indices() {
            quoted ^= c == '"';
            depth += i32::from(!quoted && c == '(') - i32::from(!quoted && c == ')');
            match c {
                '(' if depth == 1 => {}
                ')' if depth == 0 => {
                    calls.push((open + 1..open + at, parts));
                    break;
                }
                ',' if depth == 1 && !quoted => parts.push(String::new()),
                c => parts.last_mut().unwrap().push(c),
            }
        }
    }
    calls
}

/// Rewrites the arguments of every printed call, the other tokens staying in their places.
fn with_arguments(result: &mut Value, change: impl Fn(Vec<String>) -> Vec<String>) {
    for index in 0..printed_arguments(result).len() {
        let (place, arguments) = printed_arguments(result).swap_remove(index);
        let changed = change(arguments).join(",");
        let mut code = result["code"].as_str().unwrap().to_owned();
        if changed.len() <= place.len() {
            code.replace_range(place.clone(), &format!("{changed:<width$}", width = place.len()));
            result["code"] = code.into();
        }
    }
}

/// The gate and the scorer must notice a decompiler that gets worse, whichever way: right verdicts come from the C as
/// printed, and a function or call that is no longer scored is not one that improved.
#[test]
fn altered_c_does_not_pass() {
    type Alteration = fn(&mut Decompiled);
    let alterations: [(&str, Alteration); 5] = [
        ("arguments replaced by an unknown", |results| {
            for result in results.values_mut().flatten() {
                with_arguments(result, |arguments| vec!["q".to_owned(); arguments.len()]);
            }
        }),
        ("arguments replaced by a leftover", |results| {
            for result in results.values_mut().flatten() {
                let change = |argument: String| if argument.len() < 4 { argument } else { "in_a".to_owned() };
                with_arguments(result, |arguments| arguments.into_iter().map(change).collect());
            }
        }),
        ("arguments reversed", |results| {
            for result in results.values_mut().flatten() {
                with_arguments(result, |arguments| arguments.into_iter().rev().collect());
            }
        }),
        ("last arguments dropped", |results| {
            for result in results.values_mut().flatten() {
                with_arguments(result, |mut arguments| {
                    arguments.pop();
                    arguments
                });
                for call in result["structure"]["calls"].as_array_mut().unwrap() {
                    call["arguments"].as_array_mut().and_then(Vec::pop);
                }
            }
        }),
        ("three functions failing", |results| {
            for result in results.values_mut().rev().take(3) {
                *result = Err("failed".to_owned());
            }
        }),
    ];
    std::thread::scope(|scope| {
        for gate in GATES.iter().filter(|gate| ["x86_64-O2", "arm-hard-O2"].contains(&gate.build)) {
            scope.spawn(move || {
                let build = gate.build;
                let decompiled = decompile(build);
                let before = measure(build, &decompiled).counts;
                for (what, alter) in alterations {
                    let mut altered = decompiled.clone();
                    alter(&mut altered);
                    let score = measure(build, &altered);
                    let values = &score.counts.values;
                    println!("{build}, {what}: {values:?}, missing {}", score.counts.missing());
                    assert!(!worse(gate, &score).is_empty(), "{build}: the gate passes with {what}");
                    assert!(values.right < before.values.right, "{build}, {what}: {values:?}");
                    match what {
                        "arguments replaced by an unknown" => {
                            // Only arguments the C does not name any more; none may stay right on the engine's word.
                            assert_eq!((values.right, values.all_wrong()), (0, 0), "{build}, {what}: {values:?}");
                        }
                        "arguments replaced by a leftover" => {
                            assert!(values.all_wrong() > before.values.all_wrong(), "{build}, {what}: {values:?}");
                        }
                        "arguments reversed" => assert!(values.wrong > 10, "{build}, {what}: {values:?}"),
                        "last arguments dropped" => assert!(score.counts.missing() > before.missing() + 50),
                        _ => {}
                    }
                }
            });
        }
    });
}

/// Every committed build has a truth that describes it, with the shapes the corpus exists for.
#[test]
fn every_build_has_its_truth() {
    for processor in Processor::ALL {
        for level in ["O0", "O2", "Os"] {
            let name = format!("{}-{level}", processor.tag());
            let truth = truth(&name);
            assert_eq!(truth.build.name(), name);
            let image = rampage_loaders::Binary::open(corpus().join(format!("{name}.elf"))).unwrap();
            assert!(image.symbols.is_empty(), "{name} is not stripped");
            for (&address, function) in &truth.functions {
                assert!(image.read(address, function.size).is_some(), "{name}: {} at {address:#x}", function.name);
            }
            for (address, call) in &truth.calls {
                let caller = &truth.functions[&call.caller];
                assert!((call.caller..call.caller + caller.size).contains(address), "{name}: call at {address:#x}");
            }
            let extras: Vec<&[TypeClass]> = truth
                .calls
                .values()
                .filter(|call| call.callee == "as_open")
                .filter_map(|c| c.extra.as_deref())
                .collect();
            assert_eq!(extras.iter().filter(|extra| extra.is_empty()).count(), 2, "{name}: {extras:?}");
            assert_eq!(extras.iter().filter(|extra| **extra == [TypeClass::Int32]).count(), 2, "{name}: {extras:?}");
            let function = |name: &str| truth.functions.values().find(|function| function.name == name).unwrap();
            // Each constant is in its own parameter's width: 0.25f and 3.0f, with a variable between them.
            let mixed = truth.calls.values().find(|call| call.text == "as_mix_fif(0.25f, n, 3.0f)").unwrap();
            let constants: Vec<(usize, u64)> = mixed.constants.iter().map(|(&at, value)| (at, value.bits)).collect();
            assert_eq!(constants, [(0, 0x3e80_0000), (2, 0x4040_0000)], "{name}");
            let unused = &function("as_unused_middle").parameters;
            assert_eq!(unused.iter().map(|parameter| parameter.unread).collect::<Vec<_>>(), [false, true, false]);
            assert_eq!(function("as_private").signature_changed, level != "O0", "{name}");
            let handlers = truth.functions.values().filter(|function| function.name.ends_with("_handler")).count();
            assert_eq!(handlers, if processor.thumb() { 4 } else { 0 }, "{name}");
        }
    }
}

/// A rampage whose every decompilation fails, telling the worker it was given.
#[cfg(unix)]
#[test]
fn a_run_without_any_c_fails_and_names_what_it_measured() {
    use std::os::unix::fs::PermissionsExt;
    let directory = std::env::temp_dir().join(format!("rampage-eval-arguments-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let (rampage, report) = (directory.join("rampage"), directory.join("report.json"));
    std::fs::write(&rampage, "#!/bin/sh\necho \"worker=$RAMPAGE_WORKER.\" >&2\n[ \"$1\" = --version ]\n").unwrap();
    std::fs::set_permissions(&rampage, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(directory.join("rampage-worker"), "abc").unwrap();
    let output = assert_cmd::Command::cargo_bin("rampage-eval")
        .unwrap()
        .args(["arguments", "--build", "x86_64-O2", "--rampage"])
        .arg(&rampage)
        .arg("--corpus")
        .arg(corpus())
        .arg("--json")
        .arg(&report)
        .env("RAMPAGE_WORKER", "/another/worker")
        .output()
        .unwrap();
    let report: Value = serde_json::from_str(&std::fs::read_to_string(&report).unwrap()).unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("functions gave no usable C"), "{output:?}");
    let build = &report["builds"]["x86_64-O2"];
    let errors = build["errors"].as_object().unwrap();
    assert_eq!(errors.len(), truth("x86_64-O2").functions.len());
    // The decompiler measured is the one beside the binary, whatever the environment says.
    assert!(errors.values().all(|error| error == "worker=."), "{errors:?}");
    let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    assert_eq!(report["rampage"]["worker_sha256"], abc);
    assert_eq!(build["corpus_sha256"].as_str().map(str::len), Some(64));
}
