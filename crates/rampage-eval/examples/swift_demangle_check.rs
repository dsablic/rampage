//! Scores rampage's Swift demangler against `swift-demangle` (slice 1 of docs/plans/2026-12-05-swift-metadata.md).
//!
//! `cargo run -p rampage-eval --example swift_demangle_check -- [--full] TRUTH.tsv...`
//!
//! Each TRUTH.tsv line is `mangled<TAB>swift-demangle --simplified output`; names are symbols or the runtime names of
//! classes and protocols (`_Tt...`). Without `--full` the simplified form is
//! compared with the second column; with `--full` the full form is compared with what `xcrun swift-demangle
//! --compact` prints for the same names, run once per file (macOS with Xcode only). Prints JSON counts per file and
//! in total, and the first differences on stderr.

use std::io::Write as _;
use std::process::{Command, Stdio};

use rampage_swift_demangle::DemangleOptions;
use serde_json::{Value, json};

const SHOWN_DIFFERENCES: usize = 20;

#[derive(Default)]
struct Counts {
    names: usize,
    demangled: usize,
    equal: usize,
    left_mangled: usize,
    differing: usize,
}

impl Counts {
    fn add(&mut self, other: &Counts) {
        self.names += other.names;
        self.demangled += other.demangled;
        self.equal += other.equal;
        self.left_mangled += other.left_mangled;
        self.differing += other.differing;
    }

    fn json(&self) -> Value {
        let equal_percent = if self.names == 0 { 100.0 } else { 100.0 * self.equal as f64 / self.names as f64 };
        json!({
            "names": self.names,
            "demangled": self.demangled,
            "equal_to_truth": self.equal,
            "equal_percent": (equal_percent * 100.0).round() / 100.0,
            "left_mangled": self.left_mangled,
            "differing": self.differing,
        })
    }
}

/// `xcrun swift-demangle --compact` over `names`, one output line per name.
fn swift_demangle_full(names: &[&str]) -> Result<Vec<String>, String> {
    let mut child = Command::new("xcrun")
        .args(["swift-demangle", "--compact"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|error| format!("xcrun swift-demangle: {error}"))?;
    let mut input = String::new();
    for name in names {
        input.push_str(name);
        input.push('\n');
    }
    let mut stdin = child.stdin.take().ok_or("xcrun swift-demangle: no stdin")?;
    let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let output = child.wait_with_output().map_err(|error| format!("xcrun swift-demangle: {error}"))?;
    writer.join().map_err(|_| "writer panicked")?.map_err(|error| error.to_string())?;
    let lines: Vec<String> = String::from_utf8_lossy(&output.stdout).lines().map(str::to_owned).collect();
    if lines.len() != names.len() {
        return Err(format!("swift-demangle printed {} lines for {} names", lines.len(), names.len()));
    }
    Ok(lines)
}

fn main() -> Result<(), String> {
    let mut full = false;
    let mut files = Vec::new();
    for arg in std::env::args().skip(1) {
        if arg == "--full" {
            full = true;
        } else {
            files.push(arg);
        }
    }
    if files.is_empty() {
        return Err("usage: swift_demangle_check [--full] TRUTH.tsv...".into());
    }

    let mut total = Counts::default();
    let mut per_file = serde_json::Map::new();
    let mut shown = 0;
    for file in &files {
        let text = std::fs::read_to_string(file).map_err(|error| format!("{file}: {error}"))?;
        let rows: Vec<(&str, &str)> = text.lines().filter_map(|line| line.split_once('\t')).collect();
        let names: Vec<&str> = rows.iter().map(|(name, _)| *name).collect();
        let truth: Vec<String> = if full {
            swift_demangle_full(&names)?
        } else {
            rows.iter().map(|(_, demangled)| (*demangled).to_owned()).collect()
        };

        let mut counts = Counts::default();
        for (name, expected) in names.iter().zip(&truth) {
            counts.names += 1;
            let options = if full { DemangleOptions::full() } else { DemangleOptions::simplified() };
            let got = if name.starts_with("_Tt") {
                rampage_swift_demangle::demangle_runtime_name(name, &options)
            } else {
                rampage_swift_demangle::demangle_symbol(name.as_bytes(), &options, None)
            };
            // `swift-demangle` prints a name it cannot demangle unchanged.
            if got.is_none() && expected == name {
                counts.equal += 1;
                continue;
            }
            match got {
                None => counts.left_mangled += 1,
                Some(got) => {
                    counts.demangled += 1;
                    if got == *expected {
                        counts.equal += 1;
                        continue;
                    }
                    counts.differing += 1;
                    if shown < SHOWN_DIFFERENCES {
                        shown += 1;
                        eprintln!("{name}\n  truth: {expected}\n  got:   {got}");
                    }
                    continue;
                }
            }
            if shown < SHOWN_DIFFERENCES {
                shown += 1;
                eprintln!("{name}\n  truth: {expected}\n  got:   (not demangled)");
            }
        }
        total.add(&counts);
        per_file.insert(file.clone(), counts.json());
    }

    let report = json!({ "mode": if full { "full" } else { "simplified" }, "total": total.json(), "files": per_file });
    println!("{}", serde_json::to_string_pretty(&report).map_err(|error| error.to_string())?);
    Ok(())
}
