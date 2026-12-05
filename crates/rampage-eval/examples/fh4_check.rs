//! Scores rampage's `__CxxFrameHandler4` reader against the independent decoder of
//! docs/plans/2026-12-05-msvc-fh4.md.
//!
//! `cargo run --release -p rampage-eval --example fh4_check -- IMAGE.exe TRUTH.json [OTHER_HANDLER...]`
//!
//! TRUTH.json is `tools/msvc-fh4/fh4_truth.py`'s listing. Each FH4 function the truth holds (its ranges grouped by
//! their unwind and try maps, those with either map) must be one `cxx_frame_handler4` function in rampage's report
//! with the same unwind actions (state, target state, action, kind, object offset) and try blocks (states, catches:
//! funclet and caught type), its start the group's range that is neither a catch funclet nor a funclet its tables
//! name, and each try block's code ranges those the truth's IP maps give. Prints JSON counts; `functions_wrong` and
//! `false_functions` (FH4 functions at no truth table) must be 0. OTHER_HANDLER addresses are handlers known not to be
//! FH4 (`__GSHandlerCheck`, a static `__C_specific_handler`): any function reported with one is counted too.

use std::collections::{BTreeMap, BTreeSet};

use rampage_loaders::msvc::{self, EhFunction};
use serde_json::Value;

fn hex(value: &str) -> Result<u64, String> {
    u64::from_str_radix(value.trim_start_matches("0x"), 16).map_err(|error| format!("{value}: {error}"))
}

/// The truth's unwind actions and try blocks of one range, in rampage's terms.
type Expected =
    (Vec<(i64, i64, Option<u64>, Option<String>, Option<u64>)>, Vec<(i64, i64, i64, Vec<(u64, Option<String>)>)>);

fn expected(range: &Value) -> Expected {
    let unwind = range["unwind"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|entry| {
            let kind = entry["type"].as_str().filter(|kind| *kind != "none").map(str::to_owned);
            (
                entry["state"].as_i64().unwrap_or(-2),
                entry["to_state"].as_i64().unwrap_or(-2),
                entry["action"].as_u64(),
                kind,
                entry["object"].as_u64(),
            )
        })
        .collect();
    let tries = range["try_blocks"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|block| {
            let catches = block["catches"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|catch| (catch["funclet"].as_u64().unwrap_or(0), catch["type"].as_str().map(str::to_owned)))
                .collect();
            (
                block["try_low"].as_i64().unwrap_or(-2),
                block["try_high"].as_i64().unwrap_or(-2),
                block["catch_high"].as_i64().unwrap_or(-2),
                catches,
            )
        })
        .collect();
    (unwind, tries)
}

fn actual(function: &EhFunction) -> Expected {
    let unwind = function
        .unwind
        .iter()
        .map(|entry| {
            (
                i64::from(entry.state),
                i64::from(entry.to_state),
                entry.action,
                entry.kind.map(str::to_owned),
                entry.object.map(u64::from),
            )
        })
        .collect();
    let tries = function
        .try_blocks
        .iter()
        .map(|block| {
            let catches = block.catches.iter().map(|catch| (catch.handler, catch.mangled.clone())).collect();
            (i64::from(block.try_low), i64::from(block.try_high), i64::from(block.catch_high), catches)
        })
        .collect();
    (unwind, tries)
}

fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [image, truth, others @ ..] = args.as_slice() else {
        return Err("usage: fh4_check IMAGE.exe TRUTH.json [OTHER_HANDLER...]".to_owned());
    };
    let others: BTreeSet<u64> = others.iter().map(|value| hex(value)).collect::<Result<_, _>>()?;
    let binary = rampage_loaders::Binary::open(std::path::Path::new(image)).map_err(|error| error.to_string())?;
    let truth: Value = serde_json::from_str(&std::fs::read_to_string(truth).map_err(|error| error.to_string())?)
        .map_err(|error| error.to_string())?;
    let ranges = truth["ranges"].as_array().ok_or("truth has no ranges")?;
    // Truth functions: ranges grouped by their maps, those with a map.
    let mut groups: BTreeMap<(u64, u64), Vec<&Value>> = BTreeMap::new();
    for range in ranges {
        let (unwind, tries) = (range["unwind_map"].as_u64().unwrap_or(0), range["try_map"].as_u64().unwrap_or(0));
        if unwind != 0 || tries != 0 {
            groups.entry((unwind, tries)).or_default().push(range);
        }
    }
    let by_table: BTreeMap<u64, (u64, u64)> = groups
        .iter()
        .flat_map(|(key, members)| members.iter().filter_map(move |range| Some((range["table"].as_u64()?, *key))))
        .collect();
    let metadata = msvc::read(&binary);
    let report = &metadata.exceptions;
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut seen: BTreeSet<(u64, u64)> = BTreeSet::new();
    let mut wrong: Vec<String> = Vec::new();
    for function in report.functions.iter().filter(|function| function.kind == "cxx_frame_handler4") {
        *counts.entry("functions_decoded").or_default() += 1;
        if function.handler.is_some_and(|handler| others.contains(&handler)) {
            *counts.entry("false_functions").or_default() += 1;
            continue;
        }
        let Some(key) = by_table.get(&function.table) else {
            *counts.entry("false_functions").or_default() += 1;
            continue;
        };
        seen.insert(*key);
        let want = expected(groups[key][0]);
        let got = actual(function);
        let members = &groups[key];
        // The function: the group's range that is neither a catch funclet nor named as a funclet by its tables.
        let funclets: BTreeSet<u64> = want
            .1
            .iter()
            .flat_map(|block| block.3.iter().map(|catch| catch.0))
            .chain(want.0.iter().filter_map(|entry| entry.2))
            .collect();
        let owner = members
            .iter()
            .find(|range| range["catch"] == false && !funclets.contains(&range["start"].as_u64().unwrap_or(0)))
            .or(members.first())
            .and_then(|range| range["start"].as_u64());
        // Each try block's code: where the truth's IP maps give a state inside it.
        let try_ranges: Vec<Vec<(u64, u64)>> = want
            .1
            .iter()
            .map(|&(low, high, _, _)| {
                let mut spans: Vec<(u64, u64)> = Vec::new();
                let mut entries: Vec<(u64, i64, u64)> = members
                    .iter()
                    .flat_map(|range| {
                        let end = range["end"].as_u64().unwrap_or(0);
                        range["ip_to_state"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(move |entry| Some((entry[0].as_u64()?, entry[1].as_i64()?, end)))
                    })
                    .collect();
                entries.sort_unstable();
                for (index, &(ip, state, end)) in entries.iter().enumerate() {
                    let next = entries.get(index + 1).map_or(end, |next| next.0.min(end));
                    if (low..=high).contains(&state) && next > ip {
                        match spans.last_mut() {
                            Some(last) if last.1 == ip => last.1 = next,
                            _ => spans.push((ip, next)),
                        }
                    }
                }
                spans
            })
            .collect();
        let got_ranges: Vec<Vec<(u64, u64)>> = function
            .try_blocks
            .iter()
            .map(|block| block.ranges.iter().map(|range| (range.start, range.end)).collect())
            .collect();
        if want == got && function.function == owner && try_ranges == got_ranges {
            *counts.entry("functions_right").or_default() += 1;
        } else {
            *counts.entry("functions_wrong").or_default() += 1;
            if wrong.len() < 5 {
                wrong.push(format!("{:#x}: want {want:?}\n   got {got:?}", function.function.unwrap_or(0)));
            }
        }
        *counts.entry("catches").or_default() += got.1.iter().map(|block| block.3.len()).sum::<usize>();
        *counts.entry("typed_catches").or_default() +=
            got.1.iter().flat_map(|block| &block.3).filter(|catch| catch.1.is_some()).count();
        *counts.entry("try_ranges").or_default() +=
            function.try_blocks.iter().map(|block| block.ranges.len()).sum::<usize>();
    }
    // A catch funclet with its own range must share its parent's maps, so the two group together.
    let group_of: BTreeMap<u64, (u64, u64)> = groups
        .iter()
        .flat_map(|(key, members)| members.iter().filter_map(move |range| Some((range["start"].as_u64()?, *key))))
        .collect();
    let mut elsewhere = 0;
    for (key, members) in &groups {
        for range in members {
            for block in range["try_blocks"].as_array().into_iter().flatten() {
                for catch in block["catches"].as_array().into_iter().flatten() {
                    let other = catch["funclet"].as_u64().and_then(|funclet| group_of.get(&funclet));
                    elsewhere += usize::from(other.is_some_and(|other| other != key));
                }
            }
        }
    }
    counts.insert("catch_funclet_ranges_in_another_group", elsewhere);
    counts.insert("truth_functions", groups.len());
    counts.insert("truth_functions_missed", groups.len() - seen.len());
    counts.insert("undecoded_handlers", report.undecoded_handlers);
    counts.insert(
        "cxx_frame_handler3_functions",
        report.functions.iter().filter(|f| f.kind == "cxx_frame_handler3").count(),
    );
    for line in &wrong {
        eprintln!("wrong {line}");
    }
    println!("{}", serde_json::to_string_pretty(&counts).map_err(|error| error.to_string())?);
    Ok(())
}
