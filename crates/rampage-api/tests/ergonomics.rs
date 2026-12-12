use std::sync::Arc;

use rampage_api::{Project, ToolView, ToolViewKind, project_tool_view, tools};
use rampage_loaders::{Binary, Symbol, SymbolKind};
use serde_json::{Value, json};

fn project() -> Project {
    let mut image = Binary::from_snapshot_bytes(
        serde_json::to_vec(&json!({
            "format":"rampage-snapshot-v1","arch":"x86_64","provenance":"owned ergonomics fixture; never executed",
            "seeds":["0x1000"],"regions":[
                {"name":"code","address":"0x1000","permissions":"r-x","bytes":"b807000000c3"},
                {"name":"data","address":"0x3000","permissions":"rw-","bytes":"0000000000000000"}
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    image.symbols.push(Symbol { name: "entry_name".into(), address: 0x1000, size: 6, kind: SymbolKind::Function });
    Project::new(image)
}

fn call(project: &Project, name: &str, args: Value) -> Value {
    let (text, failed) = tools::call(&tools::tools(), project, name, args);
    assert!(!failed, "{name}: {text}");
    assert!(text.len() <= 60000);
    serde_json::from_str(&text).expect("complete JSON, never a plaintext truncation")
}

fn annotations(project: &Project) -> Value {
    serde_json::to_value(project.annotation_list()).unwrap()
}

fn mixed_entries() -> Value {
    json!([
        {"operation":"rename","at":"sub_1000","value":"reviewed_entry"},
        {"operation":"comment","at":"sub_1000","value":"reviewed together"},
        {"operation":"signature","at":"4097","value":"batch_number reviewed_entry(void);"},
        {"operation":"global","at":"0x3000","value":"batch_number reviewed_counter;"},
        {"operation":"types","at":"sub_1000","value":"typedef int4 batch_number;"}
    ])
}

#[test]
fn five_project_views_delegate_to_one_projection_and_default_full_is_native_json() {
    let project = project();
    let source = project.binary.file_bytes().to_vec();
    let before = annotations(&project);
    let cases = [
        ("binary_info", ToolViewKind::BinaryInfo, serde_json::to_value(project.summary()).unwrap(), json!({})),
        (
            "disassemble",
            ToolViewKind::Disassemble,
            serde_json::to_value(project.disassemble(Some("entry_name"), 2).unwrap()).unwrap(),
            json!({"at":"entry_name","count":2}),
        ),
        (
            "function_graph",
            ToolViewKind::FunctionGraph,
            serde_json::to_value(project.function_graph(0x1000).unwrap()).unwrap(),
            json!({"at":"entry_name"}),
        ),
        (
            "function_summary",
            ToolViewKind::FunctionSummary,
            serde_json::to_value(project.function_summary(0x1000).unwrap()).unwrap(),
            json!({"at":"entry_name"}),
        ),
        (
            "decompile",
            ToolViewKind::Decompile,
            {
                // The tool adds where native code ran; this project has no worker, so in-process.
                let mut raw = serde_json::to_value(project.decompile(0x1000).unwrap()).unwrap();
                raw["decompiler"] = json!("in-process");
                raw
            },
            json!({"at":"entry_name"}),
        ),
    ];
    for (name, kind, raw, args) in cases {
        // decompile's default is its code view (the token array only on request); the others default to full.
        // function_summary's default is the brief summary (no block graph): its parity is the full view's.
        let default = match kind {
            ToolViewKind::Decompile => project_tool_view(raw.clone(), kind, ToolView::Code).unwrap(),
            ToolViewKind::FunctionSummary => {
                let brief = call(&project, name, args.clone());
                assert_eq!(brief["blocks"], raw["graph"]["blocks"].as_array().unwrap().len(), "{brief}");
                assert!(brief.get("graph").is_none(), "{brief}");
                raw.clone()
            }
            _ => raw.clone(),
        };
        if kind != ToolViewKind::FunctionSummary {
            assert_eq!(call(&project, name, args.clone()), default, "{name} default parity");
        }
        for view in [ToolView::Full, ToolView::Summary, ToolView::Code] {
            let mut args = args.clone();
            args["view"] = serde_json::to_value(view).unwrap();
            // function_summary's compact views add its callees and fit rather than refuse.
            let expected = if kind == ToolViewKind::FunctionSummary {
                rampage_api::project_function_summary(raw.clone(), view, rampage_api::SummaryPages::default())
            } else {
                project_tool_view(raw.clone(), kind, view)
            };
            match expected {
                Ok(expected) => assert_eq!(call(&project, name, args), expected, "{name}: {view:?}"),
                Err(_) => {
                    let (text, failed) = tools::call(&tools::tools(), &project, name, args);
                    assert!(failed, "{text}");
                    assert!(text.contains("view=code"), "{text}");
                }
            }
        }
    }
    assert_eq!(annotations(&project), before);
    assert_eq!(project.binary.file_bytes(), source);
}

#[test]
fn standalone_inspect_data_shares_view_schema_projection_and_metadata_code_rejection() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin/hello-x64-dyn.elf");
    let before = std::fs::read(&path).unwrap();
    let image = Binary::open_image_metadata(&path, None, None).unwrap();
    let at = image.entry.unwrap();
    let raw = serde_json::to_value(
        rampage_api::inspect_native_data(&image, &rampage_api::DataQuery { address: at, size: 16, word_size: Some(8) })
            .unwrap(),
    )
    .unwrap();
    let registry = tools::file_tools();
    let tool = registry.iter().find(|tool| tool.name == "inspect_data").unwrap();
    assert!(tool.input_schema["properties"].get("view").is_some());
    for view in [ToolView::Full, ToolView::Summary, ToolView::Code] {
        let result = tool.call(
            &rampage_api::Packs::default(),
            json!({
                "path":path,"at":format!("{at:#x}"),"size":16,"word_size":8,"view":view
            }),
        );
        match project_tool_view(raw.clone(), ToolViewKind::InspectData, view) {
            Ok(expected) => assert_eq!(result.unwrap(), expected),
            Err(_) => assert!(result.unwrap_err().contains("view=code")),
        }
    }
    assert_eq!(std::fs::read(path).unwrap(), before);
}

#[test]
fn oversized_full_result_refuses_instead_of_dispatch_plaintext_cutting() {
    let regions: Vec<_> = (0..1024)
        .map(|index| {
            json!({
                "name":format!("owned_{index}_{}","x".repeat(128)),"address":format!("{:#x}",0x1000+index*0x1000),
                "permissions":"r--","bytes":"00"
            })
        })
        .collect();
    let image = Binary::from_snapshot_bytes(serde_json::to_vec(&json!({
        "format":"rampage-snapshot-v1","arch":"x86_64","provenance":"owned oversized native metadata","regions":regions
    })).unwrap()).unwrap();
    let project = Project::new(image);
    let (text, failed) = tools::call(&tools::tools(), &project, "binary_info", json!({}));
    assert!(failed, "{text}");
    assert!(text.contains("view=summary") && text.contains("no strings were truncated"), "{text}");
    let summary = call(&project, "binary_info", json!({"view":"summary"}));
    assert_eq!(summary["segments_count"], 1024);
    assert_eq!(summary["sections_count"], 1024);
    assert!(!summary["view_projection"]["omissions"].as_array().unwrap().is_empty());
}

#[test]
fn heterogeneous_batch_validates_combined_candidate_resolves_prebatch_names_and_undoes_once() {
    let project = project();
    let before = annotations(&project);
    let source = project.binary.file_bytes().to_vec();
    let result = call(&project, "batch", json!({"entries":mixed_entries()}));
    assert_eq!(result["changed"], 5);
    assert_eq!(result["entries"][2]["address"], "0x1000");
    assert_eq!(project.resolve("reviewed_entry").unwrap(), 0x1000);
    assert_eq!(project.undo().unwrap().len(), 5);
    assert_eq!(annotations(&project), before);
    assert_eq!(project.binary.file_bytes(), source);
}

#[test]
fn rejected_batches_and_oversized_receipts_never_publish_partial_edits() {
    let project = project();
    let before = annotations(&project);
    for entries in [
        json!([{"operation":"rename","at":"sub_1000","value":"would_rename"},{"operation":"comment","at":"sub_1000"}]),
        json!([
            {"operation":"rename","at":"sub_1000","value":"would_rename"},
            {"operation":"signature","at":"sub_1000","value":"not a declaration"}
        ]),
        json!([{"operation":"comment","at":"sub_1000","value":"\"".repeat(30000)}]),
        json!([{"operation":"patch","at":"sub_1000","value":"90"}]),
    ] {
        let (text, failed) = tools::call(&tools::tools(), &project, "batch", json!({"entries":entries}));
        assert!(failed, "{text}");
        assert_eq!(annotations(&project), before);
        assert!(project.undo().unwrap().is_empty());
    }
}

#[test]
fn bound_assistant_retains_batch_outcome_but_does_not_invent_an_exclusive_transition_witness() {
    let mut project = Arc::new(project());
    let expected = project.annotation_revision().unwrap();
    let ((text, failed), revision) = tools::call_shared_bound_revision(
        &tools::tools(),
        &mut project,
        "batch",
        json!({"entries":[{"operation":"comment","at":"sub_1000","value":"committed without an attribution witness"}]}),
        Some(&expected),
    );
    assert!(!failed, "{text}");
    let result: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(result["result"]["changed"], 1);
    assert_eq!(result["post_commit_refresh"]["status"], "unavailable");
    assert_eq!(result["post_commit_refresh"]["rollback_performed"], false);
    assert!(revision.is_none());
    let mut unchanged = Arc::new(self::project());
    let expected = unchanged.annotation_revision().unwrap();
    let ((text, failed), revision) = tools::call_shared_bound_revision(
        &tools::tools(),
        &mut unchanged,
        "batch",
        json!({"entries":[{"operation":"comment","at":"sub_1000","value":null}]}),
        Some(&expected),
    );
    assert!(!failed, "{text}");
    assert_eq!(serde_json::from_str::<Value>(&text).unwrap()["result"]["changed"], 0);
    assert!(revision.is_none());
}

/// Eleventh field run: function_summary returned the block graph, which function_graph already gives. Its default is
/// now a brief: size and shape, calls with names (imports marked), strings and constants.
#[test]
fn function_summary_defaults_to_a_brief_without_the_block_graph() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin/hello-x64-dyn.elf");
    let project = rampage_api::Session::default().open(&path, None).unwrap();
    let brief = call(&project, "function_summary", json!({"at": "main"}));
    assert!(brief.get("graph").is_none(), "{brief}");
    assert!(brief["bytes"].as_u64().unwrap() > 0 && brief["blocks"].as_u64().unwrap() >= 1, "{brief}");
    let calls = brief["calls"].as_array().unwrap();
    assert!(calls.iter().any(|call| call["import"] == "puts" && call["calls"] == 1), "{brief}");
    assert_eq!(brief["imports"], json!(["puts"]), "{brief}");
    assert!(brief["strings"].as_array().unwrap().iter().any(|text| text == "rampage fixture greeting"), "{brief}");
    // The graph is a view away, and a page offset without a view is refused.
    let full = call(&project, "function_summary", json!({"at": "main", "view": "full"}));
    assert_eq!(full["graph"]["blocks"].as_array().unwrap().len() as u64, brief["blocks"].as_u64().unwrap());
    let (text, failed) =
        tools::call(&tools::tools(), &project, "function_summary", json!({"at": "main", "block_offset": 1}));
    assert!(failed && text.contains("pass view"), "{text}");
}

/// Eleventh field run: reading a class's overrides took about 25 decompile calls. `at` takes a list: each function's
/// code view (or its error) in one result, the ones that do not fit named for the next call.
#[test]
fn decompile_takes_several_functions_with_errors_per_function() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin/hello-x64-dyn.elf");
    let project = rampage_api::Session::default().open(&path, None).unwrap();
    let result = call(&project, "decompile", json!({"at": ["main", "add", "no_such_name", "main"]}));
    let functions = result["functions"].as_array().unwrap();
    assert_eq!(functions.len(), 3, "a repeated address is decompiled once: {result}");
    assert_eq!((functions[0]["at"].as_str(), functions[1]["at"].as_str()), (Some("main"), Some("add")));
    assert!(functions[0]["code"].as_str().unwrap().contains("puts"), "{result}");
    // A list keeps the C and counts the variables; the one-function call gives the rows.
    assert!(functions[0].get("variables").is_none() && functions[0]["variables_count"].is_u64(), "{result}");
    assert!(functions[1]["code"].as_str().unwrap().contains("add"), "{result}");
    assert!(functions[2]["error"].as_str().is_some() && functions[2].get("code").is_none(), "{result}");
    assert!(result.get("next").is_none(), "{result}");
    // A name and its address are one function.
    let main = project.resolve("main").unwrap();
    let once = call(&project, "decompile", json!({"at": ["main", format!("{main:#x}"), format!("{:#x}", main + 1)]}));
    assert_eq!(once["returned"], 1, "{once}");
    let (text, failed) = tools::call(&tools::tools(), &project, "decompile", json!({"at": ["main", "add"], "page": 1}));
    assert!(failed && text.contains("single address"), "{text}");
    let (text, failed) = tools::call(&tools::tools(), &project, "decompile", json!({"at": []}));
    assert!(failed && text.contains("1..=16"), "{text}");
    // Without declarations: the same functions, each no longer, the dropped lines counted where there were any.
    let bare = call(&project, "decompile", json!({"at": ["main", "add"], "declarations": false}));
    for (full, bare) in functions.iter().zip(bare["functions"].as_array().unwrap()) {
        let (full, bare_code) = (full["code"].as_str().unwrap(), bare["code"].as_str().unwrap());
        let dropped = bare.get("declarations_omitted").and_then(Value::as_u64).unwrap_or(0) as usize;
        assert_eq!(full.lines().count(), bare_code.lines().count() + dropped + usize::from(dropped > 0), "{bare}");
    }
    // Functions with locals on the stack (two constructed objects) do drop lines.
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin/float-args-arm.elf");
    let locals = rampage_api::Session::default().open(&path, None).unwrap();
    let bare = call(&locals, "decompile", json!({"at": ["0x20174", "0x201c8"], "declarations": false}));
    let omitted: u64 =
        bare["functions"].as_array().unwrap().iter().filter_map(|row| row["declarations_omitted"].as_u64()).sum();
    assert!(omitted > 0, "{bare}");
    // view=full: the dropped lines' tokens go, and every other token's span still indexes the C.
    for (project, at) in [(&project, "main"), (&project, "add"), (&locals, "0x20174"), (&locals, "0x201c8")] {
        let full = call(project, "decompile", json!({"at": at, "view": "full", "declarations": false}));
        let code = full["code"].as_str().unwrap();
        let tokens = full["tokens"].as_array().unwrap();
        assert!(!tokens.is_empty(), "{full}");
        for token in tokens {
            let Some(span) = token["span"].as_array() else { continue };
            let (start, end) = (span[0].as_u64().unwrap() as usize, span[1].as_u64().unwrap() as usize);
            assert_eq!(code.get(start..end), token["text"].as_str(), "{token} in {code}");
        }
    }
}
