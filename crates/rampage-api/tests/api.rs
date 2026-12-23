use std::path::PathBuf;
use std::sync::Arc;

use rampage_api::{ApiError, EdgeKind, FunctionsQuery, Session, StringsQuery, XrefQuery};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin").join(name)
}

#[test]
fn session_reuses_loaded_projects() {
    let session = Session::default();
    let first = session.open(&fixture("hello-x64.elf"), None).unwrap();
    let second = session.open(&fixture("../bin/hello-x64.elf"), None).unwrap();
    assert!(Arc::ptr_eq(&first, &second));
    let other_slice = session.open(&fixture("hello-universal.macho"), Some(rampage_arch::Arch::Aarch64)).unwrap();
    assert!(!Arc::ptr_eq(&first, &other_slice));
}

#[test]
fn functions_are_paginated_and_filterable() {
    let project = Session::default().open(&fixture("hello-x64.elf"), None).unwrap();
    let all = project.functions(&FunctionsQuery::default()).unwrap();
    assert_eq!(all.items.len(), all.total);
    let page = project.functions(&FunctionsQuery { offset: Some(2), limit: Some(3), ..Default::default() }).unwrap();
    assert_eq!(page.total, all.total);
    assert_eq!(page.offset, 2);
    let addresses = |rows: &[rampage_api::FunctionRow]| rows.iter().map(|row| row.address).collect::<Vec<_>>();
    assert_eq!(addresses(&page.items), addresses(&all.items[2..5]));
    let past_end = project.functions(&FunctionsQuery { offset: Some(usize::MAX), ..Default::default() }).unwrap();
    assert!(past_end.items.is_empty());

    let mains =
        project.functions(&FunctionsQuery { name_contains: Some("MAIN".into()), ..Default::default() }).unwrap();
    assert!(mains.items.iter().any(|row| row.name == "main"));
    assert!(mains.items.iter().all(|row| row.name.to_lowercase().contains("main")));

    // Fourth field run: an address range (DSP code clustered in one) had no filter.
    let (low, high) = (all.items[1].address, all.items[4].address);
    let range =
        FunctionsQuery { from: Some(format!("{low:#x}")), to: Some(format!("{high:#x}")), ..Default::default() };
    let range = project.functions(&range).unwrap();
    assert_eq!(addresses(&range.items), addresses(&all.items[1..4]));
    let reversed =
        FunctionsQuery { from: Some(format!("{high:#x}")), to: Some(format!("{low:#x}")), ..Default::default() };
    assert!(project.functions(&reversed).unwrap_err().to_string().contains("must be below"));
}

#[test]
fn strings_filter_by_text() {
    let project = Session::default().open(&fixture("hello-x64.exe"), None).unwrap();
    let found = project.strings(&StringsQuery { contains: Some("FIXTURE".into()), ..Default::default() });
    assert_eq!(found.total, 1);
    assert_eq!(found.items[0].text, "rampage fixture greeting");
}

/// Twelfth field run: nine `list_strings` calls and ten searches to learn which paths an app touches and where.
/// Several fragments match any of them, and `refs` names each row's referencing functions.
#[test]
fn strings_match_any_fragment_and_name_their_referencing_functions() {
    let project = Session::default().open(&fixture("hello-x64-dyn.elf"), None).unwrap();
    let query: StringsQuery =
        serde_json::from_value(serde_json::json!({"contains": ["GREETING", "ld-linux"], "refs": true})).unwrap();
    let rows = project.string_rows(&query);
    let texts: Vec<&str> = rows.items.iter().map(|row| row.string.text.as_str()).collect();
    assert!(texts.contains(&"rampage fixture greeting") && texts.iter().any(|text| text.contains("ld-linux")));
    let greeting = rows.items.iter().find(|row| row.string.text == "rampage fixture greeting").unwrap();
    assert_eq!(greeting.match_address, Some(greeting.string.address + "rampage fixture ".len() as u64));
    let refs = greeting.refs.as_ref().unwrap();
    let main = project.resolve("main").unwrap();
    assert_eq!((refs.functions_total, refs.functions[0].address), (1, main), "{refs:?}");
    // Without refs nothing is looked up; a lone string still filters, and an empty list is refused.
    let plain = project.string_rows(&StringsQuery { contains: Some("greeting".into()), ..Default::default() });
    assert!(plain.items.len() == 1 && plain.items[0].refs.is_none());
    assert!(serde_json::from_value::<StringsQuery>(serde_json::json!({"contains": []})).is_err());
    assert!(serde_json::from_value::<StringsQuery>(serde_json::json!({"contains": ["a", ""]})).is_err());
    assert!(serde_json::from_value::<StringsQuery>(serde_json::json!({"contains": vec!["a"; 33]})).is_err());
}

#[test]
fn function_containing_maps_instructions_to_their_function() {
    let project = Session::default().open(&fixture("hello-x64.elf"), None).unwrap();
    let main = project.resolve("main").unwrap();
    assert_eq!(project.function_containing(main).unwrap(), Some(main));
    assert_eq!(project.function_containing(main + 4).unwrap(), Some(main));
    assert_eq!(project.function_containing(0).unwrap(), None);
}

#[test]
fn xrefs_name_their_endpoints() {
    let project = Session::default().open(&fixture("hello-x64.elf"), None).unwrap();
    let rows = project.xrefs(XrefQuery::To(project.resolve("puts").unwrap()), None, None).unwrap().items;
    assert!(
        rows.iter().any(|row| row.from_function.as_deref() == Some("main") && row.to_name.as_deref() == Some("puts"))
    );
}

#[test]
fn resolve_reports_unknown_names() {
    let project = Session::default().open(&fixture("hello-x64.elf"), None).unwrap();
    assert_eq!(project.resolve("0x10").unwrap(), 0x10);
    assert_eq!(project.resolve("16").unwrap(), 16);
    assert_eq!(project.resolve("sub_abc").unwrap(), 0xabc);
    assert!(matches!(project.resolve("nope"), Err(ApiError::NotFound(_))));
    assert!(matches!(project.resolve("0xzz"), Err(ApiError::Invalid(_))));
}

#[test]
fn disassembly_labels_known_names() {
    let project = Session::default().open(&fixture("hello-x64.elf"), None).unwrap();
    let lines = project.disassemble(Some("main"), 2).unwrap();
    assert_eq!(lines[0].label.as_deref(), Some("main"));
    assert_eq!(lines[1].label, None);
}

#[test]
fn arm64_binaries_are_analyzed() {
    let project = Session::default().open(&fixture("hello-arm64.macho"), None).unwrap();
    let functions = project.functions(&FunctionsQuery::default()).unwrap();
    assert!(functions.items.iter().any(|function| function.name == "_main"), "{:?}", functions.items);
    let lines = project.disassemble(Some("_main"), 2).unwrap();
    assert_eq!(lines[0].text, "stp x29, x30, [sp, #-16]!");
    assert_eq!(lines[1].text, "mov x29, sp");
}

/// Calls that never return end their paths in structured control, as returns do. 578 functions of hello-go-arm64
/// structured before discovery ended blocks at such calls, 552 after, and 755 once those calls count as terminal.
#[test]
fn go_arm64_functions_with_noreturn_calls_stay_structured() {
    let project = Session::default().open(&fixture("hello-go-arm64.elf"), None).unwrap();
    let query = FunctionsQuery { limit: Some(100_000), ..FunctionsQuery::default() };
    let functions = project.functions(&query).unwrap().items;
    let structured = functions
        .iter()
        .filter(|function| {
            project.function_summary(function.address).is_ok_and(|summary| summary.structured_control.is_some())
        })
        .count();
    assert!(structured >= 578, "{structured}");
}

#[test]
fn function_graphs_say_why_calls_never_return() {
    use rampage_analysis::discover::NoreturnEvidence;
    let project = Session::default().open(&fixture("hello-x64.exe"), None).unwrap();
    let graph = project.function_graph(0x140001060).unwrap();
    let lines: Vec<_> = graph.blocks.iter().flat_map(|block| &block.lines).collect();
    let evidence = |address: u64| lines.iter().find(|line| line.address == address).unwrap().noreturn;
    assert_eq!(evidence(0x1400013f7), Some(NoreturnEvidence::Listed)); // exit
    assert_eq!(evidence(0x1400013e6), Some(NoreturnEvidence::Inferred)); // sub_1400017c0, ending in __fastfail
    // A call that returns carries no mark, and no noreturn call has a fall-through edge.
    assert!(lines.iter().filter(|line| line.noreturn.is_none()).any(|line| line.text.starts_with("call")));
    for (index, block) in graph.blocks.iter().enumerate() {
        if block.lines.last().unwrap().noreturn.is_some() {
            assert!(graph.edges.iter().all(|edge| edge.from != index), "{:#x}", block.start);
        }
    }
    let json = serde_json::to_value(&graph).unwrap().to_string();
    assert!(json.contains(r#""noreturn":"listed""#) && json.contains(r#""noreturn":"inferred""#));
}

#[test]
fn disassembly_comments_name_targets_and_strings() {
    let project = Session::default().open(&fixture("hello-arm64.macho"), None).unwrap();
    let lines = project.disassemble(Some("_main"), 5).unwrap();
    let comments: Vec<_> = lines.iter().filter_map(|line| line.comment.as_deref()).collect();
    assert_eq!(comments, ["\"rampage fixture greeting\"", "_puts"]);

    // x86-64 ELF passes the string as a 32-bit immediate.
    let project = Session::default().open(&fixture("hello-x64.elf"), None).unwrap();
    let lines = project.disassemble(Some("main"), 4).unwrap();
    assert!(lines.iter().any(|line| line.comment.as_deref() == Some("\"rampage fixture greeting\"")), "{lines:?}");
}

#[test]
fn names_do_not_depend_on_whether_analysis_has_run() {
    let label = |project: &rampage_api::Project| project.disassemble(Some("0x140028d60"), 1).unwrap()[0].label.clone();
    let project = Session::default().open(&fixture("hello-x64.exe"), None).unwrap();
    let before = label(&project);
    project.functions(&FunctionsQuery::default()).unwrap();
    assert_eq!(before.as_deref(), Some("puts"));
    assert_eq!(label(&project), before);
}

#[test]
fn bare_import_names_resolve_to_elf_plt_stubs() {
    let project = Session::default().open(&fixture("hello-x64-dyn.elf"), None).unwrap();
    let stub = project.resolve("puts").unwrap();
    let rows = project.xrefs(XrefQuery::To(stub), None, None).unwrap().items;
    assert!(rows.iter().any(|row| row.to_name.as_deref() == Some("puts@plt")), "{rows:?}");
}

/// Ninth field run: nothing said which functions and imports a function reaches, to know what a harness must stub.
#[test]
fn function_reach_lists_imports_by_depth_and_counts_internal_functions() {
    let project = Session::default().open(&fixture("hello-x64-dyn.elf"), None).unwrap();
    let main = project.resolve("main").unwrap();
    let reach = project.function_reach(main, 4).unwrap();
    let puts = reach.imports.iter().find(|import| import.name == "puts").unwrap_or_else(|| panic!("{reach:#?}"));
    assert_eq!((puts.depth, puts.via), (1, main));
    assert!(project.function_reach(main, 0).is_err() && project.function_reach(main, 65).is_err());
    // Every function at the depth limit calls only imports or unknown targets: none is cut short.
    for depth in 1..=4 {
        let reach = project.function_reach(main, depth).unwrap();
        assert!(reach.depth_limited_functions == 0 && !reach.truncated, "{reach:#?}");
    }

    // A static binary: puts is an internal function, and everything it calls is reached deeper, each once.
    let project = Session::default().open(&fixture("hello-x64.elf"), None).unwrap();
    let main = project.resolve("main").unwrap();
    let near = project.function_reach(main, 1).unwrap();
    let puts = project.resolve("puts").unwrap();
    assert!(near.functions.iter().any(|function| function.address == puts && function.depth == 1), "{near:#?}");
    assert!(near.depth_limited_functions > 0 && near.truncated, "{near:#?}");
    let deep = project.function_reach(main, 64).unwrap();
    assert!(deep.functions_reached > near.functions_reached, "{deep:#?}");
    let mut seen = std::collections::BTreeSet::new();
    assert!(deep.functions.iter().all(|function| seen.insert(function.address)), "each function once");
    assert!(deep.functions.windows(2).all(|pair| pair[0].depth <= pair[1].depth));
}

/// Fourteenth field run: "what does this need from outside" was put together by hand. The first page of a reach
/// names every import of the subtree once, and says whether something not followed may need more.
#[test]
fn function_reach_summarizes_the_imports_of_the_whole_subtree() {
    let project = Session::default().open(&fixture("hello-x64-dyn.elf"), None).unwrap();
    let main = project.resolve("main").unwrap();
    let reach = project.function_reach(main, 64).unwrap();
    let summary = reach.import_summary.as_ref().unwrap();
    assert!(summary.complete && summary.incomplete.is_empty(), "{reach:#?}");
    let mut names: Vec<&str> = reach.imports.iter().map(|import| import.name.as_str()).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(summary.called, names, "{reach:#?}");
    // limit 0: the summary alone.
    let options = rampage_api::ReachOptions { limit: 0, ..rampage_api::ReachOptions::depth(64) };
    let alone = project.function_reach_with(main, options).unwrap();
    assert!(alone.imports.is_empty() && alone.functions.is_empty() && !alone.truncated, "{alone:#?}");
    assert_eq!(alone.import_summary.unwrap().called, names);
    let later = project.function_reach_with(main, rampage_api::ReachOptions { offset: 1, limit: 10, ..options });
    assert!(later.unwrap().import_summary.is_none());

    // A static binary: a depth limit, then the function pointers libc calls through, leave it incomplete.
    let project = Session::default().open(&fixture("hello-x64.elf"), None).unwrap();
    let main = project.resolve("main").unwrap();
    let near = project.function_reach(main, 1).unwrap().import_summary.unwrap();
    assert!(!near.complete && near.incomplete[0].contains("raise reach_depth"), "{near:#?}");
    let deep = project.function_reach(main, 64).unwrap().import_summary.unwrap();
    assert!(!deep.complete && deep.incomplete.iter().any(|reason| reason.contains("indirect call")), "{deep:#?}");

    // An import only loaded from its slot is kept apart from the called ones.
    let project = Session::default().open(&fixture("hello-x64.exe"), None).unwrap();
    let summary = project.function_reach(0x1_4000_1060, 1).unwrap().import_summary.unwrap();
    assert!(summary.only_read.iter().any(|name| name == "Sleep"), "{summary:#?}");
    assert!(summary.called.iter().any(|name| name == "SetUnhandledExceptionFilter"), "{summary:#?}");
}

/// Review of the ninth-run fix: every read of an import slot counted as a call, with nothing telling a call through
/// the slot from a load of it.
#[test]
fn function_reach_marks_imports_only_read_through_their_slot() {
    let project = Session::default().open(&fixture("hello-x64.exe"), None).unwrap();
    let read_only = |root: u64, name: &str| {
        let reach = project.function_reach(root, 1).unwrap();
        let import = reach.imports.iter().find(|import| import.name == name).unwrap_or_else(|| panic!("{reach:#?}"));
        import.read_only
    };
    // `call [slot]` calls through it; `mov reg, [slot]` only loads it (to call through the register later).
    assert!(!read_only(0x1_4000_1060, "SetUnhandledExceptionFilter"));
    assert!(read_only(0x1_4000_1060, "Sleep"));
    // A stub's `jmp [slot]` is its call.
    assert!(!read_only(0x1_4002_8d60, "puts"));
    // A one-instruction stub read from an ELF PLT is no read either.
    let project = Session::default().open(&fixture("hello-arm64.elf"), None).unwrap();
    let stub = project.resolve("puts@plt").unwrap();
    assert!(project.function_reach(stub, 1).unwrap().imports.iter().all(|import| !import.read_only));
}

#[test]
fn function_listing_groups_instructions_by_block() {
    let project = Session::default().open(&fixture("hello-arm64.macho"), None).unwrap();
    let main = project.resolve("_main").unwrap();
    let listing = project.function_listing(main + 8).unwrap();
    assert_eq!(listing.address, main);
    assert_eq!(listing.name, "_main");
    let lines: Vec<_> = listing.blocks.iter().flatten().collect();
    assert_eq!(lines.first().unwrap().address, main);
    assert_eq!(lines.last().unwrap().text, "ret");
    assert!(project.function_listing(0).is_err());
}

#[test]
fn imports_with_the_same_name_keep_their_own_slots() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/malformed/dup.exe");
    let project = Session::default().open(&path, None).unwrap();
    let query = rampage_api::ListQuery { contains: Some("free".into()), ..Default::default() };
    let slots: Vec<_> = project.imports(&query).items.iter().filter(|i| i.name == "free").map(|i| i.slot).collect();
    assert_eq!(slots.len(), 2);
    assert_ne!(slots[0], slots[1]);
}

/// A copy of a fixture in a fresh temporary directory, so edits write their log there.
fn scratch_copy(name: &str, test: &str) -> PathBuf {
    let directory = std::env::temp_dir().join(format!("rampage-api-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join(name);
    std::fs::copy(fixture(name), &path).unwrap();
    path
}

#[test]
fn renames_and_comments_show_everywhere_and_persist() {
    let path = scratch_copy("hello-arm64.macho", "annotate");
    let project = Session::default().open(&path, None).unwrap();
    let main = project.resolve("_main").unwrap();
    assert!(project.rename(main, Some("entry_logic")).unwrap().changed);
    assert!(project.comment(main + 0xc, Some("greeting pointer")).unwrap().changed);

    assert_eq!(project.resolve("entry_logic").unwrap(), main);
    let functions = project.functions(&FunctionsQuery::default()).unwrap();
    assert!(functions.items.iter().any(|function| function.name == "entry_logic"));
    let lines = project.disassemble(Some("entry_logic"), 4).unwrap();
    assert_eq!(lines[0].label.as_deref(), Some("entry_logic"));
    assert_eq!(lines[3].note.as_deref(), Some("greeting pointer"));
    let calls = project.xrefs(XrefQuery::From(main), None, None).unwrap().items;
    assert!(calls.iter().all(|row| row.from_function.as_deref() == Some("entry_logic")));

    // Names stay unique identifiers.
    assert!(project.rename(main, Some("has space")).is_err());
    assert!(project.rename(main, Some("_puts")).is_err());
    assert!(project.rename(main, Some("sub_1234")).is_err());

    // Undo and redo, then a fresh session replays the log.
    project.undo().unwrap();
    assert_eq!(project.comment_at(main + 0xc), None);
    project.redo().unwrap();
    let reopened = Session::default().open(&path, None).unwrap();
    assert_eq!(reopened.function_name(main), "entry_logic");
    assert_eq!(reopened.comment_at(main + 0xc).as_deref(), Some("greeting pointer"));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn only_address_shaped_names_are_refused() {
    let path = scratch_copy("hello-arm64.macho", "address-names");
    let project = Session::default().open(&path, None).unwrap();
    let main = project.resolve("_main").unwrap();
    for name in ["0x1000", "0X1000", "sub_401000"] {
        let error = project.rename(main, Some(name)).unwrap_err().to_string();
        assert!(error.contains("looks like an address"), "{error}");
    }
    assert!(project.rename(main, Some("sub_menu_init")).unwrap().changed);
    assert_eq!(project.resolve("sub_menu_init").unwrap(), main);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn a_slice_opens_once_however_it_is_asked_for() {
    let path = scratch_copy("hello-universal.macho", "session");
    let session = Session::default();
    let default = session.open(&path, None).unwrap();
    let explicit = session.open(&path, Some(default.binary.arch)).unwrap();
    assert!(std::sync::Arc::ptr_eq(&default, &explicit));
    let other = default.binary.slices.iter().copied().find(|&arch| arch != default.binary.arch).unwrap();
    assert!(!std::sync::Arc::ptr_eq(&default, &session.open(&path, Some(other)).unwrap()));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn function_graphs_connect_blocks_by_their_branches() {
    let project = Session::default().open(&fixture("hello-x64.elf"), None).unwrap();
    let functions = project.functions(&FunctionsQuery::default()).unwrap().items;
    let largest = functions.iter().max_by_key(|function| function.blocks).unwrap();
    let graph = project.function_graph(largest.address).unwrap();
    assert_eq!(graph.blocks.len(), largest.blocks);
    assert!(graph.entry().is_some());
    assert!(graph.edges.iter().all(|edge| edge.from < graph.blocks.len() && edge.to < graph.blocks.len()));
    // Every conditional branch has both of its edges.
    for (index, block) in graph.blocks.iter().enumerate() {
        if matches!(block.lines.last().unwrap().flow, rampage_arch::Flow::ConditionalJump(_)) {
            let kinds: Vec<_> = graph.edges.iter().filter(|edge| edge.from == index).map(|edge| edge.kind).collect();
            assert!(kinds.contains(&EdgeKind::Taken) && kinds.contains(&EdgeKind::NotTaken), "block {index}");
        }
    }
}

#[test]
fn a_block_ending_in_a_noreturn_call_has_no_fall_through_edge() {
    let project = Session::default().open(&fixture("hello-x64.exe"), None).unwrap();
    // 0x1400013f5: mov ecx, eax; call exit. 0x1400013fc: call abort, a block of its own because a branch reaches it.
    let graph = project.function_graph(0x1400013f7).unwrap();
    let index = |start: u64| graph.blocks.iter().position(|block| block.start == start).unwrap();
    let (exit, abort) = (index(0x1400013f5), index(0x1400013fc));
    assert!(graph.edges.iter().all(|edge| edge.from != exit && edge.from != abort), "{:?}", graph.edges);
    assert!(graph.edges.iter().any(|edge| edge.to == abort));
}

#[test]
fn a_compiled_arm64_switch_dispatch_block_has_an_edge_to_every_case() {
    let project = Session::default().open(&fixture("musl-static-aarch64.elf"), None).unwrap();
    // The function at 0x10149ac bounds w8 to 17 and jumps through an 18-entry byte table with `br x10` at 0x10149dc.
    let graph = project.function_graph(0x10149dc).unwrap();
    let dispatch = graph.blocks.iter().position(|block| block.start == 0x10149b8).unwrap();
    assert_eq!(graph.blocks[dispatch].lines.last().unwrap().address, 0x10149dc);
    let mut cases: Vec<_> = graph
        .edges
        .iter()
        .filter(|edge| edge.from == dispatch)
        .inspect(|edge| assert_eq!(edge.kind, EdgeKind::Switch))
        .map(|edge| graph.blocks[edge.to].start)
        .collect();
    cases.sort_unstable();
    let expected = [0x10149e0, 0x1014a24, 0x1014a48, 0x1014a6c, 0x1014a90, 0x1014ab4, 0x1014ad8, 0x1014afc, 0x1014b20];
    assert_eq!(cases, expected);
}

#[test]
fn compiled_arm64_switches_print_their_cases_and_stay_flat_when_cases_share_code() {
    let project = Session::default().open(&fixture("musl-static-aarch64.elf"), None).unwrap();
    // pop_arg: its 18 entries select nine cases; their stores are tail-merged, so the cases share code.
    let summary = project.function_summary(0x10149ac).unwrap();
    let flat = &summary.pseudocode.as_ref().unwrap().text;
    assert!(flat.contains("switch (zext32(x8_"), "{flat}");
    assert!(flat.contains("case 0: case 3 ... 5: case 10 ... 15: goto bb2;"), "{flat}");
    assert!(flat.contains("default: goto bb9;"), "{flat}");
    assert!(!flat.contains("unknown_target"), "{flat}");
    assert!(summary.structured_control.is_none());
    let limitation = "Control structuring omitted: switch cases fall through or do not converge";
    assert!(summary.limitations.iter().any(|text| text.starts_with(limitation)), "{:?}", summary.limitations);
    // sysconf
    let flat = project.function_summary(0x1016144).unwrap().pseudocode.unwrap().text;
    assert!(flat.contains("case 4: case 10: goto bb10;") && !flat.contains("unknown_target"), "{flat}");
}

#[test]
fn decompiles_a_function_to_c_when_ghidra_is_present() {
    // The decompiler needs a local Ghidra install for processor specs; skip cleanly without one.
    if rampage_decompiler::sleigh_home().is_none() {
        return;
    }
    let session = Session::default();
    let project = session.open(&fixture("hello-x64.elf"), None).unwrap();
    let address = project.resolve("add").unwrap();
    let decompilation = project.decompile(address).unwrap();
    assert_eq!(decompilation.name, "add");
    assert!(decompilation.code.contains("return"), "{}", decompilation.code);
    // A known call target renders by name, not by address.
    let main = project.resolve("main").unwrap();
    let main_c = project.decompile(main).unwrap().code;
    assert!(main_c.contains("puts"), "{main_c}");
    // The applied libc prototype renders the string argument.
    assert!(main_c.contains("rampage fixture greeting"), "{main_c}");
}

#[test]
fn signatures_identify_functions_across_builds() {
    let session = Session::default();
    let named = session.open(&fixture("hello-x64.elf"), None).unwrap();
    let database = named.build_signatures();
    assert!(!database.is_empty());
    // Applied to a separately linked build, at least the leaf `add` is identified by signature.
    let other = session.open(&fixture("hello-x64-dyn.elf"), None).unwrap();
    let result = other.apply_signatures(&database, false).unwrap();
    assert!(result.matches.iter().any(|m| m.name == "add"));
}

#[test]
fn matches_sharing_a_canonical_name_are_all_applied() {
    let session = Session::default();
    let twin = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/flywheel/v1-a.twin.elf");
    // A scratch copy: applying writes the annotations log beside the binary.
    let directory = std::env::temp_dir().join(format!("rampage-api-canonical-apply-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    let stripped = directory.join("v1-a.elf");
    std::fs::copy(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/flywheel/v1-a.elf"), &stripped)
        .unwrap();
    let database = session.open(&twin, None).unwrap().build_signatures();
    let target = session.open(&stripped, None).unwrap();
    let preview = target.apply_signatures(&database, false).unwrap();
    let mut matched: Vec<_> = preview.matches.iter().filter(|m| m.unnamed).collect();
    matched.sort_by_key(|m| m.address);
    let [first, second, ..] = matched.as_slice() else { panic!("two matches needed: {matched:?}") };
    // Two instances of one generic Zig declaration: different bodies, names that differ only in the counter.
    let json = database
        .to_json()
        .replace(&format!("\"{}\"", first.name), "\"g__func_1\"")
        .replace(&format!("\"{}\"", second.name), "\"g__func_2\"");
    let renamed = rampage_signatures::SignatureDb::from_json(&json).unwrap();
    let applied = target.apply_signatures(&renamed, true).unwrap();
    let names: Vec<_> = applied.matches.iter().filter(|m| m.name == "g__func").map(|m| m.address).collect();
    assert_eq!(names, [first.address, second.address]);
    assert_eq!(target.function_name(first.address), "g__func");
    assert_eq!(target.function_name(second.address), "g__func@2");
}
