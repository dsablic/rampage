//! The MCP stable surface (docs/stability.md) pinned against snapshots in `tests/contract/`:
//! - `mcp-tools.json`: every tool's name, group and arguments (type and whether required), as `tools/list` gives
//!   them on a server with every group, a debug server with the write and kill flags, and a corpus server;
//! - `mcp-results-<group>.json`: the result field paths each tool of every stable group returns on committed
//!   fixtures (`query_debugger` against a scripted bridge socket, `debug` against the fake stub).
//!
//! `tests/contract/support.rs` classifies each difference as additive or breaking and says how to update.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use rampage_api::tools::Group;
use rampage_api::{DebugConsent, DebugRegistry};
use rampage_mcp::RampageServer;
use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, CallToolResult};
use rmcp::service::{RoleClient, RunningService};
use serde_json::{Value, json};

use crate::contract_support as contract;

type Client = RunningService<RoleClient, ()>;

async fn connect(server: RampageServer) -> Client {
    let (server_transport, client_transport) = tokio::io::duplex(1 << 20);
    tokio::spawn(async move {
        server.serve(server_transport).await.unwrap().waiting().await.unwrap();
    });
    ().serve(client_transport).await.unwrap()
}

async fn call(client: &Client, tool: &str, arguments: Value) -> CallToolResult {
    let arguments = arguments.as_object().unwrap().clone();
    client.call_tool(CallToolRequestParams::new(tool.to_owned()).with_arguments(arguments)).await.unwrap()
}

fn text(result: &CallToolResult) -> &str {
    result.content.first().and_then(|content| content.as_text()).map(|text| text.text.as_str()).unwrap()
}

fn json_of(tool: &str, result: &CallToolResult) -> Value {
    assert_ne!(result.is_error, Some(true), "{tool}: {}", text(result));
    serde_json::from_str(text(result)).unwrap_or_else(|error| panic!("{tool}: {error}: {}", text(result)))
}

/// Tools outside the experimental groups whose results are experimental (docs/stability.md).
const EXPERIMENTAL_TOOLS: [&str; 4] = ["check_claim", "evaluate_function", "exception_handlers", "lock_mechanisms"];

/// Every tool `client` lists once all its groups are enabled, with its group and argument summary.
async fn listed_tools(client: Client, tools: &mut BTreeMap<String, Value>) {
    let listing = json_of("enable_tools", &call(&client, "enable_tools", json!({ "groups": ["all"] })).await);
    let mut groups = BTreeMap::new();
    for group in listing["groups"].as_array().unwrap() {
        for tool in group["tools"].as_array().unwrap() {
            groups.insert(tool.as_str().unwrap().to_owned(), group["name"].as_str().unwrap().to_owned());
        }
    }
    for tool in client.list_all_tools().await.unwrap() {
        let name = tool.name.into_owned();
        let group = groups.get(&name).cloned().unwrap_or_else(|| "meta".to_owned());
        let schema = Value::Object((*tool.input_schema).clone());
        let mut entry = json!({ "group": group, "arguments": contract::arguments(&schema) });
        if group == Group::Improve.name() || EXPERIMENTAL_TOOLS.contains(&name.as_str()) {
            entry["experimental"] = json!(true);
        }
        tools.entry(name).or_insert(entry);
    }
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn contract_mcp_tool_schemas() {
    let mut tools = BTreeMap::new();
    listed_tools(connect(RampageServer::with_groups(Group::ALL)).await, &mut tools).await;
    // Nothing connects: listing needs no stub. Both flags list the write tools and the kill option.
    let registry = DebugRegistry::new(&["127.0.0.1:1".to_owned()])
        .unwrap()
        .with_consent(DebugConsent { writes: true, kill: true });
    listed_tools(connect(RampageServer::default().with_debug(registry)).await, &mut tools).await;
    let synthetic = crate::flywheel::synthetic("contract");
    let improve = crate::flywheel::improve(&synthetic, None);
    listed_tools(connect(RampageServer::default().with_improve(improve)).await, &mut tools).await;
    contract::check("mcp-tools.json", &json!({ "tools": tools }), contract::compare_tools);
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin").join(name)
}

/// Records the field paths of `result` under `owner`.
fn observe(observed: &mut BTreeMap<String, BTreeSet<String>>, owner: &str, result: &Value) {
    observed.entry(owner.to_owned()).or_default().extend(contract::field_paths(result));
}

/// A fresh directory removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("rampage-mcp-contract-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

type Observed = BTreeMap<String, BTreeSet<String>>;

/// Calls `tool`, which must succeed, and records its result's field paths.
async fn exercise(client: &Client, observed: &mut Observed, tool: &str, arguments: Value) -> Value {
    let result = json_of(tool, &call(client, tool, arguments).await);
    observe(observed, tool, &result);
    result
}

/// The core tools, as served.
fn core_tools() -> BTreeSet<String> {
    let tools = rampage_api::tools::tools();
    let analysis = tools.iter().filter(|tool| tool.group == Group::Core && !tool.interactive).map(|tool| tool.name);
    let files = rampage_api::tools::file_tools();
    let files = files.iter().filter(|tool| tool.group == Group::Core).map(|tool| tool.name);
    analysis.chain(files).map(str::to_owned).collect()
}

/// The result fields of every core tool and of `enable_tools`, each run on committed fixtures. A core tool that is
/// not exercised here fails the test, so a new one gets a result contract before it ships.
#[tokio::test]
async fn contract_mcp_core_results() {
    let scratch = Scratch::new("core");
    let elf = scratch.0.join("hello-x64.elf");
    std::fs::copy(fixture("hello-x64.elf"), &elf).unwrap();
    let pe = fixture("hello-x64.exe");
    let client = connect(RampageServer::with_groups(Group::ALL)).await;
    let mut observed = Observed::new();
    let (c, o) = (&client, &mut observed);

    exercise(c, o, "enable_tools", json!({})).await;
    exercise(c, o, "binary_info", json!({"path": elf})).await;
    // Raw projects add `raw` (experimental): an MSP430 interpretation, and a Cortex-M one with its vector table.
    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");
    let raw = json!({"profile": "msp430", "offset": 0, "length": 30, "base_address": "0x4400"});
    exercise(c, o, "binary_info", json!({"path": fixtures.join("sleigh/msp430.bin"), "raw": raw})).await;
    let raw =
        json!({"profile": "cortex-m3", "offset": 0, "length": 800, "base_address": "0x8000000", "vector_table": true});
    exercise(c, o, "binary_info", json!({"path": fixtures.join("firmware/raw-cortex-m.bin"), "raw": raw})).await;
    // A wrong base: refused vectors and the never-applied base-address suggestion.
    // Discovery finds nothing there, so list_functions, and binary_info after it, suggest what to try next.
    let raw = json!({"profile": "cortex-m3", "offset": 0, "length": 800, "base_address": 0, "vector_table": true,
        "pointer_tables": false});
    let path = fixtures.join("firmware/raw-cortex-m.bin");
    exercise(c, o, "list_functions", json!({"path": path, "raw": raw})).await;
    exercise(c, o, "binary_info", json!({"path": path, "raw": raw})).await;
    // With pointer_tables unset, that sparse discovery runs the pointer-table scan itself and says so.
    let raw = json!({"profile": "cortex-m3", "offset": 0, "length": 800, "base_address": 0, "vector_table": true});
    exercise(c, o, "list_functions", json!({"path": path, "raw": raw})).await;
    exercise(c, o, "binary_info", json!({"path": path, "raw": raw})).await;
    // Multiple regions: an LZSS-decoded second stage at its RAM base with its receipt, RAM with and without bytes.
    let raw = json!({"profile": "cortex-m3", "offset": 0, "length": 1024, "base_address": "0x8000000",
        "vector_table": true, "regions": [
            {"kind": "code", "base_address": "0x20000000", "offset": "0x408", "length": 128,
             "decode": {"codec": "lzss-4k", "expected_output_size": 128}},
            {"kind": "ram", "base_address": "0x20000800", "offset": "0x800", "length": 8},
            {"kind": "ram", "base_address": "0x20001000", "length": "0x4000"}]});
    let stages = fixtures.join("firmware/raw-cortex-m-stages-lzss.bin");
    exercise(c, o, "binary_info", json!({"path": stages, "raw": raw})).await;
    // S-records: record runs as regions and the start-address verdict.
    let raw = json!({"profile": "cortex-m3", "format": "srec"});
    exercise(c, o, "binary_info", json!({"path": fixtures.join("firmware/raw-cortex-m-stages.srec"), "raw": raw}))
        .await;
    // Pointer-table seeding: accepted and refused tables with evidence per entry.
    let tables = fixtures.join("firmware/raw-cortex-m-tables.bin");
    let length = std::fs::metadata(&tables).unwrap().len();
    let raw = json!({"profile": "cortex-m0", "offset": 0, "length": length, "base_address": "0x8000000",
        "vector_table": true, "pointer_tables": true});
    exercise(c, o, "binary_info", json!({"path": tables, "raw": raw})).await;
    exercise(c, o, "triage", json!({"path": elf})).await;
    exercise(c, o, "triage_report", json!({"path": elf})).await;
    exercise(c, o, "list_functions", json!({"path": elf, "limit": 3})).await;
    exercise(c, o, "list_imports", json!({"path": pe, "limit": 3})).await;
    exercise(c, o, "list_exports", json!({"path": fixture("hello-x64.dylib"), "limit": 3})).await;
    exercise(c, o, "list_strings", json!({"path": elf, "limit": 3})).await;
    // view=full keeps the token array and structure rows. The default (the code view) is recorded apart, so the
    // token array coming back into it shows as a change.
    exercise(c, o, "decompile", json!({"path": elf, "at": "main", "view": "full"})).await;
    let default = json_of("decompile", &call(c, "decompile", json!({"path": elf, "at": "main"})).await);
    observe(o, "decompile (default view)", &default);
    // evaluate_function: a result with a buffer, and a stop with the instruction, function and calls behind it.
    let thumb = fixture("hello-thumb.elf");
    let buffer = json!([{"buffer": {"size": 8}}, 65, 4]);
    exercise(c, o, "evaluate_function", json!({"path": thumb, "at": "0x20e9e", "args": buffer})).await;
    exercise(c, o, "evaluate_function", json!({"path": thumb, "at": "add", "args": [1, 2]})).await;
    exercise(c, o, "evaluate_function", json!({"path": elf, "at": "main"})).await;
    exercise(c, o, "evaluate_function", json!({"path": elf, "at": "add", "args": [1, -3]})).await;
    // check_claim: a verified, a refuted (with a counterexample) and an unknown claim, and an invalid one.
    let claims = json!([
        {"kind": "computes", "function": "add", "expression": "a+b", "samples": 4, "id": "sum"},
        {"kind": "returns", "function": "add", "args": [1, 2], "value": 4, "bits": 32},
        {"kind": "references", "string": "rampage fixture greeting", "by": "add"},
        {"kind": "calls", "function": "main", "callee": "puts", "not": true},
        {"kind": "layout"}
    ]);
    exercise(c, o, "check_claim", json!({"path": elf, "claims": claims})).await;
    exercise(c, o, "disassemble", json!({"path": elf, "at": "main", "count": 4})).await;
    exercise(c, o, "function_graph", json!({"path": elf, "at": "main"})).await;
    // view=full keeps the block graph; the default (the brief summary) is recorded apart.
    exercise(c, o, "function_summary", json!({"path": elf, "at": "main", "view": "full"})).await;
    let brief = json_of("function_summary", &call(c, "function_summary", json!({"path": elf, "at": "main"})).await);
    observe(o, "function_summary (default view)", &brief);
    exercise(c, o, "xrefs", json!({"path": elf, "from": "main"})).await;
    exercise(c, o, "inspect_data", json!({"path": elf, "at": "main", "size": 16})).await;
    exercise(c, o, "language_metadata", json!({"path": fixture("classes-arm64.macho")})).await;
    let objc = fixture("objc-dispatch-arm64-stripped.macho");
    exercise(c, o, "objc_sends", json!({"path": objc, "limit": 3})).await;
    exercise(c, o, "xrefs", json!({"path": objc, "to": "-[Shape describe]"})).await;
    exercise(c, o, "class_evidence", json!({"path": fixture("classes-arm64.macho")})).await;
    // Hard-float ARM: call args with floats, slot getters, setters and calls, a decompile list with `more`.
    let vcall = fixture("vcall-classes-arm.elf");
    exercise(c, o, "xrefs", json!({"path": vcall, "from": "0x20358"})).await;
    exercise(c, o, "class_evidence", json!({"path": vcall})).await;
    // A PE adds MSVC vftables.
    exercise(c, o, "class_evidence", json!({"path": fixtures.join("msvc-cpp/msvc-cpp-x64.exe")})).await;
    let mode = json!({"kind": "text", "encoding": "ascii", "pattern": "rampage"});
    exercise(c, o, "search", json!({"path": elf, "mode": mode})).await;
    exercise(c, o, "assemble", json!({"path": elf, "at": "main", "source": "mov eax,7\nret"})).await;
    // Each workflow on a fixture where it finds something, so its finding fields are observed.
    let workflows = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../rampage-api/tests/fixtures");
    for (workflow, binary) in [
        ("find_main", "net-client-x64.elf"),
        ("network_surface", "net-client-x64.elf"),
        ("persistence_surface", "persist-x64.exe"),
        ("string_decoding", "decode-x64.elf"),
    ] {
        exercise(c, o, workflow, json!({"path": workflows.join(binary)})).await;
    }
    exercise(c, o, "diff_builds", json!({"path": elf, "other": fixture("hello-x64-dyn.elf")})).await;

    // Notes on the copy: names, comments, both batch tools, undo and redo, and the ledger.
    exercise(c, o, "check_names", json!({"path": elf, "names": ["compat_main", "main"]})).await;
    let renamed = exercise(c, o, "rename", json!({"path": elf, "at": "main", "name": "compat_main"})).await;
    // A label inside main, where the receiving copy has no symbol, so its name transfers.
    let main = u64::from_str_radix(renamed["address"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    let label = json!({"path": elf, "at": format!("{:#x}", main + 4), "name": "compat_label"});
    json_of("rename", &call(c, "rename", label).await);
    exercise(c, o, "set_comment", json!({"path": elf, "at": "compat_main", "text": "entry"})).await;
    let entries = json!([{"at": "add", "name": "compat_add", "comment": "adds"}]);
    exercise(c, o, "annotate_batch", json!({"path": elf, "entries": entries})).await;
    let entries = json!([{"operation": "comment", "at": "compat_add", "value": "adds two ints"}]);
    exercise(c, o, "batch", json!({"path": elf, "entries": entries})).await;
    // Those notes carried over to a second copy: preview, a matches page, then apply.
    let receiver = scratch.0.join("receiver.elf");
    std::fs::copy(fixture("hello-x64.elf"), &receiver).unwrap();
    exercise(c, o, "transfer_annotations", json!({"path": receiver, "from": elf})).await;
    exercise(c, o, "transfer_annotations", json!({"path": receiver, "from": elf, "list": "matches", "limit": 2})).await;
    exercise(c, o, "transfer_annotations", json!({"path": receiver, "from": elf, "apply": true})).await;
    exercise(c, o, "list_annotations", json!({"path": elf})).await;
    exercise(c, o, "undo", json!({"path": elf})).await;
    exercise(c, o, "redo", json!({"path": elf})).await;
    exercise(c, o, "undo", json!({"path": elf})).await;
    exercise(c, o, "discard_undo", json!({"path": elf, "force": true})).await;
    let finding = json!({"path": elf, "kind": "finding", "text": "main calls add", "address": "compat_main",
        "evidence": [{"tool": "xrefs", "detail": "add from main"}], "confidence": "high"});
    exercise(c, o, "record_finding", finding).await;
    exercise(c, o, "list_findings", json!({"path": elf})).await;

    // Patches: patch one instruction of the copy, list, export and revert it.
    let baseline = exercise(c, o, "list_patches", json!({"path": elf})).await;
    let patch = json!({"path": elf, "at": "0x100191e", "original_hex": "b805000000", "replacement_hex": "b807000000",
        "allow_data": false, "source_sha256": baseline["receipt"]["source_sha256"],
        "expected_revision": baseline["receipt"]["revision_sha256"]});
    exercise(c, o, "patch_bytes", patch).await;
    let listed = exercise(c, o, "list_patches", json!({"path": elf})).await;
    let (source, revision) = (&listed["receipt"]["source_sha256"], &listed["receipt"]["revision_sha256"]);
    let destination = scratch.0.join("patched.elf");
    let export =
        json!({"path": elf, "destination": destination, "source_sha256": source, "expected_revision": revision});
    exercise(c, o, "export_patched", export).await;
    let revert = json!({"path": elf, "at": "0x100191e", "source_sha256": source, "expected_revision": revision});
    exercise(c, o, "revert_patch", revert).await;

    // Standalone file inspectors.
    let input = scratch.0.join("input.bin");
    std::fs::write(&input, [7, b'A', b'B', b'C']).unwrap();
    let decode =
        json!({"path": input, "codec": "lzss-4k", "offset": "0x0", "length": "0x4", "expected_output_size": 3});
    exercise(c, o, "decode_file_range", decode).await;
    // A ring-offset LZSS stream: the probe finds its parameters and decode_file_range takes them unchanged.
    // A Cortex-M image, so the decoded bytes get base_candidates.
    let original = std::fs::read(fixtures.join("firmware/raw-cortex-m.bin")).unwrap();
    let stream = rampage_decode::encode::lzss(&rampage_decode::Lzss::classic_4k(4078, 0), &original);
    let packed = scratch.0.join("packed.bin");
    // Behind a record naming its address, offset, length, byte sum, address and decoded size: container_record.
    let sum = stream.iter().fold(0u32, |sum, &byte| sum.wrapping_add(u32::from(byte)));
    let mut file: Vec<u8> = [0x0800_0000, 24, stream.len() as u32, sum, 0x0800_0000, original.len() as u32]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    file.extend(&stream);
    std::fs::write(&packed, &file).unwrap();
    let probe = json!({"path": packed, "offset": 24, "length": stream.len(), "expected_output_size": original.len(),
        "candidate_limit": 1, "preview_size": 8});
    let probed = exercise(c, o, "probe_compression", probe).await;
    let mut decode = probed["candidates"][0]["decode_arguments"].clone();
    decode["path"] = json!(packed);
    decode["preview_size"] = json!(8);
    exercise(c, o, "decode_file_range", decode).await;
    let raw = json!({"path": elf, "offset": "0x1910", "length": 16, "arch": "x86_64", "mode": "native",
        "code_byte_order": "little", "data_byte_order": "little", "base_address": "0x1001910"});
    exercise(c, o, "inspect_raw_code", raw).await;
    let sleigh = json!({"path": elf, "profile": "x86:LE:64:default", "offset": "0x1910", "length": 16,
        "base_address": "0x1001910"});
    exercise(c, o, "inspect_sleigh", sleigh).await;
    let firmware = scratch.0.join("firmware.bin");
    std::fs::write(&firmware, contract::layout_fixture()).unwrap();
    let layout = json!({"path": firmware, "block_size": 512, "block_limit": 2, "utf16": true});
    exercise(c, o, "file_layout", layout).await;
    exercise(c, o, "list_dir", json!({"path": scratch.0, "limit": 1})).await;
    client.cancel().await.unwrap();

    let missing: Vec<String> = core_tools().into_iter().filter(|name| !observed.contains_key(name)).collect();
    assert!(missing.is_empty(), "core tools without a result-field contract: {missing:?}");
    contract::check("mcp-results-core.json", &contract::field_snapshot(&observed), contract::compare_fields);
}

/// The result fields of every debug tool, write and kill included, driven against the scripted fake stub.
#[cfg(unix)]
#[tokio::test]
async fn contract_mcp_debug_results() {
    use std::os::unix::fs::DirBuilderExt;

    use rampage_debug::fake::{Action, FakeStub, le_hex, transcripts};

    let stop = |signal: &str| Action::Reply(format!("T{signal}thread:p01.01;"));
    let script = transcripts::qemu_cortex_m3()
        .execution()
        .writes()
        .kill()
        .lenient()
        .memory(0x2000_0000, &[0; 16])
        .on("vCont?", "vCont;c;C;s;S")
        .on("pf", &le_hex(0x48, 4))
        .on("Z1,80,2", "OK")
        .on("z1,80,2", "OK")
        .once("vCont;c", vec![Action::Sleep(std::time::Duration::from_millis(20)), stop("05")])
        .on_actions("vCont;c", vec![])
        .on_prefix("vCont;s", vec![stop("05")])
        .on_prefix("P", vec![Action::Reply("OK".into())])
        .on_interrupt(vec![stop("02")])
        .on("vKill;1", "OK");
    let stub = FakeStub::tcp(script);
    let registry = DebugRegistry::new(&[stub.endpoint().to_owned()])
        .unwrap()
        .with_consent(DebugConsent { writes: true, kill: true });
    let client = connect(RampageServer::with_groups([Group::Core, Group::Debug]).with_debug(registry)).await;
    let mut observed = Observed::new();
    let (c, o) = (&client, &mut observed);
    let firmware = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/firmware/cortex-m3.elf");

    exercise(c, o, "debug_connect", json!({})).await;
    exercise(c, o, "debug_bind", json!({"session": "s1", "path": firmware, "slide": 0})).await;
    exercise(c, o, "debug_status", json!({"session": "s1"})).await;
    exercise(c, o, "debug_registers", json!({"session": "s1", "annotate": true})).await;
    exercise(c, o, "debug_read_memory", json!({"session": "s1", "address": "0x0", "length": 8})).await;
    exercise(c, o, "debug_modules", json!({"session": "s1"})).await;
    exercise(c, o, "debug_evidence", json!({"session": "s1", "epoch": 1})).await;
    let directory = Scratch::new("debug");
    std::fs::remove_dir(&directory.0).unwrap();
    std::fs::DirBuilder::new().mode(0o700).create(&directory.0).unwrap();
    let ranges = json!([{"address": "0x0", "length": 8, "permissions": "r-x"}]);
    let output = directory.0.join("capture.json");
    exercise(c, o, "debug_snapshot", json!({"session": "s1", "output": output, "ranges": ranges})).await;
    let set = json!({"session": "s1", "action": "set", "epoch": 1, "kind": "hardware", "address": "0x80"});
    let set = exercise(c, o, "debug_breakpoints", set).await;
    let stopped = exercise(c, o, "debug_continue", json!({"session": "s1", "epoch": 1})).await;
    let epoch = stopped["epoch"].as_u64().unwrap();
    exercise(c, o, "debug_breakpoints", json!({"session": "s1", "action": "list"})).await;
    let clear = json!({"session": "s1", "action": "clear", "epoch": epoch, "id": set["breakpoint"]["id"]});
    exercise(c, o, "debug_breakpoints", clear).await;
    let stepped = exercise(c, o, "debug_step", json!({"session": "s1", "epoch": epoch})).await;
    let epoch = stepped["epoch"].as_u64().unwrap();
    let write = json!({"session": "s1", "epoch": epoch, "address": "0x20000000", "bytes": "01020304"});
    exercise(c, o, "debug_write_memory", write).await;
    let write = json!({"session": "s1", "epoch": epoch, "name": "r0", "value": "01000000"});
    exercise(c, o, "debug_write_register", write).await;
    let running = exercise(c, o, "debug_continue", json!({"session": "s1", "epoch": epoch, "timeout_ms": 0})).await;
    assert_eq!(running["state"], "running", "{running}");
    exercise(c, o, "debug_wait", json!({"session": "s1", "timeout_ms": 50})).await;
    exercise(c, o, "debug_interrupt", json!({"session": "s1"})).await;
    exercise(c, o, "debug_disconnect", json!({"session": "s1", "kill": true})).await;
    client.cancel().await.unwrap();
    drop(tokio::task::spawn_blocking(move || stub.finish()).await.unwrap());

    let debug: BTreeSet<String> = rampage_api::tools::debug_tools_with(DebugConsent { writes: true, kill: true })
        .iter()
        .map(|tool| tool.name.to_owned())
        .collect();
    let missing: Vec<&String> = debug.iter().filter(|name| !observed.contains_key(*name)).collect();
    assert!(missing.is_empty(), "debug tools without a result-field contract: {missing:?}");
    contract::check("mcp-results-debug.json", &contract::field_snapshot(&observed), contract::compare_fields);
}

/// The tools `group` serves, from the `enable_tools` catalog.
async fn served(client: &Client, group: &str) -> BTreeSet<String> {
    let listing = json_of("enable_tools", &call(client, "enable_tools", json!({ "groups": ["all"] })).await);
    listing["groups"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| entry["name"] == group)
        .flat_map(|entry| entry["tools"].as_array().unwrap().iter().map(|tool| tool.as_str().unwrap().to_owned()))
        .collect()
}

/// Fails when a tool of `group` (other than `exempt`) was not exercised, so a new one gets a result contract before
/// it ships, then checks `mcp-results-{group}.json`.
async fn check_group(client: Client, group: &str, observed: &Observed, exempt: &[&str]) {
    let tools = served(&client, group).await;
    client.cancel().await.unwrap();
    assert!(!tools.is_empty(), "the {group} group serves no tools");
    let missing: Vec<&String> =
        tools.iter().filter(|name| !observed.contains_key(*name) && !exempt.contains(&name.as_str())).collect();
    assert!(missing.is_empty(), "{group} tools without a result-field contract: {missing:?}");
    let name = format!("mcp-results-{group}.json");
    contract::check(&name, &contract::field_snapshot(observed), contract::compare_fields);
}

fn data(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/data").join(name)
}

/// Copies `source` into `scratch` so sidecar logs land there, not beside the committed fixture.
fn owned(scratch: &Scratch, source: &std::path::Path) -> PathBuf {
    let path = scratch.0.join(source.file_name().unwrap());
    std::fs::copy(source, &path).unwrap();
    path
}

/// The result fields of the `carve` group: a carved embedded image and a ZIP inventory.
#[tokio::test]
async fn contract_mcp_carve_results() {
    let scratch = Scratch::new("carve");
    let mut file = std::fs::read(fixture("hello-x64.elf")).unwrap();
    file.extend(b"junk".repeat(25));
    file.extend(std::fs::read(fixture("hello-arm64.macho")).unwrap());
    let firmware = scratch.0.join("firmware.bin");
    std::fs::write(&firmware, file).unwrap();
    let archive = crate::archive::Input::new(&[b"first".to_vec(), b"second".to_vec()]);
    let client = connect(RampageServer::with_groups(Group::ALL)).await;
    let mut observed = Observed::new();
    let (c, o) = (&client, &mut observed);
    exercise(c, o, "carve", json!({"path": firmware})).await;
    exercise(c, o, "archive_inventory", json!({"path": archive.path})).await;
    let payload = crate::fs_image::fsimage("payload.bin");
    exercise(c, o, "fs_list", json!({"path": payload, "inner": ["system.img"], "limit": 2})).await;
    exercise(c, o, "fs_extract", json!({"path": payload, "inner": ["system.img"], "output_dir": scratch.0.join("fs")}))
        .await;
    let stream = scratch.0.join("stream.bin");
    std::fs::write(&stream, [7, b'A', b'B', b'C']).unwrap();
    let decoded = scratch.0.canonicalize().unwrap().join("decoded.bin");
    let write = json!({"path": stream, "codec": "lzss-4k", "offset": 0, "length": 4, "expected_output_size": 3,
        "output_path": decoded});
    exercise(c, o, "write_decoded_range", write).await;
    let endpoints = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../rampage-api/tests/fixtures/endpoints-x64.elf");
    exercise(c, o, "endpoint_inventory", json!({"path": endpoints, "decode": true})).await;
    let list = scratch.0.join("blocklist.txt");
    exercise(
        c,
        o,
        "endpoint_blocklist",
        json!({"path": endpoints, "output": list, "format": "hosts", "include_local": true}),
    )
    .await;
    let privacy = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../rampage-api/tests/fixtures/privacy-x64.elf");
    exercise(c, o, "privacy_surface", json!({"path": privacy})).await;
    let apk = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/android/recorder.apk");
    exercise(c, o, "endpoint_inventory", json!({"path": apk})).await;
    let watch = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/android/watch.apk");
    exercise(c, o, "privacy_surface", json!({"path": watch})).await;
    exercise(c, o, "endpoint_inventory", json!({"path": watch, "decode": true})).await;
    let tree = scratch.0.join("tree");
    std::fs::create_dir_all(tree.join("system/bin")).unwrap();
    std::fs::create_dir_all(tree.join("system/etc/init")).unwrap();
    std::fs::copy(&privacy, tree.join("system/bin/voiced")).unwrap();
    std::fs::write(tree.join("system/etc/init/voiced.rc"), "service voiced /system/bin/voiced\n    class main\n")
        .unwrap();
    std::fs::write(tree.join("init.rc"), "on boot\n    class_start main\n").unwrap();
    std::fs::copy(&watch, tree.join("system/watch.apk")).unwrap();
    exercise(c, o, "privacy_surface", json!({"path": tree, "max_files": 1})).await;
    // diff_firmware is experimental (docs/stability.md): its name and arguments are pinned, its result fields are not.
    check_group(client, "carve", &observed, &["diff_firmware"]).await;
}

/// The result fields of the `formats` group, each on a fixture that has the structure it reads.
#[tokio::test]
async fn contract_mcp_formats_results() {
    let scratch = Scratch::new("formats");
    let fixture = |name: &str| owned(&scratch, &fixture(name));
    let client = connect(RampageServer::with_groups(Group::ALL)).await;
    let mut observed = Observed::new();
    let (c, o) = (&client, &mut observed);
    exercise(c, o, "build_info", json!({"path": fixture("buildinfo-go-x64.elf")})).await;
    exercise(c, o, "pe_load_config", json!({"path": fixture("pe-metadata-x86.exe")})).await;
    let msvc = |arch: &str| {
        let name = format!("msvc-cpp-{arch}.exe");
        owned(&scratch, &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/msvc-cpp").join(name))
    };
    exercise(c, o, "exception_handlers", json!({"path": msvc("x64"), "limit": 2})).await;
    exercise(c, o, "exception_handlers", json!({"path": msvc("x86"), "list": "throws"})).await;
    let resources = fixture("pe-metadata-x64.exe");
    exercise(c, o, "pe_resources", json!({"path": resources})).await;
    exercise(c, o, "pe_resources", json!({"path": resources, "type": "RT_VERSION"})).await;
    exercise(c, o, "pe_resources", json!({"path": resources, "type": "24"})).await;
    exercise(c, o, "pyinstaller_archive", json!({"path": fixture("pyinstaller-312.elf"), "limit": 4})).await;
    exercise(c, o, "wasm_module", json!({"path": fixture("module.wasm")})).await;
    exercise(c, o, "wasm_module", json!({"path": fixture("module.wasm"), "list": "functions"})).await;
    exercise(c, o, "wasm_module", json!({"path": fixture("component.wasm")})).await;
    // Firmware integrity: a CRC-protected Cortex-M image in Intel HEX, patched, previewed, fixed and exported.
    let firmware = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/firmware/raw-cortex-m-crc.hex");
    let firmware = owned(&scratch, &firmware);
    let raw = json!({"profile": "cortex-m3", "format": "ihex", "vector_table": true});
    let report = exercise(c, o, "integrity_checks", json!({"path": firmware, "raw": raw})).await;
    let source = report["receipt"]["source_sha256"].clone();
    let patch = json!({"path": firmware, "raw": raw, "at": "0x8000434", "original_hex": "11", "replacement_hex": "42",
        "allow_data": false, "source_sha256": source, "expected_revision": report["receipt"]["revision_sha256"]});
    let patched = json_of("patch_bytes", &call(c, "patch_bytes", patch).await);
    let revision = patched["receipt"]["revision_sha256"].clone();
    exercise(c, o, "integrity_checks", json!({"path": firmware, "raw": raw, "emulate": false})).await;
    let fix = json!({"path": firmware, "raw": raw, "emulate": false, "fix": true, "source_sha256": source,
        "expected_revision": revision});
    let fixed = exercise(c, o, "integrity_checks", fix).await;
    let export = json!({"path": firmware, "raw": raw, "destination": scratch.0.join("patched.hex"),
        "expected_revision": fixed["receipt"]["revision_sha256"]});
    exercise(c, o, "export_image", export).await;
    let flat = json!({"path": firmware, "raw": raw, "destination": scratch.0.join("flat.bin"), "format": "binary",
        "expected_revision": fixed["receipt"]["revision_sha256"]});
    exercise(c, o, "export_image", flat).await;
    // A PE: its header CheckSum as a check, and recomputed on export.
    exercise(c, o, "integrity_checks", json!({"path": resources, "emulate": false})).await;
    let pe = json!({"path": resources, "destination": scratch.0.join("checksummed.exe"), "pe_checksum": true});
    exercise(c, o, "export_image", pe).await;
    check_group(client, "formats", &observed, &[]).await;
}

/// The result fields of the `dotnet` group on a committed .NET assembly.
#[tokio::test]
async fn contract_mcp_dotnet_results() {
    let scratch = Scratch::new("dotnet");
    let assembly = owned(&scratch, &fixture("Microsoft.Bcl.HashCode.dll"));
    let client = connect(RampageServer::with_groups(Group::ALL)).await;
    let mut observed = Observed::new();
    let (c, o) = (&client, &mut observed);
    exercise(c, o, "dotnet_metadata", json!({"path": assembly, "limit": 2})).await;
    exercise(c, o, "dotnet_metadata", json!({"path": assembly, "list": "resources", "limit": 2})).await;
    exercise(c, o, "dotnet_metadata", json!({"path": assembly, "list": "attributes", "limit": 2})).await;
    let il = json!({"path": assembly, "method": "System.HashCode::MixFinal", "limit": 2});
    exercise(c, o, "dotnet_il", il).await;
    check_group(client, "dotnet", &observed, &[]).await;
}

/// The result fields of the `android` group on the committed APK, DEX and their directory.
#[tokio::test]
async fn contract_mcp_android_results() {
    let android = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/android");
    let apk = android.join("recorder.apk");
    let client = connect(RampageServer::with_groups(Group::ALL)).await;
    let mut observed = Observed::new();
    let (c, o) = (&client, &mut observed);
    exercise(c, o, "dex_metadata", json!({"path": apk, "limit": 2})).await;
    exercise(c, o, "dex_metadata", json!({"path": apk, "list": "methods", "limit": 2})).await;
    exercise(c, o, "dex_metadata", json!({"path": apk, "list": "components", "limit": 2})).await;
    exercise(c, o, "dex_metadata", json!({"path": android.join("recorder.dex"), "limit": 1})).await;
    exercise(c, o, "dex_metadata", json!({"path": android.join("watch.apk"), "list": "decoded_strings"})).await;
    let decode = "Lcom/example/watch/Codec;->decode(Ljava/lang/String;)Ljava/lang/String;";
    exercise(c, o, "dex_code", json!({"path": android.join("watch.apk"), "method": decode, "view": "pseudo"})).await;
    exercise(c, o, "dex_metadata", json!({"path": android, "max_files": 1})).await;
    let method = "Lcom/example/recorder/Capture;->guarded()V";
    exercise(c, o, "dex_code", json!({"path": apk, "method": method, "limit": 2})).await;
    exercise(c, o, "dex_code", json!({"path": apk, "method": "com.example.recorder.Capture.nativeEncode"})).await;
    check_group(client, "android", &observed, &[]).await;
}

/// The result fields of the `diagnostics` group.
#[tokio::test]
async fn contract_mcp_diagnostics_results() {
    let scratch = Scratch::new("diagnostics");
    let elf = owned(&scratch, &fixture("hello-x64.elf"));
    let table = owned(&scratch, &data("runtime-jumptable.snapshot.json"));
    let client = connect(RampageServer::with_groups(Group::ALL)).await;
    let mut observed = Observed::new();
    let (c, o) = (&client, &mut observed);
    exercise(c, o, "analysis_diagnostics", json!({"path": elf, "include_discovery": true})).await;
    exercise(c, o, "entry_diagnostics", json!({"path": elf, "limit": 3})).await;
    exercise(c, o, "inspect_jump_table", json!({"path": table, "at": "0x3000", "count": 2})).await;
    check_group(client, "diagnostics", &observed, &[]).await;
}

/// The result fields of the `detection` group, with a loaded data pack so `list_packs` reports one.
#[tokio::test]
async fn contract_mcp_detection_results() {
    let scratch = Scratch::new("detection");
    let pe = owned(&scratch, &fixture("hello-x64.exe"));
    let rules = scratch.0.join("capa");
    std::fs::create_dir(&rules).unwrap();
    std::fs::write(
        rules.join("console.yml"),
        "rule:\n  meta:\n    name: write output to console\n    namespace: host-interaction/console\n    \
         scopes:\n      static: file\n  features:\n    - or:\n      - import: puts\n      - import: printf\n",
    )
    .unwrap();
    let pack = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/packs/compat-v1");
    let packs = std::sync::Arc::new(rampage_api::Packs::lazy(std::slice::from_ref(&pack)));
    let client = connect(RampageServer::with_groups(Group::ALL).with_packs(packs)).await;
    let mut observed = Observed::new();
    let (c, o) = (&client, &mut observed);
    exercise(c, o, "list_packs", json!({})).await;
    exercise(c, o, "detect_tools", json!({"path": pe})).await;
    exercise(c, o, "capabilities", json!({"path": pe})).await;
    exercise(c, o, "capa_detect", json!({"path": pe, "rules_dir": rules})).await;
    let rule = "rule user_mz { strings: $mz = \"MZ\" condition: $mz at 0 }";
    exercise(c, o, "yara_scan", json!({"path": pe, "rules": rule})).await;
    exercise(c, o, "find_crypto", json!({"path": owned(&scratch, &fixture("hello-go-arm64.elf"))})).await;
    let target = owned(&scratch, &fixture("eval-target-x86_64.elf"));
    exercise(c, o, "identify_functions", json!({"path": target, "apply": false, "limit": 3})).await;
    let output = scratch.0.join("signatures.json");
    let build = json!({"path": owned(&scratch, &fixture("eval-ref-x86_64.elf")), "output": output});
    exercise(c, o, "build_signatures", build).await;
    // Lock mechanisms: an owned Linux program, and an owned Cortex-M firmware with its SVD map imported.
    let firmware = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/firmware");
    exercise(c, o, "lock_mechanisms", json!({"path": owned(&scratch, &firmware.join("locks-x64.elf"))})).await;
    let image = owned(&scratch, &firmware.join("raw-cortex-m-locks.bin"));
    let length = std::fs::metadata(&image).unwrap().len();
    let raw = json!({"profile": "cortex-m3", "offset": 0, "length": length, "base_address": "0x8000000",
        "vector_table": true});
    let svd = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/svd/lock-device.svd");
    json_of("import_svd", &call(c, "import_svd", json!({"path": image, "raw": raw, "svd": svd, "apply": true})).await);
    exercise(c, o, "lock_mechanisms", json!({"path": image, "raw": raw, "limit": 50})).await;
    exercise(c, o, "lock_mechanisms", json!({"path": image, "raw": raw, "category": "feature_lock", "limit": 1})).await;
    check_group(client, "detection", &observed, &[]).await;
}

/// The result fields of the `runtime` group on committed runtime snapshots, and `query_debugger` against a scripted
/// bridge socket (its `data` object is the bridge's own and is not pinned beyond what the script returns).
#[cfg(unix)]
#[tokio::test]
async fn contract_mcp_runtime_results() {
    let scratch = Scratch::new("runtime");
    let pointer = owned(&scratch, &data("runtime-thumb-pointer.snapshot.json"));
    let arm64 = owned(&scratch, &data("runtime-arm64.snapshot.json"));
    let comparison = crate::runtime_compare::Fixture::new();
    let client = connect(RampageServer::with_groups(Group::ALL)).await;
    let mut observed = Observed::new();
    let (c, o) = (&client, &mut observed);
    exercise(c, o, "observe_pointer", json!({"path": pointer, "at": "0x3004"})).await;
    exercise(c, o, "observe_indirect_branch", json!({"path": arm64, "start": "0x1000", "at": "0x1008"})).await;
    let compare = json!({"path": arm64, "other": arm64, "at": "0x3000", "other_at": "0x4000"});
    exercise(c, o, "compare_pointer_observations", compare).await;
    exercise(c, o, "compare_runtime_bytes", comparison.arguments(&comparison.original)).await;
    let mut socket = crate::debugger::Socket::new();
    let bridge = socket.serve(|_| crate::debugger::response());
    let query = json!({"socket": socket.path, "request": {"version": 1, "operation": "describe_session"}});
    exercise(c, o, "query_debugger", query).await;
    bridge.join().unwrap();
    check_group(client, "runtime", &observed, &[]).await;
}

/// The result fields of the `types` group: the type library, typed data and operands, variables and frames,
/// propagation, and the debug-information imports, each on a fixture that has what it reads.
#[tokio::test]
async fn contract_mcp_types_results() {
    use crate::type_propagation::{CALLEE, CALLER, TYPES};

    let scratch = Scratch::new("types");
    let typed = owned(&scratch, &data("typed-data-x64.snapshot.json"));
    let propagation = owned(&scratch, &data("type-propagation-x64.snapshot.json"));
    let debug = owned(&scratch, &fixture("debug-x64.elf"));
    let go = owned(&scratch, &fixture("gotypes-go1.20-x64.elf"));
    let pdb_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/pdb");
    let exe = owned(&scratch, &pdb_dir.join("fixture.exe"));
    let pdb = owned(&scratch, &pdb_dir.join("fixture.pdb"));
    let client = connect(RampageServer::with_groups(Group::ALL)).await;
    let mut observed = Observed::new();
    let (c, o) = (&client, &mut observed);

    // The type library and typed data.
    let declarations = "enum TypedMode { MODE_OFF=0, MODE_READY=7, MODE_FAULT=-3 }; \
         struct TypedRecord { enum TypedMode mode; int4 value; char label[8]; }; struct Spare { int4 unused; };";
    exercise(c, o, "declare_types", json!({"path": typed, "declarations": declarations})).await;
    exercise(c, o, "list_types", json!({"path": typed, "limit": 3})).await;
    exercise(c, o, "get_type", json!({"path": typed, "name": "TypedRecord"})).await;
    exercise(c, o, "delete_type", json!({"path": typed, "name": "Spare"})).await;
    let operand = json!({"path": typed, "at": "0x201182", "operand": 1, "type_name": "TypedMode"});
    exercise(c, o, "apply_enum", operand).await;
    let operand = json!({"path": typed, "at": "0x201187", "operand": 1, "type_name": "TypedRecord"});
    exercise(c, o, "apply_offset", operand).await;
    let record = json!({"path": typed, "at": "0x200120", "type_name": "TypedRecord", "count": 2});
    exercise(c, o, "apply_data_type", record).await;
    exercise(c, o, "read_data", json!({"path": typed, "at": "0x200120", "size": 32})).await;
    exercise(c, o, "set_global", json!({"path": typed, "at": "0x200150", "text": "uint8 counter;"})).await;
    exercise(c, o, "set_signature", json!({"path": typed, "at": "0x201180", "text": "int4 typed_entry(void);"})).await;
    let set = json!({"path": typed, "at": "0x201180", "text": "struct Local { int4 gain; };"});
    exercise(c, o, "set_types", set).await;

    // Variables, frames and propagation on the propagation fixture.
    exercise(c, o, "declare_types", json!({"path": propagation, "declarations": TYPES})).await;
    let callee = json_of("decompile", &call(c, "decompile", json!({"path": propagation, "at": CALLEE})).await);
    let parameter = callee["variables"]
        .as_array()
        .unwrap()
        .iter()
        .find(|variable| {
            variable["kind"] == "parameter" && variable["editable"] == true && variable["name"] == "param_1"
        })
        .unwrap();
    let edit = json!({"path": propagation, "at": CALLEE, "storage": parameter["storage"], "data_type": "PropState *"});
    exercise(c, o, "edit_variable", edit).await;
    exercise(c, o, "function_frame", json!({"path": propagation, "at": CALLEE, "limit": 8})).await;
    let propagate = json!({"path": propagation, "at": CALLER, "apply": true, "max_functions": 4, "max_candidates": 8});
    exercise(c, o, "propagate_types", propagate).await;
    exercise(c, o, "recover_classes", json!({"path": propagation, "apply": true})).await;

    // Debug-information imports, previewed.
    exercise(c, o, "import_debug_signatures", json!({"path": debug})).await;
    exercise(c, o, "import_debug_signatures", json!({"path": debug, "apply": true})).await;
    exercise(c, o, "import_debug_types", json!({"path": debug, "limit": 2})).await;
    exercise(c, o, "import_debug_layouts", json!({"path": debug, "limit": 2})).await;
    exercise(c, o, "get_type", json!({"path": debug, "name": "debug_pair", "byte_offset": 5})).await;
    exercise(c, o, "get_type", json!({"path": debug, "name": "debug_pair", "source": "dwarf", "limit": 1})).await;
    // Go runtime type metadata on a stripped Go binary: a struct with a selection, an interface, a pointer's methods.
    exercise(c, o, "get_type", json!({"path": go, "name": "main.Record", "member": "Inner.Ratio", "limit": 2})).await;
    exercise(c, o, "get_type", json!({"path": go, "name": "main.Shape", "source": "go"})).await;
    exercise(c, o, "get_type", json!({"path": go, "name": "*main.Error", "source": "go"})).await;
    exercise(c, o, "get_type", json!({"path": go, "name": "main.Index", "source": "go"})).await;
    exercise(c, o, "get_type", json!({"path": go, "name": "main.Record", "byte_offset": 60})).await;
    for name in ["func(int, string) (bool, error)", "[4]uint8", "chan<- int"] {
        exercise(c, o, "get_type", json!({"path": go, "name": name, "source": "go"})).await;
    }
    exercise(c, o, "list_types", json!({"path": go, "contains": "main.", "limit": 2})).await;
    exercise(c, o, "import_pdb_names", json!({"path": exe, "pdb": pdb, "limit": 2})).await;
    exercise(c, o, "import_pdb_names", json!({"path": exe, "pdb": pdb, "limit": 2, "apply": true})).await;
    // A CMSIS-SVD peripheral map on a Cortex-M Raw project.
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");
    let firmware = owned(&scratch, &root.join("firmware/raw-cortex-m-svd.bin"));
    let svd = root.join("svd/ARM_Example.svd");
    let raw =
        json!({"profile": "cortex-m", "offset": 0, "length": 256, "base_address": "0x8000000", "vector_table": true});
    exercise(c, o, "import_svd", json!({"path": firmware, "raw": raw, "svd": svd, "apply": true})).await;
    exercise(c, o, "peripheral_access", json!({"path": firmware, "raw": raw})).await;
    let registers = json!({"path": firmware, "raw": raw, "peripheral": "TIMER0", "limit": 3});
    exercise(c, o, "peripheral_access", registers).await;
    exercise(c, o, "peripheral_map", json!({"path": firmware, "raw": raw, "limit": 1})).await;
    exercise(c, o, "peripheral_map", json!({"path": firmware, "raw": raw, "by_function": true, "limit": 1})).await;
    check_group(client, "types", &observed, &[]).await;
}
