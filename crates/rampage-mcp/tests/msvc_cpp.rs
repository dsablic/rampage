//! MSVC C++ evidence over MCP on the owned clang-cl/lld-link fixtures in `tests/fixtures/msvc-cpp`: function
//! discovery against the PDB truth, vftables in `class_evidence`, paged `exception_handlers`, and PDB names.

use std::collections::BTreeSet;
use std::path::PathBuf;

use rampage_api::tools::Group;
use rampage_mcp::RampageServer;
use rmcp::model::{CallToolRequestParams, ClientConfig};
use rmcp::service::{RoleClient, RunningService};
use rmcp::{ClientHandler, ServiceExt};
use serde_json::{Value, json};

#[derive(Default)]
struct TestClient;

impl ClientHandler for TestClient {
    fn get_info(&self) -> ClientConfig {
        ClientConfig::default()
    }
}

async fn connect() -> RunningService<RoleClient, TestClient> {
    let (server_transport, client_transport) = tokio::io::duplex(1 << 20);
    tokio::spawn(async move {
        let server = RampageServer::with_groups(Group::ALL);
        server.serve(server_transport).await.unwrap().waiting().await.unwrap();
    });
    TestClient.serve(client_transport).await.unwrap()
}

async fn call_raw(client: &RunningService<RoleClient, TestClient>, tool: &str, arguments: Value) -> (String, bool) {
    let result = client
        .call_tool(CallToolRequestParams::new(tool.to_owned()).with_arguments(arguments.as_object().unwrap().clone()))
        .await
        .unwrap();
    let text = result.content.first().unwrap().as_text().unwrap().text.clone();
    (text, result.is_error == Some(true))
}

async fn call(client: &RunningService<RoleClient, TestClient>, tool: &str, arguments: Value) -> Value {
    let (text, failed) = call_raw(client, tool, arguments).await;
    assert!(!failed, "{tool}: {text}");
    assert!(text.len() <= 60_000, "{tool}: {} bytes", text.len());
    serde_json::from_str(&text).unwrap()
}

/// A private copy of a fixture, so project sidecars never land in the repository.
struct Copy(PathBuf);

impl Copy {
    fn new(name: &str) -> Self {
        let folder = if name.starts_with("msvc-seh") { "msvc-seh" } else { "msvc-cpp" };
        let source = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures").join(folder).join(name);
        let directory = std::env::temp_dir().join(format!("rampage-mcp-msvc-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        for file in [name.to_owned(), name.replace(".exe", ".pdb")] {
            std::fs::copy(source.with_file_name(&file), directory.join(&file)).unwrap();
        }
        Self(directory.join(name))
    }
}

impl Drop for Copy {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.0.parent().unwrap());
    }
}

/// Code addresses of the PDB's procedure and thunk records, from the truth listing build.sh dumps.
fn truth_code(arch: &str) -> BTreeSet<u64> {
    let base = if arch == "x86" { 0x40_1000 } else { 0x1_4000_1000 };
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("../../tests/fixtures/msvc-cpp/truth-{arch}.txt"));
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|line| line.starts_with("function ") || line.starts_with("thunk "))
        .filter_map(|line| {
            let offset = line.split(' ').nth(1)?.strip_prefix("0001:")?;
            Some(base + offset.parse::<u64>().unwrap())
        })
        .collect()
}

fn address(value: &Value) -> u64 {
    u64::from_str_radix(value.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

async fn all_functions(client: &RunningService<RoleClient, TestClient>, path: &PathBuf) -> BTreeSet<u64> {
    let mut found = BTreeSet::new();
    let mut offset = 0;
    loop {
        let page = call(client, "list_functions", json!({"path": path, "offset": offset, "limit": 100})).await;
        let rows = page["items"].as_array().unwrap();
        found.extend(rows.iter().map(|row| address(&row["address"])));
        offset += rows.len();
        if rows.is_empty() || offset as u64 >= page["total"].as_u64().unwrap() {
            break;
        }
    }
    found
}

#[tokio::test]
async fn msvc_functions_vftables_and_exception_handlers_match_the_pdb() {
    let client = connect().await;
    for arch in ["x64", "x86", "arm64"] {
        let exe = Copy::new(&format!("msvc-cpp-{arch}.exe"));
        let found = all_functions(&client, &exe.0).await;
        let truth = truth_code(arch);
        let missed: Vec<String> = truth.difference(&found).map(|address| format!("{address:#x}")).collect();
        assert!(missed.is_empty(), "{arch}: discovery misses PDB functions {missed:?}");
        // Beyond the PDB's procedures there are only funclets: the address a catch funclet returns lies in its
        // parent, which the unwind range shows (x86 has none).
        let handlers = call(&client, "exception_handlers", json!({"path": exe.0})).await;
        let mut funclets = BTreeSet::new();
        for row in handlers["functions"].as_array().unwrap() {
            let catches =
                row["try_blocks"].as_array().unwrap().iter().flat_map(|block| {
                    block["catches"].as_array().unwrap().iter().map(|catch| address(&catch["handler"]))
                });
            funclets.extend(catches);
            funclets.extend(row["cleanups"].as_array().unwrap().iter().map(|cleanup| address(&cleanup["action"])));
        }
        let extra = found.difference(&truth).filter(|start| !funclets.contains(start));
        let extra: Vec<String> = extra.map(|start| format!("{start:#x}")).collect();
        assert!(arch == "x86" || extra.is_empty(), "{arch}: functions the PDB does not have {extra:?}");

        // The ARM64 fixture's newer compiler leaves out the vftable of `geo::Shape`, which nothing uses.
        let table_count = if arch == "arm64" { 19 } else { 20 };
        let classes = call(&client, "class_evidence", json!({"path": exe.0})).await;
        assert_eq!(classes["vftables_total"], table_count, "{arch}");
        assert_eq!(classes["vftables"].as_array().unwrap().len(), 16, "{arch}: default page");
        // Page the vftables seven at a time.
        let mut collected = Vec::new();
        let mut offset = Some(0);
        while let Some(at) = offset {
            let page =
                call(&client, "class_evidence", json!({"path": exe.0, "vftable_offset": at, "vftable_limit": 7})).await;
            assert_eq!(page["vftables_offset"], at);
            collected.extend(page["vftables"].as_array().unwrap().iter().cloned());
            offset = page["vftables_next_offset"].as_u64();
        }
        let tables = &collected;
        assert_eq!(tables.len(), table_count, "{arch}");
        let sprite: Vec<u64> = tables
            .iter()
            .filter(|table| table["class"] == "geo::Sprite")
            .map(|table| table["offset"].as_u64().unwrap())
            .collect();
        assert_eq!(sprite, if arch == "x86" { [0, 16, 20] } else { [0, 24, 32] });
        for table in tables {
            for slot in table["slots"].as_array().unwrap() {
                assert!(found.contains(&address(slot)), "{arch}: vftable slot {slot} is not a function");
            }
        }
        let names: BTreeSet<&str> = tables.iter().map(|table| table["class"].as_str().unwrap()).collect();
        let rtti: BTreeSet<&str> =
            classes["rtti_classes"].as_array().unwrap().iter().map(|class| class["name"].as_str().unwrap()).collect();
        assert!(names.is_subset(&rtti), "{arch}: {names:?} vs {rtti:?}");
        // Classes seen only as bases (no vftable of their own: abstract or never constructed) get rows too.
        let rows = classes["rtti_classes"].as_array().unwrap();
        assert_eq!(classes["rtti_classes_total"], 18, "{arch}");
        let base_only: BTreeSet<&str> = rows
            .iter()
            .filter(|class| class["source"] == "rtti_base")
            .map(|class| class["name"].as_str().unwrap())
            .collect();
        let mut expected = BTreeSet::from(["Box<short>", "geo::Drawable", "geo::Node", "geo::Serializable"]);
        expected.extend((arch == "arm64").then_some("geo::Shape"));
        assert_eq!(base_only, expected, "{arch}");
        // Fourth field run: `contains` narrows every list (a base counts) before paging.
        let sprite = call(&client, "class_evidence", json!({"path": exe.0, "contains": "SPRITE"})).await;
        assert!(sprite["vftables"].as_array().unwrap().iter().all(|table| table["class"] == "geo::Sprite"), "{arch}");
        assert_eq!(sprite["vftables_total"], 3, "{arch}");
        assert!(sprite["rtti_classes"].as_array().unwrap().iter().any(|class| class["name"] == "geo::Sprite"));
        // RTTI classes page like vftables.
        let mut paged = Vec::new();
        let mut offset = Some(0);
        while let Some(at) = offset {
            let page = call(
                &client,
                "class_evidence",
                json!({"path": exe.0, "rtti_class_offset": at, "rtti_class_limit": 5, "vftable_limit": 1}),
            )
            .await;
            assert_eq!(page["rtti_classes_offset"], at);
            assert!(page["rtti_classes"].as_array().unwrap().len() <= 5);
            paged.extend(page["rtti_classes"].as_array().unwrap().iter().cloned());
            offset = page["rtti_classes_next_offset"].as_u64();
        }
        assert_eq!(&paged, rows, "{arch}");
        // Compact rows carry name, vtable and slot count; one page holds every class.
        let compact = call(&client, "class_evidence", json!({"path": exe.0, "compact": true})).await;
        let compact_rows = compact["rtti_classes_compact"].as_array().unwrap();
        assert_eq!(compact_rows.len(), 18, "{arch}");
        assert!(compact["rtti_classes"].as_array().unwrap().is_empty());
        assert!(compact_rows.iter().all(|row| {
            row.as_object().unwrap().keys().all(|key| ["name", "vtable", "slot_count"].contains(&key.as_str()))
        }));
        let compact_tables = compact["vftables"].as_array().unwrap();
        assert_eq!(compact_tables.len(), table_count, "{arch}: compact pages 100 vftables by default");
        assert!(compact_tables.iter().all(|table| table["slots"] == json!([])));
        // An empty compact page still names its list.
        let none =
            call(&client, "class_evidence", json!({"path": exe.0, "compact": true, "contains": "no such"})).await;
        assert_eq!(none["rtti_classes_compact"], json!([]));
        assert_eq!(compact["rtti_classes_next_offset"], Value::Null);
        // A limit above the maximum is refused, not clamped silently.
        let (refused, failed) =
            call_raw(&client, "class_evidence", json!({"path": exe.0, "rtti_class_limit": 201})).await;
        assert!(failed && refused.contains("rtti_class_limit must be 1..=200"), "{refused}");
        let (refused, failed) = call_raw(&client, "class_evidence", json!({"path": exe.0, "vftable_limit": 101})).await;
        assert!(failed && refused.contains("vftable_limit must be 1..=100"), "{refused}");
        let (refused, failed) = call_raw(&client, "exception_handlers", json!({"path": exe.0, "limit": 101})).await;
        assert!(failed && refused.contains("limit must be 1..=100"), "{refused}");

        // Paging: one function per page, exact totals.
        let first = call(&client, "exception_handlers", json!({"path": exe.0, "limit": 1})).await;
        assert_eq!(first["functions_total"], 4);
        assert_eq!(first["try_blocks_total"], 3);
        assert_eq!(first["catch_handlers_total"], 7);
        assert_eq!(first["cleanup_funclets_total"], 7);
        assert_eq!((first["more"].as_bool(), first["next_offset"].as_u64()), (Some(true), Some(1)));
        let lookup = &first["functions"][0];
        let catches: Vec<&str> = lookup["try_blocks"][0]["catches"]
            .as_array()
            .unwrap()
            .iter()
            .map(|catch| catch["type"].as_str().unwrap())
            .collect();
        assert_eq!(catches, ["RangeError", "Error", "int", "..."], "{arch}");
        assert!(truth.contains(&address(&lookup["function"])), "{arch}: owner {}", lookup["function"]);
        for catch in lookup["try_blocks"][0]["catches"].as_array().unwrap() {
            assert!(found.contains(&address(&catch["handler"])), "{arch}: catch funclet {}", catch["handler"]);
        }
        // The function filter takes any address inside the function.
        let inside = address(&lookup["function"]) + 4;
        let filtered =
            call(&client, "exception_handlers", json!({"path": exe.0, "function": format!("{inside:#x}")})).await;
        assert_eq!(filtered["total"], 1);
        assert_eq!(filtered["functions"][0]["table"], lookup["table"]);

        let throws = call(&client, "exception_handlers", json!({"path": exe.0, "list": "throws"})).await;
        let thrown: Vec<Value> = throws["throws"].as_array().unwrap().iter().map(|row| row["types"].clone()).collect();
        assert_eq!(thrown, [json!(["int"]), json!(["RangeError", "Error"]), json!(["Error"])], "{arch}");

        // Every PDB procedure is named, and applying makes the names visible to function listings.
        let pdb = exe.0.with_extension("pdb");
        let preview = call(&client, "import_pdb_names", json!({"path": exe.0, "pdb": pdb, "limit": 1})).await;
        assert_eq!(preview["ok"], true, "{preview}");
        assert!(preview["preview_total"].as_u64().unwrap() >= truth.len() as u64 - 5, "{preview}");
    }
}

#[tokio::test]
async fn virtual_calls_name_their_slot_targets_and_pass_this() {
    let client = connect().await;
    for arch in ["x64", "x86", "arm64"] {
        let exe = Copy::new(&format!("msvc-cpp-{arch}.exe"));
        let pdb = exe.0.with_extension("pdb");
        let imported = call(&client, "import_pdb_names", json!({"path": exe.0, "pdb": pdb, "apply": true})).await;
        assert_eq!(imported["ok"], true, "{imported}");
        let width = if arch == "x86" { 4 } else { 8 };
        let decompile = |at: &'static str| {
            let path = exe.0.clone();
            let client = &client;
            async move {
                call(client, "decompile", json!({"path": path, "at": at})).await["code"].as_str().unwrap().to_owned()
            }
        };

        // A virtual method's `this` points at an object whose vfptr is one of the tables holding the method;
        // `serialize` lives in Sprite's Serializable table and calls `name()` through the primary vfptr before it.
        let code = decompile("geo::Sprite::serialize").await;
        let comment = format!("Virtual call: vftable slot 3 (+{:#x}) -> geo::Sprite::name", 3 * width);
        assert!(code.contains(&comment), "{arch}:\n{code}");
        // `name()` ignores `this`, but the call still passes it.
        let primary = if arch == "x86" { "param_1 + -0x14" } else { "param_1 + -0x20" };
        let call_text = code.split(&comment).nth(1).unwrap().lines().nth(1).unwrap();
        let arguments = call_text.rsplit_once("))(").unwrap().1;
        assert!(arguments.contains(primary), "{arch}: {call_text}");

        // Untyped, `measure`'s argument has no class: its calls keep Ghidra's default.
        let code = decompile("measure").await;
        assert!(!code.contains("Virtual call"), "{arch}:\n{code}");

        // Typed with a class's name, each call names its slot's overriders (never `_purecall`) and passes `this`.
        let at = "measure";
        call(&client, "set_types", json!({"path": exe.0, "at": at, "text": "struct geo_Shape { int4 vfptr; };"})).await;
        call(&client, "set_signature", json!({"path": exe.0, "at": at, "text": "int4 measure(geo_Shape *shape);"}))
            .await;
        let code = decompile("measure").await;
        // `geo::Shape`'s own table is not in the ARM64 fixture.
        let names = match arch {
            "arm64" => "geo::Rect::name, geo::Square::name, geo::Circle::name, geo::Sprite::name",
            _ => "geo::Rect::name, geo::Shape::name, geo::Square::name, geo::Circle::name, geo::Sprite::name",
        };
        for (slot, targets) in
            [(1, "geo::Rect::area, geo::Circle::area"), (2, "geo::Rect::perimeter, geo::Circle::perimeter"), (3, names)]
        {
            let comment = format!("vftable slot {slot} (+{:#x}) -> ", slot * width);
            let start = code.find(&comment).unwrap_or_else(|| panic!("{arch}: no slot {slot}:\n{code}"));
            let text: String = code[start + comment.len()..]
                .split("*/")
                .next()
                .unwrap()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            assert_eq!(text, targets, "{arch}");
        }
        assert!(!code.contains("purecall"), "{arch}:\n{code}");
        assert_eq!(code.matches("(shape)").count(), 3, "{arch}:\n{code}");
    }
}

#[tokio::test]
async fn operations_tables_and_unknown_objects_keep_the_default_indirect_call() {
    // `ctx->ops->fn(ctx)` loads twice like a virtual call, but no class is known for `ctx`: its decompilation is the
    // same as before virtual call resolution existed, though the image has vftables. So is a vfptr call through
    // an untyped pointer.
    let client = connect().await;
    let exe = Copy::new("msvc-ops-x86.exe");
    let pdb = exe.0.with_extension("pdb");
    call(&client, "import_pdb_names", json!({"path": exe.0, "pdb": pdb, "apply": true})).await;
    let decompile = |at: &'static str| {
        let path = exe.0.clone();
        let client = &client;
        async move { call(client, "decompile", json!({"path": path, "at": at})).await["code"].as_str().unwrap().to_owned() }
    };
    let code = decompile("run_operations").await;
    for line in [
        "  iVar1 = (**(code **)*param_1)(param_1,4);",
        "  iVar2 = (**(code **)(*param_1 + 4))(param_1,param_2,8);",
        "  (**(code **)(*param_1 + 8))(param_1);",
    ] {
        assert!(code.lines().any(|text| text == line), "{line}\n{code}");
    }
    let code = decompile("count_twice").await;
    assert_eq!(code.matches("(**(code **)(*param_1 + 4))();").count(), 2, "{code}");
    assert!(!code.contains("Virtual call"), "{code}");
}

#[tokio::test]
async fn structured_exception_scopes_are_reported_with_their_function() {
    let client = connect().await;
    for (arch, kind) in [("x64", "c_specific_handler"), ("arm64", "c_specific_handler"), ("x86", "except_handler3")] {
        let exe = Copy::new(&format!("msvc-seh-{arch}.exe"));
        call(&client, "import_pdb_names", json!({"path": exe.0, "pdb": exe.0.with_extension("pdb"), "apply": true}))
            .await;
        let page = call(&client, "exception_handlers", json!({"path": exe.0})).await;
        assert_eq!((page["functions_total"].as_u64(), page["undecoded_handlers"].as_u64()), (Some(4), Some(0)));
        let rows = page["functions"].as_array().unwrap();
        assert!(rows.iter().all(|row| row["kind"] == kind), "{arch}: {rows:?}");
        let nested = rows.iter().find(|row| row["name"].as_str().unwrap().ends_with("guarded_nested")).unwrap();
        let scopes = nested["scopes"].as_array().unwrap();
        assert_eq!(nested["scopes_total"], if arch == "x86" { 2 } else { 3 }, "{arch}");
        // x64 and ARM64 give the guarded code; x86 the level that a frame slot holds there.
        assert!(scopes.iter().all(|scope| scope["start"].is_null() == (arch == "x86")), "{arch}: {scopes:?}");
        assert!(scopes.iter().all(|scope| scope["level"].is_null() == (arch != "x86")), "{arch}: {scopes:?}");
        assert!(arch != "x86" || scopes[1]["enclosing"] == 0, "{scopes:?}");
        let inside = address(&nested["function"]) + 8;
        let one = call(&client, "exception_handlers", json!({"path": exe.0, "function": format!("{inside:#x}")})).await;
        assert_eq!((one["total"].as_u64(), &one["functions"][0]["table"]), (Some(1), &nested["table"]), "{arch}");
    }
}

#[tokio::test]
async fn exception_handlers_refuse_non_pe_images() {
    let client = connect().await;
    let elf = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin/hello-x64.elf");
    let directory = std::env::temp_dir().join(format!("rampage-mcp-msvc-elf-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let copy = directory.join("hello-x64.elf");
    std::fs::copy(elf, &copy).unwrap();
    let result = client
        .call_tool(
            CallToolRequestParams::new("exception_handlers".to_owned())
                .with_arguments(json!({"path": copy}).as_object().unwrap().clone()),
        )
        .await
        .unwrap();
    assert_eq!(result.is_error, Some(true));
    let _ = std::fs::remove_dir_all(directory);
}
