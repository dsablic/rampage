//! Objective-C message sends over MCP on the stripped arm64 fixture (tests/fixtures/objc-dispatch): the
//! `objc_sends` listing, objc-dispatch xref edges, function_summary callees, listing comments, decompiled C
//! comments and selector stub names.

use std::path::PathBuf;

use rampage_mcp::RampageServer;
use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, CallToolResult};
use rmcp::service::{RoleClient, RunningService};
use serde_json::{Value, json};

type Client = RunningService<RoleClient, ()>;

async fn connect() -> Client {
    let (server_transport, client_transport) = tokio::io::duplex(1 << 20);
    tokio::spawn(async move {
        RampageServer::default().serve(server_transport).await.unwrap().waiting().await.unwrap();
    });
    ().serve(client_transport).await.unwrap()
}

async fn call(client: &Client, name: &str, arguments: Value) -> Value {
    let result: CallToolResult = client
        .call_tool(CallToolRequestParams::new(name.to_owned()).with_arguments(arguments.as_object().unwrap().clone()))
        .await
        .unwrap();
    let text = result.content.first().unwrap().as_text().unwrap().text.as_str();
    assert_ne!(result.is_error, Some(true), "{name}: {text}");
    serde_json::from_str(text).unwrap()
}

fn fixture(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin").join(name);
    path.to_str().unwrap().to_owned()
}

fn names(rows: &Value, key: &str) -> Vec<String> {
    rows.as_array().unwrap().iter().filter_map(|row| row[key].as_str().map(str::to_owned)).collect()
}

#[tokio::test]
async fn objc_sends_resolve_to_methods_across_tools() {
    let client = connect().await;
    let path = fixture("objc-dispatch-arm64-stripped.macho");

    let all = call(&client, "objc_sends", json!({ "path": path, "limit": 500 })).await;
    let summary = &all["summary"];
    assert_eq!(summary["sends"], 42, "{summary}");
    assert_eq!(summary["with_selector"], 42, "{summary}");
    assert_eq!(summary["unknown_selector"], 0, "{summary}");
    assert_eq!(summary["selector_stubs"], 21, "{summary}");
    assert_eq!(all["sends"]["total"], 42);

    // [self area] in -[Shape scaledArea]: Circle and Square override it, so all three are reachable.
    let area =
        call(&client, "objc_sends", json!({ "path": path, "at": "-[Shape scaledArea]", "selector": "area" })).await;
    let send = &area["sends"]["items"][0];
    assert_eq!(send["confidence"], "ambiguous", "{send}");
    assert_eq!(send["receiver"]["class"], "Shape");
    assert_eq!(send["receiver"]["source"], "self");
    assert_eq!(names(&send["targets"], "name"), ["-[Shape area]", "-[Circle area]", "-[Ring area]", "-[Square area]"]);

    // [super describe] in -[Circle describe] is an edge to -[Shape describe]; so is the category's [self describe].
    let callers = call(&client, "xrefs", json!({ "path": path, "to": "-[Shape describe]" })).await;
    let edges: Vec<&Value> =
        callers["items"].as_array().unwrap().iter().filter(|row| row["objc"].is_object()).collect();
    let from: Vec<&str> = edges.iter().map(|row| row["from_function"].as_str().unwrap()).collect();
    // The arm64 link merges the Debug category into Shape, so its method is named as Shape's own.
    assert!(from.contains(&"-[Circle describe]") && from.contains(&"-[Shape dump]"), "{callers}");
    // describe_any's [thing describe] has an unknown receiver: objc_sends lists its candidates, xrefs draws no call.
    assert!(edges.iter().all(|row| row["objc"]["confidence"] != "candidates"), "{callers}");
    // main's [shape describe] is one too: +[Shape unitShape] returns a Shape.
    assert_eq!(edges.len(), 3, "{callers}");
    let super_edge = edges.iter().find(|row| row["from_function"] == "-[Circle describe]").unwrap();
    assert_eq!(super_edge["kind"], "call");
    assert_eq!(super_edge["objc"]["confidence"], "resolved");
    assert_eq!(super_edge["objc"]["selector"], "describe");
    assert_eq!(super_edge["objc"]["receiver"], "Shape");

    // The class method send in -[Shape describe] reaches both +kind implementations.
    let summary =
        call(&client, "function_summary", json!({ "path": path, "at": "-[Shape describe]", "view": "summary" })).await;
    let callees = names(&summary["callees"], "name");
    assert!(callees.iter().any(|name| name == "+[Shape kind]"), "{callees:?}");
    assert!(callees.iter().any(|name| name == "+[Circle kind]"), "{callees:?}");
    assert!(callees.iter().any(|name| name == "_objc_msgSend$kind"), "{callees:?}");

    // The listing comments each send site.
    let graph = call(&client, "function_graph", json!({ "path": path, "at": "-[Circle describe]" })).await;
    let comments: Vec<String> = graph["blocks"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|block| block["lines"].as_array().unwrap())
        .filter_map(|line| line["comment"].as_str().map(str::to_owned))
        .collect();
    assert!(
        comments.iter().any(|comment| comment.contains("objc: [(Shape *) describe] -> -[Shape describe]")),
        "{comments:?}"
    );

    // Decompiled C names the selector and implementation at the send.
    let decompiled = call(&client, "decompile", json!({ "path": path, "at": "entry", "view": "code" })).await;
    let code = decompiled["code"].as_str().unwrap();
    assert!(code.contains("/* objc: [Square squareWithSide:] -> +[Square squareWithSide:] */"), "{code}");
    assert!(code.contains("_objc_msgSend$squareWithSide:"), "{code}");
}

#[tokio::test]
async fn binaries_without_objective_c_have_no_sends() {
    let client = connect().await;
    let sends = call(&client, "objc_sends", json!({ "path": fixture("hello-x64.elf") })).await;
    assert_eq!(sends["summary"]["sends"], 0);
    assert_eq!(sends["sends"]["items"], json!([]));
    let xrefs = call(&client, "xrefs", json!({ "path": fixture("hello-x64.elf"), "from": "main" })).await;
    assert!(xrefs["items"].as_array().unwrap().iter().all(|row| row.get("objc").is_none()));
}

/// Review: the brief counts the calls the analysis resolves at an indirect call, but an Objective-C send's edges to
/// the methods it may reach are not calls of the function: an x86-64 send through `objc_msgSend`'s slot stays a
/// call of that import.
#[tokio::test]
async fn a_brief_keeps_an_indirect_send_a_call_of_objc_msg_send() {
    let client = connect().await;
    let path = fixture("objc-dispatch-x64-stripped.macho");
    let edges = call(&client, "xrefs", json!({ "path": path, "from": "-[Shape describe]" })).await;
    let methods: Vec<String> = edges["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["objc"].is_object())
        .map(|row| row["to"].as_str().unwrap().to_owned())
        .collect();
    assert!(!methods.is_empty(), "{edges}");
    let brief = call(&client, "function_summary", json!({ "path": path, "at": "-[Shape describe]" })).await;
    let calls: Vec<&str> =
        brief["calls"].as_array().unwrap().iter().map(|row| row["address"].as_str().unwrap()).collect();
    assert!(methods.iter().all(|method| !calls.contains(&method.as_str())), "{brief}");
    assert!(
        brief["imports"].as_array().unwrap().iter().any(|import| import.as_str().unwrap().contains("objc_msgSend")),
        "{brief}"
    );
}

/// A Swift class's methods read with its Swift name wherever functions are named, and either name finds them.
#[tokio::test]
async fn methods_of_swift_classes_have_readable_names() {
    let client = connect().await;
    let path = fixture("objc-swift-names-stripped.macho");
    let twice = call(&client, "objc_sends", json!({ "path": path, "at": "-[Demo.Bird twice]" })).await;
    let send = &twice["sends"]["items"][0];
    assert_eq!(send["receiver"]["class"], "_TtC4Demo4Bird");
    assert_eq!(send["receiver_swift_class"], "Demo.Bird");
    assert_eq!(names(&send["targets"], "name"), ["-[Demo.Bird ping]"]);
    let mangled = call(&client, "objc_sends", json!({ "path": path, "at": "-[_TtC4Demo4Bird twice]" })).await;
    assert_eq!(mangled, twice);

    // Two private classes of one name: their file discriminators stay, so that each name is of one function.
    let help = call(&client, "objc_sends", json!({ "path": path, "selector": "help" })).await;
    let targets: Vec<String> =
        help["sends"]["items"].as_array().unwrap().iter().flat_map(|send| names(&send["targets"], "name")).collect();
    assert_eq!(
        targets,
        [
            "-[Demo.(Helper in _0123456789ABCDEF0123456789ABCDEF) help]",
            "-[Demo.(Helper in _FEDCBA9876543210FEDCBA9876543210) help]",
        ]
    );
    let hunt = call(&client, "decompile", json!({ "path": path, "at": "-[Demo.Hawk hunt]" })).await;
    let code = hunt["code"].as_str().unwrap();
    assert!(code.contains("/* objc: [(Demo.Hawk *) twice] -> -[Demo.Bird twice] */"), "{code}");
    assert!(code.contains("/* objc: [Demo.Bird.Nest eggs] -> +[Demo.Bird.Nest eggs] */"), "{code}");
}
