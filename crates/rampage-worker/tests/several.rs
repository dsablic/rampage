//! Several functions decompiled in one worker process read exactly as each decompiled alone.

use rampage_api::{DecompilerWorkerConfig, Project};
use rampage_decompiler::worker::WorkerConfig;

fn open(name: &str, worker: Option<WorkerConfig>) -> Project {
    let path = format!("{}/../../tests/fixtures/bin/{name}", env!("CARGO_MANIFEST_DIR"));
    let project = Project::new(rampage_loaders::Binary::open(path).unwrap());
    project.set_decompiler_worker(worker);
    project
}

fn worker() -> DecompilerWorkerConfig {
    DecompilerWorkerConfig { executable: Some(env!("CARGO_BIN_EXE_rampage-worker").into()), ..Default::default() }
}

fn each(project: &Project, jobs: usize) -> Vec<(u64, Result<serde_json::Value, String>)> {
    let mut results = Vec::new();
    let functions = project.function_addresses().unwrap();
    let render = |address, result: Result<&rampage_api::Decompilation, rampage_api::ApiError>| {
        (address, result.map(|made| serde_json::to_value(made).unwrap()).map_err(|error| error.to_string()))
    };
    project.decompile_each(&functions, jobs, render, |result| {
        results.push(result);
        true
    });
    assert_eq!(results.iter().map(|(address, _)| *address).collect::<Vec<_>>(), functions, "in the order given");
    results
}

#[test]
fn a_batch_gives_what_each_function_gives_alone() {
    // Imports, a PE image, float arguments of hard-float ARM, and functions too large for one batch or its time.
    for name in ["hello-x64-dyn.elf", "hello-x64.exe", "double-args-arm.elf", "slow-functions-x64.elf"] {
        let project = open(name, Some(worker()));
        let alone = open(name, Some(worker()));
        let results = each(&project, 2);
        assert!(results.len() > 3, "{name}");
        for (address, batched) in results.into_iter().take(40) {
            let single = alone.decompile(address);
            let single = single.map(|made| serde_json::to_value(made).unwrap()).map_err(|error| error.to_string());
            assert_eq!(batched, single, "{name} {address:#x}");
        }
    }
}

/// Constant structures passed by address show their values, for which their callees are decompiled in a batch too.
#[test]
fn a_list_gives_what_each_function_gives_alone() {
    let tools = rampage_api::tools::tools();
    for name in ["constant-structures-thumb.elf", "double-args-arm.elf", "hello-x64-dyn.elf"] {
        let functions = open(name, None).function_addresses().unwrap();
        let functions: Vec<String> = functions.iter().take(10).map(|address| format!("{address:#x}")).collect();
        let decompile = |at: serde_json::Value| {
            let project = open(name, Some(worker()));
            let input = serde_json::json!({ "at": at, "view": "code" });
            let (text, failed) = rampage_api::tools::call(&tools, &project, "decompile", input);
            assert!(!failed, "{name}: {text}");
            serde_json::from_str::<serde_json::Value>(&text).unwrap()
        };
        let list = decompile(serde_json::json!(functions));
        let rows = list["functions"].as_array().unwrap();
        assert!(rows.len() > 3, "{name}: {list}");
        for row in rows {
            let alone = decompile(row["at"].clone());
            assert_eq!(row["code"], alone["code"], "{name}");
            assert_eq!(row["recovery_status"], alone["recovery_status"], "{name}");
        }
    }
}

#[test]
fn a_stopped_run_hands_out_no_more() {
    let project = open("hello-x64-dyn.elf", Some(worker()));
    let functions = project.function_addresses().unwrap();
    let mut seen = 0;
    project.decompile_each(
        &functions,
        2,
        |_, _| (),
        |()| {
            seen += 1;
            seen < 2
        },
    );
    assert_eq!(seen, 2);
}

#[test]
fn a_worker_that_cannot_start_fails_each_function() {
    let missing = DecompilerWorkerConfig { executable: Some("/nonexistent/rampage-worker".into()), ..worker() };
    let results = each(&open("hello-x64-dyn.elf", Some(missing)), 2);
    assert!(!results.is_empty() && results.iter().all(|(_, result)| result.is_err()));
}
