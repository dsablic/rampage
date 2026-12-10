use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use assert_cmd::Command;
use predicates::str::contains;
use serde_json::{Value, json};

const MSP430: &[u8] = include_bytes!("../../../tests/fixtures/sleigh/msp430.bin");

/// An owned canonical temp directory holding one copy of the MSP430 fixture.
struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "rampage-cli-raw-project-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("code.bin"), MSP430).unwrap();
        Self(path)
    }

    fn binary(&self) -> PathBuf {
        self.0.join("code.bin")
    }

    fn names(&self) -> Vec<OsString> {
        let mut names: Vec<_> = std::fs::read_dir(&self.0).unwrap().map(|entry| entry.unwrap().file_name()).collect();
        names.sort();
        names
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn request() -> Value {
    json!({
        "profile": "TI_MSP430:LE:16:default",
        "offset": 0,
        "length": MSP430.len(),
        "base_address": "0x4400",
        "seeds": ["0x4400", "0x4410"],
    })
}

fn rampage(args: &[&str], path: &Path) -> Command {
    let mut command = Command::cargo_bin("rampage").unwrap();
    command.args(args).arg(path);
    command
}

fn json_output(command: &mut Command) -> Value {
    let output = command.assert().success().get_output().stdout.clone();
    serde_json::from_slice(&output).unwrap()
}

#[test]
fn raw_json_lists_and_disassembles_seeded_functions_without_writing_files() {
    let fixture = Fixture::new();
    let raw = request().to_string();
    let functions = json_output(rampage(&["function", "list"], &fixture.binary()).args(["--json", "--raw-json", &raw]));
    let addresses: Vec<&str> =
        functions.as_array().unwrap().iter().map(|row| row["address"].as_str().unwrap()).collect();
    assert!(addresses.contains(&"0x4400"), "{functions}");
    assert!(addresses.contains(&"0x4410"), "{functions}");

    let lines = json_output(rampage(&["function", "disassemble"], &fixture.binary()).args([
        "--at",
        "0x4400",
        "--count",
        "4",
        "--json",
        "--raw-json",
        &raw,
    ]));
    let lines = lines.as_array().unwrap();
    assert_eq!(lines[0]["address"], "0x4400", "{lines:?}");
    assert!(lines[0]["text"].as_str().unwrap().to_lowercase().contains("call"), "{lines:?}");

    assert_eq!(fixture.names(), [OsString::from("code.bin")]);
}

#[test]
fn raw_request_file_opens_the_same_project() {
    let fixture = Fixture::new();
    let request_dir = Fixture::new();
    let request_path = request_dir.0.join("request.json");
    std::fs::write(&request_path, request().to_string()).unwrap();
    let functions = json_output(
        rampage(&["function", "list"], &fixture.binary()).arg("--json").arg("--raw-request").arg(&request_path),
    );
    assert!(functions.as_array().unwrap().iter().any(|row| row["address"] == "0x4410"), "{functions}");
    assert_eq!(fixture.names(), [OsString::from("code.bin")]);
}

#[test]
fn raw_rejects_native_selectors_and_each_other() {
    let fixture = Fixture::new();
    let raw = request().to_string();
    for extra in [&["--arch", "x86_64"][..], &["--image-offset", "0"], &["--raw-request", "request.json"]] {
        rampage(&["function", "list"], &fixture.binary())
            .args(["--raw-json", &raw])
            .args(extra)
            .assert()
            .failure()
            .stderr(contains("cannot be used with"));
    }
    assert_eq!(fixture.names(), [OsString::from("code.bin")]);
}

#[test]
fn raw_rejects_commands_that_are_not_raw_capable() {
    let fixture = Fixture::new();
    let raw = request().to_string();
    // Annotations are raw-capable over MCP, but a one-shot CLI process would discard memory-only edits and could
    // only ever list nothing.
    for (command, extra) in [
        (&["binary", "triage"][..], &[][..]),
        (&["string", "list"], &[]),
        (&["annotation", "rename"], &["0x4400", "entry"]),
        (&["annotation", "list"], &[]),
    ] {
        rampage(command, &fixture.binary())
            .args(extra)
            .args(["--raw-json", &raw])
            .assert()
            .failure()
            .stderr(contains("does not open a Raw Project"));
    }
    assert_eq!(fixture.names(), [OsString::from("code.bin")]);
}

#[test]
fn raw_rejects_malformed_and_unknown_field_requests() {
    let fixture = Fixture::new();
    let mut unknown = request();
    unknown["compiler"] = json!("gcc");
    let mut bad_profile = request();
    bad_profile["profile"] = json!("x86_64");
    for (raw, message) in [
        ("{not json".to_owned(), "invalid Raw Project request"),
        (unknown.to_string(), "unknown field `compiler`"),
        (bad_profile.to_string(), "unsupported Raw profile"),
    ] {
        rampage(&["function", "list"], &fixture.binary())
            .args(["--json", "--raw-json", &raw])
            .assert()
            .failure()
            .stderr(contains(message));
    }
    assert_eq!(fixture.names(), [OsString::from("code.bin")]);
}

#[test]
fn binary_peripheral_map_lists_blocks_and_functions() {
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/firmware/raw-cortex-m-peripherals.bin");
    let raw = r#"{"profile":"cortex-m3","offset":0,"length":596,"base_address":"0x8000000","vector_table":true}"#;
    let map = json_output(&mut rampage(&["--json", "--raw-json", raw, "binary", "peripheral-map"], &fixture));
    assert_eq!(map["counts"]["blocks"], 5, "{map}");
    assert_eq!(map["blocks"][0]["base"], "0x40015800", "{map}");
    let args = ["--raw-json", raw, "peripheral_map", "--by-function", "--function", "0x80001b0"];
    rampage(&args, &fixture)
        .assert()
        .success()
        .stdout(contains("0xe000ed00 SCB: 0x8 VTOR w"))
        .stdout(contains("next: decompile"));
}

/// Field gap: fs_list, fs_extract, endpoint_inventory, lock_mechanisms and integrity_checks were MCP-only, and a run
/// had to hand-write a JSON-RPC client to call them.
#[test]
fn filesystem_endpoint_lock_and_integrity_tools_run_from_the_cli() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");
    let image = fixtures.join("fsimages/squashfs-xz.img");
    let listing = json_output(&mut rampage(&["binary", "fs-list", "--limit", "2"], &image));
    assert_eq!(
        (listing["layers"][0]["format"].as_str(), listing["entries"].as_array().map(Vec::len)),
        (Some("squashfs"), Some(2))
    );
    let endpoints = json_output(&mut rampage(&["binary", "endpoints", "--kind", "local"], &image));
    assert_eq!(endpoints["image"], "squashfs", "{endpoints}");
    assert!(endpoints.to_string().contains("https://telemetry.example.invalid/collect"), "{endpoints}");
    let fixture = Fixture::new();
    let output = fixture.0.join("rootfs");
    let mut extract = rampage(&["binary", "fs-extract", "--path", "bin", "--output-dir"], &output);
    extract.arg(&image);
    let extracted = json_output(&mut extract);
    assert_eq!(extracted["executables_total"], 1, "{extracted}");
    assert!(output.join("bin/hello").is_file());

    let firmware = fixtures.join("firmware/raw-cortex-m-crc.bin");
    let raw = r#"{"profile":"cortex-m3","offset":0,"length":2048,"base_address":"0x8000000","vector_table":true}"#;
    let checks =
        json_output(&mut rampage(&["--raw-json", raw, "binary", "integrity-checks", "--no-emulate"], &firmware));
    assert!(!checks["checks"].as_array().unwrap().is_empty(), "{checks}");
    let locks = json_output(&mut rampage(&["--raw-json", raw, "binary", "lock-mechanisms", "--limit", "5"], &firmware));
    assert_eq!(locks["supported"], true, "{locks}");
    rampage(&["--arch", "arm", "binary", "fs-list"], &image).assert().failure().stderr(contains("--arch"));
    rampage(&["--image-offset", "0", "binary", "endpoints"], &image).assert().failure();
}

/// Field gap: the `--raw-json` help did not say which profile names it takes.
#[test]
fn raw_json_help_lists_the_profiles() {
    let output = Command::cargo_bin("rampage").unwrap().args(["function", "list", "--help"]).output().unwrap();
    let help = String::from_utf8(output.stdout).unwrap();
    for profile in ["ARM:LE:32:Cortex (cortexm", "ARM:LE:32:v7 (arm", "TI_MSP430:LE:16:default (msp430"] {
        assert!(help.contains(profile), "{profile} missing from:\n{help}");
    }
}

/// Field gap: a decompressed kernel's strings were out of reach; a file with no executable header has its bytes'
/// strings listed by file offset, with the reason on stderr.
#[test]
fn string_list_reads_a_headerless_file_by_file_offset() {
    let fixture = Fixture::new();
    std::fs::write(fixture.binary(), b"\x00\x01\x02\x03 dm-verity: not here\0\xffLinux version 9.9\0").unwrap();
    let rows = json_output(&mut rampage(&["--json", "string", "list", "--contains", "linux"], &fixture.binary()));
    assert_eq!(rows["source"], "file_bytes");
    assert_eq!(rows["items"][0]["file_offset"], 26);
    rampage(&["string", "list"], &fixture.binary())
        .assert()
        .success()
        .stdout(contains("0x0000001a a Linux version 9.9"))
        .stderr(contains("Read as the file's own bytes"));
}
