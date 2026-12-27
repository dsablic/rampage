//! fs_list and fs_extract over MCP: carve-gated, paged, nested, safe extraction, and the hint a filesystem image
//! gets when opened as a binary.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use rampage_api::tools::Group;
use rampage_mcp::RampageServer;
use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, CallToolResult};
use rmcp::service::{RoleClient, RunningService};
use serde_json::{Value, json};

type Client = RunningService<RoleClient, ()>;

async fn connect(server: RampageServer) -> Client {
    let (server_transport, client_transport) = tokio::io::duplex(1 << 20);
    tokio::spawn(async move {
        server.serve(server_transport).await.unwrap().waiting().await.unwrap();
    });
    ().serve(client_transport).await.unwrap()
}

async fn call(client: &Client, name: &str, arguments: Value) -> CallToolResult {
    client
        .call_tool(CallToolRequestParams::new(name.to_owned()).with_arguments(arguments.as_object().unwrap().clone()))
        .await
        .unwrap()
}

fn text(result: &CallToolResult) -> &str {
    result.content.first().unwrap().as_text().unwrap().text.as_str()
}

fn json_of(result: &CallToolResult) -> Value {
    assert_ne!(result.is_error, Some(true), "{}", text(result));
    assert!(text(result).len() <= 60_000);
    serde_json::from_str(text(result)).unwrap()
}

pub(crate) fn fsimage(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/fsimages").join(name)
}

/// A new directory path (not created) under the system temporary directory, removed on drop.
pub(crate) struct Output(pub(crate) PathBuf);

impl Output {
    pub(crate) fn new() -> Self {
        static SERIAL: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::temp_dir().join(format!(
            "rampage-mcp-fs-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        Self(base)
    }

    pub(crate) fn dir(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn fs_tools_are_carve_gated_and_list_pages() {
    let client = connect(RampageServer::default()).await;
    let refused = call(&client, "fs_list", json!({ "path": fsimage("squashfs-xz.img") })).await;
    assert_eq!(refused.is_error, Some(true));
    assert!(text(&refused).contains("`carve` group"));
    json_of(&call(&client, "enable_tools", json!({ "groups": ["carve"] })).await);
    let tools = client.list_all_tools().await.unwrap();
    let extract = tools.iter().find(|tool| tool.name == "fs_extract").unwrap();
    assert_eq!(extract.annotations.as_ref().unwrap().read_only_hint, Some(false));
    assert_eq!(extract.annotations.as_ref().unwrap().destructive_hint, Some(false));

    let first = json_of(&call(&client, "fs_list", json!({ "path": fsimage("squashfs-xz.img"), "limit": 3 })).await);
    assert_eq!(first["layers"][0]["format"], "squashfs");
    assert_eq!(first["entries"].as_array().unwrap().len(), 3);
    assert_eq!(first["next_offset"], 3);
    assert_eq!(first["counts"]["symlink"], 2);
    let total = first["total"].as_u64().unwrap();
    let rest = json_of(&call(&client, "fs_list", json!({ "path": fsimage("squashfs-xz.img"), "offset": 3 })).await);
    assert_eq!(rest["entries"].as_array().unwrap().len() as u64, total - 3);
    assert!(rest["next_offset"].is_null());
    let prefixed = json_of(
        &call(&client, "fs_list", json!({ "path": fsimage("ext4.img"), "prefix": "/usr/share/demo/nested" })).await,
    );
    let paths: Vec<&str> =
        prefixed["entries"].as_array().unwrap().iter().map(|e| e["path"].as_str().unwrap()).collect();
    assert_eq!(paths, ["usr/share/demo/nested", "usr/share/demo/nested/deep.txt"]);
    let hello = rest["entries"]
        .as_array()
        .unwrap()
        .iter()
        .chain(first["entries"].as_array().unwrap())
        .find(|e| e["path"] == "bin/hello")
        .unwrap();
    assert_eq!(hello["type"], "file");
    assert_eq!(hello["mode"], 0o4755);
    client.cancel().await.unwrap();
}

/// Field gap: a 5,000-entry rootfs took ten byte-capped pages to find its one 17 MB program.
#[tokio::test]
async fn fs_list_summarizes_where_the_bytes_are() {
    let client = connect(RampageServer::with_groups([Group::Carve])).await;
    let summary = json_of(&call(&client, "fs_list", json!({ "path": fsimage("ext4.img"), "summary": true })).await);
    assert_eq!(summary["summary"], true);
    assert!(summary.get("entries").is_none(), "{summary}");
    let files = summary["files"].as_u64().unwrap();
    let directories = summary["directories"].as_array().unwrap();
    assert_eq!(directories.iter().map(|row| row["files"].as_u64().unwrap()).sum::<u64>(), files, "{summary}");
    let largest = summary["largest"].as_array().unwrap();
    assert!(largest.windows(2).all(|pair| pair[0]["size"].as_u64() >= pair[1]["size"].as_u64()), "{summary}");
    assert_eq!(summary["setuid_setgid"][0]["path"], "bin/hello", "{summary}");
    let nested = json_of(
        &call(&client, "fs_list", json!({ "path": fsimage("ext4.img"), "summary": true, "prefix": "usr/share" })).await,
    );
    let paths: Vec<&str> =
        nested["directories"].as_array().unwrap().iter().map(|row| row["path"].as_str().unwrap()).collect();
    assert_eq!(paths, ["usr/share/demo"], "{nested}");
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn fs_extract_writes_a_nested_partition_and_returns_openable_executables() {
    let client = connect(RampageServer::with_groups(Group::ALL)).await;
    let payload = fsimage("payload.bin");
    let partitions = json_of(&call(&client, "fs_list", json!({ "path": payload })).await);
    assert_eq!(partitions["layers"][0]["format"], "ota_payload");
    assert!(partitions["hint"].as_str().unwrap().contains("inner"));
    let nested = json_of(&call(&client, "fs_list", json!({ "path": payload, "inner": ["vendor.img"] })).await);
    assert_eq!(nested["layers"][1]["format"], "squashfs");
    assert_eq!(nested["layers"][1]["entry"], "vendor.img");

    let output = Output::new();
    let out = output.dir("system");
    let report = json_of(
        &call(&client, "fs_extract", json!({ "path": payload, "inner": ["system.img"], "output_dir": out })).await,
    );
    assert_eq!(report["layers"][1]["format"], "ext");
    let elf = report["executables"][0]["path"].as_str().unwrap();
    assert_eq!(report["executables"][0]["format"], "elf");
    assert!(report["skipped"].as_array().unwrap().iter().any(|skip| skip["path"] == "dev/console"));
    // An extracted executable opens as an analysis target by its path.
    let info = json_of(&call(&client, "binary_info", json!({ "path": elf })).await);
    assert_eq!(info["format"], "elf", "{info}");
    assert_eq!(info["arch"], "mips", "{info}");

    // Field gap: every binary inside a nested image had to be extracted before an analysis tool could read it.
    // `image::inner::member` reads it in place, staged under the cache directory (here the test's own).
    // SAFETY: nextest runs each test in a process of its own; nothing else reads the environment meanwhile.
    unsafe { std::env::set_var("XDG_CACHE_HOME", output.dir("cache")) };
    // The report's own output_dir: on CI's temporary directory it is the canonical spelling of `out`.
    let root = report["output_dir"].as_str().unwrap();
    let member = std::path::Path::new(elf).strip_prefix(root).unwrap().to_string_lossy().into_owned();
    let spec = format!("{}::system.img::{member}", payload.display());
    let info = json_of(&call(&client, "binary_info", json!({ "path": spec })).await);
    assert_eq!((info["format"].as_str(), info["arch"].as_str()), (Some("elf"), Some("mips")), "{info}");
    assert_eq!(info["member_of"]["inner"], json!(["system.img"]), "{info}");
    assert!(info["member_of"]["staged"].as_str().unwrap().starts_with(&output.dir("cache").display().to_string()));
    let missing =
        call(&client, "binary_info", json!({ "path": format!("{}::system.img::no/such", payload.display()) }));
    let missing = missing.await;
    assert!(missing.is_error == Some(true) && text(&missing).contains("no file `no/such`"), "{}", text(&missing));
    // Seventh field run: a path that leaves out the nested image's step is answered with the path through it.
    let skipped = call(&client, "binary_info", json!({ "path": format!("{}::{member}", payload.display()) })).await;
    let expected = format!("payload.bin::system.img::{member}`");
    assert!(
        skipped.is_error == Some(true)
            && text(&skipped).contains("did you mean `")
            && text(&skipped).contains(&expected),
        "{}",
        text(&skipped)
    );
    // No nested image holds a member that is nowhere: nothing is suggested.
    let nowhere = call(&client, "binary_info", json!({ "path": format!("{}::no/such", payload.display()) })).await;
    assert!(nowhere.is_error == Some(true) && !text(&nowhere).contains("did you mean"), "{}", text(&nowhere));

    // The output directory must be new or empty, and a refusal says so.
    let again =
        call(&client, "fs_extract", json!({ "path": payload, "inner": ["system.img"], "output_dir": out })).await;
    assert_eq!(again.is_error, Some(true));
    assert!(text(&again).contains("new or empty"), "{}", text(&again));
    let relative = call(&client, "fs_extract", json!({ "path": payload, "output_dir": "relative/out" })).await;
    assert!(text(&relative).contains("absolute"), "{}", text(&relative));
    #[cfg(unix)]
    {
        let real = output.dir("real");
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, output.dir("link")).unwrap();
        let linked = call(&client, "fs_extract", json!({ "path": payload, "output_dir": output.dir("link") })).await;
        assert!(text(&linked).contains("output_dir is a symlink"), "{}", text(&linked));
        assert_eq!(std::fs::read_dir(&real).unwrap().count(), 0);
    }
    let delta =
        call(&client, "fs_extract", json!({ "path": fsimage("delta.bin"), "output_dir": output.dir("d") })).await;
    assert_eq!(delta.is_error, Some(true));
    assert!(text(&delta).contains("only full payloads"), "{}", text(&delta));
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn ubi_volumes_open_as_nested_images() {
    let client = connect(RampageServer::with_groups(Group::ALL)).await;
    let ubi = fsimage("ubi.img");
    let volumes = json_of(&call(&client, "fs_list", json!({ "path": ubi })).await);
    assert_eq!(volumes["layers"][0]["format"], "ubi");
    assert_eq!(volumes["entries"][0]["path"], "rootfs.img");
    assert_eq!(volumes["entries"][0]["type"], "image");
    assert!(volumes["hint"].as_str().unwrap().contains("volumes"), "{volumes}");
    let files =
        json_of(&call(&client, "fs_list", json!({ "path": ubi, "inner": ["rootfs.img"], "prefix": "bin" })).await);
    assert_eq!(files["layers"][1]["format"], "ubifs");
    assert_eq!(files["layers"][1]["entry"], "rootfs.img");
    assert!(files["entries"].as_array().unwrap().iter().any(|entry| entry["path"] == "bin/hello"), "{files}");
    let output = Output::new();
    let report = json_of(
        &call(&client, "fs_extract", json!({ "path": ubi, "inner": ["rootfs.img"], "output_dir": output.dir("root") }))
            .await,
    );
    assert_eq!(report["executables"][0]["format"], "elf", "{report}");
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn opening_a_filesystem_image_as_a_binary_points_at_fs_list() {
    let client = connect(RampageServer::default()).await;
    for name in [
        "squashfs-gzip.img",
        "ext4.img",
        "payload.bin",
        "ext4.simg",
        "ubi.img",
        "ubifs-lzo.ubifs",
        "rootfs.tar.gz",
        "rootfs.tar.xz",
    ] {
        let result = call(&client, "triage_report", json!({ "path": fsimage(name) })).await;
        assert_eq!(result.is_error, Some(true), "{name}");
        assert!(text(&result).contains("fs_list"), "{name}: {}", text(&result));
        // The member path reads a file inside in place.
        assert!(text(&result).contains("`<image>::<member path>`"), "{name}: {}", text(&result));
    }
    client.cancel().await.unwrap();
}

/// The owner's flow over MCP: extract a filesystem image, inventory the endpoints of the tree, write a blocklist.
#[tokio::test]
async fn endpoints_of_an_extracted_tree_become_a_blocklist() {
    let client = connect(RampageServer::default()).await;
    let refused = call(&client, "endpoint_inventory", json!({ "path": fsimage("squashfs-xz.img") })).await;
    assert!(text(&refused).contains("`carve` group"), "{}", text(&refused));
    json_of(&call(&client, "enable_tools", json!({ "groups": ["carve"] })).await);
    let tools = client.list_all_tools().await.unwrap();
    let blocklist = tools.iter().find(|tool| tool.name == "endpoint_blocklist").unwrap();
    let annotations = blocklist.annotations.as_ref().unwrap();
    assert_eq!((annotations.read_only_hint, annotations.destructive_hint), (Some(false), Some(true)));
    assert_eq!(annotations.idempotent_hint, Some(true));
    // The carve group's and core's file tools that only read say so; the writers above and fs_extract do not.
    for name in [
        "endpoint_inventory",
        "archive_inventory",
        "fs_list",
        "carve",
        "list_dir",
        "decode_file_range",
        "file_layout",
        "probe_compression",
        "inspect_data",
        "inspect_raw_code",
        "inspect_sleigh",
    ] {
        let tool = tools.iter().find(|tool| tool.name == name).unwrap_or_else(|| panic!("{name} is listed"));
        let hints = tool.annotations.as_ref().unwrap_or_else(|| panic!("{name} is annotated"));
        assert_eq!((hints.read_only_hint, hints.open_world_hint), (Some(true), Some(false)), "{name}");
    }
    for name in ["fs_extract", "write_decoded_range", "endpoint_blocklist"] {
        let tool = tools.iter().find(|tool| tool.name == name).unwrap();
        assert_eq!(tool.annotations.as_ref().unwrap().read_only_hint, Some(false), "{name}");
    }
    // The other groups' file tools: all read-only, and only query_debugger reaches outside rampage.
    json_of(&call(&client, "enable_tools", json!({ "groups": ["android", "formats", "detection", "runtime"] })).await);
    let tools = client.list_all_tools().await.unwrap();
    for (name, open_world) in [
        ("dex_metadata", false),
        ("dex_code", false),
        ("pyinstaller_archive", false),
        ("wasm_module", false),
        ("list_packs", false),
        ("query_debugger", true),
    ] {
        let tool = tools.iter().find(|tool| tool.name == name).unwrap_or_else(|| panic!("{name} is listed"));
        let hints = tool.annotations.as_ref().unwrap_or_else(|| panic!("{name} is annotated"));
        assert_eq!((hints.read_only_hint, hints.open_world_hint), (Some(true), Some(open_world)), "{name}");
    }

    let output = Output::new();
    let root = output.dir("rootfs");
    json_of(&call(&client, "fs_extract", json!({ "path": fsimage("squashfs-xz.img"), "output_dir": root })).await);
    let found = json_of(&call(&client, "endpoint_inventory", json!({ "path": root })).await);
    assert_eq!(found["scanned"]["executables"], 1, "{found}");
    let group = &found["domains"][0];
    assert_eq!(group["domain"], "example.invalid", "{found}");
    assert_eq!(group["components"], json!(["etc/device.conf"]));

    let list = output.dir("blocklist.conf");
    let written = json_of(
        &call(
            &client,
            "endpoint_blocklist",
            json!({ "path": root, "output": list, "format": "dnsmasq", "include_local": true }),
        )
        .await,
    );
    assert_eq!(written["entries"], 1, "{written}");
    assert_eq!(
        std::fs::read_to_string(&list).unwrap(),
        "# rampage endpoint blocklist (dnsmasq format, domain level): 1 entry\naddress=/example.invalid/0.0.0.0\n"
    );
    let relative = call(
        &client,
        "endpoint_blocklist",
        json!({ "entries": ["a.example.com"], "output": "x.conf", "format": "hosts" }),
    )
    .await;
    assert_eq!(relative.is_error, Some(true));
    assert!(text(&relative).contains("absolute"), "{}", text(&relative));
    client.cancel().await.unwrap();
}

/// diff_firmware is carve-gated, compares the SquashFS update pair, drills into the changed executable and takes a
/// Raw selector per side (the newer side's defaulting to the older one's only when it names no length).
#[tokio::test]
async fn diff_firmware_compares_two_update_images() {
    let client = connect(RampageServer::default()).await;
    let (old, new) = (fsimage("update-v1.sqfs"), fsimage("update-v2.sqfs"));
    let refused = call(&client, "diff_firmware", json!({"path": old, "other": new})).await;
    assert_eq!(refused.is_error, Some(true));
    assert!(text(&refused).contains("carve"), "{}", text(&refused));
    client.cancel().await.unwrap();

    let client = connect(RampageServer::with_groups([Group::Carve])).await;
    let result = json_of(&call(&client, "diff_firmware", json!({"path": old, "other": new})).await);
    let ids: Vec<&str> = result["components"].as_array().unwrap().iter().map(|c| c["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["fs", "fs::bin/controller::image"], "{result:#}");
    let next = &result["next"][0];
    assert_eq!(next["tool"], "diff_firmware", "{result:#}");
    let drill = json_of(&call(&client, "diff_firmware", next["arguments"].clone()).await);
    assert_eq!(drill["function"]["changed"], true, "{drill:#}");

    let firmware = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/firmware");
    let (v1, v2) = (firmware.join("raw-cortex-m-update-v1.bin"), firmware.join("raw-cortex-m-update-v2.bin"));
    let raw = json!({"profile": "cortex-m3", "offset": 0, "length": 3072, "base_address": "0x8000000"});
    let missing = call(&client, "diff_firmware", json!({"path": v1, "other": v2, "as_raw": raw})).await;
    assert_eq!(missing.is_error, Some(true));
    assert!(text(&missing).contains("other_as_raw"), "{}", text(&missing));
    let mut other = raw.clone();
    other["length"] = json!(3584);
    let arguments = json!({"path": v1, "other": v2, "as_raw": raw, "other_as_raw": other, "max_images": 1});
    let selected = json_of(&call(&client, "diff_firmware", arguments).await);
    assert_eq!(selected["components"][0]["code"]["functions"]["removed"], 1, "{selected:#}");
    client.cancel().await.unwrap();
}

/// Field gap (a router factory image): a vendor header, then the filesystem at an offset carve reported, and the
/// member path found no filesystem; endpoint_inventory refused image_offset.
#[tokio::test]
async fn a_member_path_follows_the_one_filesystem_carve_finds_behind_a_header() {
    let client = connect(RampageServer::with_groups(Group::ALL)).await;
    let output = Output::new();
    // SAFETY: nextest runs each test in a process of its own; nothing else reads the environment meanwhile.
    unsafe { std::env::set_var("XDG_CACHE_HOME", output.dir("cache")) };
    let squashfs = std::fs::read(fsimage("squashfs-xz.img")).unwrap();
    let mut image = b"VENDOR FIRMWARE HEADER v1\0".to_vec();
    image.resize(8192, 0);
    image.extend(&squashfs);
    image.extend([0xff; 4096]);
    let path = output.dir("factory.bin");
    std::fs::write(&path, &image).unwrap();

    let spec = format!("{}::bin/hello", path.display());
    let info = json_of(&call(&client, "binary_info", json!({ "path": spec })).await);
    assert_eq!(info["format"], "elf", "{info}");
    assert_eq!(info["member_of"]["image_offset"], 8192, "{info}");
    // Staged once: the second call reads the cached copy and still names the offset.
    let again = json_of(&call(&client, "binary_info", json!({ "path": spec })).await);
    assert_eq!(again["member_of"]["image_offset"], 8192, "{again}");

    let found = json_of(&call(&client, "endpoint_inventory", json!({ "path": path, "image_offset": 8192 })).await);
    assert_eq!(found["domains"][0]["domain"], "example.invalid", "{found}");

    // Two filesystems that both hold the member: the refusal names them.
    image.resize(16384, 0);
    image.extend(&squashfs);
    let twice = output.dir("twice.bin");
    std::fs::write(&twice, &image).unwrap();
    let refused = call(&client, "binary_info", json!({ "path": format!("{}::bin/hello", twice.display()) })).await;
    assert_eq!(refused.is_error, Some(true));
    assert!(text(&refused).contains("2 of the 2 filesystems"), "{}", text(&refused));
    assert!(text(&refused).contains("8192, 16384"), "{}", text(&refused));

    // Wave-18 review: `fs_list` `read` on `<image>::<file>` reads at the filesystem holding the file, as staging
    // does, when carve finds several (a SquashFS and a tar behind one header).
    let mut mixed = image[..16384].to_vec();
    let tar_at = mixed.len();
    mixed.extend(tar(&[("notes/readme.txt", b"first line\nsecond line\n")]));
    mixed.extend([0xff; 4096]);
    let mixed_path = output.dir("mixed.bin");
    std::fs::write(&mixed_path, &mixed).unwrap();
    for (member, offset, text) in [("notes/readme.txt", tar_at, "second line"), ("etc/hostname", 8192, "")] {
        let read = json_of(
            &call(&client, "fs_list", json!({ "path": format!("{}::{member}", mixed_path.display()), "read": [] }))
                .await,
        );
        assert_eq!(read["image_offset"], offset, "{read}");
        assert_eq!(read["files"][0]["path"], member, "{read}");
        assert!(read["files"][0]["text"].as_str().unwrap().contains(text), "{read}");
    }

    // Eighth field run: fs_list on the image file itself refused it ("no SquashFS ... starts here") and needed
    // image_offset; and fs_list on `<image>::<directory>` refused the directory.
    let listed = json_of(&call(&client, "fs_list", json!({ "path": path })).await);
    assert_eq!(listed["image_offset"], 8192, "{listed}");
    assert!(listed["image_offset_from"].as_str().unwrap().contains("carve"), "{listed}");
    assert!(listed["entries"].as_array().unwrap().iter().any(|entry| entry["path"] == "bin/hello"), "{listed}");
    let directory = json_of(&call(&client, "fs_list", json!({ "path": format!("{}::bin", path.display()) })).await);
    let paths: Vec<&str> =
        directory["entries"].as_array().unwrap().iter().map(|entry| entry["path"].as_str().unwrap()).collect();
    assert!(paths.contains(&"bin/hello") && paths.iter().all(|path| path.starts_with("bin")), "{directory}");
    assert_eq!(directory["image_offset"], 8192, "{directory}");
    // Any other tool on the directory names the fs_list call that lists it.
    let named = call(&client, "binary_info", json!({ "path": format!("{}::bin", path.display()) })).await;
    assert!(text(&named).contains("is a directory") && text(&named).contains("factory.bin::bin`"), "{}", text(&named));
    // Two filesystems: fs_list names both offsets with their formats.
    let several = call(&client, "fs_list", json!({ "path": twice })).await;
    assert_eq!(several.is_error, Some(true));
    assert!(text(&several).contains("8192 (squashfs), 16384 (squashfs)"), "{}", text(&several));
    // A caller's prefix is taken inside the directory the path names; `inner: []` is no inner.
    let joined = json_of(
        &call(
            &client,
            "fs_list",
            json!({ "path": format!("{}::usr", path.display()), "prefix": "share", "inner": [] }),
        )
        .await,
    );
    let paths: Vec<&str> =
        joined["entries"].as_array().unwrap().iter().map(|entry| entry["path"].as_str().unwrap()).collect();
    assert!(!paths.is_empty() && paths.iter().all(|path| path.starts_with("usr/share")), "{joined}");
    client.cancel().await.unwrap();
}

/// A ustar archive of `(name, content)` files.
fn tar(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, content) in members {
        let mut header = [0u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        header[124..136].copy_from_slice(format!("{:011o}\0", content.len()).as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].copy_from_slice(b"        ");
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let sum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
        header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        out.extend_from_slice(&header);
        out.extend_from_slice(content);
        out.resize(out.len().div_ceil(512) * 512, 0);
    }
    out.extend_from_slice(&[0; 1024]);
    out
}

/// Review: carving keeps the archives inside a filesystem (an ext image holding `.jar` files, a tar holding a ZIP)
/// as candidates of their own, so fs_list on a header and that filesystem refused it as several. Only top-level
/// filesystems count; an executable is read as given, the carved filesystem only mentioned.
#[tokio::test]
async fn fs_list_follows_only_top_level_filesystems_and_not_inside_executables() {
    let client = connect(RampageServer::with_groups(Group::ALL)).await;
    let output = Output::new();
    // SAFETY: nextest runs each test in a process of its own; nothing else reads the environment meanwhile.
    unsafe { std::env::set_var("XDG_CACHE_HOME", output.dir("cache")) };
    let mut ext4 = std::fs::read(fsimage("ext4.img")).unwrap();
    // Two archives in blocks the filesystem leaves zero, as `.jar` files inside it would lie.
    let jar = stored_zip(&[("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n")]);
    for at in [503_808, 507_904] {
        assert!(ext4[at..at + 4096].iter().all(|&byte| byte == 0));
        ext4[at..at + jar.len()].copy_from_slice(&jar);
    }
    let header = |body: &[u8]| {
        let mut image = b"VENDOR FIRMWARE HEADER v1\0".to_vec();
        image.resize(8192, 0);
        image.extend_from_slice(body);
        image.extend([0xff; 4096]);
        image
    };
    let with_ext = output.dir("ext.bin");
    std::fs::write(&with_ext, header(&ext4)).unwrap();
    let listed = json_of(&call(&client, "fs_list", json!({ "path": with_ext, "limit": 1000 })).await);
    assert_eq!((listed["image_offset"].as_u64(), listed["layers"][0]["format"].as_str()), (Some(8192), Some("ext")));

    let with_tar = output.dir("tar.bin");
    std::fs::write(&with_tar, header(&tar(&[("app/readme.txt", b"hello"), ("app/plugin.zip", &jar)]))).unwrap();
    let listed = json_of(&call(&client, "fs_list", json!({ "path": with_tar })).await);
    assert_eq!((listed["image_offset"].as_u64(), listed["layers"][0]["format"].as_str()), (Some(8192), Some("tar")));

    // A PE with a ZIP appended is no filesystem image: the old refusal, naming the ZIP's offset.
    let mut pe = b"MZ".to_vec();
    pe.resize(4096, 0);
    pe.extend_from_slice(&jar);
    let installer = output.dir("setup.exe");
    std::fs::write(&installer, &pe).unwrap();
    let refused = call(&client, "fs_list", json!({ "path": installer })).await;
    assert!(
        refused.is_error == Some(true)
            && text(&refused).contains("starts here")
            && text(&refused).contains("a pe executable; carve finds a filesystem in it at offset 4096 (zip)"),
        "{}",
        text(&refused)
    );
    client.cancel().await.unwrap();
}

/// A ZIP of stored `(name, content)` members (no CRC: the reader does not check it).
fn stored_zip(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut directory = Vec::new();
    for (name, content) in members {
        let fields = |out: &mut Vec<u8>| {
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&[0; 4]);
            out.extend_from_slice(&[0; 8]);
            out.extend_from_slice(&(content.len() as u32).to_le_bytes());
            out.extend_from_slice(&(content.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
        };
        let offset = out.len() as u32;
        out.extend_from_slice(b"PK\x03\x04");
        fields(&mut out);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(content);
        directory.extend_from_slice(b"PK\x01\x02\x14\x03");
        fields(&mut directory);
        directory.extend_from_slice(&[0; 6]);
        let mode: u32 = if name.ends_with('/') { 0o040_755 } else { 0o100_644 };
        directory.extend_from_slice(&(mode << 16).to_le_bytes());
        directory.extend_from_slice(&offset.to_le_bytes());
        directory.extend_from_slice(name.as_bytes());
    }
    let at = out.len() as u32;
    out.extend_from_slice(&directory);
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
    out.extend_from_slice(&(members.len() as u16).to_le_bytes());
    out.extend_from_slice(&(members.len() as u16).to_le_bytes());
    out.extend_from_slice(&(directory.len() as u32).to_le_bytes());
    out.extend_from_slice(&at.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// Eighth field run: a bare member path failed where the file sat in an ext4 inside a ZIP inside the image; the "did
/// you mean" looked one layer down only. It now looks three levels down, within its budgets.
#[tokio::test]
async fn a_member_missing_from_the_image_is_found_two_layers_down() {
    let client = connect(RampageServer::with_groups(Group::ALL)).await;
    let output = Output::new();
    // SAFETY: nextest runs each test in a process of its own; nothing else reads the environment meanwhile.
    unsafe { std::env::set_var("XDG_CACHE_HOME", output.dir("cache")) };
    let ext4 = std::fs::read(fsimage("ext4.img")).unwrap();
    let rootfs = stored_zip(&[("deploy/", b""), ("deploy/rootfs.ext4", &ext4)]);
    let update = output.dir("update.img");
    std::fs::write(&update, stored_zip(&[("notes.txt", b"release notes"), ("rootfs.ext4.zip", &rootfs)])).unwrap();
    // The suggestion names the canonical path (macOS temp directories sit behind the /var -> /private/var link).
    let update = std::fs::canonicalize(&update).unwrap();
    let missing = call(&client, "binary_info", json!({ "path": format!("{}::bin/hello", update.display()) })).await;
    let expected = format!("`{}::rootfs.ext4.zip::deploy/rootfs.ext4::bin/hello`", update.display());
    assert!(
        missing.is_error == Some(true) && text(&missing).contains(&format!("did you mean {expected}")),
        "{}",
        text(&missing)
    );
    let found = json_of(&call(&client, "binary_info", json!({ "path": expected.trim_matches('`') })).await);
    assert_eq!(found["format"], "elf", "{found}");

    // Three levels down is found; four is past the search's depth: no suggestion, only the refusal.
    let three = output.dir("three.img");
    std::fs::write(&three, stored_zip(&[("a.zip", &stored_zip(&[("rootfs.ext4.zip", &rootfs)]))])).unwrap();
    let suggested = call(&client, "binary_info", json!({ "path": format!("{}::bin/hello", three.display()) })).await;
    assert!(
        text(&suggested).contains("three.img::a.zip::rootfs.ext4.zip::deploy/rootfs.ext4::bin/hello`"),
        "{}",
        text(&suggested)
    );
    let deep = stored_zip(&[("a.zip", &stored_zip(&[("b.zip", &stored_zip(&[("rootfs.ext4.zip", &rootfs)]))]))]);
    let deeper = output.dir("deeper.img");
    std::fs::write(&deeper, deep).unwrap();
    let refused = call(&client, "binary_info", json!({ "path": format!("{}::bin/hello", deeper.display()) })).await;
    assert!(
        refused.is_error == Some(true)
            && text(&refused).contains("no file `bin/hello`")
            && !text(&refused).contains("did you mean"),
        "{}",
        text(&refused)
    );
    client.cancel().await.unwrap();
}

/// A compressed archive is read as the archive inside it, wherever an image is: `.tar.gz` had to be decompressed first.
#[tokio::test]
async fn compressed_archives_are_read_in_place() {
    let client = connect(RampageServer::with_groups(Group::ALL)).await;
    let output = Output::new();
    // SAFETY: nextest runs each test in a process of its own; nothing else reads the environment meanwhile.
    unsafe { std::env::set_var("XDG_CACHE_HOME", output.dir("cache")) };
    for (extension, format) in [("gz", "gzip"), ("xz", "xz"), ("bz2", "bzip2"), ("zst", "zstd")] {
        let archive = fsimage(&format!("rootfs.tar.{extension}"));
        let listed = json_of(&call(&client, "fs_list", json!({ "path": archive })).await);
        assert_eq!((&listed["layers"][0]["format"], &listed["layers"][1]["format"]), (&json!(format), &json!("tar")));
        let hello = format!("{}::bin/hello", archive.display());
        let info = json_of(&call(&client, "binary_info", json!({ "path": hello })).await);
        assert_eq!(info["format"], "elf", "{info}");
        let found = json_of(&call(&client, "endpoint_inventory", json!({ "path": archive })).await);
        assert_eq!(found["domains"][0]["domain"], "example.invalid", "{found}");
        let layout = json_of(&call(&client, "file_layout", json!({ "path": archive })).await);
        let evidence = layout["hints"][0]["evidence"][0].as_str().unwrap();
        assert!(evidence.starts_with(&format!("{format} data holding a filesystem image")), "{layout}");

        // Inside an update: named by the inventory, and by the "did you mean" of a member left without its step.
        let name = format!("rootfs.tar.{extension}");
        let update = output.dir(&format!("update-{extension}.zip"));
        std::fs::write(&update, stored_zip(&[(&name, &std::fs::read(&archive).unwrap())])).unwrap();
        let update = std::fs::canonicalize(&update).unwrap();
        let outer = json_of(&call(&client, "endpoint_inventory", json!({ "path": update })).await);
        assert_eq!(outer["nested_images"], json!([{ "path": name, "format": format, "inner": [name] }]), "{outer}");
        let missing = call(&client, "binary_info", json!({ "path": format!("{}::bin/hello", update.display()) })).await;
        let expected = format!("did you mean `{}::{name}::bin/hello`", update.display());
        assert!(text(&missing).contains(&expected), "{}", text(&missing));
    }

    // Two updates whose archive was only packed again: the file differs, and what is in it does not.
    let pack = |name: &str, archive: &str| {
        let path = output.dir(name);
        std::fs::write(&path, stored_zip(&[("rootfs.tar.xz", &std::fs::read(fsimage(archive)).unwrap())])).unwrap();
        path
    };
    let (old, new) = (pack("old.zip", "rootfs.tar.xz"), pack("new.zip", "rootfs-parts.tar.xz"));
    let diff = json_of(&call(&client, "diff_firmware", json!({ "path": old, "other": new })).await);
    let inside = diff["components"].as_array().unwrap().iter().find(|c| c["id"] == "fs::rootfs.tar.xz::fs");
    assert_eq!(inside.unwrap_or(&json!(null))["status"], "unchanged", "{diff:#}");
    client.cancel().await.unwrap();
}

/// The suggestion search is breadth first: a member two levels down beside a branch where it is three levels down
/// is suggested at the shallower path only.
#[tokio::test]
async fn the_nested_search_answers_with_the_shallowest_level() {
    let client = connect(RampageServer::with_groups(Group::ALL)).await;
    let output = Output::new();
    // SAFETY: nextest runs each test in a process of its own; nothing else reads the environment meanwhile.
    unsafe { std::env::set_var("XDG_CACHE_HOME", output.dir("cache")) };
    let ext4 = std::fs::read(fsimage("ext4.img")).unwrap();
    let rootfs = stored_zip(&[("rootfs.ext4", &ext4)]);
    let deep = stored_zip(&[("b.zip", &rootfs)]);
    let image = output.dir("both.img");
    std::fs::write(&image, stored_zip(&[("a.zip", &deep), ("c.zip", &rootfs)])).unwrap();
    let missing = call(&client, "binary_info", json!({ "path": format!("{}::bin/hello", image.display()) })).await;
    assert!(
        text(&missing).contains("1 nested image holds it: did you mean")
            && text(&missing).contains("both.img::c.zip::rootfs.ext4::bin/hello`")
            && !text(&missing).contains("a.zip"),
        "{}",
        text(&missing)
    );
    client.cancel().await.unwrap();
}

/// The search opens at most eight images and reads at most 128 heads over every level.
#[tokio::test]
async fn the_nested_search_stops_at_its_total_budgets() {
    let client = connect(RampageServer::with_groups(Group::ALL)).await;
    let output = Output::new();
    // SAFETY: nextest runs each test in a process of its own; nothing else reads the environment meanwhile.
    unsafe { std::env::set_var("XDG_CACHE_HOME", output.dir("cache")) };
    let ext4 = std::fs::read(fsimage("ext4.img")).unwrap();
    let rootfs = stored_zip(&[("rootfs.ext4", &ext4)]);
    let suggests = |path: &std::path::Path, bytes: Vec<u8>| {
        std::fs::write(path, bytes).unwrap();
        let spec = format!("{}::bin/hello", path.display());
        let client = &client;
        async move { text(&call(client, "binary_info", json!({ "path": spec })).await).contains("did you mean") }
    };
    // Images: three branches open 3 + 3 and find the member in the seventh; four open 4 + 4 and stop there.
    let branches = |count: usize| {
        let branch = stored_zip(&[("y.zip", &rootfs)]);
        let names: Vec<String> = (0..count).map(|index| format!("z{index}.zip")).collect();
        stored_zip(&names.iter().map(|name| (name.as_str(), branch.as_slice())).collect::<Vec<_>>())
    };
    assert!(suggests(&output.dir("three.img"), branches(3)).await);
    assert!(!suggests(&output.dir("four.img"), branches(4)).await);
    // Heads: two archives of 60 text files and a third whose filesystem comes after 60 more is past 128 heads.
    let texts: Vec<(String, &[u8])> = (0..60).map(|index| (format!("t{index}.txt"), b"text".as_slice())).collect();
    let archive = |filesystem_first: bool, with_filesystem: bool| {
        let mut members: Vec<(&str, &[u8])> = texts.iter().map(|(name, text)| (name.as_str(), *text)).collect();
        if with_filesystem {
            let at = if filesystem_first { 0 } else { members.len() };
            members.insert(at, ("rootfs.ext4", &ext4));
        }
        stored_zip(&members)
    };
    let heads = |filesystem_first: bool| {
        let (a, b, c) = (archive(false, false), archive(false, false), archive(filesystem_first, true));
        stored_zip(&[("a.zip", &a), ("b.zip", &b), ("c.zip", &c)])
    };
    assert!(suggests(&output.dir("first.img"), heads(true)).await);
    assert!(!suggests(&output.dir("last.img"), heads(false)).await);
    client.cancel().await.unwrap();
}

/// Eleventh field run: reading a firmware's init scripts took one string-listing call per script. `fs_list` `read`
/// returns member files as numbered text, several per call, following links and refusing binary files.
#[tokio::test]
async fn fs_list_read_returns_member_files_as_text() {
    let client = connect(RampageServer::with_groups([Group::Carve])).await;
    let image = fsimage("squashfs-xz.img");
    let read = json_of(
        &call(
            &client,
            "fs_list",
            json!({
                "path": image,
                "read": ["etc/hostname", "var/hostname", "bin/hello", "usr/share/demo", "no/such",
                         "usr/share/demo/readme.txt"]
            }),
        )
        .await,
    );
    let files = read["files"].as_array().unwrap();
    assert_eq!(files.len(), 6, "{read}");
    assert!(files[0]["text"].as_str().unwrap().starts_with("    1\t"), "{read}");
    assert_eq!(files[0]["lines_total"], 1, "{read}");
    // The link reads its target's text and says how it got there.
    assert_eq!(files[1]["path"], "etc/hostname", "{read}");
    assert_eq!(files[1]["requested"], "var/hostname", "{read}");
    assert_eq!(files[1]["text"], files[0]["text"], "{read}");
    assert_eq!(files[2]["binary"], true, "{read}");
    assert!(files[2]["hex_head"].as_str().unwrap().starts_with("7f454c46"), "{read}");
    assert!(files[3]["error"].as_str().unwrap().contains("directory"), "{read}");
    assert!(files[4]["error"].as_str().unwrap().contains("no entry"), "{read}");
    assert!(files[5]["next_offset"].is_null(), "{read}");

    // Fourteenth field run: a directory read says what it did not look at, so no match is not mistaken for no text.
    let tree = json!({ "path": image, "read": ["usr", "bin"], "contains": "no such text" });
    let tree = json_of(&call(&client, "fs_list", tree).await);
    assert_eq!(tree["files"], json!([]), "{tree}");
    assert_eq!(tree["files_binary_not_searched"], 1, "{tree}");
    let skipped = &tree["subdirectories_not_read"];
    assert_eq!(skipped["paths"], json!(["usr/share"]), "{tree}");
    assert!(skipped["total"] == 1 && skipped["files_below"].as_u64() > Some(1), "{tree}");
    let leaf = json!({ "path": image, "read": ["etc"], "contains": "no such text" });
    let leaf = json_of(&call(&client, "fs_list", leaf).await);
    assert!(leaf.get("subdirectories_not_read").is_none() && leaf["files_without_match"] == 2, "{leaf}");

    // Lines page with offset/limit, with or without their numbers.
    let page = json_of(
        &call(
            &client,
            "fs_list",
            json!({ "path": image, "read": ["usr/share/demo/blocks.txt"], "limit": 2, "line_numbers": false }),
        )
        .await,
    );
    let file = &page["files"][0];
    assert!(file["lines_total"].as_u64().unwrap() > 2, "{page}");
    assert_eq!(file["next_offset"], 2, "{page}");
    assert!(!file["text"].as_str().unwrap().contains('\t'), "{page}");
    let refused = call(&client, "fs_list", json!({ "path": image, "read": ["etc/hostname"], "summary": true })).await;
    assert_eq!(refused.is_error, Some(true));

    // `image::directory` reads paths inside the directory, `image::file` the file itself.
    let output = Output::new();
    // SAFETY: nextest runs each test in a process of its own; nothing else reads the environment meanwhile.
    unsafe { std::env::set_var("XDG_CACHE_HOME", output.dir("cache")) };
    let directory = json_of(
        &call(&client, "fs_list", json!({ "path": format!("{}::etc", image.display()), "read": ["hostname"] })).await,
    );
    assert_eq!(directory["files"][0]["path"], "etc/hostname", "{directory}");
    // A leading `/` names a path from the image's root, not inside the directory.
    let absolute = json_of(
        &call(
            &client,
            "fs_list",
            json!({ "path": format!("{}::etc", image.display()), "read": ["/usr/share/demo/readme.txt"] }),
        )
        .await,
    );
    assert_eq!(absolute["files"][0]["path"], "usr/share/demo/readme.txt", "{absolute}");
    let member = json_of(
        &call(&client, "fs_list", json!({ "path": format!("{}::etc/device.conf", image.display()), "read": [] })).await,
    );
    assert_eq!(member["files"][0]["path"], "etc/device.conf", "{member}");
    assert!(member["files"][0]["text"].as_str().unwrap().len() > 10, "{member}");
}

/// A ustar archive of `(name, typeflag, link target, content)` entries: `b'0'` a file, `b'2'` a link, `b'5'` a
/// directory.
fn tar_entries(members: &[(&str, u8, &str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, kind, link, content) in members {
        let mut header = [0u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[100..108].copy_from_slice(if *kind == b'5' { b"0000755\0" } else { b"0000644\0" });
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        header[124..136].copy_from_slice(format!("{:011o}\0", content.len()).as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].copy_from_slice(b"        ");
        header[156] = *kind;
        header[157..157 + link.len()].copy_from_slice(link.as_bytes());
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let sum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
        header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        out.extend_from_slice(&header);
        out.extend_from_slice(content);
        out.resize(out.len().div_ceil(512) * 512, 0);
    }
    out.extend_from_slice(&[0; 1024]);
    out
}

/// Review: `contains` with a directory in `read` resolves the directory as a read resolves a path (a link to it
/// followed), counts files without a matching line rather than listing them, and lists a file named both itself and
/// through its directory once.
#[tokio::test]
async fn contains_reads_a_linked_directory_counts_files_without_a_match_and_lists_each_file_once() {
    let client = connect(RampageServer::with_groups([Group::Carve])).await;
    let output = Output::new();
    // SAFETY: nextest runs each test in a process of its own; nothing else reads the environment meanwhile.
    unsafe { std::env::set_var("XDG_CACHE_HOME", output.dir("cache")) };
    let image = output.dir("scripts.tar");
    let archive = tar_entries(&[
        ("etc/", b'5', "", b""),
        ("etc/rc.d/", b'5', "", b""),
        ("etc/rc.d/scripts/", b'5', "", b""),
        ("etc/rc.d/scripts/alpha", b'0', "", b"#!/bin/sh\nSTART=10\nDAEMON=/sbin/alpha\n"),
        ("etc/rc.d/scripts/beta", b'0', "", b"#!/bin/sh\nnothing to see\n"),
        ("etc/scripts", b'2', "rc.d/scripts", b""),
    ]);
    std::fs::write(&image, archive).unwrap();
    let contains = json!(["START=", "DAEMON="]);
    let through_link = json_of(
        &call(&client, "fs_list", json!({ "path": image, "read": ["etc/scripts"], "contains": contains })).await,
    );
    let files = through_link["files"].as_array().unwrap();
    assert_eq!(files.len(), 1, "{through_link}");
    assert_eq!(files[0]["path"], "etc/rc.d/scripts/alpha", "{through_link}");
    assert_eq!(files[0]["in"], "etc/scripts", "{through_link}");
    assert_eq!(files[0]["text"], "    2\tSTART=10\n    3\tDAEMON=/sbin/alpha\n", "{through_link}");
    assert_eq!(through_link["files_without_match"], 1, "{through_link}");
    assert!(through_link.get("files_more").is_none(), "{through_link}");
    // Named itself and reached through its directory: listed once, as named.
    let both = json_of(
        &call(
            &client,
            "fs_list",
            json!({ "path": image, "read": ["etc/rc.d/scripts", "etc/rc.d/scripts/alpha"], "contains": contains }),
        )
        .await,
    );
    let files = both["files"].as_array().unwrap();
    assert_eq!(files.len(), 1, "{both}");
    assert!(files[0].get("in").is_none(), "{both}");
    client.cancel().await.unwrap();
}
