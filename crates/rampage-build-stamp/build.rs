//! Exports `RAMPAGE_SOURCE_HASH`: an FNV-1a hash of the files a decompile worker is built from, each with its path
//! relative to the crates directory, in path order. A directory missing here (a packaged crate outside the
//! workspace) is left out.

use std::fs;
use std::path::{Path, PathBuf};

/// Files and directories, relative to the crates directory, the worker is built from.
const SOURCES: &[&str] = &[
    "rampage-decompiler/src",
    "rampage-decompiler/vendor/ghidra",
    "rampage-decompiler/specs",
    "rampage-decompiler/build.rs",
    "rampage-decompiler/Cargo.toml",
    "rampage-worker/src",
    "rampage-worker/Cargo.toml",
];

fn collect(path: &Path, paths: &mut Vec<PathBuf>) {
    if path.is_dir() {
        for entry in fs::read_dir(path).expect("source directory") {
            collect(&entry.expect("source entry").path(), paths);
        }
    } else if path.is_file() {
        paths.push(path.to_owned());
    }
}

fn main() {
    let crates = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("manifest directory"))
        .parent()
        .expect("crates directory")
        .to_owned();
    let mut paths = Vec::new();
    for source in SOURCES {
        let path = crates.join(source);
        println!("cargo:rerun-if-changed={}", path.display());
        collect(&path, &mut paths);
    }
    paths.sort();
    let mut hash = 0xcbf29ce484222325u64;
    for path in paths {
        let relative = path.strip_prefix(&crates).expect("relative source").to_string_lossy().replace('\\', "/");
        for byte in relative.bytes().chain([0]).chain(fs::read(&path).expect("source bytes")) {
            hash = (hash ^ u64::from(byte)).wrapping_mul(0x100000001b3);
        }
    }
    println!("cargo:rustc-env=RAMPAGE_SOURCE_HASH={hash:016x}");
}
