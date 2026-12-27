//! Prints what rampage reads of a PE image's MSVC exception tables as JSON, for `tools/msvc-seh/check.py`.
//!
//! `cargo run --release -p rampage-eval --example msvc_exceptions_dump -- IMAGE.exe`

use rampage_loaders::Binary;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args().nth(1).ok_or("usage: msvc_exceptions_dump IMAGE.exe")?;
    let binary = Binary::open(std::path::Path::new(&path))?;
    let empty = rampage_loaders::msvc::MsvcMetadata::default();
    let metadata = binary.msvc_metadata().unwrap_or(&empty);
    let starts: Vec<String> = binary.function_starts.iter().map(|start| format!("{start:#x}")).collect();
    let report = &metadata.exceptions;
    println!(
        "{}",
        serde_json::json!({ "exceptions": report, "vftables": metadata.vftables.len(), "function_starts": starts })
    );
    Ok(())
}
