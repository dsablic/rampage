//! The build a decompile worker request names: the package version and a hash of every source the worker runs (the
//! vendored Ghidra decompiler, the shim, the bundled specifications, `rampage-decompiler`'s Rust and the
//! `rampage-worker` crate). A supervisor and a worker built from the same tree carry the same stamp; a worker built
//! from other sources refuses the supervisor's requests.
//!
//! A crate of its own, so the hash follows Rust edits without rerunning `rampage-decompiler`'s build script, which
//! recompiles the C++.

/// `<version>-<hash of the worker's sources>`.
pub const BUILD: &str = concat!(env!("CARGO_PKG_VERSION"), "-", env!("RAMPAGE_SOURCE_HASH"));
