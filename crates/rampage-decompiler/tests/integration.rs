//! The crate's integration tests build into this one test binary, one module per `tests/*.rs` file, so an edit
//! relinks one executable instead of one per file. Select a file's tests with `--test integration <file>::`.

mod abi;
mod argument_search;
mod be8;
mod call_targets;
mod context;
mod darwin_abi;
mod darwin_narrow;
mod global_pointer;
mod globals;
mod import_jumps;
mod initialization;
mod layout;
mod local_variables;
mod memory;
mod results;
mod resumes;
mod switches;
mod symbols;
mod time_limit;
mod type_hints;
mod type_library;
