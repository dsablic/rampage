//! Functions that once took the decompiler without end or far too long. tests/fixtures/src/slow-functions.c says what
//! each is.

use rampage_api::Project;

/// The C of `name`, on a thread of its own: one that never ends fails the test in place of hanging it.
fn code(name: &'static str) -> String {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/bin/slow-functions-x64.elf");
        let project = Project::new(rampage_loaders::Binary::open(path).unwrap());
        let symbol = project.binary.symbols.iter().find(|symbol| symbol.name == name).unwrap();
        let _ = sender.send(project.decompile(symbol.address).unwrap().code);
    });
    receiver.recv_timeout(std::time::Duration::from_secs(60)).unwrap_or_else(|error| panic!("{name}: {error}"))
}

/// Each round of Ghidra's analysis moved the start of the buffer 16 bytes lower.
#[test]
fn a_step_back_from_an_indexed_stack_buffer_ends() {
    let function = code("sort_halves");
    assert!(function.contains("auStack_") && function.contains("while"), "{function}");
}

#[test]
fn a_jump_to_a_very_large_function_says_that_its_result_was_not_looked_for() {
    let function = code("pass_on");
    assert!(function.contains("is too large to look for its result"), "{function}");
    assert!(function.contains("mix("), "{function}");
    let function = code("pass_on_few");
    assert!(!function.contains("WARNING") && function.contains("return "), "{function}");
}
