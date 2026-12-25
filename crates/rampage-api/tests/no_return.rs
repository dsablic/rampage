//! The C ends at a call that does not return, instead of showing what lies behind it as a loop.
//! tests/fixtures/src/no-return.c says what each function is there for.

use rampage_api::Project;

fn code(target: &str, function: &str) -> String {
    let path = format!("{}/../../tests/fixtures/bin/no-return-{target}.elf", env!("CARGO_MANIFEST_DIR"));
    let project = Project::new(rampage_loaders::Binary::open(path).unwrap());
    let symbol = project.binary.symbols.iter().find(|symbol| symbol.name == function).unwrap();
    project.decompile(symbol.address).unwrap().code.replace("@plt", "")
}

/// Asserts that the C of `function` has no loop and ends with `call`.
fn ends_with(function: &str, call: &str) {
    for target in ["arm", "thumb"] {
        let code = code(target, function);
        assert!(!code.contains("do {") && !code.contains("while"), "{target}: {code}");
        let body = &code[..code.rfind('}').unwrap()];
        assert!(body.trim_end().ends_with(call), "{target}: {code}");
    }
}

#[test]
fn a_landing_pad_ends_with_the_cleanup() {
    ends_with("guarded", "__cxa_end_cleanup();");
    ends_with("two_pads", "__cxa_end_cleanup();");
}

#[test]
fn a_call_before_another_function_does_not_run_into_it() {
    ends_with("runs_into_function", "resume(param_1);");
}

#[test]
fn a_call_before_a_literal_does_not_run_into_it() {
    ends_with("runs_into_literal", "resume(0x12345678);");
}

#[test]
fn code_that_goes_on_behind_a_call_is_kept() {
    for target in ["arm", "thumb"] {
        // No frame: startup code that runs into the next function.
        let startup = code(target, "startup");
        assert!(startup.contains("work();") && startup.contains("destroy();"), "{target}: {startup}");
        // Called from elsewhere, but not certainly a function.
        let inside = code(target, "called_inside");
        assert!(inside.contains("destroy(param_1);"), "{target}: {inside}");
    }
}
