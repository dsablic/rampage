//! A jump to the entry of another function is a call and a return in the C, not the other function's body.
//! tests/fixtures/src/tail-calls.c says what each function is there for.

use rampage_api::Project;

const ALL: [&str; 4] = ["arm", "thumb", "arm64", "x64"];

/// The C of `function` in the build for `target`, its signature line and its body.
fn decompiled(target: &str, function: &str) -> (String, String) {
    let path = format!("{}/../../tests/fixtures/bin/tail-calls-{target}.elf", env!("CARGO_MANIFEST_DIR"));
    let project = Project::new(rampage_loaders::Binary::open(path).unwrap());
    let symbol = project.binary.symbols.iter().find(|symbol| symbol.name == function).unwrap();
    let code = project.decompile(symbol.address).unwrap().code.replace(" /* inferred */", "");
    let (signature, body) = code.split_once('{').unwrap();
    (signature.trim().to_owned(), body.to_owned())
}

#[test]
fn a_jump_to_an_empty_stub_shows_as_a_call_in_every_case() {
    for target in ALL {
        let (signature, body) = decompiled(target, "report");
        for message in ["idle", "running", "stopped", "unknown"] {
            assert!(body.contains(&format!("log_off(\"{message}\");")), "{target}: no {message} in {signature}{body}");
        }
        assert!(signature.contains("void report("), "{target}: {signature}");
    }
}

#[test]
fn a_jump_after_the_frame_is_popped_shows_as_a_call() {
    for target in ALL {
        let (signature, body) = decompiled(target, "store_and_log");
        assert!(body.contains("log_on(param_1);"), "{target}: {signature}{body}");
        assert!(!body.contains("log_count"), "{target}: the callee's body is shown: {body}");
    }
}

#[test]
fn the_result_of_a_jump_to_a_function_is_the_functions_own() {
    for target in ALL {
        for (function, call) in [("scaled", "scale(param_1 + 1,param_2)"), ("scale_thunk", "scale(param_1,param_2)")] {
            let (signature, body) = decompiled(target, function);
            assert!(body.contains(call) && body.contains("return"), "{target}: {signature}{body}");
            assert!(!signature.contains("void"), "{target}: {signature}");
        }
    }
}

#[test]
fn a_jump_on_one_path_only_shows_as_a_call() {
    for target in ALL {
        let (signature, body) = decompiled(target, "log_if");
        assert!(body.contains("log_on(param_1);") && body.contains("if ("), "{target}: {signature}{body}");
        assert!(!body.contains("log_count"), "{target}: the callee's body is shown: {body}");
        let (signature, body) = decompiled(target, "log_either");
        assert!(
            body.contains("log_on(param_1);") && body.contains("log_off(\"none\");"),
            "{target}: {signature}{body}"
        );
    }
}

#[test]
fn a_jump_to_the_functions_own_start_stays_a_loop() {
    for target in ALL {
        let (signature, body) = decompiled(target, "countdown");
        assert!(!body.contains("countdown("), "{target}: {signature}{body}");
    }
}

#[test]
fn a_jump_with_the_frame_still_there_stays_in_the_function() {
    for target in ["arm", "thumb"] {
        let (signature, body) = decompiled(target, "framed");
        assert!(!body.contains("piece("), "{target}: {signature}{body}");
        let sum = ["param_2 + param_1", "param_1 + param_2"].iter().any(|sum| body.contains(sum));
        assert!(body.contains("return") && sum, "{target}: {signature}{body}");
    }
}

#[test]
fn a_jump_after_an_early_return_shows_as_a_call() {
    for target in ["arm", "thumb"] {
        let (signature, body) = decompiled(target, "early");
        assert!(body.contains("scale(param_1,3)") && body.contains("scale(param_1,9)"), "{target}: {signature}{body}");
        assert!(!signature.contains("void"), "{target}: {signature}");
    }
}

/// Without symbols, a function that nothing calls and others only jump to is one of its own if it starts by making a
/// frame: `__libc_start_main` of musl, and `__tmainCRTStartup` of MinGW, both reached from the entry's function.
#[test]
fn a_jump_to_a_function_without_a_name_shows_as_a_call() {
    for (file, function, call) in [
        ("musl-static-x86_64.elf", 0x1002b26, "sub_1002df2(sub_1002b50,*param_1,param_1 + 2,sub_1002c45,"),
        ("musl-static-aarch64.elf", 0x1012310, "sub_1012644(sub_1012338,*param_1,param_1 + 2,"),
        ("hello-x64.exe", 0x140001410, "sub_140001060();"),
    ] {
        let path = format!("{}/../../tests/fixtures/bin/{file}", env!("CARGO_MANIFEST_DIR"));
        let project = Project::new(rampage_loaders::Binary::open(path).unwrap());
        let code = project.decompile(function).unwrap().code;
        assert!(code.contains(call), "{file}: {code}");
        assert!(code.lines().count() < 16, "{file}: the callee's body is shown: {code}");
    }
}

/// musl's `strerror` ends in a jump to a function whose result is looked up for it, without any type hints: that must
/// not be held to the shape the callee would have been given with some.
#[test]
fn a_callee_read_for_its_result_alone_is_not_held_to_hints() {
    let path = format!("{}/../../tests/fixtures/bin/eval-ref-aarch64.elf", env!("CARGO_MANIFEST_DIR"));
    let project = rampage_api::Project::new(rampage_loaders::Binary::open(path).unwrap());
    let code = project.decompile(0x1019e40).unwrap().code;
    assert!(code.contains("return"), "{code}");
}

/// Go's `memhash` returns a hash from both of its paths. That the function one of them calls returns nothing is only
/// inferred, from callers that seem to read no result, and says nothing against one.
#[test]
fn a_result_counts_beside_a_call_that_only_seems_to_return_nothing() {
    let path = format!("{}/../../tests/fixtures/bin/gotypes-go1.20-x64.elf", env!("CARGO_MANIFEST_DIR"));
    let project = Project::new(rampage_loaders::Binary::open(path).unwrap());
    let code = project.decompile(0x455f60).unwrap().code;
    assert!(code.contains("= aeshashbody(param_1,param_2,param_3);"), "{code}");
    assert!(!code.contains("void runtime.memhash("), "{code}");
}
