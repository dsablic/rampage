//! Hard-float ARM functions that store their result and also leave it in `s0`, whose callers only pass it on to another
//! call, and ones that return or store a call's result. tests/fixtures/src/float-results.cpp says what each is.

use rampage_api::Project;

fn open(set: &str) -> Project {
    let path = format!("{}/../../tests/fixtures/bin/float-results-{set}.elf", env!("CARGO_MANIFEST_DIR"));
    Project::new(rampage_loaders::Binary::open(path).unwrap())
}

fn code(project: &Project, name: &str) -> String {
    let symbol = project.binary.symbols.iter().find(|symbol| symbol.name == name).unwrap();
    project.decompile(symbol.address).unwrap().code
}

#[test]
fn a_result_passed_on_to_a_call_that_takes_a_float_is_returned() {
    for set in ["arm", "thumb"] {
        let project = open(set);
        // To a function that reads s0, by a tail call to one, to one that passes it on itself, and to an import.
        for (caller, callee, next) in [
            ("nested", "nested_result", "apply"),
            ("tail", "tail_result", "consume"),
            ("relayed", "relayed_result", "relay"),
            ("imported", "imported_result", "ceilf"),
        ] {
            let result = code(&project, callee);
            assert!(result.contains(&format!("float4 {callee}(")) && result.contains("return "), "{set}: {result}");
            let both = code(&project, caller);
            let call = format!("fVar1 = (float4){callee}(param_1);");
            let after = both.split_once(&call).unwrap_or_else(|| panic!("{set}: {both}")).1;
            let passed = after.split_once(next).unwrap_or_else(|| panic!("{set}: {both}")).1;
            assert!(passed.split_once(')').unwrap().0.contains("fVar1"), "{set}: {both}");
        }
    }
}

#[test]
fn a_register_no_call_takes_a_float_from_is_no_result() {
    for set in ["arm", "thumb"] {
        let project = open(set);
        // The next callee writes s0 first; the caller does; two floats come back; a double does.
        for name in ["settle", "reset", "pair_result", "double_result"] {
            let function = code(&project, name);
            assert!(function.contains(&format!("void {name}(")), "{set}: {function}");
        }
    }
}

#[test]
fn a_call_result_returned_in_a_float_register_is_a_float() {
    for set in ["arm", "thumb"] {
        let project = open(set);
        let function = code(&project, "converted");
        assert!(function.contains("float4 converted(") && function.contains("scale("), "{set}: {function}");
        // Half a double is none.
        for name in ["widen", "widened"] {
            let function = code(&project, name);
            assert!(!function.contains(&format!("float4 {name}(")), "{set}: {function}");
        }
    }
}

#[test]
fn a_stored_call_result_no_caller_reads_is_not_returned() {
    for set in ["arm", "thumb"] {
        let project = open(set);
        // Followed by a call that takes no float, and last in a function whose own caller goes on with such a call.
        for name in ["imported", "stored", "last"] {
            let function = code(&project, name);
            assert!(function.contains(&format!("void {name}(")), "{set}: {function}");
        }
        // Read by the caller of the function that tail-calls it; possibly read by a caller that is not known.
        for name in ["rounded", "forwarded", "pointed"] {
            let function = code(&project, name);
            assert!(function.contains(&format!("float4 {name}(")), "{set}: {function}");
        }
    }
}
