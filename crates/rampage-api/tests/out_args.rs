//! A call that passes the address of a local the caller has just stored through keeps it, though nothing is known about
//! the callee. Without it the local seemed never to be written, and a loop waiting for it had no exit.
//! tests/fixtures/src/out-args.c says what each function is there for.

use rampage_api::Project;

fn code(target: &str, function: &str) -> String {
    let path = format!("{}/../../tests/fixtures/bin/out-args-{target}.elf", env!("CARGO_MANIFEST_DIR"));
    let project = Project::new(rampage_loaders::Binary::open(path).unwrap());
    let symbol = project.binary.symbols.iter().find(|symbol| symbol.name == function).unwrap();
    project.decompile(symbol.address).unwrap().code
}

/// The arguments of the function's one call, which goes through the pointer.
fn arguments(code: &str) -> &str {
    let (_, call) = code.split_once(")(").unwrap_or_else(|| panic!("no call through a pointer: {code}"));
    call.split_once(");").unwrap().0
}

#[test]
fn the_address_of_a_local_just_set_is_an_argument() {
    for target in ["arm", "thumb"] {
        for function in ["wait_writeback", "wait_base", "wait_plain"] {
            let code = code(target, function);
            let arguments = arguments(&code);
            assert!(arguments.starts_with("param_1,\"KEY\",") && arguments.contains("Stack_"), "{target}: {code}");
            assert!(!code.contains("while( true )") && !code.contains("WARNING"), "{target}: {code}");
        }
    }
}

#[test]
fn a_shim_gets_the_address_as_well() {
    for target in ["arm", "thumb"] {
        let code = code(target, "wait_shim");
        assert!(code.contains("shim(param_1,\"KEY\",") && !code.contains("while( true )"), "{target}: {code}");
    }
}

#[test]
fn an_address_made_by_the_store_is_an_argument() {
    for target in ["arm", "thumb"] {
        let code = code(target, "pass_field");
        assert!(!arguments(&code).is_empty(), "{target}: {code}");
    }
}

#[test]
fn an_address_that_only_helped_to_store_is_no_argument() {
    for target in ["arm", "thumb"] {
        for function in ["scratch_words", "scratch_byte", "scratch_offset", "scratch_loop"] {
            let code = code(target, function);
            assert_eq!(arguments(&code), "param_1", "{target} {function}: {code}");
        }
    }
}
