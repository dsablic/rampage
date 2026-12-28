//! What a format string asks for on Apple's ARM64 systems, where a call passes it on the stack though argument registers
//! are left: `printf("%s", name)` read as `printf("%s")`. tests/fixtures/src/format-args.c says what each function is
//! there for.

use rampage_api::Project;

fn code(project: &Project, function: &str) -> String {
    let symbol = project.binary.symbols.iter().find(|symbol| symbol.name == function).unwrap();
    project.decompile(symbol.address).unwrap().code
}

#[test]
fn a_call_passes_what_its_format_string_asks_for() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/bin/format-args-arm64.macho");
    let project = Project::new(rampage_loaders::Binary::open(path).unwrap());
    let one = code(&project, "_one");
    assert!(one.contains("_report(1,\"%s\\n\",param_1);"), "{one}");
    // The `double` comes in a float register, before the others; an `int` is passed as 32 bits.
    let several = code(&project, "_several");
    assert!(several.contains("%.2f\\n\",param_2,param_4,param_2,param_3,param_1);"), "{several}");
    assert!(several.contains("xunknown4 param_2"), "{several}");
    let plural = code(&project, "_plural");
    assert!(plural.contains("_plural(int4 param_1)") && plural.contains("_report(3,pcVar1,param_1);"), "{plural}");
    // `sscanf` takes pointers.
    let scan = code(&project, "_scan");
    let call = scan.split_once("_sscanf(param_1,\"%d %*d %3[]x] %d\",").unwrap_or_else(|| panic!("{scan}")).1;
    assert_eq!(call.split_once(");").unwrap_or_else(|| panic!("{scan}")).0.matches(',').count(), 2, "{scan}");
    assert!(!call.contains("(int4)&"), "{scan}");
    let none = code(&project, "_none");
    assert!(none.contains("_report(4,\"100%%\\n\");"), "{none}");
}
