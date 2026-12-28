//! PowerPC64 code that reaches its data and functions through the table of contents in r2:
//! tests/fixtures/src/table-of-contents.c.

use rampage_api::Project;
use rampage_loaders::Binary;

fn open(name: &str) -> Project {
    let bin = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/bin");
    Project::new(Binary::open(format!("{bin}/{name}")).unwrap())
}

fn decompile(project: &Project, name: &str) -> String {
    let address = project.binary.symbol_by_name(name).unwrap().address;
    project.decompile(address).unwrap().code
}

#[test]
fn data_and_imports_have_their_names_behind_calls_too() {
    for name in ["table-of-contents-ppc64le.so", "table-of-contents-ppc64.so"] {
        let project = open(name);
        let make = decompile(&project, "make");
        // The code reloads r2 behind `malloc`, before it uses the string.
        assert!(make.contains("malloc@plt(") && make.contains("puts@plt(\"none\");"), "{name}: {make}");
        assert!(!make.contains("Stack_") && !make.contains("in_r"), "{name}: {make}");
        let bump = decompile(&project, "bump");
        assert!(bump.contains("printf@plt(\"%d %d\\n\","), "{name}: {bump}");
        assert!(bump.contains("limit") && !bump.contains("in_r"), "{name}: {bump}");
    }
}

/// A call within the library enters a function 8 bytes in, behind the code that computes r2.
#[test]
fn a_functions_second_entry_is_no_function() {
    for name in ["table-of-contents-ppc64le.so", "table-of-contents-ppc64.so"] {
        let project = open(name);
        let program = rampage_analysis::functions::analyze(&project.binary).unwrap();
        // `bump`, `helper`, `make` and the stubs of three imports.
        let starts: Vec<u64> = program.functions.iter().map(|function| function.address).collect();
        assert_eq!(starts.len(), 6, "{name}: {starts:x?}");
        let helper = starts[1];
        assert!(program.xrefs_to(helper).len() >= 2, "{name}: {starts:x?}");
        let make = decompile(&project, "make");
        assert!(make.contains(&format!("sub_{helper:x}(")), "{name}: {make}");
    }
    let project = open("hello-ppc64le.elf");
    assert!(decompile(&project, "main").contains("(\"rampage fixture greeting\");"));
}
