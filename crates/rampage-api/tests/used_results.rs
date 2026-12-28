//! What functions return, as their callers show it: tests/fixtures/src/used-results.c.

use rampage_api::Project;
use rampage_loaders::Binary;

/// The first line of the function's C, its declaration.
fn declaration(project: &Project, name: &str) -> String {
    let address = project.binary.symbol_by_name(name).unwrap().address;
    let code = project.decompile(address).unwrap().code;
    code.lines().find(|line| line.contains(&format!("{name}("))).unwrap().to_owned()
}

fn projects() -> [(&'static str, Project); 4] {
    ["x86_64", "aarch64", "arm", "mips"].map(|target| {
        let bin = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/bin");
        (target, Project::new(Binary::open(format!("{bin}/used-results-{target}.elf")).unwrap()))
    })
}

#[test]
fn a_stored_value_is_the_result_where_a_caller_reads_it() {
    for (target, project) in projects() {
        assert!(!declaration(&project, "added").starts_with("void "), "{target}");
        assert!(declaration(&project, "put").starts_with("void "), "{target}");
    }
}

#[test]
fn two_registers_are_the_result_where_a_caller_reads_both() {
    for (target, project) in projects() {
        // Two of a processor's registers.
        let wide = if matches!(target, "arm" | "mips") { "xunknown8 " } else { "xunknown1  [16] " };
        // `outer` ends with a jump to `inner`; one of the callers of `either` uses the first half only.
        for name in ["both", "either", "inner", "outer"] {
            let found = declaration(&project, name);
            assert!(found.starts_with(wide), "{target}: {found}");
        }
        let found = declaration(&project, "left");
        assert!(!found.starts_with(wide) && !found.starts_with("void "), "{target}: {found}");
        // Only a pointer leads here.
        assert!(declaration(&project, "pointed").starts_with(wide), "{target}");
    }
}
