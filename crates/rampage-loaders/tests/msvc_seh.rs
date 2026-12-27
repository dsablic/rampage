//! Scope tables of structured exception handling against the owned clang-cl/lld-link fixtures in
//! `tests/fixtures/msvc-seh`, whose PDBs name the functions and most of the filter and `__finally` funclets.

use std::collections::BTreeMap;
use std::path::PathBuf;

use rampage_loaders::Binary;
use rampage_loaders::pdb::matched_symbols;

fn path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/msvc-seh").join(name)
}

/// The scopes of each guarded function as (kind, enclosing level, funclet name).
type Scopes = Vec<(&'static str, Option<i32>, Option<String>)>;

/// Opens the fixture of `arch` and gives each function's scopes, checking what holds on every machine.
fn scopes(arch: &str) -> (Binary, BTreeMap<String, Scopes>) {
    let binary = Binary::open(path(&format!("msvc-seh-{arch}.exe"))).unwrap();
    let names: BTreeMap<u64, String> = matched_symbols(&binary, &path(&format!("msvc-seh-{arch}.pdb")))
        .unwrap()
        .functions
        .into_iter()
        .map(|function| (function.address, function.name))
        .collect();
    let report = &binary.msvc_metadata().unwrap().exceptions;
    assert_eq!(report.undecoded_handlers, 0, "{arch}");
    let mut found = BTreeMap::new();
    for function in &report.functions {
        // x86 names no function: the instruction that registers the table lies in it.
        let (start, name) = match function.function {
            Some(start) => (start, &names[&start]),
            None => names.range(..=function.registrations[0]).next_back().map(|(&start, name)| (start, name)).unwrap(),
        };
        let next = names.range(start + 1..).next().unwrap().0;
        for scope in &function.scopes {
            // An `__except` body is code of the function itself; filters and `__finally` blocks are funclets.
            assert!(scope.target.is_none_or(|target| (start..*next).contains(&target)), "{arch} {name}: {scope:x?}");
            assert_eq!(scope.target.is_none(), scope.kind == "finally", "{arch} {name}: {scope:x?}");
            if let Some(funclet) = scope.funclet {
                assert!(binary.function_starts.binary_search(&funclet).is_ok(), "{arch} {name}: {scope:x?}");
            }
            if let (Some(from), Some(to)) = (scope.start, scope.end) {
                assert!(start < from && from < to && to < function.function_end.unwrap(), "{arch} {name}: {scope:x?}");
            }
        }
        let rows = function
            .scopes
            .iter()
            .map(|scope| (scope.kind, scope.enclosing, scope.funclet.and_then(|funclet| names.get(&funclet).cloned())));
        assert!(found.insert(name.clone(), rows.collect()).is_none(), "{arch} {name} is reported twice");
    }
    (binary, found)
}

fn named(name: &str) -> Option<String> {
    Some(name.to_owned())
}

#[test]
fn c_specific_handler_scope_tables_are_read_on_x64_and_arm64() {
    for arch in ["x64", "arm64"] {
        let (binary, found) = scopes(arch);
        let outer = || ("except", None, named("?filt$0@0@guarded_nested@@"));
        let expected: BTreeMap<String, Scopes> = BTreeMap::from([
            ("guarded_always".to_owned(), vec![("except_always", None, None)]),
            ("guarded_filtered".to_owned(), vec![("except", None, named("?filt$0@0@guarded_filtered@@"))]),
            ("guarded_finally".to_owned(), vec![("finally", None, None)]),
            // Inner scopes first; the outer one covers two stretches of code. The PDB names no `__finally` funclet
            // (`?fin$...` is the block's body, which the funclet and the function call).
            ("guarded_nested".to_owned(), vec![("finally", None, None), outer(), outer()]),
        ]);
        assert_eq!(found, expected, "{arch}");
        let functions = &binary.msvc_metadata().unwrap().exceptions.functions;
        assert!(functions.iter().all(|function| {
            function.kind == "c_specific_handler"
                && function.handler_import.as_deref() == Some("__C_specific_handler")
                && function.scopes.iter().all(|scope| scope.start.is_some() && scope.level.is_none())
        }));
    }
}

#[test]
fn x86_scope_tables_are_read_from_the_registration_records() {
    let (binary, found) = scopes("x86");
    let expected: BTreeMap<String, Scopes> = BTreeMap::from([
        // clang-cl's constant filter also saves the exception code, so it is a filter like any other.
        ("guarded_always".to_owned(), vec![("except", None, named("?filt$0@0@guarded_always@@"))]),
        ("guarded_filtered".to_owned(), vec![("except", None, named("?filt$0@0@guarded_filtered@@"))]),
        ("guarded_finally".to_owned(), vec![("finally", None, None)]),
        (
            "guarded_nested".to_owned(),
            vec![("except", None, named("?filt$0@0@guarded_nested@@")), ("finally", Some(0), None)],
        ),
    ]);
    assert_eq!(found, expected);
    for function in &binary.msvc_metadata().unwrap().exceptions.functions {
        assert_eq!(function.kind, "except_handler3");
        assert_eq!(function.handler_import.as_deref(), Some("_except_handler3"));
        assert_eq!(function.registrations.len(), 1);
        // The state is a frame slot written at run time, so no code range is known.
        let levels: Vec<_> = function.scopes.iter().map(|scope| (scope.start, scope.level)).collect();
        assert_eq!(levels, (0..levels.len() as i32).map(|level| (None, Some(level))).collect::<Vec<_>>());
    }
}

#[test]
fn arm64_pdata_gives_function_starts_and_the_code_each_entry_covers() {
    let binary = Binary::open(path("msvc-seh-arm64.exe")).unwrap();
    let names: BTreeMap<u64, String> = matched_symbols(&binary, &path("msvc-seh-arm64.pdb"))
        .unwrap()
        .functions
        .into_iter()
        .map(|function| (function.address, function.name))
        .collect();
    // The other functions are leaves, which have no unwind entry.
    for (address, name) in names.iter().filter(|(_, name)| name.starts_with("guarded_") || *name == "entry") {
        assert!(binary.function_starts.binary_search(address).is_ok(), "{name}");
    }
    let nested = names.iter().find(|(_, name)| *name == "guarded_nested").unwrap().0;
    let range = binary.unwind_ranges.iter().find(|range| range.start == *nested).unwrap();
    assert!(names.contains_key(&range.end) || binary.function_starts.binary_search(&range.end).is_ok());
    assert!(rampage_loaders::unwind_allows(&binary.unwind_ranges, range.start));
    assert!(!rampage_loaders::unwind_allows(&binary.unwind_ranges, range.start + 4));
}
