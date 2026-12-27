//! Tests for the Swift demangler port.
//!
//! `tests/data/manglings.txt` and `tests/data/simplified-manglings.txt` are copied unchanged from the Swift
//! project's test/Demangle/Inputs at swift-6.4.2-RELEASE (Copyright (c) 2014-2025 Apple Inc. and the Swift
//! project authors, Apache License v2.0 with Runtime Library Exception, see LICENSE-swift.txt). Each line is
//! `mangled ---> demangled`; the first is checked with the full options, the second with the simplified ones.

use rampage_swift_demangle::{
    DemangleOptions, Kind, NodeFactory, NodeId, SymbolicReference, SymbolicReferenceKind, SymbolicReferenceResolver,
    demangle, demangle_full, demangle_runtime_name, demangle_symbol, demangle_type,
};

/// Test lines that do not demangle to the expected text, with the reason.
const KNOWN_FAILURES: &[(&str, &str)] = &[];

struct DataResult {
    checked: usize,
    skipped_old_mangling: usize,
    skipped_not_a_test: usize,
    failures: Vec<String>,
}

fn check_data(file: &str, options: &DemangleOptions) -> DataResult {
    let path = format!("{}/tests/data/{file}", env!("CARGO_MANIFEST_DIR"));
    let data = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{path}: {error}"));
    let mut result = DataResult { checked: 0, skipped_old_mangling: 0, skipped_not_a_test: 0, failures: Vec::new() };
    for line in data.lines() {
        let Some((mangled, expected)) = line.split_once(" ---> ") else {
            result.skipped_not_a_test += usize::from(!line.trim().is_empty());
            continue;
        };
        let mangled = mangled.trim_end();
        // `swift-demangle -classify` puts thunk and calling-convention classes first (`{T:target,C} `); that is
        // not demangling.
        let expected = match expected.strip_prefix('{').and_then(|rest| rest.split_once("} ")) {
            Some((_, rest)) => rest,
            None => expected,
        };
        // Of the old Swift 1-3 mangling, only types are in scope.
        let runtime_name = mangled.starts_with("_Tt");
        if mangled.starts_with("_T") && !mangled.starts_with("_T0") && !runtime_name {
            result.skipped_old_mangling += 1;
            continue;
        }
        result.checked += 1;
        let mut got = if runtime_name {
            demangle_runtime_name(mangled, options)
        } else {
            demangle_symbol(mangled.as_bytes(), options, None)
        };
        // `swift-demangle` prints a name that does not demangle unchanged; so do the expectations.
        if got.is_none() && expected == mangled {
            got = Some(mangled.to_string());
        }
        if got.as_deref() != Some(expected) && !KNOWN_FAILURES.iter().any(|(name, _)| *name == mangled) {
            result.failures.push(format!("{mangled}\n  expected: {expected}\n  got:      {got:?}"));
        }
    }
    result
}

#[test]
fn swift_manglings_full() {
    let result = check_data("manglings.txt", &DemangleOptions::full());
    eprintln!(
        "manglings.txt: {} checked, {} old-mangling lines skipped, {} non-test lines skipped, {} failures",
        result.checked,
        result.skipped_old_mangling,
        result.skipped_not_a_test,
        result.failures.len()
    );
    assert!(result.failures.is_empty(), "{}", result.failures.join("\n"));
}

#[test]
fn swift_manglings_simplified() {
    let result = check_data("simplified-manglings.txt", &DemangleOptions::simplified());
    eprintln!(
        "simplified-manglings.txt: {} checked, {} old-mangling lines skipped, {} non-test lines skipped, {} failures",
        result.checked,
        result.skipped_old_mangling,
        result.skipped_not_a_test,
        result.failures.len()
    );
    assert!(result.failures.is_empty(), "{}", result.failures.join("\n"));
}

/// Simplified and full output, as `xcrun swift-demangle [--simplified] --compact` (Swift 6.4.2) prints them.
fn check(mangled: &str, simplified: &str, full: &str) {
    assert_eq!(demangle(mangled).as_deref(), Some(simplified), "simplified {mangled}");
    assert_eq!(demangle_full(mangled).as_deref(), Some(full), "full {mangled}");
}

#[test]
fn punycode_identifiers() {
    check("$s4main009bcher_kvaV", "bücher", "main.bücher");
}

#[test]
fn word_substitutions() {
    // `05OtherC0` reuses the word `Long` of `SomeLongName`.
    check("$s4main12SomeLongNameV05OtherC0V", "SomeLongName.OtherLong", "main.SomeLongName.OtherLong");
}

#[test]
fn standard_substitutions() {
    check("$sSS", "String", "Swift.String");
    check("$sSaySiG", "[Int]", "[Swift.Int]");
    check("$sSi1aSivp", "Int.a", "Swift.Int.a : Swift.Int");
    check("$s4main3fooyySiF", "foo(_:)", "main.foo(Swift.Int) -> ()");
    check("$s4main1SV1xSivg", "S.x.getter", "main.S.x.getter : Swift.Int");
}

#[test]
fn generics() {
    check("$s4main3mapySayq_GSayxG_q_xXEtr0_lF", "map<A, B>(_:_:)", "main.map<A, B>([A], (A) -> B) -> [B]");
    check("$s4main3maxyxx_xtSLRzlF", "max<A>(_:_:)", "main.max<A where A: Swift.Comparable>(A, A) -> A");
    check("$s4main1SV3fooyyAA1PRzlF", "S.foo<A>()", "main.S.foo<A where A: main.P>() -> ()");
}

#[test]
fn closures() {
    check("$s4main3fooyyFyycfU_", "closure #1 in foo()", "closure #1 () -> () in main.foo() -> ()");
    check(
        "$s4main3fooyyFyycfU0_yyXEfU_",
        "closure #1 in closure #2 in foo()",
        "closure #1 () -> () in closure #2 () -> () in main.foo() -> ()",
    );
    check(
        "$s4main3fooyyFTA.12",
        "partial apply for foo()",
        "partial apply forwarder for main.foo() -> () with unmangled suffix \".12\"",
    );
}

#[test]
fn specializations() {
    check(
        "$sSa6appendyyxnFSi_Tg5",
        "specialized Array.append(_:)",
        "generic specialization <Swift.Int> of Swift.Array.append(__owned A) -> ()",
    );
}

#[test]
fn protocol_witnesses_and_metadata() {
    check(
        "$s4main1SVAA1PA2aDP3fooyyFTW",
        "protocol witness for P.foo() in conformance S",
        "protocol witness for main.P.foo() -> () in conformance main.S : main.P in main",
    );
    check(
        "$s4main1SVAA1PAAMc",
        "protocol conformance descriptor for S",
        "protocol conformance descriptor for main.S : main.P in main",
    );
    check("$s4main1CCMa", "type metadata accessor for C", "type metadata accessor for main.C");
    check("$sSo8NSObjectC4mainE3fooyyF", "NSObject.foo()", "(extension in main):__C.NSObject.foo() -> ()");
    // `Md` and `MR` come from Apple's toolchain, not the release sources.
    check(
        "_$s10Foundation6LocaleVSgMd",
        "demangling cache variable for type metadata for Locale?",
        "demangling cache variable for type metadata for Foundation.Locale?",
    );
    check(
        "_$s10Foundation6LocaleVSgMR",
        "mangled name ref for type metadata for Locale?",
        "mangled name ref for type metadata for Foundation.Locale?",
    );
}

#[test]
fn prefixes() {
    for name in ["$sSS", "_$sSS", "$SSS", "_$SSS", "_T0SS", "$eSS", "_$eSS"] {
        assert_eq!(demangle_full(name).as_deref(), Some("Swift.String"), "{name}");
    }
}

#[test]
fn not_demangled() {
    for name in [
        "",
        "$s",
        "_$s",
        "foo",
        "_ZN3foo3barEv",
        "_RNvC7mycrate3foo",
        "?foo@@YAXXZ",
        // The old mangling is out of scope.
        "_TtSi",
        "_TF4main3fooFT_T_",
        // Truncated, trailing garbage, a bad substitution, a bad punycode identifier.
        "$s4main3fooyyF0",
        "$s4main1AV5",
        "$s4main004zz_zV",
    ] {
        assert_eq!(demangle(name), None, "{name:?}");
        assert_eq!(demangle_full(name), None, "{name:?}");
    }
    // Swift names never look like Itanium ones and vice versa.
    // Like `swift-demangle`, a name whose operators leave several nodes prints them all ("mainfoo").
    assert_eq!(demangle_full("$s4main3foo").as_deref(), Some("mainfoo"));
    assert!(rampage_swift_demangle::is_swift_symbol(b"_$sSS"));
    assert!(!rampage_swift_demangle::is_swift_symbol(b"_ZN3foo3barEv"));
    assert!(!rampage_swift_demangle::is_swift_symbol(b"_TtSi"));
}

#[test]
fn bare_type_manglings() {
    assert_eq!(demangle_type(b"SaySiG", &DemangleOptions::full(), None).as_deref(), Some("[Swift.Int]"));
    assert_eq!(demangle_type(b"SS_SitD", &DemangleOptions::simplified(), None).as_deref(), Some("(String, Int)"));
    assert_eq!(demangle_type(b"SS_Sit_", &DemangleOptions::simplified(), None), None);
    assert_eq!(demangle_type(b"SS_Sit", &DemangleOptions::simplified(), None).as_deref(), Some("(String, Int)"));
    assert_eq!(demangle_type(b"", &DemangleOptions::simplified(), None), None);
}

/// Resolves every context reference to `main.Thing`.
struct ToyResolver {
    seen: Vec<SymbolicReference>,
}

impl SymbolicReferenceResolver for ToyResolver {
    fn resolve(&mut self, reference: SymbolicReference, nodes: &mut NodeFactory) -> Option<NodeId> {
        self.seen.push(reference);
        if reference.kind != SymbolicReferenceKind::Context {
            return None;
        }
        let structure = nodes.create_node(Kind::Structure);
        let module = nodes.create_text_node(Kind::Module, b"main");
        let name = nodes.create_text_node(Kind::Identifier, b"Thing");
        nodes.add_child(structure, module);
        nodes.add_child(structure, name);
        let ty = nodes.create_node(Kind::Type);
        nodes.add_child(ty, structure);
        Some(ty)
    }
}

#[test]
fn symbolic_references() {
    let mangled = b"\x01\x10\x00\x00\x00Sg";
    // Without a resolver a symbolic reference does not demangle.
    assert_eq!(demangle_type(mangled, &DemangleOptions::full(), None), None);
    let mut resolver = ToyResolver { seen: Vec::new() };
    assert_eq!(demangle_type(mangled, &DemangleOptions::full(), Some(&mut resolver)).as_deref(), Some("main.Thing?"));
    assert_eq!(resolver.seen.len(), 1);
    assert_eq!(resolver.seen[0].offset, 0x10);
    assert_eq!(resolver.seen[0].position, 1);
    // An array of the referenced type, then the reference again through the substitution it registered.
    let mangled = b"Say\x02\xfc\xff\xff\xffG_AAt";
    let mut resolver = ToyResolver { seen: Vec::new() };
    assert_eq!(
        demangle_type(mangled, &DemangleOptions::simplified(), Some(&mut resolver)).as_deref(),
        Some("([Thing], Thing)")
    );
    assert_eq!(resolver.seen[0].offset, -4);
    // A truncated reference.
    let mut resolver = ToyResolver { seen: Vec::new() };
    assert_eq!(demangle_type(b"\x01\x10\x00", &DemangleOptions::full(), Some(&mut resolver)), None);
}

/// Resolves every reference by demangling the same name again into the factory it is handed, as a resolver for
/// self-referencing metadata would.
struct RecursiveResolver {
    calls: usize,
}

impl SymbolicReferenceResolver for RecursiveResolver {
    fn resolve(&mut self, _: SymbolicReference, nodes: &mut NodeFactory) -> Option<NodeId> {
        self.calls += 1;
        let mut inner = RecursiveResolver { calls: 0 };
        let found = rampage_swift_demangle::demangle_type_into(nodes, b"\x01\x10\x00\x00\x00Sg", Some(&mut inner));
        self.calls += inner.calls;
        found
    }
}

#[test]
fn trees_demangle_into_one_factory_and_print() {
    let mut nodes = NodeFactory::new();
    let accessor = rampage_swift_demangle::demangle_symbol_into(&mut nodes, b"_$s4main5ThingVMa", None).unwrap();
    let ty = nodes.first_child(nodes.first_child(accessor).unwrap()).unwrap();
    assert_eq!(nodes.kind(ty), Kind::Type);
    // A second name in the same arena; both trees stay readable.
    let mut resolver = ToyResolver { seen: Vec::new() };
    let optional =
        rampage_swift_demangle::demangle_type_into(&mut nodes, b"\x01\x10\x00\x00\x00Sg", Some(&mut resolver)).unwrap();
    let options = DemangleOptions::simplified();
    assert_eq!(
        rampage_swift_demangle::print_node(&nodes, accessor, &options).as_deref(),
        Some("type metadata accessor for Thing")
    );
    assert_eq!(rampage_swift_demangle::print_node(&nodes, optional, &options).as_deref(), Some("Thing?"));
    assert_eq!(rampage_swift_demangle::print_node(&nodes, ty, &DemangleOptions::full()).as_deref(), Some("main.Thing"));
    assert!(rampage_swift_demangle::dump_tree(&nodes, ty).starts_with("Type\n  Structure\n    Module \"main\"\n"));
    // A failed demangling leaves the arena usable.
    assert_eq!(rampage_swift_demangle::demangle_symbol_into(&mut nodes, b"_$s4main3fooyyF0", None), None);
    assert_eq!(rampage_swift_demangle::print_node(&nodes, optional, &options).as_deref(), Some("Thing?"));
}

#[test]
fn resolvers_demangling_into_their_factory_are_bounded() {
    let mut nodes = NodeFactory::new();
    let mut resolver = RecursiveResolver { calls: 0 };
    let result = rampage_swift_demangle::demangle_type_into(&mut nodes, b"\x01\x10\x00\x00\x00Sg", Some(&mut resolver));
    assert_eq!(result, None);
    assert!(resolver.calls <= 8, "{}", resolver.calls);
    // The guard is released: a plain demangling into the same arena still works.
    assert!(rampage_swift_demangle::demangle_type_into(&mut nodes, b"Si", None).is_some());
}

#[test]
fn hostile_nesting_and_length() {
    // Deeply nested types: the parser and the printer bound their recursion.
    let deep = format!("$s4main1xSa{}Sivp", "Say".repeat(5000));
    let _ = demangle_full(&deep);
    let deep = format!("$s4main1x{}Si{}vp", "Say".repeat(3000), "G".repeat(3000));
    let _ = demangle(&deep);
    // Past the C++ printer's depth limit (768) `swift-demangle` prints `<<too complex>>`; the port reports the name
    // as not demangled. Shallower nesting still prints.
    assert_eq!(demangle_full(&deep), None);
    let nested = format!("$s4main1x{}Si{}vp", "Say".repeat(100), "G".repeat(100));
    let out = demangle_full(&nested).unwrap_or_default();
    assert!(
        out.starts_with("main.x : [[[") && out.contains("[[Swift.Int]]") && out.matches('[').count() == 100,
        "{out}"
    );
    // Substitutions double the printed size at each step: output is capped at 4096 bytes.
    let mut doubling = String::from("$s4main1xSS");
    for _ in 0..40 {
        doubling.push_str("_ABt");
    }
    let _ = demangle_full(&doubling);
    if let Some(out) = demangle_full(&format!("$s4main1x{}vp", "SS".repeat(800))) {
        assert!(out.len() <= 4096);
    }
    // Too long to look at.
    assert_eq!(demangle(&format!("$s{}", "a".repeat(20_000))), None);
}

/// A deterministic xorshift generator.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

fn fuzz_corpus() -> Vec<Vec<u8>> {
    let mut names = Vec::new();
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../target/swift-corpus");
    for set in ["dev", "acceptance"] {
        let Ok(entries) = std::fs::read_dir(format!("{root}/{set}")) else { continue };
        for entry in entries.flatten() {
            if entry.path().to_string_lossy().ends_with(".truth.tsv")
                && let Ok(text) = std::fs::read_to_string(entry.path())
            {
                names.extend(
                    text.lines().filter_map(|line| line.split_once('\t')).map(|(name, _)| name.as_bytes().to_vec()),
                );
            }
        }
    }
    for file in ["manglings.txt", "simplified-manglings.txt"] {
        let text =
            std::fs::read_to_string(format!("{}/tests/data/{file}", env!("CARGO_MANIFEST_DIR"))).unwrap_or_default();
        names.extend(
            text.lines()
                .filter_map(|line| line.split_once(" ---> "))
                .map(|(name, _)| name.trim_end().as_bytes().to_vec()),
        );
    }
    names.sort();
    names.dedup();
    names
}

#[test]
fn fuzz_never_panics() {
    const ALPHABET: &[u8] = b"$_0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ\x01\x02\x09.";
    let corpus = fuzz_corpus();
    assert!(!corpus.is_empty());
    let mut rng = Rng(0x5157_1f7d_dead_beef);
    let options = [DemangleOptions::simplified(), DemangleOptions::full()];
    let mut resolver = ToyResolver { seen: Vec::new() };
    let iterations = 500_000;
    let mut demangled = 0;
    for iteration in 0..iterations {
        let input: Vec<u8> = if iteration % 4 == 0 {
            // Random bytes after a Swift prefix.
            let mut input = b"$s".to_vec();
            for _ in 0..rng.below(64) {
                input.push(if rng.below(4) == 0 { rng.next() as u8 } else { ALPHABET[rng.below(ALPHABET.len())] });
            }
            input
        } else {
            // A corpus name with a few mutations: replaced, inserted, deleted or duplicated bytes.
            let mut input = corpus[rng.below(corpus.len())].clone();
            for _ in 0..1 + rng.below(4) {
                let at = rng.below(input.len() + 1);
                match rng.below(4) {
                    0 if at < input.len() => input[at] = ALPHABET[rng.below(ALPHABET.len())],
                    1 => input.insert(at, ALPHABET[rng.below(ALPHABET.len())]),
                    2 if at < input.len() => {
                        input.remove(at);
                    }
                    _ => {
                        let end = (at + rng.below(16)).min(input.len());
                        let copy = input[at..end].to_vec();
                        input.splice(at..at, copy);
                    }
                }
            }
            input
        };
        let options = &options[iteration % 2];
        if let Some(out) = demangle_symbol(&input, options, None) {
            assert!(out.len() <= 4096);
            demangled += 1;
        }
        if iteration % 8 == 0 {
            let _ = demangle_symbol(&input, options, Some(&mut resolver));
            let _ = demangle_type(input.get(2..).unwrap_or_default(), options, Some(&mut resolver));
            resolver.seen.clear();
        }
    }
    eprintln!("fuzz: {iterations} inputs from {} corpus names, {demangled} demangled", corpus.len());
    // Mutated names still exercise the whole grammar: many of them demangle (16,186 from the committed manglings
    // alone, as CI runs it; more with a local target/swift-corpus).
    assert!(demangled > iterations / 50, "{demangled}");
}

/// Runtime names are read from untrusted metadata: nesting, repeats and damage must fail, and soon.
#[test]
fn hostile_runtime_names_fail_in_bounded_time() {
    let options = DemangleOptions::full();
    let started = std::time::Instant::now();
    // Contexts nested through substitutions, which the parser never recursed for, then bound again and again.
    let nested: String =
        (0..1500).map(|index| if index == 0 { "S0_1a".into() } else { format!("S{index}_1a") }).collect();
    let deep = [
        "Q".repeat(16_000),
        "Es".repeat(8_000),
        "C".repeat(16_000),
        "GSa".repeat(5_000),
        "M".repeat(16_000),
        "R".repeat(16_000),
        "e1aR".repeat(4_000),
        format!("T{}{nested}{}_", "C1a1a", "GS50_________".repeat(500)),
        "u4444444444444444444444_".repeat(600),
        "Bv99999999999999999999999999Bi8_".repeat(400),
    ];
    for body in deep {
        let name = format!("_Tt{body}");
        assert_eq!(demangle_runtime_name(&name, &options), None, "{}", &name[..40]);
    }
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = |bound: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % bound as u64) as usize
    };
    let alphabet = b"CVOPGSsEeFvIiZgUuLTtx_0123456789qQwWXKMRabdDhzyYB";
    let data = include_str!("data/manglings.txt");
    let names: Vec<&str> =
        data.lines().filter_map(|line| line.split(' ').next()).filter(|n| n.starts_with("_Tt")).collect();
    for _ in 0..20_000 {
        let mut name = names[next(names.len())].as_bytes().to_vec();
        for _ in 0..1 + next(4) {
            let at = 3.min(name.len() - 1) + next(name.len().saturating_sub(3).max(1));
            let c = alphabet[next(alphabet.len())];
            match next(3) {
                0 => name[at] = c,
                1 => name.insert(at, c),
                _ if name.len() > 4 => drop(name.remove(at)),
                _ => {}
            }
        }
        let name = String::from_utf8_lossy(&name);
        assert!(demangle_runtime_name(&name, &options).is_none_or(|text| !text.is_empty()), "{name}");
    }
    assert!(started.elapsed() < std::time::Duration::from_secs(20));
}

/// As `xcrun swift-demangle` prints them (Swift 6.4.2); what it prints as an unmangled suffix is refused here.
#[test]
fn runtime_names() {
    let full = |name: &str| demangle_runtime_name(name, &DemangleOptions::full());
    assert_eq!(full("_TtC4main3Foo").as_deref(), Some("main.Foo"));
    assert_eq!(full("_TtGC4main3BoxSi_").as_deref(), Some("main.Box<Swift.Int>"));
    assert_eq!(full("_TtCFC4main3Foo3runFT_T_L_7Watcher").as_deref(), Some("Watcher #1 in main.Foo.run() -> ()"));
    for name in ["_TtC4main3Foox", "_TtC4main9Foo", "_TtC4main", "_TtC", "_Tt", "main.Foo", "$s4main3FooC", ""] {
        assert_eq!(full(name), None, "{name}");
    }
}
