//! What a format string asks for on Apple's ARM64 systems, where a call passes it on the stack though argument registers
//! are left: `printf("%s", name)` read as `printf("%s")`. tests/fixtures/src/format-args.c says what each function is
//! there for. On Linux it says which registers and stack slots of a call are arguments: format-args-linux.c.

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

/// The arguments after the format string of the call in `function` whose format starts with `format`.
fn after_format(project: &Project, function: &str, format: &str) -> Vec<String> {
    let code: String = code(project, function).split_whitespace().collect::<Vec<_>>().join(" ");
    let start = code.find(&format!("\"{format}")).unwrap_or_else(|| panic!("{function}: {code}"));
    let rest = &code[start + 1..];
    let rest = &rest[rest.find('"').unwrap() + 1..];
    let (mut depth, mut current, mut arguments) = (0, String::new(), Vec::new());
    for character in rest.chars() {
        match character {
            ')' if depth == 0 => break,
            ',' if depth == 0 => arguments.push(std::mem::take(&mut current)),
            _ => {
                depth += i32::from(character == '(') - i32::from(character == ')');
                current.push(character);
            }
        }
    }
    arguments.push(current);
    arguments.remove(0); // What is between the format string and the first comma
    arguments.iter().map(|argument| argument.trim().to_owned()).collect()
}

#[test]
fn a_format_string_says_which_registers_and_slots_are_arguments_on_linux() {
    const LATER: [&str; 7] = ["mips64", "mips64el", "ppc", "ppc-soft", "ppc64le", "riscv32", "riscv64"];
    for name in ["arm", "mips", "x86", "x64", "arm64"].into_iter().chain(LATER) {
        let path = format!("{}/../../tests/fixtures/bin/format-args-{name}.elf", env!("CARGO_MANIFEST_DIR"));
        let project = Project::new(rampage_loaders::Binary::open(&path).unwrap());
        let arguments = |function: &str, format: &str| after_format(&project, function, format);
        // 32-bit ARM, MIPS and soft-float PowerPC pass over the register before a double, which is one argument in two registers or slots.
        let mixed = arguments("mixed", "%g");
        assert_eq!(mixed.len(), 3, "{name}: {mixed:?}");
        assert_eq!(mixed[1..], ["param_1", "param_2"], "{name}");
        let passed_over = arguments("passed_over", "%.2f");
        assert_eq!(passed_over.len(), 2, "{name}: {passed_over:?}");
        assert_eq!(passed_over[1], "param_2", "{name}");
        // The register left out is no parameter of the caller either.
        assert!(!code(&project, "passed_over").contains("param_3"), "{name}");
        let pair = arguments("pair", "%f");
        assert_eq!(pair.len(), 2, "{name}: {pair:?}");
        assert_eq!(pair[1], "param_2", "{name}");
        assert_eq!(arguments("wide", "%d: %lld").len(), 3, "{name}");
        assert_eq!(arguments("several", "%-*s").len(), 6, "{name}");
        assert_eq!(arguments("none", "100%%"), [""; 0], "{name}");
        assert_eq!(arguments("one", "%s"), ["param_1"], "{name}");
        assert_eq!(arguments("scan", "%d %*d").len(), 3, "{name}");
        // `__snprintf_chk`, whose arguments the caller also uses for something else.
        assert_eq!(arguments("fortified", "J%1d").len(), 2, "{name}");
        // RISC-V moves the double to a core register, from one that is no argument.
        assert!(!code(&project, "fortified").contains("in_register"), "{name}");
        if name.starts_with("ppc") {
            // The linker's own symbols name its stubs (`__plt_printf`, `00000000.plt_pic32.printf`).
            assert!(code(&project, "mixed").contains(" printf@plt("), "{name}: {}", code(&project, "mixed"));
        }
        if LATER.contains(&name) {
            // On the stack from the ninth on, of which ELFv2's part starts at another place than ELFv1's.
            let many = arguments("many", "%d %.1f");
            let fields =
                ["2->field_0x0", "3->field_0x0", "2->field_0x4", "2->field_0x8", "2->field_0xc", "3->field_0x8"];
            let fields = fields.into_iter().chain(["2->field_0x10", "2->field_0x14", "2->field_0x18"]);
            assert_eq!(many.len(), 9, "{name}: {many:?}");
            for (argument, field) in many.iter().zip(fields) {
                assert!(argument.ends_with(&format!("param_{field}")), "{name}: {many:?}");
            }
        }
    }
}

/// Position-independent 32-bit PowerPC code reaches imports, strings and variables from a register it sets from its own
/// address, by words the dynamic linker fills in.
#[test]
fn stripped_powerpc_code_shows_its_imports_and_strings() {
    for name in ["ppc", "ppc-pic"] {
        let path = format!("{}/../../tests/fixtures/bin/import-stubs-{name}.elf", env!("CARGO_MANIFEST_DIR"));
        let project = Project::new(rampage_loaders::Binary::open(&path).unwrap());
        let functions = rampage_analysis::functions::analyze(&project.binary).unwrap().functions;
        let code: String =
            functions.iter().map(|function| project.decompile(function.address).unwrap().code).collect::<String>();
        let code = code.split_whitespace().collect::<Vec<_>>().join(" ");
        for call in
            ["printf@plt(\"%s\\n\",param_1);", "printf@plt(\"100%%\\n\");", "sscanf@plt(param_1,\"%d %*d %3[]x] %d\",&"]
        {
            assert!(code.contains(call), "{name}: {call}\n{code}");
        }
    }
}
