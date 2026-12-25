//! Calls of the C library's math functions show their arguments, wherever the image's ABI passes a float, and keep their
//! results. tests/fixtures/src/math-args.c says what each function is there for.

use rampage_api::Project;

fn open(target: &str) -> Project {
    let path = format!("{}/../../tests/fixtures/bin/math-args-{target}.elf", env!("CARGO_MANIFEST_DIR"));
    Project::new(rampage_loaders::Binary::open(path).unwrap())
}

fn code(project: &Project, function: &str) -> String {
    let symbol = project.binary.symbols.iter().find(|symbol| symbol.name == function).unwrap();
    project.decompile(symbol.address).unwrap().code.replace("@plt", "")
}

/// Targets with a prototype for every math function: floats in float registers, in core registers, on the stack.
const TYPED: [&str; 5] = ["arm", "arm-soft", "arm64", "x64", "x86"];

#[test]
fn float_arguments_of_imported_functions_are_shown() {
    for target in TYPED {
        let project = open(target);
        for (function, call) in [
            ("decibels", "log10f(param_1)"),
            ("round_up", "ceilf((float4)param_1->field_0x0)"),
            ("raised", "powf(param_1,param_2)"),
            ("mantissa", "frexpf(param_1,"),
        ] {
            let code = code(&project, function);
            assert!(code.contains(call), "{target}: {code}");
        }
        // Which of the two is listed first depends on the ABI; the call has the float first.
        let scaled = code(&project, "scaled");
        assert!(["ldexpf(param_1,param_2)", "ldexpf(param_2,param_1)"].iter().any(|call| scaled.contains(call)));
        assert!(scaled.contains("float4 param_") && scaled.contains("int4 param_"), "{target}: {scaled}");
    }
}

#[test]
fn a_result_moved_between_registers_is_returned() {
    for target in TYPED {
        let project = open(target);
        for function in ["round_up", "whole_or_seven", "squared"] {
            let code = code(&project, function);
            assert!(!code.contains(&format!("void {function}(")), "{target}: {code}");
        }
        // x86 joins the two ways out before the return, with the value in a variable.
        let seven = if target == "x86" { "= 7;" } else { "return 7;" };
        assert!(code(&project, "whole_or_seven").contains(seven), "{target}");
    }
    for target in ["arm", "arm-soft", "arm64"] {
        let squared = code(&open(target), "squared");
        assert!(squared.contains("float4 squared("), "{target}: {squared}");
    }
}

/// Ghidra has no model for soft-float MIPS: the call site alone decides, which gets this one right.
#[test]
fn soft_float_mips_gets_no_float_registers() {
    let project = open("mips-soft");
    let code = code(&project, "round_up");
    assert!(code.contains("ceilf(param_1->field_0x0)"), "{code}");
}

#[test]
fn a_programs_own_logf_is_not_the_librarys() {
    for target in ["arm", "arm-soft", "arm64", "x64", "x86", "mips-soft"] {
        let project = open(target);
        let complain = code(&project, "complain");
        assert!(complain.contains("logf(") && complain.contains(",param_1)"), "{target}: {complain}");
        assert!(!code(&project, "logf").contains("float4"), "{target}");
    }
}
