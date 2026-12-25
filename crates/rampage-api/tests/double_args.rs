//! Hard-float ARM functions that take a `double` in `d0` to `d7`, and calls that pass one. tests/fixtures/src/
//! double-args.cpp says what each is.

use rampage_api::Project;

/// A32 and Thumb-2 code, and code for an FPU without doubles, which moves their halves.
const SETS: [&str; 3] = ["arm", "thumb", "m4"];

fn open(set: &str) -> Project {
    let path = format!("{}/../../tests/fixtures/bin/double-args-{set}.elf", env!("CARGO_MANIFEST_DIR"));
    Project::new(rampage_loaders::Binary::open(path).unwrap())
}

fn code(project: &Project, name: &str) -> String {
    let symbol = project.binary.symbols.iter().find(|symbol| symbol.name == name).unwrap();
    project.decompile(symbol.address).unwrap().code
}

#[test]
fn a_double_in_a_float_register_is_a_parameter() {
    for set in SETS {
        let project = open(set);
        for (name, parameters) in [
            ("consume", "(float8 param_1)"),
            ("keep", " *param_1,float8 param_2)"),
            ("sum", "(float8 param_1,float8 param_2)"),
            // Passed on in place, and read after a call.
            ("pass", "(float8 param_1)"),
            ("pass_later", " *param_1,float8 param_2)"),
            ("after", " *param_1,float8 param_2)"),
            // The first is not read.
            ("second", "(float8 param_1,float8 param_2)"),
        ] {
            let function = code(&project, name);
            assert!(function.contains(parameters), "{set}: {function}");
            assert!(!function.contains("in_d") && !function.contains("CONCAT"), "{set}: {function}");
        }
    }
}

#[test]
fn a_register_left_empty_before_a_double_is_no_parameter() {
    for set in SETS {
        let project = open(set);
        let function = code(&project, "mixed");
        assert!(function.contains("mixed(float4 param_1,float8 param_2)"), "{set}: {function}");
        // A later float takes it.
        let function = code(&project, "filled");
        assert!(function.contains("filled(float4 param_1,float4 param_2,float8 param_3)"), "{set}: {function}");
    }
}

#[test]
fn two_floats_are_no_double() {
    for set in SETS {
        let project = open(set);
        let function = code(&project, "product");
        assert!(function.contains("float4 product(float4 param_1,float4 param_2)"), "{set}: {function}");
        let caller = code(&project, "multiply");
        assert!(caller.contains("product((float4)param_1->field_0x18,(float4)param_1->field_0x1c)"), "{set}: {caller}");
    }
}

#[test]
fn a_call_passes_a_double_as_a_whole() {
    for set in SETS {
        let project = open(set);
        for (caller, call) in [
            ("loaded", "consume(*param_1);"),
            ("constant", "consume(2.5);"),
            ("result", "sum((float8)param_1->field_0x0,(float8)param_1->field_0x8);"),
            ("mix", "mixed((float4)param_1->field_0x18,(float8)param_1->field_0x0);"),
            ("fill", "filled((float4)param_1->field_0x18,(float4)param_1->field_0x1c,(float8)param_1->field_0x0)"),
            // What only the callee's code tells is marked.
            ("result", "consume(fVar1 /* inferred */);"),
            ("stored", "consume(fVar1 /* inferred */);"),
            ("pass", "consume(param_1 /* inferred */);"),
            ("pass_later", "keep(param_1 /* inferred */,param_2 /* inferred */);"),
        ] {
            let function = code(&project, caller);
            assert!(function.contains(call), "{set}: {function}");
        }
    }
}

#[test]
fn every_call_of_a_function_that_makes_many_passes_its_doubles() {
    for set in SETS {
        let caller = code(&open(set), "_start").replace(" /* inferred */", "");
        let named = |global: &str| {
            let line = caller.lines().find(|line| line.trim_end().ends_with(&format!("= {global};"))).unwrap();
            line.trim_start().split(' ').next().unwrap().to_owned()
        };
        let (value, extra, scale, offset) = (named("source"), named("other"), named("fsource"), named("gsource"));
        for call in [
            format!("sum({value},{extra});"),
            format!("mixed({scale},{value});"),
            format!("filled({scale},{offset},{value});"),
            format!("product({scale},{offset});"),
            format!("pass({value});"),
        ] {
            assert!(caller.contains(&call), "{set}: {call} in {caller}");
        }
        for start in ["keep(", "pass_later(", "after("] {
            let arguments = caller.split_once(start).unwrap().1.split_once(')').unwrap().0;
            assert!(arguments.ends_with(&format!(",{value}")), "{set}: {start} in {caller}");
        }
        assert!(!caller.contains("SUB84") && !caller.contains(">> 0x20"), "{set}: {caller}");
    }
}
