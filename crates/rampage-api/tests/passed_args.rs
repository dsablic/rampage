//! Fourteenth field run: hard-float ARM calls that lost arguments their caller passes on in place, a result left in
//! `s0` by a function that read as `void`, and a code pointer table printed as a string. Addresses are those
//! tests/fixtures/build-passed-args.sh prints.

use rampage_api::Project;

const MAKE_STAGE: u64 = 0x414258;
const BUILD: u64 = 0x4142bc;
const SET_LEVEL: u64 = 0x4142e8;
const LOAD_LEVEL: u64 = 0x414310;
const FORWARD: u64 = 0x414340;
const OUTER: u64 = 0x414354;
const KEEP: u64 = 0x4143b0;
const UNKNOWN: u64 = 0x4143c4;
const SUM_NONE: u64 = 0x414504;
const STEP: u64 = 0x414518;
const SETTLE: u64 = 0x414534;
const RUN: u64 = 0x41454c;
const TABLE: u64 = 0x42471c;

fn open(name: &str) -> Project {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin").join(name);
    Project::new(rampage_loaders::Binary::open(path).unwrap())
}

fn code(project: &Project, address: u64) -> String {
    project.decompile(address).unwrap().code
}

/// The arguments of the call to `callee` in `code`, as printed.
fn arguments(code: &str, callee: &str) -> Vec<String> {
    let body = code.split_once('{').unwrap().1;
    let call = body.split_once(&format!("{callee}(")).unwrap_or_else(|| panic!("no call to {callee}: {code}")).1;
    let list = call.split_once(");").unwrap().0.replace(" /* inferred */", "");
    list.split(',').map(str::trim).filter(|argument| !argument.is_empty()).map(str::to_owned).collect()
}

#[test]
fn a_parameter_passed_on_in_place_is_an_argument() {
    let project = open("passed-args-arm.elf");
    // r1 is stored but never written before the call; the callee calls through a pointer, so nothing locks it.
    assert_eq!(arguments(&code(&project, BUILD), "sub_41428c"), ["&param_1[1].field_0x4", "param_2", "param_3 * 0.5"]);
    // s0 is copied to s16 and still the caller's own input at the call.
    assert_eq!(arguments(&code(&project, SET_LEVEL), "sub_414284"), ["param_1", "param_3"]);
    // A value loaded for the call and stored as well.
    let load = code(&project, LOAD_LEVEL);
    let passed = arguments(&load, "sub_414284");
    assert_eq!((passed.len(), passed[0].as_str()), (2, "param_1"), "{load}");
    assert!(load.contains(&format!("field_0xc = {};", passed[1])), "the loaded value: {load}");
    // Registers neither function names, through one callee and then through two.
    let own = ["param_1", "param_2", "param_3"];
    assert_eq!(arguments(&code(&project, FORWARD), "sub_41428c"), own);
    let outer = code(&project, OUTER);
    assert_eq!(arguments(&outer, "sub_414340"), own);
    assert!(outer.contains("float4 param_3)"), "{outer}");
}

#[test]
fn a_seven_float_callee_gets_the_core_registers_passed_on() {
    let setup = code(&open("float-args-arm.elf"), 0x202bc);
    let passed = arguments(&setup, "sub_202f4");
    assert_eq!((passed.len(), passed[0].as_str(), passed[1].as_str()), (9, "param_1", "param_2"), "{setup}");
}

#[test]
fn registers_the_callee_does_not_read_stay_out() {
    let project = open("passed-args-arm.elf");
    // r1 and s0 still hold the caller's parameters, and the callee only uses them as scratch.
    assert_eq!(arguments(&code(&project, KEEP), "sub_414368"), ["param_1"]);
    // Nothing is known of what a call through a pointer takes.
    let unknown = code(&project, UNKNOWN);
    assert!(unknown.contains(")();"), "{unknown}");
    // A variadic callee saves r1-r3 whether or not they were passed.
    assert_eq!(arguments(&code(&project, SUM_NONE), "sub_4143f0"), ["param_1"]);
}

#[test]
fn arguments_do_not_depend_on_what_was_decompiled_before() {
    let functions = [OUTER, FORWARD, BUILD, KEEP, SUM_NONE, SET_LEVEL, 0x41428c, STEP, RUN];
    let (forward, backward) = (open("passed-args-arm.elf"), open("passed-args-arm.elf"));
    let first: Vec<String> = functions.iter().map(|&function| code(&forward, function)).collect();
    let mut second: Vec<String> = functions.iter().rev().map(|&function| code(&backward, function)).collect();
    second.reverse();
    assert_eq!(first, second);
    assert_eq!(first[0], code(&forward, OUTER));
}

#[test]
fn a_stored_result_callers_read_from_s0_is_returned() {
    let project = open("passed-args-arm.elf");
    let step = code(&project, STEP);
    assert!(step.contains("float4 sub_414518(") && step.contains("return fVar"), "{step}");
    // The same shape, whose caller writes s0 before reading it.
    let settle = code(&project, SETTLE);
    assert!(settle.contains("void sub_414534("), "{settle}");
    let run = code(&project, RUN);
    assert!(run.contains("(float4)sub_414518(") && !run.contains("= sub_414534("), "{run}");
}

#[test]
fn a_code_pointer_table_is_no_string() {
    let project = open("passed-args-arm.elf");
    let made = code(&project, MAKE_STAGE);
    assert!(made.contains(&format!("field_0x0 = {TABLE:#x};")), "{made}");
    assert!(made.contains("field_0x4 = \"LED\";"), "a real string of three characters: {made}");
    project.rename(TABLE, Some("stage_methods")).unwrap();
    let named = code(&project, MAKE_STAGE);
    assert!(named.contains("stage_methods;") && named.contains("\"LED\""), "{named}");
}
