//! Review of the fourteenth run's fixes: what a call prints when its callee's own code decides its arguments, on five
//! ABIs. An argument nobody passes is worse than one that is missing. tests/fixtures/src/call-args.c says what each
//! function is there for.

use rampage_api::Project;

const ALL: [&str; 5] = ["arm", "thumb", "arm64", "x64", "mips"];

struct Fixture {
    target: &'static str,
    project: Project,
}

fn open(target: &'static str) -> Fixture {
    fixture("call-args", target)
}

fn fixture(name: &str, target: &'static str) -> Fixture {
    let kind = if target == "win64" { "exe" } else { "elf" };
    let path = format!("{}/../../tests/fixtures/bin/{name}-{target}.{kind}", env!("CARGO_MANIFEST_DIR"));
    Fixture { target, project: Project::new(rampage_loaders::Binary::open(path).unwrap()) }
}

impl Fixture {
    fn code(&self, function: &str) -> String {
        let symbol = self.project.binary.symbols.iter().find(|symbol| symbol.name == function).unwrap();
        self.project.decompile(symbol.address).unwrap().code
    }

    /// What the call to `callee` in `caller` passes.
    #[track_caller]
    fn passes(&self, caller: &str, callee: &str, expected: &[&str]) {
        // A sum widened for a variadic call.
        let mut code = self.code(caller);
        for (parameter, more) in [(2, 1), (2, 2), (3, 1), (3, 2), (3, 3)] {
            let sum = format!("param_{parameter} + {more}");
            code = code.replace(&format!("(uint8)({sum})"), &sum);
        }
        let body = code.split_once('{').unwrap().1;
        let call = body.split_once(&format!("{callee}(")).or_else(|| body.split_once(&format!("{callee}@plt(")));
        let call = call.unwrap_or_else(|| panic!("{}: {code}", self.target)).1;
        let list = call.split_once(')').unwrap().0;
        let list = list.replace(" /* inferred */", "");
        let passed: Vec<&str> = list.split(',').map(str::trim).filter(|argument| !argument.is_empty()).collect();
        assert_eq!(passed, expected, "{}: {code}", self.target);
    }
}

#[test]
fn a_variadic_callee_gets_no_argument_it_was_not_passed() {
    for target in ALL {
        let fixture = open(target);
        // The third argument is read only with a flag the caller does not set; the register holds an address the
        // caller stored through, a product, or its own parameter.
        fixture.passes("read_config", "open_like", &["\"/etc/x\"", "0"]);
        fixture.passes("read_scaled", "open_like", &["\"/etc/y\"", "0"]);
        // Always read, and the register holds what the call before left there.
        fixture.passes("after_call", "control", &["5", "3"]);
    }
}

#[test]
fn parameters_read_past_the_first_block_are_arguments() {
    for target in ALL {
        let fixture = open(target);
        fixture.passes("one_path_caller", "one_path", &["param_1", "param_2"]);
        fixture.passes("after_join_caller", "after_join", &["param_1", "param_2"]);
    }
}

#[test]
fn a_named_parameter_kept_in_the_frame_is_read() {
    for target in ALL {
        open(target).passes("framed_caller", "framed", &["param_1", "param_2"]);
    }
}

#[test]
fn floats_kept_in_the_frame_are_read() {
    // AArch64's come before the integer ones, and are not typed.
    open("arm64").passes("framed_floats_caller", "framed_floats", &["param_1", "0x3f333333", "param_1", "param_2"]);
    open("arm").passes("framed_floats_caller", "framed_floats", &["param_1", "param_2", "0.7", "param_2"]);
}

#[test]
fn a_callee_that_ends_in_an_indirect_tail_call_is_read() {
    for target in ALL {
        open(target).passes("tail_call_caller", "tail_call", &["param_1", "param_2"]);
    }
}

#[test]
fn an_alignment_hole_is_no_argument() {
    for target in ["thumb", "arm", "mips"] {
        let code = open(target).code("aligned_caller");
        assert!(!code.contains("param_2"), "{target}: {code}");
    }
    // Neither is it where the callee's own call through a pointer could take it.
    for target in ["arm", "mips"] {
        let code = fixture("unsure-args", target).code("aligned_caller");
        let call = code.split_once("aligned(").unwrap().1.split_once(')').unwrap().0;
        assert!(!call.contains("param_2"), "{target}: {code}");
    }
    // No hole there: both registers are arguments.
    open("x64").passes("aligned_caller", "aligned", &["param_1", "param_3"]);
}

#[test]
fn two_floats_in_s0_and_s1_are_not_one() {
    for target in ["arm", "thumb"] {
        let fixture = open(target);
        let turn = fixture.code("turn");
        assert!(turn.contains("void turn("), "{target}: {turn}");
        let scale = fixture.code("scale");
        assert!(scale.contains("float4 scale("), "{target}: {scale}");
    }
}

#[test]
fn pointer_tables_print_by_name_and_strings_as_text() {
    for target in ["arm", "thumb", "arm64", "x64"] {
        let fill = open(target).code("fill");
        for expected in ["= methods;", "= &single;", "= \"LED\";", "= \"@BA\";"] {
            assert!(fill.contains(expected), "{target}, {expected}: {fill}");
        }
        // The table of labels, by name or by address.
        assert_eq!(fill.matches('"').count(), 4, "{target}: {fill}");
    }
}

#[test]
fn reading_a_function_as_a_callee_warns_about_nothing_in_its_own_code() {
    // It calls itself, and its `switch` is not looked into for that: it is too large.
    let path = format!("{}/../../tests/fixtures/bench-v2/bin/widgets-x64.elf", env!("CARGO_MANIFEST_DIR"));
    let code = Project::new(rampage_loaders::Binary::open(path).unwrap()).decompile(0x100e810).unwrap().code;
    assert!(code.contains("switch(") && !code.contains("Treating indirect jump"), "{code}");
}

#[test]
fn an_argument_only_the_callee_tells_is_marked() {
    let fixture = open("arm");
    let symbol = |name: &str| fixture.project.binary.symbols.iter().find(|symbol| symbol.name == name).unwrap().address;
    let decompiled = fixture.project.decompile(symbol("framed_caller")).unwrap();
    let call = "framed(param_1 /* inferred */,param_2 /* inferred */);";
    assert!(decompiled.code.contains(call), "{}", decompiled.code);
    for token in &decompiled.tokens {
        if let Some((start, end)) = token.span {
            assert_eq!(decompiled.code[start..end], token.text);
        }
    }
    let marks: Vec<_> = decompiled.tokens.iter().filter(|token| token.kind == "comment").collect();
    assert!(marks.len() == 2 && marks.iter().all(|mark| mark.text == "/* inferred */" && mark.address.is_some()));
    // What Ghidra finds at the call itself, and what a prototype says, is not.
    let code = fixture.code("read_config");
    assert!(code.contains("open_like(\"/etc/x\",0)"), "{code}");
}

#[test]
fn a_parameter_left_out_before_a_later_one_has_a_place() {
    let code = open("arm").code("mixed_caller");
    assert!(code.contains("(param_1,/* r1 left out */ 1.5"), "{code}");
    // Where the later one is inferred as well: no parentheses around it.
    let path = format!("{}/../../tests/fixtures/firmware/embedded-libs-m4f.elf", env!("CARGO_MANIFEST_DIR"));
    let code = Project::new(rampage_loaders::Binary::open(path).unwrap()).decompile(0x8003b60).unwrap().code;
    assert!(code.contains("(/* r0 left out */ 1.0 /* inferred */)"), "{code}");
}

#[test]
fn open_and_its_like_take_one_optional_argument_at_most() {
    for target in ["arm", "arm64", "x64", "mips"] {
        let fixture = fixture("optional-args", target);
        fixture.passes("read_only", "open", &["param_1", "0"]);
        fixture.passes("read_only_at", "openat", &["param_1", "param_2", "0"]);
        fixture.passes("other_flag", "open", &["param_1", if target == "mips" { "0x40" } else { "0x100" }]);
        let creates = if target == "mips" { "0x101" } else { "0x41" };
        fixture.passes("creates", "open", &["param_1", creates, "param_2 + 1"]);
        fixture.passes("creates_64", "open64", &["param_1", creates, "param_2 + 1"]);
        fixture.passes("temporary", "open", &["param_1", "0x410002", "param_2 + 1"]);
        fixture.passes("any_flags", "open", &["param_1", "param_2", "param_3 + 1"]);
        fixture.passes("control", "fcntl", &["param_1", "param_2", "param_3 + 1"]);
        fixture.passes("device", "ioctl", &["param_1", "param_2", "param_3 + 1"]);
        // A prototype says so, not the callee's code.
        assert!(!fixture.code("creates").contains("inferred"));
        fixture.passes("prints", "printf", &["param_1", "param_2 + 1", "param_2 + 2", "param_3 + 3"]);
    }
}

#[test]
fn what_an_unoptimised_variadic_function_saves_is_no_argument() {
    // MIPS copies the stack pointer to the frame pointer with an `or`.
    for target in ["arm", "arm64", "x64", "mips", "mips64", "ppc"] {
        fixture("frame-args", target).passes("optional_caller", "optional", &["param_1"]);
    }
    let code = fixture("frame-args", "riscv64").code("optional_caller");
    assert!(code.contains("optional((int8)param_1)"), "{code}");
}

#[test]
fn a_local_variable_not_set_on_every_path_is_no_parameter() {
    for target in ["arm", "arm64", "x64", "mips"] {
        let fixture = fixture("unsure-args", target);
        fixture.passes("previous_caller", "previous", &["param_1"]);
        fixture.passes("found_caller", "found", &["param_1"]);
        // A parameter some paths change in a loop is one.
        fixture.passes("walk_caller", "walk", &["param_1", "param_2"]);
    }
}

#[test]
fn arguments_a_call_had_stay_when_others_are_added() {
    // The caller uses s0 and s1 as the halves of d0 as well.
    for name in ["unsure-args", "frame-args"] {
        let fixture = fixture(name, "arm");
        let code = fixture.code("mix_caller");
        assert!(code.contains("mix(param_1") && code.contains(",0.25,3.0 /* inferred */);"), "{name}: {code}");
        assert!(code.contains("mix(param_1 + 1,1.5,2.0 /* inferred */);"), "{name}: {code}");
        // Doubles, as a whole.
        assert!(code.contains("both(param_1,dsink,dsink);"), "{name}: {code}");
        fixture.passes("keep_caller", "keep", &["param_1", "param_2", "dsink"]);
    }
}

#[test]
fn a_global_whose_address_the_first_decompilation_names_keeps_its_name() {
    // Ghidra restarts the first decompilation, which then knows the global; with the arguments added it does not.
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/arguments/thumb-hard-O0.elf");
    let project = Project::new(rampage_loaders::Binary::open(path).unwrap());
    let code = project.decompile(0x800_1a94).unwrap().code;
    assert!(code.contains("2.0 /* inferred */") && code.contains("(&uRam20000000);"), "{code}");
}

#[test]
fn a_function_named_open_with_a_prototype_of_its_own_takes_any_number_of_arguments() {
    let fixture = fixture("optional-args", "x64");
    fixture.passes("creates", "open", &["param_1", "0x41", "param_2 + 1"]);
    let slot = fixture.project.binary.import_slots.iter().find(|slot| slot.name == "open").unwrap().address;
    fixture.project.set_signature(slot, Some("int4 open(char *path, int4 flags, ...);")).unwrap();
    fixture.passes("creates", "open", &["param_1", "0x41", "param_2 + 1", "param_3 + 2"]);
}

#[test]
fn what_lies_at_the_bottom_of_the_callers_frame_is_no_argument() {
    let four = ["param_1", "param_2", "param_3", "param_4"];
    let five = ["param_1", "param_2", "param_3", "param_4", "7"];
    for target in ["thumb", "arm", "mips", "win64"] {
        let fixture = fixture("stack-args", target);
        fixture.passes("dead_store", "four", &four);
        fixture.passes("local_array", "four", &four);
        // The callee reads a fifth parameter: that one is an argument, and nothing after it.
        for (caller, callee) in [("passes_five", "five"), ("five_and_array", "five"), ("passes_maybe", "maybe_five")] {
            fixture.passes(caller, callee, &five);
            assert!(fixture.code(caller).contains("7 /* inferred */)"), "{target}: {caller}");
        }
    }
    for target in ["thumb", "arm", "mips"] {
        // The first decompilation gives the second call the first one's fifth argument.
        let fixture = fixture("stack-args", target);
        fixture.passes("five_then_four", "five", &["param_1", "param_2", "param_3", "param_4", "param_5"]);
        fixture.passes("five_then_four", "four", &["param_1", "second", "param_6", "param_7"]);
    }
    let thumb = fixture("stack-args", "thumb");
    thumb.passes("aligned_frame", "four", &four);
    thumb.passes("aligned_frame_five", "five", &five);
    // It reads the fifth on one path only, and what lies there is a register the caller saved.
    thumb.passes("aligned_frame_maybe", "maybe_five", &four);
}

#[test]
fn a_function_of_the_programs_own_named_fcntl_takes_any_number_of_arguments() {
    for target in ["thumb", "arm", "mips", "win64"] {
        fixture("stack-args", target).passes("own_fcntl", "fcntl", &["param_1", "param_2", "param_3", "4", "5"]);
    }
}

#[test]
fn a_second_decompilation_restarts_where_the_first_one_did() {
    let fixture = fixture("stack-args", "thumb");
    let code = fixture.code("restarts");
    assert!(code.contains("/* inferred */"), "decompiled once: {code}");
    assert!(code.contains("Restarted to delay deadcode elimination"), "{code}");
}

/// `ld a1, %lo(hook)(a1); jalr a1`: the compiler loads the function pointer into an argument register.
#[test]
fn a_function_pointer_is_no_argument_of_its_own_call() {
    let code = fixture("frame-args", "riscv64").code("optional");
    assert!(code.contains("(*hook)((int8)(int4)param_1);"), "{code}");
}
