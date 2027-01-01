//! Calls of functions a shared library exports itself, through PLT stubs and the global offset table: the C names the
//! function, with the arguments its callers only pass on and its result. Addresses are those
//! tests/fixtures/build-own-calls.sh prints.

use rampage_api::Project;

const COMBINE_STUB: u64 = 0x1350;

fn open(name: &str) -> Project {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin").join(name);
    Project::new(rampage_loaders::Binary::open(path).unwrap())
}

fn code(project: &Project, address: u64) -> String {
    project.decompile(address).unwrap().code
}

#[test]
fn a_plt_stub_of_an_own_function_reads_as_the_function() {
    let project = open("own-calls-x64.so");
    let forward = code(&project, 0x1300);
    assert!(forward.contains("= combine(param_1,param_2,param_3);"), "{forward}");
    assert!(forward.contains("return xVar1;"), "{forward}");
    let add = code(&project, 0x1310);
    assert!(add.contains("= combine(param_1,param_2,param_3);"), "{add}");
    assert!(add.contains("+ 1;"), "{add}");
}

#[test]
fn the_import_stubs_of_i386_and_riscv_read_as_the_import() {
    for (file, stub, call) in
        [("math-args-x86.elf", 0x1750, "= log(x);"), ("hello-riscv64.elf", 0x1001650, "= puts(s);")]
    {
        let code = code(&open(file), stub);
        assert!(code.contains(call) && !code.contains("WARNING"), "{code}");
    }
}

#[test]
fn a_stub_the_analyst_named_keeps_its_name() {
    let project = open("own-calls-x64.so");
    assert_eq!(project.function_name(COMBINE_STUB), "combine@plt");
    project.rename(COMBINE_STUB, Some("replaceable_combine")).unwrap();
    let forward = code(&project, 0x1300);
    assert!(forward.contains("replaceable_combine("), "{forward}");
}

#[test]
fn a_mips_call_through_the_offset_table_gets_what_its_caller_passes_on() {
    let project = open("own-calls-mips.so");
    for address in [0x1029c, 0x102c8] {
        let code = code(&project, address);
        assert!(code.contains("combine(param_1,param_2,param_3);"), "{code}");
    }
}

#[test]
fn a_mips_jump_through_the_offset_table_is_a_call_that_returns_its_result() {
    let project = open("own-calls-mips.so");
    let jump = code(&project, 0x10314);
    assert!(jump.contains("= sub_102f8(param_1,param_2);"), "{jump}");
    assert!(jump.contains("return ") && !jump.contains("void jump_to_hidden"), "{jump}");
    assert!(!jump.contains("WARNING"), "{jump}");
}

/// A relocation alone holds the address of the program's own function that a slot of the offset table names
/// (tests/fixtures/src/own-slot-riscv64.S). The slot of an import holds that of the code that binds it: its stub stays
/// the import's.
#[test]
fn a_call_through_a_slot_goes_to_the_function_a_relocation_names() {
    let project = open("own-slot-riscv64.elf");
    let entry = code(&project, project.binary.entry.unwrap());
    assert_eq!(entry.matches("sub_129e(").count(), 2, "{entry}");
    assert!(!entry.contains("Ram") && !entry.contains("WARNING"), "{entry}");
    let stub = code(&project, 0x12d0);
    assert!(stub.contains("  outside();"), "{stub}");
}
