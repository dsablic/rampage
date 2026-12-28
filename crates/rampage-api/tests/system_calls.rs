//! Linux system calls in the C: tests/fixtures/src/system-calls.c.

use rampage_api::Project;
use rampage_loaders::Binary;

const TARGETS: [&str; 7] = ["x86_64", "x86", "aarch64", "arm", "thumb", "mips", "riscv64"];

fn open(target: &str) -> Project {
    let bin = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/bin");
    Project::new(Binary::open(format!("{bin}/system-calls-{target}.elf")).unwrap())
}

fn decompile(project: &Project, name: &str) -> String {
    let address = project.binary.symbol_by_name(name).unwrap().address;
    project.decompile(address).unwrap().code
}

#[test]
fn a_system_call_reads_as_a_call_of_the_kernels_function() {
    for target in TARGETS {
        let project = open(target);
        let put = decompile(&project, "put");
        assert!(put.contains("= sys_write(param_1,param_2,param_3);"), "{target}: {put}");
        assert!(put.contains("void *param_2"), "{target}: {put}");
        // A third argument that only some commands have, but this one sets.
        let flags = decompile(&project, "flags");
        assert!(flags.contains("(param_1,3,0);") && flags.contains("= sys_fcntl"), "{target}: {flags}");
        let quit = decompile(&project, "quit");
        assert!(quit.contains("sys_exit_group(param_1);") && !quit.contains("return;"), "{target}: {quit}");
        // The number is the caller's.
        let any = decompile(&project, "any");
        assert!(any.contains("= sys_call(param_1,param_2,param_3,param_4);"), "{target}: {any}");
    }
}

/// `get` sets its variable to 0 before the call and returns it after.
#[test]
fn what_the_kernel_writes_is_not_what_was_there_before() {
    for target in TARGETS {
        let code = decompile(&open(target), "get");
        assert!(code.contains("sys_read(param_1,") || target == "x86", "{target}: {code}");
        assert!(code.contains(",1);") && !code.contains("return 0;"), "{target}: {code}");
        // The value returned is read from the variable, whose address the call has.
        assert!(["Stack_", "pxVar"].iter().any(|name| code.contains(name)), "{target}: {code}");
    }
}

/// MIPS says whether a call failed in a register of its own.
#[test]
fn a_failure_is_asked_for_where_the_code_looks_at_it() {
    let project = open("mips");
    let put = decompile(&project, "put");
    assert!(put.contains("= __syscall_failed();"), "{put}");
    assert!(!decompile(&project, "quit").contains("__syscall_failed"));
    assert!(!decompile(&open("x86_64"), "put").contains("__syscall_failed"));
}

/// The functions lie nowhere, so nothing gives them an address.
#[test]
fn a_system_call_has_no_address() {
    let project = open("aarch64");
    let address = project.binary.symbol_by_name("put").unwrap().address;
    let result = serde_json::to_value(project.decompile(address).unwrap()).unwrap();
    let text = result.to_string();
    assert!(text.contains("sys_write") && !text.contains("0xfefff"), "{text}");
}
