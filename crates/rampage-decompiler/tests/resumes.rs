//! Functions that `__builtin_setjmp` resumes in, with the place given (`Decompiler::set_resumes`).

use rampage_arch::Arch;
use rampage_decompiler::{Decompiler, MemoryRegion};

fn open(arch: Arch, big_endian: bool, bytes: Vec<u8>) -> Decompiler {
    let bytes: &'static [u8] = bytes.leak();
    let size = bytes.len() as u64;
    let region = MemoryRegion { base: 0x1000, bytes, size, readable: true, writable: false, executable: true };
    Decompiler::open_regions(arch, big_endian, &[region]).unwrap()
}

#[test]
fn the_code_a_setjmp_resumes_at_is_decompiled() {
    // 1000: push rbx; mov ebx, esi; 1003: call rdi; 1005: mov eax, 1; 100a: pop rbx; ret; 100c: mov eax, 7; jmp 0x100a
    let mut code = vec![0x53, 0x89, 0xf3, 0xff, 0xd7, 0xb8, 1, 0, 0, 0, 0x5b, 0xc3];
    code.extend([0xb8, 7, 0, 0, 0, 0xeb, 0xf7]);
    let mut decompiler = open(Arch::X86_64, false, code);
    let code = decompiler.decompile(0x1000, "fixture", false).unwrap();
    assert!(!code.contains("setjmp") && !code.contains('7'), "{code}");
    decompiler.set_resumes(&[(0x1003, 0x100c)]).unwrap();
    let code = decompiler.decompile(0x1000, "fixture", false).unwrap();
    assert!(code.contains("= __builtin_setjmp();") && code.contains('7'), "{code}");
    assert!(!code.contains("WARNING"), "{code}");
    decompiler.set_resumes(&[]).unwrap();
    assert!(!decompiler.decompile(0x1000, "fixture", false).unwrap().contains("setjmp"));
}

/// What the call's delay slot stores is there when the callee's `longjmp` resumes.
#[test]
fn a_resume_sees_what_the_delay_slot_of_the_call_stores() {
    let words: [u32; 12] = [
        0x27bd_ffe0, // 1000: addiu $sp, $sp, -32
        0xafbf_001c, // sw $ra, 28($sp)
        0x0080_f809, // 1008: jalr $a0
        0xafa5_0010, // sw $a1, 16($sp)
        0x2402_0000, // li $v0, 0
        0x8fbf_001c, // 1014: lw $ra, 28($sp)
        0x03e0_0008, // jr $ra
        0x27bd_0020, // addiu $sp, $sp, 32
        0x8fa2_0010, // 1020: lw $v0, 16($sp)
        0x1000_fffb, // b 0x1014
        0,           // nop
        0,
    ];
    let mut decompiler = open(Arch::Mips, true, words.iter().flat_map(|word| word.to_be_bytes()).collect());
    decompiler.set_resumes(&[(0x1008, 0x1020)]).unwrap();
    let code = decompiler.decompile(0x1000, "fixture", false).unwrap();
    assert!(code.contains("= __builtin_setjmp();"), "{code}");
    // The second parameter, not an uninitialized variable.
    assert!(code.contains("param_2") && !code.contains("Stack"), "{code}");
}

#[test]
fn resumes_out_of_order_or_out_of_range_are_refused() {
    let mut decompiler = open(Arch::X86, false, vec![0xc3; 16]);
    for sites in [&[(0x1004, 0x1008), (0x1000, 0x1008)][..], &[(0x1000, 0x1008); 2], &[(0x1000, 1 << 32)]] {
        assert!(decompiler.set_resumes(sites).is_err());
    }
    assert!(decompiler.decompile(0x1000, "fixture", false).is_ok());
}
