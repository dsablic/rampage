//! Calls and jumps that do not name their function, with the function given (`Decompiler::set_call_targets`).

use rampage_arch::Arch;
use rampage_decompiler::{Decompiler, MemoryRegion};

fn region(base: u64, bytes: Vec<u8>) -> MemoryRegion<'static> {
    let bytes: &'static [u8] = bytes.leak();
    MemoryRegion { base, bytes, size: bytes.len() as u64, readable: true, writable: false, executable: true }
}

fn words(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_be_bytes()).collect()
}

/// The C of `caller` at 0x1000, whose instruction at `site`, if given, is known to go to `sum` at 0x2000.
fn mips(caller: &[u32], site: Option<u64>) -> String {
    let sum = [
        0x0085_1021, // addu $v0, $a0, $a1
        0x03e0_0008, // jr $ra
        0x0046_1021, // addu $v0, $v0, $a2
    ];
    let regions = [region(0x1000, words(caller)), region(0x2000, words(&sum))];
    let mut decompiler = Decompiler::open_regions(Arch::Mips, true, &regions).unwrap();
    decompiler.add_symbol(0x2000, "sum");
    decompiler
        .set_callee_inference(rampage_decompiler::CalleeInference { register_effects: false, prototypes: true })
        .unwrap();
    decompiler.set_called_functions(&[0x2000]).unwrap();
    if let Some(site) = site {
        decompiler.set_call_targets(&[], &[(site, 0x2000)]).unwrap();
    }
    decompiler.decompile(0x1000, "fixture", false).unwrap()
}

#[test]
fn a_jump_through_a_register_becomes_a_call_with_arguments_and_result() {
    let jump = [
        0x8f19_0000, // lw $t9, 0($t8)
        0x0320_0008, // jr $t9
        0x0000_0000, // nop
    ];
    let code = mips(&jump, Some(0x1004));
    assert!(code.contains("= sum(param_1,param_2,param_3);"), "{code}");
    assert!(!code.contains("WARNING"), "{code}");
    assert!(!mips(&jump, None).contains("sum("));
}

#[test]
fn a_call_through_a_register_becomes_a_direct_one() {
    let code = mips(
        &[
            0x8f19_0000, // lw $t9, 0($t8)
            0x03e0_8025, // move $s0, $ra
            0x0320_f809, // jalr $t9
            0x0000_0000, // nop
            0x0200_0008, // jr $s0
            0x2442_0001, // addiu $v0, $v0, 1
        ],
        Some(0x1008),
    );
    assert!(code.contains("= sum(param_1,param_2,param_3);"), "{code}");
}

/// Ghidra finds out what the call goes to only once it has followed the code behind, here another function's.
#[test]
fn nothing_behind_a_last_call_through_a_register_is_followed() {
    let caller = [
        0x8f19_0000, // lw $t9, 0($t8)
        0x0320_f809, // jalr $t9
        0x0000_0000, // nop
        0xac80_0000, // sw $zero, 0($a0)
        0x03e0_0008, // jr $ra
        0x0000_0000, // nop
    ];
    for (calls, followed) in [(&[][..], true), (&[0x1004][..], false)] {
        let regions = [region(0x1000, words(&caller))];
        let mut decompiler = Decompiler::open_regions(Arch::Mips, true, &regions).unwrap();
        decompiler.set_final_calls(calls).unwrap();
        let code = decompiler.decompile(0x1000, "fixture", false).unwrap();
        assert_eq!(code.contains(" = 0;"), followed, "{code}");
        assert_eq!(code.contains("Subroutine does not return"), !followed, "{code}");
    }
}

/// A MIPS lazy-binding stub calls the dynamic linker, which enters the import: its result is the stub's, and the next
/// stub is none of its business.
#[test]
fn a_call_that_only_jumps_through_a_slot_ends_its_function() {
    let stubs = [
        0x8f99_8010, // lw $t9, -0x7ff0($gp)
        0x03e0_7825, // move $t7, $ra
        0x0320_f809, // jalr $t9
        0x2418_0002, // li $t8, 2
        0xac80_0000, // sw $zero, 0($a0)
        0x03e0_0008, // jr $ra
        0x0000_0000, // nop
    ];
    for (jumps, known) in [(&[][..], false), (&[(0x1008, 0x3000)][..], true)] {
        let regions = [region(0x1000, words(&stubs))];
        let mut decompiler = Decompiler::open_regions(Arch::Mips, true, &regions).unwrap();
        decompiler.add_import(0x3000, None, "external").unwrap();
        decompiler.set_slot_jumps(jumps).unwrap();
        let code = decompiler.decompile(0x1000, "fixture", false).unwrap();
        assert_eq!(code.contains("external("), known, "{code}");
        assert_eq!(code.contains(" = 0;"), !known, "{code}");
    }
}

#[test]
fn a_call_to_a_stub_becomes_one_to_its_function() {
    let caller = vec![0xe8, 0xfb, 0x0f, 0, 0, 0xff, 0xc0, 0xc3]; // call 0x2000; inc eax; ret
    let stub = vec![0xff, 0x25, 0xfa, 0x1f, 0, 0]; // jmp [rip+0x1ffa]
    let sum = vec![0x8d, 0x04, 0x37, 0x01, 0xd0, 0xc3]; // lea eax, [rdi+rsi]; add eax, edx; ret
    let regions = [region(0x1000, caller), region(0x2000, stub), region(0x3000, sum)];
    let mut decompiler = Decompiler::open_regions(Arch::X86_64, false, &regions).unwrap();
    decompiler.add_symbol(0x3000, "sum");
    decompiler
        .set_callee_inference(rampage_decompiler::CalleeInference { register_effects: false, prototypes: true })
        .unwrap();
    decompiler.set_call_targets(&[(0x2000, 0x3000)], &[]).unwrap();
    let code = decompiler.decompile(0x1000, "fixture", false).unwrap();
    assert!(code.contains("= sum(param_1,param_2,param_3);"), "{code}");
}

#[test]
fn targets_out_of_order_or_out_of_the_code_space_are_refused() {
    let mut decompiler =
        Decompiler::open_regions(Arch::Mips, true, &[region(0x1000, words(&[0x03e0_0008, 0]))]).unwrap();
    for pairs in [[(0x1004, 0x1000), (0x1000, 0x1000)], [(0x1000, 0x1000), (0x1000, 0x1000)]] {
        assert!(decompiler.set_call_targets(&pairs, &[]).is_err());
        assert!(decompiler.set_call_targets(&[], &pairs).is_err());
    }
    assert!(decompiler.set_call_targets(&[], &[(0x1000, 1 << 32)]).is_err());
    assert!(decompiler.set_final_calls(&[0x1004, 0x1000]).is_err());
    assert!(decompiler.set_final_calls(&[1 << 32]).is_err());
    assert!(decompiler.set_slot_jumps(&[(0x1004, 0x3000), (0x1000, 0x3000)]).is_err());
    assert!(decompiler.set_slot_jumps(&[(0x1000, 1 << 32)]).is_err());
}

/// A jump to a function after `add sp, sp, #n`, whose constant (shifted or not) the p-code computes in a temporary.
#[test]
fn a_jump_behind_a_frame_given_back_by_an_addition_is_a_call() {
    let small = [
        0xd100_83ff, // sub sp, sp, #0x20
        0xf900_0ffe, // str x30, [sp, #0x18]
        0xf900_03e0, // str x0, [sp]
        0x9100_03e0, // mov x0, sp
        0x9400_03fc, // bl 0x2000
        0xf940_0ffe, // ldr x30, [sp, #0x18]
        0x9100_83ff, // add sp, sp, #0x20
        0x1400_03f9, // b 0x2000
    ];
    let large = [
        0xd140_07ff, // sub sp, sp, #0x1, lsl #12
        0xd100_83ff, // sub sp, sp, #0x20
        0xf900_0ffe, // str x30, [sp, #0x18]
        0x9100_03e0, // mov x0, sp
        0x9400_03fc, // bl 0x2000
        0xf940_0ffe, // ldr x30, [sp, #0x18]
        0x9100_83ff, // add sp, sp, #0x20
        0x9140_07ff, // add sp, sp, #0x1, lsl #12
        0x1400_03f8, // b 0x2000
    ];
    let increment = [
        0xf940_0008, // ldr x8, [x0]
        0x9100_0508, // add x8, x8, #1
        0xf900_0008, // str x8, [x0]
        0xd65f_03c0, // ret
    ];
    let bytes = |words: &[u32]| words.iter().flat_map(|word| word.to_le_bytes()).collect::<Vec<u8>>();
    for caller in [&small[..], &large[..]] {
        let regions = [region(0x1000, bytes(caller)), region(0x2000, bytes(&increment))];
        let mut decompiler = Decompiler::open_regions(Arch::Aarch64, false, &regions).unwrap();
        decompiler.add_symbol(0x2000, "increment");
        decompiler.set_called_functions(&[0x2000]).unwrap();
        let code = decompiler.decompile(0x1000, "fixture", false).unwrap();
        assert_eq!(code.matches("increment(").count(), 2, "{code}");
    }
}

/// `if (n < 4) return table[n](); return 0;`, where the four functions lie at 0x3000 and on, 16 bytes apart, and those
/// of `known` are known to be functions. `framed` leaves the frame of the caller in place.
fn jump_through_table(known: &[u64], framed: bool) -> String {
    let caller: [u32; 9] = [
        if framed { 0xd100_43ff } else { 0xd503_201f }, // sub sp, sp, #16, or nop
        0xf100_101f,                                    // cmp x0, #4
        0x5400_0082,                                    // b.hs 0x1018
        0x1000_7fa9,                                    // adr x9, 0x2000
        0xf860_7928,                                    // ldr x8, [x9, x0, lsl #3]
        0xd61f_0100,                                    // br x8
        0x5280_0000,                                    // mov w0, #0
        if framed { 0x9100_43ff } else { 0xd503_201f }, // add sp, sp, #16, or nop
        0xd65f_03c0,                                    // ret
    ];
    let functions: Vec<u8> = (0..4u32)
        .flat_map(|index| [0x5280_0140 + (index << 5), 0xd65f_03c0, 0xd503_201f, 0xd503_201f]) // mov w0, #10 + index
        .flat_map(u32::to_le_bytes)
        .collect();
    let table: Vec<u8> = (0..4u64).flat_map(|index| (0x3000 + 16 * index).to_le_bytes()).collect();
    let regions = [
        region(0x1000, caller.iter().flat_map(|word| word.to_le_bytes()).collect()),
        MemoryRegion { executable: false, ..region(0x2000, table) },
        region(0x3000, functions),
    ];
    let mut decompiler = Decompiler::open_regions(Arch::Aarch64, false, &regions).unwrap();
    decompiler.set_called_functions(known).unwrap();
    decompiler.decompile(0x1000, "fixture", false).unwrap()
}

#[test]
fn a_jump_through_a_table_of_functions_is_a_call() {
    let functions = [0x3000, 0x3010, 0x3020, 0x3030];
    let code = jump_through_table(&functions, false);
    assert!(code.contains("= (**(code **)(param_1 * 8 + 0x2000))();"), "{code}");
    assert!(!code.contains("switch") && !code.contains("WARNING"), "{code}");
    // Cases of a switch: one is not known to be a function, or they run on the function's own frame.
    for code in [jump_through_table(&functions[..3], false), jump_through_table(&functions, true)] {
        assert!(code.contains("switch(param_1)"), "{code}");
    }
}

/// What a function does is looked up for its callers, but not at any price: one of 70,000 instructions is not followed.
/// Its caller then says that arguments may be missing, although this one, followed, would turn out to take none.
#[test]
fn a_callee_too_large_to_follow_is_said_to_be() {
    let caller = [
        0xa9bf_7bfdu32, // stp x29, x30, [sp, #-16]!
        0x9400_03ff,    // bl 0x2000
        0xa8c1_7bfd,    // ldp x29, x30, [sp], #16
        0xd65f_03c0,    // ret
    ];
    for (length, warned) in [(1_000, false), (70_000, true)] {
        let mut callee = vec![0x9100_0529u32; length]; // add x9, x9, #1
        callee.push(0xd65f_03c0); // ret
        let bytes = |words: &[u32]| words.iter().flat_map(|word| word.to_le_bytes()).collect::<Vec<u8>>();
        let regions = [region(0x1000, bytes(&caller)), region(0x2000, bytes(&callee))];
        let mut decompiler = Decompiler::open_regions(Arch::Aarch64, false, &regions).unwrap();
        decompiler.add_symbol(0x2000, "callee");
        decompiler
            .set_callee_inference(rampage_decompiler::CalleeInference { register_effects: true, prototypes: true })
            .unwrap();
        decompiler.set_parameter_evidence(true).unwrap();
        let code = decompiler.decompile(0x1000, "fixture", false).unwrap();
        assert!(code.contains("callee("), "{code}");
        assert_eq!(code.contains("Callees too large to look for arguments"), warned, "{length}: {code}");
    }
}
