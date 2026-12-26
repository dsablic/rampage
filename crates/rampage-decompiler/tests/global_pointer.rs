//! A MIPS function's global pointer, which the compiler keeps in a register or a stack slot across calls, and calls
//! through a register, which position-independent code makes with the callee's address from the table at it.

use rampage_arch::Arch;
use rampage_decompiler::{Decompiler, EntryRegisters, MemoryRegion};

const GLOBAL_POINTER: u64 = 0x28000;

/// An indirect call known to go to the function at 0x2000, which has no name here.
const RESOLVED: &str = "(*(code *)0x2000)()";

/// The C of big-endian MIPS32 `code` at 0x1000, which may call a function at 0x2000.
fn decompile(code: &[u32]) -> String {
    let caller: Vec<u8> = code.iter().flat_map(|word| word.to_be_bytes()).collect();
    let callee: Vec<u8> = [0x03e0_0008_u32, 0].iter().flat_map(|word| word.to_be_bytes()).collect(); // jr $ra; nop
    let region = |base, bytes: &'static [u8]| MemoryRegion {
        base,
        bytes,
        size: bytes.len() as u64,
        readable: true,
        writable: false,
        executable: true,
    };
    let regions = [region(0x1000, caller.leak()), region(0x2000, callee.leak())];
    let mut decompiler = Decompiler::open_regions(Arch::Mips, true, &regions).unwrap();
    let registers =
        EntryRegisters { address: Some("t9".to_owned()), constant: Some(("gp".to_owned(), GLOBAL_POINTER)) };
    decompiler.set_entry_registers(&registers).unwrap();
    decompiler.decompile(0x1000, "fixture", false).unwrap()
}

#[test]
fn the_global_pointer_in_a_register_survives_a_call() {
    let code = decompile(&[
        0x27bd_ffe0, // addiu $sp, $sp, -32
        0xafbf_001c, // sw $ra, 28($sp)
        0x0380_5025, // move $t2, $gp
        0x0c00_0800, // jal 0x2000
        0x0000_0000, // nop
        0x8d42_0010, // lw $v0, 16($t2)
        0x8fbf_001c, // lw $ra, 28($sp)
        0x03e0_0008, // jr $ra
        0x27bd_0020, // addiu $sp, $sp, 32
    ]);
    assert!(code.contains("28010"), "{code}");
}

#[test]
fn the_global_pointer_in_a_stack_slot_survives_a_call_that_gets_a_buffer() {
    let code = decompile(&[
        0x27bd_ffd0, // addiu $sp, $sp, -48
        0xafbf_002c, // sw $ra, 44($sp)
        0xafbc_0018, // sw $gp, 24($sp)
        0x27a4_0010, // addiu $a0, $sp, 16
        0x0c00_0800, // jal 0x2000
        0x0000_0000, // nop
        0x8faa_0018, // lw $t2, 24($sp)
        0x8d42_0010, // lw $v0, 16($t2)
        0x8fbf_002c, // lw $ra, 44($sp)
        0x03e0_0008, // jr $ra
        0x27bd_0030, // addiu $sp, $sp, 48
    ]);
    assert!(code.contains("28010"), "{code}");
}

#[test]
fn a_register_with_another_value_on_one_path_is_not_the_global_pointer() {
    let code = decompile(&[
        0x27bd_ffe0, // addiu $sp, $sp, -32
        0xafbf_001c, // sw $ra, 28($sp)
        0x1080_0002, // beqz $a0, the call
        0x0380_5025, // move $t2, $gp
        0x00a0_5025, // move $t2, $a1
        0x0c00_0800, // jal 0x2000
        0x0000_0000, // nop
        0x8d42_0010, // lw $v0, 16($t2)
        0x8fbf_001c, // lw $ra, 28($sp)
        0x03e0_0008, // jr $ra
        0x27bd_0020, // addiu $sp, $sp, 32
    ]);
    assert!(!code.contains("28010") && code.contains("param_2"), "{code}");
}

/// `lui`/`ori` stand for the load from the table.
#[test]
fn the_address_a_call_is_made_through_is_no_argument() {
    let code = decompile(&[
        0x27bd_ffe0, // addiu $sp, $sp, -32
        0xafbf_001c, // sw $ra, 28($sp)
        0x3405_2000, // ori $a1, $zero, 0x2000
        0x00a0_f809, // jalr $a1
        0x2404_0007, // li $a0, 7
        0x8fbf_001c, // lw $ra, 28($sp)
        0x03e0_0008, // jr $ra
        0x27bd_0020, // addiu $sp, $sp, 32
    ]);
    assert!(code.contains("(7);"), "{code}");
}

/// The delay slot runs before the function called does, which then finds the argument there.
#[test]
fn the_register_of_a_call_passes_what_its_delay_slot_writes() {
    let code = decompile(&[
        0x27bd_ffe0, // addiu $sp, $sp, -32
        0xafbf_001c, // sw $ra, 28($sp)
        0x3404_2000, // ori $a0, $zero, 0x2000
        0x0080_f809, // jalr $a0
        0x2404_0007, // li $a0, 7
        0x8fbf_001c, // lw $ra, 28($sp)
        0x03e0_0008, // jr $ra
        0x27bd_0020, // addiu $sp, $sp, 32
    ]);
    assert!(code.contains("(7);"), "{code}");
}

/// A direct call has no register to have come from: a number that is the callee's address is an argument like others.
#[test]
fn a_direct_call_may_pass_the_address_of_its_callee() {
    let code = decompile(&[
        0x27bd_ffe0, // addiu $sp, $sp, -32
        0xafbf_001c, // sw $ra, 28($sp)
        0x3405_2000, // ori $a1, $zero, 0x2000
        0x0c00_0800, // jal 0x2000
        0x2404_0007, // li $a0, 7
        0x8fbf_001c, // lw $ra, 28($sp)
        0x03e0_0008, // jr $ra
        0x27bd_0020, // addiu $sp, $sp, 32
    ]);
    assert!(code.contains("(7,0x2000);"), "{code}");
}

/// A function pointer in a caller-saved register, called again without being loaded again: the compiler knows that the
/// functions called leave the register alone.
#[test]
fn a_call_through_a_register_does_not_change_it() {
    let code = decompile(&[
        0x27bd_ffe0, // addiu $sp, $sp, -32
        0xafbf_001c, // sw $ra, 28($sp)
        0xafb0_0018, // sw $s0, 24($sp)
        0x0080_8025, // move $s0, $a0
        0x3409_2000, // ori $t1, $zero, 0x2000
        0x0120_f809, // loop: jalr $t1
        0x2610_ffff, // addiu $s0, $s0, -1
        0x1600_fffd, // bnez $s0, loop
        0x0000_0000, // nop
        0x8fb0_0018, // lw $s0, 24($sp)
        0x8fbf_001c, // lw $ra, 28($sp)
        0x03e0_0008, // jr $ra
        0x27bd_0020, // addiu $sp, $sp, 32
    ]);
    assert!(code.contains(RESOLVED) && !code.contains("pcVar") && code.contains("while"), "{code}");
}

/// A function may return the next one to call, as the states of a machine do.
#[test]
fn a_call_through_the_result_of_the_last_one_stays_indirect() {
    let code = decompile(&[
        0x27bd_ffe0, // addiu $sp, $sp, -32
        0xafbf_001c, // sw $ra, 28($sp)
        0x3402_2000, // ori $v0, $zero, 0x2000
        0x0040_f809, // loop: jalr $v0
        0x0000_0000, // nop
        0x1440_fffd, // bnez $v0, loop
        0x0000_0000, // nop
        0x8fbf_001c, // lw $ra, 28($sp)
        0x03e0_0008, // jr $ra
        0x27bd_0020, // addiu $sp, $sp, 32
    ]);
    assert!(!code.contains(RESOLVED) && code.contains("(*"), "{code}");
}

#[test]
fn a_call_through_a_register_with_another_address_on_one_path_stays_indirect() {
    let code = decompile(&[
        0x27bd_ffe0, // addiu $sp, $sp, -32
        0xafbf_001c, // sw $ra, 28($sp)
        0x1080_0002, // beqz $a0, the call
        0x3409_2000, // ori $t1, $zero, 0x2000
        0x00a0_4825, // move $t1, $a1
        0x0c00_0800, // jal 0x2000
        0x0000_0000, // nop
        0x0120_f809, // jalr $t1
        0x0000_0000, // nop
        0x8fbf_001c, // lw $ra, 28($sp)
        0x03e0_0008, // jr $ra
        0x27bd_0020, // addiu $sp, $sp, 32
    ]);
    assert!(!code.contains(RESOLVED) && code.contains("(*") && code.contains("param_2"), "{code}");
}

/// The function called gets the address of the pointer, and may change it.
#[test]
fn a_call_through_a_stack_slot_another_call_may_change_stays_indirect() {
    let code = decompile(&[
        0x27bd_ffd0, // addiu $sp, $sp, -48
        0xafbf_002c, // sw $ra, 44($sp)
        0x3409_2000, // ori $t1, $zero, 0x2000
        0xafa9_0018, // sw $t1, 24($sp)
        0x0c00_0800, // jal 0x2000
        0x27a4_0018, // addiu $a0, $sp, 24
        0x8fa9_0018, // lw $t1, 24($sp)
        0x0120_f809, // jalr $t1
        0x0000_0000, // nop
        0x8fbf_002c, // lw $ra, 44($sp)
        0x03e0_0008, // jr $ra
        0x27bd_0030, // addiu $sp, $sp, 48
    ]);
    assert!(!code.contains(RESOLVED) && code.contains("(*"), "{code}");
}
