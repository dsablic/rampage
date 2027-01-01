//! Jumps through an import's slot, which end a function with a call of the import: `return malloc(n);`.

use rampage_arch::Arch;
use rampage_decompiler::{Decompiler, MemoryRegion};

const SLOTS: u64 = 0x3000;

const ADRP_X16_SLOTS: u32 = 0xd000_0010; // adrp x16, 0x3000 (from 0x1000)
const LDR_X16_FIRST: u32 = 0xf940_0210; // ldr x16, [x16]
const LDR_X16_SECOND: u32 = 0xf940_0610; // ldr x16, [x16, #8]
const BR_X16: u32 = 0xd61f_0200; // br x16

/// The C of `code` at 0x1000, with imports of these declarations in the slots from [`SLOTS`] on.
fn decompile(arch: Arch, code: &[u8], imports: &[(&str, &str)]) -> String {
    let region = |base, bytes, executable: bool| MemoryRegion {
        base,
        bytes,
        size: bytes.len() as u64,
        readable: true,
        writable: !executable,
        executable,
    };
    let regions = [region(0x1000, code, true), region(SLOTS, &[0; 32][..], false)];
    let mut decompiler = Decompiler::open_regions(arch, false, &regions).unwrap();
    for (slot, (name, declaration)) in (SLOTS..).step_by(8).zip(imports) {
        decompiler.add_import(slot, None, name).unwrap();
        decompiler.apply_runtime_prototype(slot, true, declaration).unwrap();
    }
    decompiler.add_symbol(0x1000, "fixture");
    decompiler.set_called_functions(&[0x1000]).unwrap();
    decompiler.decompile(0x1000, "fixture", false).unwrap()
}

fn aarch64(code: &[u32], imports: &[(&str, &str)]) -> String {
    let bytes: Vec<u8> = code.iter().flat_map(|word| word.to_le_bytes()).collect();
    decompile(Arch::Aarch64, &bytes, imports)
}

const LOCK: (&str, &str) = ("unlock", "int4 unlock(void *lock);");
const FREE: (&str, &str) = ("release", "void release(void *block);");

#[test]
fn a_jump_to_an_import_returns_its_result_without_a_warning() {
    let code = [
        0x0f, 0xaf, 0xfe, // imul edi, esi
        0xff, 0x25, 0xf7, 0x1f, 0, 0, // jmp [rip+0x1ff7]
    ];
    let code = decompile(Arch::X86_64, &code, &[("allocate", "void *allocate(uint4 size);")]);
    assert!(code.contains("= allocate(param_1 * param_2);"), "{code}");
    assert!(code.contains("void * fixture(") && code.contains("return pvVar1;"), "{code}");
    assert!(!code.contains("WARNING"), "{code}");
}

/// The PLT stub of position-independent 32-bit x86 code: its caller has the offset table's address in `ebx`.
#[test]
fn a_jump_through_a_register_the_caller_set_is_followed() {
    let region = |base, bytes: &'static [u8], executable: bool| MemoryRegion {
        base,
        bytes,
        size: bytes.len() as u64,
        readable: true,
        writable: !executable,
        executable,
    };
    let regions = [region(0x1000, &[0xff, 0xa3, 0x0c, 0, 0, 0], true), region(SLOTS, &[0; 32], false)]; // jmp [ebx+0xc]
    let mut decompiler = Decompiler::open_regions(Arch::X86, false, &regions).unwrap();
    decompiler.add_import(SLOTS + 0xc, None, "logarithm").unwrap();
    decompiler.apply_runtime_prototype(SLOTS + 0xc, true, "float8 logarithm(float8 x);").unwrap();
    decompiler.set_called_functions(&[0x1000]).unwrap();
    let unknown = decompiler.decompile(0x1000, "fixture", false).unwrap();
    assert!(unknown.contains("unaff_EBX") && unknown.contains("WARNING"), "{unknown}");
    decompiler.set_stub_register("EBX", SLOTS, &[0x1000]).unwrap();
    let code = decompiler.decompile(0x1000, "fixture", false).unwrap();
    assert!(code.contains("= logarithm(") && !code.contains("WARNING") && !code.contains("EBX"), "{code}");
    // Nothing is known in other functions.
    decompiler.set_stub_register("EBX", SLOTS, &[0x1001]).unwrap();
    assert!(decompiler.decompile(0x1000, "fixture", false).unwrap().contains("unaff_EBX"));
    assert!(decompiler.set_stub_register("NONE", SLOTS, &[0x1000]).is_err());
    assert!(decompiler.set_stub_register("EBX", SLOTS, &[0x1002, 0x1000]).is_err());
}

/// RISC-V's `jalr` clears the lowest bit of the address, which hid the import.
#[test]
fn a_riscv_jump_to_an_import_returns_its_result() {
    let words: [u32; 3] = [
        0x0000_2e17, // auipc t3, 0x2
        0x000e_3e03, // ld t3, 0(t3)
        0x000e_0367, // jalr t1, t3
    ];
    let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let code = decompile(Arch::Riscv64, &bytes, &[LOCK]);
    assert!(code.contains("= unlock(param_1);") && code.contains("return iVar1;"), "{code}");
    assert!(!code.contains("WARNING") && !code.contains("0xffff"), "{code}");
}

#[test]
fn a_slot_read_before_the_jump_is_followed() {
    let code = aarch64(&[ADRP_X16_SLOTS, LDR_X16_FIRST, BR_X16], &[LOCK]);
    assert!(code.contains("= unlock(param_1);") && code.contains("return iVar1;"), "{code}");
    assert!(!code.contains("WARNING"), "{code}");
}

#[test]
fn a_jump_to_an_import_that_returns_nothing_returns_nothing() {
    let code = aarch64(&[ADRP_X16_SLOTS, LDR_X16_FIRST, BR_X16], &[FREE]);
    assert!(code.contains("void fixture(") && code.contains("  release(param_1);"), "{code}");
    assert!(!code.contains("WARNING"), "{code}");
}

/// Whether the C of x86-64 `code` warns of an indirect jump that is no switch.
fn warns(code: &[u8]) -> bool {
    let c = decompile(Arch::X86_64, code, &[]);
    let warns = c.contains("Treating indirect jump as call");
    assert_eq!(warns, c.contains("UNRECOVERED_JUMPTABLE") || c.contains("WARNING"), "{c}");
    assert!(c.contains("(*"), "{c}");
    warns
}

#[test]
fn a_function_that_ends_with_a_call_through_a_pointer_does_so_without_a_warning() {
    for code in [
        &[0xff, 0x27][..],                                                               // jmp [rdi]
        &[0xff, 0xe6],                                                                   // jmp rsi
        &[0x48, 0x8b, 0x07, 0xff, 0x60, 0x18], // mov rax, [rdi]; jmp [rax+0x18]
        &[0xff, 0xa7, 0x10, 0xb0, 0x01, 0],    // jmp [rdi+0x1b010]
        &[0xff, 0x25, 0xfa, 0x1f, 0, 0],       // jmp [rip+0x1ffa]
        &[0x53, 0x48, 0x89, 0xfb, 0xff, 0x17, 0x48, 0x89, 0xdf, 0x5b, 0xff, 0x67, 0x08], // the frame is gone
    ] {
        assert!(!warns(code), "{code:x?}");
    }
}

#[test]
fn a_jump_that_may_be_a_lost_switch_keeps_its_warning() {
    for code in [
        &[0xff, 0x24, 0xf7][..],               // jmp [rdi+rsi*8]
        &[0xff, 0x24, 0xfd, 0, 0x30, 0, 0],    // jmp [rdi*8+0x3000]
        &[0xff, 0xa7, 0, 0x30, 0x40, 0],       // jmp [rdi+0x403000]
        &[0x48, 0x83, 0xec, 0x18, 0xff, 0x27], // sub rsp, 0x18; jmp [rdi]
        &[0xff, 0xe3],                         // jmp rbx, which no caller passes
    ] {
        assert!(warns(code), "{code:x?}");
    }
}

#[test]
fn a_call_through_a_pointer_at_the_end_has_no_warning_on_aarch64() {
    let code = aarch64(&[0xf940_0001, 0xf940_0421, 0xd61f_0020], &[]); // ldr x1, [x0]; ldr x1, [x1, #8]; br x1
    assert!(code.contains("(*") && !code.contains("WARNING"), "{code}");
    let indexed = aarch64(&[0xf861_7801, 0xd61f_0020], &[]); // ldr x1, [x0, x1, lsl #3]; br x1
    assert!(indexed.contains("Treating indirect jump as call"), "{indexed}");
}

#[test]
fn a_path_that_ends_in_a_function_without_a_result_says_there_is_none() {
    let code = [
        0xb400_0081, // cbz x1, the second jump
        ADRP_X16_SLOTS,
        LDR_X16_FIRST,
        BR_X16,
        ADRP_X16_SLOTS,
        LDR_X16_SECOND,
        BR_X16,
    ];
    let code_with = |second| aarch64(&code, &[LOCK, second]);
    let none = code_with(FREE);
    assert!(none.contains("void fixture(") && !none.contains("extraout"), "{none}");
    let both = code_with(("lock", "int4 lock(void *lock);"));
    assert!(both.contains("int4 fixture("), "{both}");
}

#[test]
fn a_function_that_returns_a_structure_through_x8_does_not_return_the_imports_result() {
    let store = 0xf900_0101; // str x1, [x8]
    let code = aarch64(&[store, ADRP_X16_SLOTS, LDR_X16_FIRST, BR_X16], &[LOCK]);
    assert!(code.contains("void fixture(") && code.contains("  unlock("), "{code}");
}
