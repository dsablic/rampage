//! Switches that Ghidra finds the cases of in more than one round.

use rampage_arch::Arch;
use rampage_decompiler::{Decompiler, EntryRegisters, MemoryRegion, SwitchCases};

const GLOBAL_POINTER: u32 = 0x28000;

fn region(base: u64, bytes: &'static [u8], executable: bool) -> MemoryRegion<'static> {
    MemoryRegion { base, bytes, size: bytes.len() as u64, readable: true, writable: false, executable }
}

/// The C of a state machine in big-endian MIPS32 at 0x1000 that enters its loop with a state it knows, 1. `add` is the
/// instruction between the load of a table's entry and the jump to it, and `table` has the entries for these cases.
fn mips_machine(add: u32, table: &[u32; 4], folding: bool) -> String {
    let code: [u32; 32] = [
        0x27bd_ffe0, // addiu $sp, $sp, -32
        0xafbf_001c, // sw $ra, 28($sp)
        0xafb0_0018, // sw $s0, 24($sp)
        0x0080_8025, // move $s0, $a0
        0x3402_0001, // ori $v0, $zero, 1
        0x2c43_0004, // loop: sltiu $v1, $v0, 4
        0x1060_0015, // beqz $v1, end
        0x0002_1080, // sll $v0, $v0, 2
        0x3403_3000, // ori $v1, $zero, 0x3000
        0x0043_1021, // addu $v0, $v0, $v1
        0x8c42_0000, // lw $v0, 0($v0)
        add,
        0x0040_0008, // jr $v0
        0x0000_0000, // nop
        0x3419_2000, // one: ori $t9, $zero, 0x2000
        0x0320_f809, // jalr $t9
        0x8e04_0000, // lw $a0, 0($s0)
        0x1000_fff3, // b loop
        0x8e02_0004, // lw $v0, 4($s0)
        0x3402_0016, // two: ori $v0, $zero, 22
        0xae02_0008, // sw $v0, 8($s0)
        0x1000_ffef, // b loop
        0x8e02_0004, // lw $v0, 4($s0)
        0x3402_0021, // three: ori $v0, $zero, 33
        0xae02_000c, // sw $v0, 12($s0)
        0x3419_2008, // ori $t9, $zero, 0x2008
        0x0320_f809, // jalr $t9
        0x0000_0000, // nop
        0x8fb0_0018, // end: lw $s0, 24($sp)
        0x8fbf_001c, // lw $ra, 28($sp)
        0x03e0_0008, // jr $ra
        0x27bd_0020, // addiu $sp, $sp, 32
    ];
    let bytes = |words: &[u32]| words.iter().flat_map(|word| word.to_be_bytes()).collect::<Vec<u8>>();
    let machine = bytes(&code);
    let callee = bytes(&[0x03e0_0008, 0, 0x03e0_0008, 0]); // jr $ra; nop
    let table = bytes(table);
    let regions = [
        region(0x1000, machine.leak(), true),
        region(0x2000, callee.leak(), true),
        region(0x3000, table.leak(), false),
    ];
    let mut decompiler = Decompiler::open_regions(Arch::Mips, true, &regions).unwrap();
    decompiler.add_symbol(0x2000, "work");
    decompiler.add_symbol(0x2008, "stop");
    decompiler.set_noreturn(0x2008, false).unwrap();
    decompiler.set_read_only_folding(folding).unwrap();
    let registers = EntryRegisters { address: None, constant: Some(("gp".to_owned(), GLOBAL_POINTER.into())) };
    decompiler.set_entry_registers(&registers).unwrap();
    decompiler.decompile(0x1000, "machine", false).unwrap()
}

const CASES: [u32; 4] = [0x1070, 0x1038, 0x104c, 0x105c];

fn check(code: &str) {
    for text in ["stop(", "work(", "case 1:", "case 2:", "case 3:", "= 0x16;", "= 0x21;"] {
        assert!(code.contains(text), "{text} in {code}");
    }
    let other = code.lines().find(|line| line.contains("WARNING") && !line.contains("Subroutine does not return"));
    assert!(other.is_none(), "{code}");
}

/// As in zlib's `inflateBack`: the first time Ghidra follows the switch, only the case of the first state is there. It
/// starts over for the others, and again for a call in one of them that it finds not to return.
#[test]
fn a_loop_that_starts_in_a_known_state_shows_every_case() {
    let relative = CASES.map(|case| case.wrapping_sub(GLOBAL_POINTER));
    for folding in [false, true] {
        check(&mips_machine(0x005c_1021 /* addu $v0, $v0, $gp */, &relative, folding));
        check(&mips_machine(0 /* nop */, &CASES, folding));
    }
}

// `machine` of fixtures/state_machine.c and its table.
const O1_CODE: &str = "41574156534989fe31dbb8030000004c8d3dea1f0000eb110f1f84000000000041895e0cb80500000083f80974f283c0\
    fd83f8057752496304874c01f8ffe0418b3ee8c90f000001c3418b4604ebda410b5e1c418b4620ebd0412b5e10b80300\
    0000ebc5410faf5e14418b4618ebba41335e08418b460cebb089dfe8800f000001c3418b4624eba189d85b415e415fc3";
const O1_TABLE: &str = "3fe0ffff6fe0ffff59e0ffff64e0ffff4fe0ffff79e0ffff";
const O2_CODE: &str = "41574156534989fe31dbb8030000004c8d3dea1f0000eb0d41895e0c412b5e10b80300000083c0fd83f8067747496304\
    874c01f8ffe0418b3ee8d20f000001c3418b4604ebdf410b5e1c418b4620ebd5410faf5e14418b4618ebca41335e0841\
    8b460cebc089dfe8940f000001c3418b4624ebb189d85b415e415fc3";
const O2_TABLE: &str = "36e0ffff5be0ffff1ce0ffff50e0ffff46e0ffff65e0ffff18e0ffff";

fn x64_machine(code: &str, table: &str) -> String {
    let bytes = |hex: &str| -> &'static [u8] {
        let digits: Vec<u8> = hex.chars().map(|digit| digit.to_digit(16).unwrap() as u8).collect();
        digits.chunks(2).map(|pair| pair[0] << 4 | pair[1]).collect::<Vec<u8>>().leak()
    };
    let mut callees = [0xcc_u8; 0x20];
    (callees[0], callees[0x10]) = (0xc3, 0xc3); // ret
    let regions = [
        region(0x1000, bytes(code), true),
        region(0x2000, callees.to_vec().leak(), true),
        region(0x3000, bytes(table), false),
    ];
    let mut decompiler = Decompiler::open_regions(Arch::X86_64, false, &regions).unwrap();
    decompiler.add_symbol(0x2000, "work");
    decompiler.add_symbol(0x2010, "add");
    decompiler.decompile(0x1000, "machine", false).unwrap()
}

/// Clang's -O2 turns `state = 5` into a jump to the case, so the first state is one number: the C had no switch at all.
#[test]
fn an_x64_loop_that_starts_in_a_known_state_shows_its_switch() {
    let code = x64_machine(O2_CODE, O2_TABLE);
    for case in 3..=9 {
        assert!(code.contains(&format!("case {case}:")), "{case} in {code}");
    }
    assert!(code.contains("work(") && code.contains("add(") && !code.contains("WARNING"), "{code}");
}

/// At -O1 the state is 3 or 5 when Ghidra first follows the switch, so it found the entries for states of three bits
/// only: case 8 was missing and the others had the labels 6 to 10.
#[test]
fn a_loop_that_starts_in_one_of_two_states_has_the_right_labels() {
    let code = x64_machine(O1_CODE, O1_TABLE);
    let labels: Vec<&str> = code.lines().filter_map(|line| line.trim().strip_prefix("case ")).collect();
    assert_eq!(labels, ["3:", "4:", "5:", "6:", "7:", "8:"], "{code}");
    let (_, last) = code.split_once("case 8:").unwrap();
    assert!(last.contains("work(") && !code.contains("WARNING"), "{code}");
}

/// Position-independent i386 code asks a small function, which has no name in a stripped file, for its own address.
#[test]
fn an_i386_switch_whose_table_a_get_pc_thunk_locates_reads_as_a_switch() {
    #[rustfmt::skip]
    static CODE: [u8; 0x54] = [
        0xe8, 0x4b, 0x00, 0x00, 0x00, // call thunk
        0x05, 0xfb, 0x0f, 0x01, 0x00, // add eax, 0x10ffb: 0x11000
        0x83, 0xec, 0x1c, // sub esp, 0x1c
        0x89, 0x44, 0x24, 0x08, // mov [esp + 8], eax
        0x8b, 0x54, 0x24, 0x20, // mov edx, [esp + 0x20]
        0x31, 0xf6, // xor esi, esi
        0x80, 0x3a, 0x03, // cmp byte ptr [edx], 3
        0x77, 0x2c, // ja end
        0x8b, 0x5c, 0x24, 0x08, // 0x1c, dispatch: mov ebx, [esp + 8]
        0x0f, 0xb6, 0x02, // movzx eax, byte ptr [edx]
        0x8b, 0x8c, 0x83, 0x00, 0xf0, 0xff, 0xff, // mov ecx, [ebx + eax*4 - 0x1000]
        0x01, 0xd9, // add ecx, ebx
        0xff, 0xe1, // 0x2c: jmp ecx
        0x46, // 0x2e, case 0: inc esi
        0xeb, 0x11, // jmp next
        0x56, // 0x31, case 1: push esi
        0xe8, 0x19, 0x00, 0x00, 0x00, // call thunk
        0x5e, // pop esi
        0xeb, 0x08, // jmp next
        0xc7, 0x44, 0x24, 0x0c, 0x05, 0x00, 0x00, 0x00, // 0x3a, case 2: mov dword ptr [esp + 0xc], 5
        0x42, // 0x42, next: inc edx
        0x80, 0x3a, 0x03, // cmp byte ptr [edx], 3
        0x76, 0xd4, // jbe dispatch
        0x89, 0xf0, // 0x48, case 3, end: mov eax, esi
        0x83, 0xc4, 0x1c, // add esp, 0x1c
        0xc3, // ret
        0x90, 0x90,
        0x8b, 0x04, 0x24, // 0x50, thunk: mov eax, [esp]
        0xc3, // ret
    ];
    let table: Vec<u8> =
        [0x2eu32, 0x31, 0x3a, 0x48].iter().flat_map(|case| case.wrapping_sub(0x11000).to_le_bytes()).collect();
    let decompile = |code: &'static [u8]| {
        let regions = [region(0, code, true), region(0x10000, table.clone().leak(), false)];
        let mut decompiler = Decompiler::open_regions(Arch::X86, false, &regions).unwrap();
        decompiler.set_called_functions(&[0, 0x50]).unwrap();
        decompiler.decompile(0, "machine", false).unwrap()
    };
    let code = decompile(&CODE);
    assert!(code.contains("switch(") && code.contains("case 2:"), "{code}");
    assert!(!code.contains("unaff_") && !code.contains("indirect jump"), "{code}");
    // `mov eax, [esp + 4]`, an argument, is no such function.
    let mut other = CODE;
    other[0x51..].copy_from_slice(&[0x44, 0x24, 0x04]);
    let code = decompile(other.to_vec().leak());
    assert!(!code.contains("switch("), "{code}");
}

/// `switch (*p)` with two cases, `[first, second, first]` in the table at 0x2000, and no comparison. An address of
/// another function follows the table.
fn unbounded_switch() -> Decompiler {
    const CODE: [u8; 0x46] = {
        let mut code = [0xcc; 0x46];
        // movzx eax, byte ptr [rdi]; jmp qword ptr [8*rax + 0x2000]
        let dispatch = [0x0f, 0xb6, 0x07, 0xff, 0x24, 0xc5, 0, 0x20, 0, 0];
        let mut at = 0;
        while at < dispatch.len() {
            code[at] = dispatch[at];
            at += 1;
        }
        // mov eax, 11h; ret, then with 22h and 33h
        let mut block = 0;
        while block < 3 {
            let start = 0x20 + block * 0x10;
            let bytes = [0xb8, 0x11 * (block as u8 + 1), 0, 0, 0, 0xc3];
            let mut at = 0;
            while at < bytes.len() {
                code[start + at] = bytes[at];
                at += 1;
            }
            block += 1;
        }
        code
    };
    const TABLE: [u8; 256 * 8] = {
        let mut table = [0; 256 * 8];
        let mut entry = 0;
        while entry < 4 {
            table[entry * 8] = [0x20, 0x30, 0x20, 0x40][entry];
            table[entry * 8 + 1] = 0x10;
            entry += 1;
        }
        table
    };
    Decompiler::open_regions(Arch::X86_64, false, &[region(0x1000, &CODE, true), region(0x2000, &TABLE, false)])
        .unwrap()
}

/// Cases of a switch in the function at 0x1000 that nothing is known to bound.
fn cases(jump: u64, targets: &[u64]) -> SwitchCases {
    SwitchCases { function: 0x1000, jump, bounded: false, targets: targets.to_vec() }
}

/// Ghidra stops at the last target it has not seen before, one entry short here, unless it is told how many there are.
#[test]
fn the_cases_given_for_a_switch_are_the_whole_table() {
    let targets = |decompiler: &mut Decompiler| {
        decompiler.decompile(0x1000, "fixture", false).unwrap();
        decompiler
            .structured_result()
            .unwrap()
            .jump_tables
            .iter()
            .map(|table| table.targets.clone())
            .collect::<Vec<_>>()
    };
    let mut decompiler = unbounded_switch();
    assert_ne!(targets(&mut decompiler), [[0x1020, 0x1030, 0x1020]]);
    decompiler.set_switch_cases(&[cases(0x1003, &[0x1020, 0x1030, 0x1020])]).unwrap();
    assert_eq!(targets(&mut decompiler), [[0x1020, 0x1030, 0x1020]]);
    let code = decompiler.decompile(0x1000, "fixture", false).unwrap();
    assert!(code.contains("0x22") && !code.contains("0x33"), "{code}");
    assert!(code.contains("No bound of this switch is known here"), "{code}");
    let mut decompiler = unbounded_switch();
    let bounded = SwitchCases { bounded: true, ..cases(0x1003, &[0x1020, 0x1030, 0x1020]) };
    decompiler.set_switch_cases(&[bounded]).unwrap();
    let code = decompiler.decompile(0x1000, "fixture", false).unwrap();
    assert!(code.contains("0x22") && !code.contains("No bound"), "{code}");
    // The jump's own address: a value the source rules out.
    let mut decompiler = unbounded_switch();
    decompiler.set_switch_cases(&[cases(0x1003, &[0x1020, 0x1003, 0x1020, 0x1040])]).unwrap();
    assert_eq!(targets(&mut decompiler), [[0x1020, 0x1020, 0x1040]]);
    let table = &decompiler.structured_result().unwrap().jump_tables[0];
    assert_eq!(table.case_values, [Some(0), Some(2), Some(3)]);
}

/// What Ghidra finds itself stays where it has no other targets, and a jump that is not there does no harm.
#[test]
fn cases_given_for_a_switch_ghidra_finds_change_nothing() {
    let mut decompiler = unbounded_switch();
    let own = decompiler.decompile(0x1000, "fixture", false).unwrap();
    let all = [0x1020, 0x1030, 0x1020, 0x1040];
    decompiler.set_switch_cases(&[cases(0x1003, &all), cases(0x1020, &[0x1030])]).unwrap();
    let given = decompiler.decompile(0x1000, "fixture", false).unwrap();
    assert!(own.contains("0x33"), "{own}");
    assert_eq!(own, given);
}

/// A table read past its end leads into other functions. Ghidra stops before it follows them: here the first of a few
/// hundred blocks, each with a switch that leads to the next and that it would recover on the flow of all before.
#[test]
fn a_table_read_past_its_end_is_not_followed() {
    const BLOCKS: usize = 500;
    const ENTRY: [u8; 11] = [0x40, 0x0f, 0xb6, 0xc7, 0xff, 0x24, 0xc5, 0, 0x80, 0, 0]; // jmp [0x8000 + 8 * dil]
    let mut code = vec![0xcc; 0x40 + BLOCKS * 32];
    code[..ENTRY.len()].copy_from_slice(&ENTRY);
    code[0x20..0x26].copy_from_slice(&[0xb8, 0x11, 0, 0, 0, 0xc3]);
    code[0x30..0x36].copy_from_slice(&[0xb8, 0x22, 0, 0, 0, 0xc3]);
    let mut table = vec![0x1020_u64, 0x1030, 0x1040, 0];
    for block in 0..BLOCKS {
        let at = 0x40 + block * 32;
        for load in 0..4 {
            // add rdx, [rdi + 8 * load]
            code[at + load * 4..][..4].copy_from_slice(&[0x48, 0x03, 0x57, 8 * load as u8]);
        }
        code[at + 16..][..ENTRY.len()].copy_from_slice(&ENTRY);
        code[at + 23..][..4].copy_from_slice(&(0x8000 + 8 * table.len() as u32).to_le_bytes());
        let next = if block + 1 < BLOCKS { 0x1000 + at as u64 + 32 } else { 0x1030 };
        table.extend([next, 0x1020, 0]);
    }
    table.resize(table.len() + 0x100, 0);
    let table: Vec<u8> = table.into_iter().flat_map(u64::to_le_bytes).collect();
    let regions = [region(0x1000, code.leak(), true), region(0x8000, table.leak(), false)];
    let mut decompiler = Decompiler::open_regions(Arch::X86_64, false, &regions).unwrap();
    decompiler.set_switch_cases(&[cases(0x1004, &[0x1020, 0x1030])]).unwrap();
    let start = std::time::Instant::now();
    decompiler.decompile(0x1000, "fixture", false).unwrap();
    let elapsed = start.elapsed();
    assert_eq!(decompiler.structured_result().unwrap().jump_tables[0].targets, [0x1020, 0x1030]);
    assert!(elapsed.as_secs() < 5, "{elapsed:?}");
}

#[test]
fn unusable_switch_cases_are_refused() {
    let mut decompiler = unbounded_switch();
    for targets in [vec![], vec![0x1020; 4097]] {
        assert!(decompiler.set_switch_cases(&[cases(0x1003, &targets)]).is_err());
    }
    assert!(decompiler.decompile(0x1000, "fixture", false).is_ok());
}
