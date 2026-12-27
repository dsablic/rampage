use rampage_arch::{Arch, Disassembler, Flow, JumpTable, MAX_JUMP_TABLE_ENTRIES, decoder_for};

// call next; pop eax; add eax, 0x2ffb: eax holds 0x4000.
const PC_BASE: [u8; 11] = [0xe8, 0, 0, 0, 0, 0x58, 0x05, 0xfb, 0x2f, 0, 0];
const BOUND: [u8; 5] = [0x83, 0xfa, 3, 0x77, 0x60];
// add eax, [eax + edx*4 - 0x2000]
const ADD_MEMORY: [u8; 7] = [0x03, 0x84, 0x90, 0, 0xe0, 0xff, 0xff];
const JUMP: [u8; 2] = [0xff, 0xe0];

fn step(decoder: &mut dyn Disassembler, bytes: &[u8], address: &mut u64) {
    let mut offset = 0;
    while offset < bytes.len() {
        let instruction = decoder.decode(&bytes[offset..], *address);
        assert_ne!(instruction.flow, Flow::Invalid);
        offset += usize::from(instruction.len);
        *address += u64::from(instruction.len);
    }
    assert_eq!(offset, bytes.len());
}

fn dispatch(prefix: &[u8], bound: &[u8], gap: &[u8], add: &[u8], after: &[u8]) -> Option<JumpTable> {
    let mut decoder = decoder_for(Arch::X86).unwrap();
    let mut address = 0x1000;
    for bytes in [prefix, bound, gap, add, after, &JUMP] {
        step(decoder.as_mut(), bytes, &mut address);
    }
    decoder.jump_table()
}

#[test]
fn i386_memory_add_keeps_the_prewrite_base_and_signed_displacements() {
    let table = dispatch(&PC_BASE, &BOUND, &[], &ADD_MEMORY, &[]).unwrap();
    assert_eq!(table.guard, 0x100b);
    assert_eq!((table.table, table.base, table.entry_size, table.entries), (0x2000, Some(0x4000), 4, 4));
    assert!(table.signed);
    assert_eq!(table.target(0xffff_d234), Some(0x1234));
    assert_eq!(table.target(0x20), Some(0x4020));
    // Memory entries are offsets added to eax, not absolute target pointers.
    assert_eq!(table.target(0x1234), Some(0x5234));
}

#[test]
fn i386_relative_targets_use_modulo_32_for_high_bits_carry_and_negative_offsets() {
    for (base, raw, target) in [
        (0x4000u32, 0x8000_1234, 0x8000_5234),
        (0x4000, 0x7fff_e000, 0x8000_2000),
        (0x4000, 0xffff_8000, 0xffff_c000),
        (0x4000, 0xffff_d234, 0x1234),
        (0xffff_f000, 0x2000, 0x1000),
        (0xffff_f000, 0xffff_f000, 0xffff_e000),
        (0xffff_ffff, 1, 0),
    ] {
        let mut prefix = PC_BASE;
        prefix[7..].copy_from_slice(&base.wrapping_sub(0x1005).to_le_bytes());
        let displacement = 0x2000u32.wrapping_sub(base).to_le_bytes();
        let add = [&[0x03, 0x84, 0x90][..], &displacement].concat();
        let combined = dispatch(&prefix, &BOUND, &[], &add, &[]).unwrap();
        // Separate mov ecx, [eax + edx*4 + displacement]; add eax, ecx uses the same target width.
        let load_add = [&[0x8b, 0x8c, 0x90][..], &displacement, &[0x01, 0xc8]].concat();
        let separate = dispatch(&prefix, &BOUND, &[], &load_add, &[]).unwrap();
        for table in [combined, separate] {
            assert_eq!(table.table, 0x2000);
            assert_eq!(table.target(raw), Some(target), "base={base:#x} entry={raw:#x}");
        }
    }
}

#[test]
fn i386_table_entries_require_a_native_width_register_jump() {
    let forms: &[&[u8]] =
        &[&ADD_MEMORY, &[0x8b, 0x8c, 0x90, 0, 0xe0, 0xff, 0xff, 0x01, 0xc8], &[0x8b, 0x04, 0x95, 0, 0x20, 0, 0]];
    for &form in forms {
        let table = dispatch(&PC_BASE, &BOUND, &[], form, &[]).expect("jmp eax");
        let native_target = table.target(0x11234).unwrap();
        assert_ne!(native_target, native_target & 0xffff);
        let mut decoder = decoder_for(Arch::X86).unwrap();
        let mut address = 0x1000;
        for bytes in [&PC_BASE[..], &BOUND, form, &[0x66, 0xff, 0xe0]] {
            step(decoder.as_mut(), bytes, &mut address);
        }
        assert_eq!(decoder.jump_table(), None, "jmp ax after {form:x?}");
    }
}

#[test]
fn x64_relative_targets_keep_64_bit_arithmetic_even_with_a_low_base() {
    let mut decoder = decoder_for(Arch::X86_64).unwrap();
    let mut address = 0x1000;
    for bytes in [
        &[0x48, 0x8d, 0x05, 0xf9, 0x2f, 0, 0][..], // lea rax, [rip + 0x4000]
        &[0x48, 0x83, 0xfa, 3, 0x77, 0x60],
        &[0x48, 0x63, 0x8c, 0x90, 0, 0xe0, 0xff, 0xff], // movsxd rcx, [rax + rdx*4 - 0x2000]
        &[0x48, 0x01, 0xc8, 0xff, 0xe0],
    ] {
        step(decoder.as_mut(), bytes, &mut address);
    }
    let table = decoder.jump_table().unwrap();
    assert_eq!(table.base, Some(0x4000));
    assert_eq!(table.target(0x8000_1234), Some(0xffff_ffff_8000_5234));
    assert_eq!(table.target(0xffff_8000), Some(0xffff_ffff_ffff_c000));
    assert_eq!(table.target(0xffff_d234), Some(0x1234));
}

#[test]
fn memory_add_uses_known_base_and_bounded_index_copies() {
    // mov ebx, eax; add eax, [ebx + edx*4 - 0x2000]
    let aliased_base = [0x03, 0x84, 0x93, 0, 0xe0, 0xff, 0xff];
    let expected = dispatch(&PC_BASE, &BOUND, &[], &ADD_MEMORY, &[]);
    assert_eq!(dispatch(&PC_BASE, &BOUND, &[0x89, 0xc3], &aliased_base, &[]), expected);
    // Copy the target to ecx before clobbering eax, then restore it for the jump.
    assert_eq!(dispatch(&PC_BASE, &BOUND, &[], &ADD_MEMORY, &[0x89, 0xc1, 0x31, 0xc0, 0x89, 0xc8]), expected);
    // mov ecx, edx; cmp ecx, 3; ja: the bound reaches the unchanged edx copy.
    let copied_index = [&[0x89, 0xd1][..], &[0x83, 0xf9, 3, 0x77, 0x60]].concat();
    let table = dispatch(&PC_BASE, &copied_index, &[], &ADD_MEMORY, &[]).unwrap();
    assert_eq!((table.table, table.base, table.entries), (0x2000, Some(0x4000), 4));
}

#[test]
fn memory_add_preserves_get_pc_thunk_and_cross_block_evidence() {
    let mut decoder = decoder_for(Arch::X86).unwrap();
    let thunk = |address, size| (address == 0x3000 && size == 4).then_some(0xc324_048b);
    assert_eq!(decoder.decode_with_memory(&[0xe8, 0xfb, 0x1f, 0, 0], 0x1000, &thunk).flow, Flow::Call(0x3000));
    let mut address = 0x1005;
    step(decoder.as_mut(), &[0x05, 0xfb, 0x2f, 0, 0], &mut address);
    step(decoder.as_mut(), &BOUND, &mut address);
    let bounded = decoder.facts().unwrap();
    let unbounded = decoder.taken_facts().unwrap();
    for (facts, expected_entries) in [(&bounded, Some(4)), (&unbounded, None), (&bounded.meet(&unbounded), None)] {
        decoder.reset();
        decoder.assume(facts);
        let mut dispatch_address = 0x1100;
        step(decoder.as_mut(), &ADD_MEMORY, &mut dispatch_address);
        step(decoder.as_mut(), &JUMP, &mut dispatch_address);
        assert_eq!(decoder.jump_table().map(|table| table.entries), expected_entries);
    }
}

#[test]
fn memory_add_does_not_revive_clobbered_bases_indices_or_targets() {
    type ClobberedDispatch<'a> = (&'a str, &'a [u8], &'a [u8], &'a [u8]);
    let aliased_base = [0x03, 0x84, 0x93, 0, 0xe0, 0xff, 0xff];
    let cases: &[ClobberedDispatch<'_>] = &[
        ("destination", &[0x31, 0xc0], &ADD_MEMORY, &[]),
        ("destination partial write", &[0xb0, 0], &ADD_MEMORY, &[]),
        ("index", &[0x42], &ADD_MEMORY, &[]),
        ("base alias", &[0x89, 0xc3, 0x31, 0xdb], &aliased_base, &[]),
        ("unknown destination with known alias", &[0x89, 0xc3, 0x31, 0xc0], &aliased_base, &[]),
        ("target", &[], &ADD_MEMORY, &[0x31, 0xc0]),
        ("target partial write", &[], &ADD_MEMORY, &[0xb0, 0]),
        ("caller-saved target", &[], &ADD_MEMORY, &[0xe8, 0, 0, 0, 0]),
    ];
    for &(name, gap, add, after) in cases {
        assert_eq!(dispatch(&PC_BASE, &BOUND, gap, add, after), None, "{name}");
    }
    // A copied base survives a write to its former alias when the destination uses the remaining known copy.
    let copied = [&PC_BASE[..], &[0x89, 0xc3, 0x31, 0xc0]].concat();
    let add_ebx = [0x03, 0x9c, 0x93, 0, 0xe0, 0xff, 0xff];
    let table = dispatch(&copied, &BOUND, &[], &add_ebx, &[0x89, 0xd8]).unwrap();
    assert_eq!((table.table, table.base), (0x2000, Some(0x4000)));
}

#[test]
fn memory_add_requires_a_dense_unsigned_index_bound() {
    for bound in [
        &[][..],
        &[0x83, 0xfa, 3, 0x7f, 0x60],             // jg: signed indices may be negative.
        &[0x83, 0xf9, 3, 0x77, 0x60],             // Bounds ecx instead of edx.
        &[0x83, 0xfa, 3, 0x85, 0xc9, 0x77, 0x60], // test ecx, ecx: the flags are not the comparison's.
        &[0x83, 0xfa, 0, 0x73, 0x60],             // jae zero has no bounded fall-through.
        &[0x83, 0xe2, 5],                         // A sparse mask does not describe a dense table.
    ] {
        assert_eq!(dispatch(&PC_BASE, bound, &[], &ADD_MEMORY, &[]), None, "{bound:x?}");
    }
    for (bound, entries) in [(&[0x83, 0xfa, 4, 0x73, 0x60][..], 4), (&[0x83, 0xe2, 3], 4)] {
        assert_eq!(dispatch(&PC_BASE, bound, &[], &ADD_MEMORY, &[]).unwrap().entries, entries);
    }
    let limits = [(MAX_JUMP_TABLE_ENTRIES - 1, Some(MAX_JUMP_TABLE_ENTRIES)), (MAX_JUMP_TABLE_ENTRIES, None)];
    for (limit, expected) in limits {
        let bound = [&[0x81, 0xfa][..], &(limit as u32).to_le_bytes(), &[0x77, 0x60]].concat();
        assert_eq!(dispatch(&PC_BASE, &bound, &[], &ADD_MEMORY, &[]).map(|table| table.entries), expected);
    }
}

#[test]
fn memory_add_rejects_unknown_loads_and_unsupported_operand_forms() {
    for add in [
        &[0x03, 0x00][..],                              // No bounded index.
        &[0x03, 0x84, 0x50, 0, 0xe0, 0xff, 0xff],       // Index scale 2, not 4.
        &[0x03, 0x84, 0x88, 0, 0xe0, 0xff, 0xff],       // Unbounded ecx index.
        &[0x03, 0x84, 0x93, 0, 0xe0, 0xff, 0xff],       // Unknown ebx base.
        &[0x66, 0x03, 0x84, 0x90, 0, 0xe0, 0xff, 0xff], // Word arithmetic.
        &[0x64, 0x03, 0x84, 0x90, 0, 0xe0, 0xff, 0xff], // FS-relative memory.
        &[0x65, 0x03, 0x84, 0x90, 0, 0xe0, 0xff, 0xff], // GS-relative memory.
        &[0x67, 0x03, 0x00],                            // 16-bit address mode.
        &[0x2b, 0x84, 0x90, 0, 0xe0, 0xff, 0xff],       // Subtraction is not the supported dispatch.
    ] {
        assert_eq!(dispatch(&PC_BASE, &BOUND, &[], add, &[]), None, "{add:x?}");
    }
    assert_eq!(dispatch(&[], &BOUND, &[], &ADD_MEMORY, &[]), None);
    // An already loaded absolute table pointer is not a known displacement base.
    let loaded = [0x8b, 0x04, 0x95, 0, 0x20, 0, 0];
    assert_eq!(dispatch(&PC_BASE, &BOUND, &loaded, &ADD_MEMORY, &[]), None);
}

#[test]
fn memory_add_does_not_enable_64_bit_or_address_overridden_dispatches() {
    // lea rax, [rip + 0x4000]; cmp rdx, 3; ja; add rax, [rax + rdx*8 - 0x2000]; jmp rax.
    let base = [0x48, 0x8d, 0x05, 0xf9, 0x2f, 0, 0];
    let bound = [0x48, 0x83, 0xfa, 3, 0x77, 0x60];
    for add in [
        &[0x48, 0x03, 0x84, 0xd0, 0, 0xe0, 0xff, 0xff][..],
        &ADD_MEMORY[..],
        &[0x67, 0x03, 0x84, 0x90, 0, 0xe0, 0xff, 0xff],
    ] {
        let mut decoder = decoder_for(Arch::X86_64).unwrap();
        let mut address = 0x1000;
        for bytes in [&base[..], &bound[..], add, &JUMP] {
            step(decoder.as_mut(), bytes, &mut address);
        }
        assert_eq!(decoder.jump_table(), None, "{add:x?}");
    }
}

/// The table a `movsxd rax, [rdx + rax*4]; add rax, rdx; jmp rax` behind `code` dispatches through, with `rdx` 0x2000.
fn x64_index(code: &[&[u8]]) -> Option<JumpTable> {
    x64_offsets(code).filter(|table| !(table.open_ended && table.entries >= 1 << 8))
}

/// Also with an index of which nothing is known but at most that it is a byte.
fn x64_offsets(code: &[&[u8]]) -> Option<JumpTable> {
    let mut decoder = decoder_for(Arch::X86_64).unwrap();
    let mut address = 0x1000;
    step(decoder.as_mut(), &[0x48, 0x8d, 0x15, 0xf9, 0x0f, 0, 0], &mut address); // lea rdx, [rip + 0xff9]
    let dispatch = [0x48, 0x63, 0x04, 0x82, 0x48, 0x01, 0xd0, 0xff, 0xe0];
    for bytes in code.iter().copied().chain([&dispatch[..]]) {
        step(decoder.as_mut(), bytes, &mut address);
    }
    decoder.jump_table()
}

const JA: [u8; 2] = [0x77, 0x60];
const MOVZX_EAX_AL: [u8; 3] = [0x0f, 0xb6, 0xc0];
const MOVZX_EAX_AX: [u8; 3] = [0x0f, 0xb7, 0xc0];
const CMP_AL: [u8; 2] = [0x3c, 7];
const CMP_AX: [u8; 4] = [0x66, 0x83, 0xf8, 7];
const CMP_EAX: [u8; 3] = [0x83, 0xf8, 7];

/// GCC compares a byte as a byte and only then extends it.
#[test]
fn a_bound_of_a_register_s_low_bits_holds_once_the_rest_is_zero() {
    let zero_byte = [0x0f, 0xb6, 0x07]; // movzx eax, byte ptr [rdi]
    let same = [0x89, 0xc0]; // mov eax, eax
    let resolved: [&[&[u8]]; 7] = [
        &[&CMP_AL, &JA, &MOVZX_EAX_AL],
        &[&CMP_AX, &JA, &MOVZX_EAX_AX],
        &[&CMP_EAX, &JA, &MOVZX_EAX_AL],
        &[&zero_byte, &CMP_AL, &JA],
        &[&zero_byte, &CMP_AL, &JA, &same],
        &[&[0x24, 7], &MOVZX_EAX_AL], // and al, 7
        &[&CMP_EAX, &[0x90], &JA, &same],
    ];
    for code in resolved {
        let table = x64_index(code).unwrap_or_else(|| panic!("{code:x?}"));
        assert_eq!((table.table, table.base, table.entries), (0x2000, Some(0x2000), 8), "{code:x?}");
    }
    let unresolved: [&[&[u8]]; 6] = [
        &[&CMP_AL, &JA],                // The bits above are anything.
        &[&CMP_AL, &JA, &MOVZX_EAX_AX], // So are the second byte's.
        &[&CMP_AL, &JA, &same],
        &[&[0x80, 0xfc, 7], &JA, &MOVZX_EAX_AL],       // cmp ah, 7
        &[&CMP_AL, &JA, &[0x0f, 0xb6, 0xc4]],          // movzx eax, ah
        &[&CMP_AL, &[0x89, 0xf0], &JA, &MOVZX_EAX_AL], // mov eax, esi between the comparison and the branch
    ];
    for code in unresolved {
        assert_eq!(x64_index(code), None, "{code:x?}");
    }
}

/// `switch (table[*p])` compares memory and reads it again.
#[test]
fn a_bound_of_memory_holds_until_it_may_have_changed() {
    let compare = [0x80, 0xbc, 0x0f, 0x88, 0, 0, 0, 7]; // cmp byte ptr [rdi + rcx + 0x88], 7
    let load = [0x0f, 0xb6, 0x84, 0x0f, 0x88, 0, 0, 0]; // movzx eax, byte ptr [rdi + rcx + 0x88]
    let spill = [0x89, 0x74, 0x24, 8]; // mov dword ptr [rsp + 8], esi
    let beside = [0xc6, 0x84, 0x0f, 0x89, 0, 0, 0, 1]; // mov byte ptr [rdi + rcx + 0x89], 1
    let word: [&[u8]; 3] = [&[0x83, 0x7f, 0x18, 7], &JA, &[0x8b, 0x47, 0x18]]; // [rdi + 0x18]
    let resolved: [&[&[u8]]; 4] =
        [&[&compare, &JA, &load], &[&compare, &spill, &JA, &spill, &load], &[&compare, &beside, &JA, &load], &word];
    for code in resolved {
        assert_eq!(x64_index(code).map(|table| table.entries), Some(8), "{code:x?}");
    }
    for change in [
        &[0xc6, 0x84, 0x0f, 0x88, 0, 0, 0, 1][..], // mov byte ptr [rdi + rcx + 0x88], 1
        &[0xc6, 0x06, 1],                          // mov byte ptr [rsi], 1
        &[0x48, 0xff, 0xc1],                       // inc rcx
        &[0xff, 0x16],                             // call [rsi]
    ] {
        assert_eq!(x64_index(&[&compare, &JA, change, &load]), None, "{change:x?}");
    }
    assert_eq!(x64_index(&[&compare, &JA, word[2]]), None);
    // Thread-local memory is not followed.
    let local = [0x64, 0x80, 0x3c, 0x25, 0x28, 0, 0, 0, 7];
    assert_eq!(x64_index(&[&local, &JA, &[0x64, 0x0f, 0xb6, 0x04, 0x25, 0x28, 0, 0, 0]]), None);
}

/// Where `jbe` is taken the bound holds, and where it falls through it does not.
#[test]
fn a_taken_jbe_bounds_the_index() {
    let mut address = 0x1000;
    let mut decoder = decoder_for(Arch::X86_64).unwrap();
    step(decoder.as_mut(), &[0x48, 0x8d, 0x15, 0xf9, 0x0f, 0, 0, 0x3c, 7, 0x76, 0x60], &mut address);
    let (taken, not_taken) = (decoder.taken_facts().unwrap(), decoder.facts().unwrap());
    let dispatch = [0x0f, 0xb6, 0xc0, 0x48, 0x63, 0x04, 0x82, 0x48, 0x01, 0xd0, 0xff, 0xe0];
    let mut run = |facts| {
        decoder.assume(facts);
        step(decoder.as_mut(), &dispatch, &mut address);
        decoder.jump_table().map(|table| table.entries)
    };
    // Any byte
    assert_eq!((run(&taken), run(&not_taken)), (Some(8), Some(256)));
}

/// `mov edx, [ebx + eax*4 - 0x2000]; add edx, ebx; jmp edx` behind `code`, with 0x4000 in `ebx` before it.
fn i386_spill(code: &[&[u8]]) -> Option<JumpTable> {
    let mut decoder = decoder_for(Arch::X86).unwrap();
    let mut address = 0x1000;
    let base = [0xe8, 0, 0, 0, 0, 0x5b, 0x81, 0xc3, 0xfb, 0x2f, 0, 0]; // call next; pop ebx; add ebx, 0x2ffb
    let bound = [0x83, 0xf8, 3, 0x77, 0x60]; // cmp eax, 3; ja
    let dispatch = [0x8b, 0x94, 0x83, 0, 0xe0, 0xff, 0xff, 0x01, 0xda, 0xff, 0xe2];
    for bytes in [&base[..]].into_iter().chain(code.iter().copied()).chain([&bound[..], &dispatch]) {
        step(decoder.as_mut(), bytes, &mut address);
    }
    decoder.jump_table()
}

/// GCC keeps the offset table's address on the stack in functions that need every register.
#[test]
fn a_known_address_is_followed_through_the_stack() {
    let store = [0x89, 0x5c, 0x24, 0x18]; // mov [esp + 0x18], ebx
    let load = [0x8b, 0x5c, 0x24, 0x18]; // mov ebx, [esp + 0x18]
    let above = [0x8b, 0x5c, 0x24, 0x28]; // mov ebx, [esp + 0x28]
    let clear = [0x31, 0xdb]; // xor ebx, ebx
    let (push, pop) = ([0x56], [0x5e]);
    let (allocate, free) = ([0x83, 0xec, 0x10], [0x83, 0xc4, 0x10]);
    let through_frame: [&[u8]; 4] = [&[0x89, 0x5d, 0xe4], &clear, &push, &[0x8b, 0x5d, 0xe4]]; // [ebp - 0x1c]
    let resolved: [&[&[u8]]; 7] = [
        &[&store, &clear, &load],
        &[&store, &clear, &push, &pop, &load],
        &[&store, &clear, &allocate, &above],
        &[&store, &clear, &allocate, &free, &load],
        &[&store, &clear, &allocate, &[0x8d, 0x64, 0x24, 0x10], &load], // lea esp, [esp + 0x10]
        &[&store, &clear, &[0xff, 0x16], &load],                        // call [esi]
        &through_frame,
    ];
    for code in resolved {
        let table = i386_spill(code).unwrap_or_else(|| panic!("{code:x?}"));
        assert_eq!((table.table, table.base, table.entries), (0x2000, Some(0x4000), 4), "{code:x?}");
    }
    let unresolved: [&[&[u8]]; 7] = [
        &[&store, &clear, &push, &load],
        &[&store, &clear, &allocate, &load],
        &[&store, &clear, &[0x89, 0x74, 0x24, 0x18], &load], // mov [esp + 0x18], esi
        &[&store, &clear, &[0xc6, 0x44, 0x24, 0x1b, 0], &load], // mov byte ptr [esp + 0x1b], 0
        &[&store, &clear, &[0x83, 0xe4, 0xf0], &load],       // and esp, -16
        &[&store, &clear, &[0xc9], &load],                   // leave
        // What the stack pointer has passed is lost: add esp, 0x20; sub esp, 0x20
        &[&store, &clear, &[0x83, 0xc4, 0x20], &[0x83, 0xec, 0x20], &load],
    ];
    for code in unresolved {
        assert_eq!(i386_spill(code), None, "{code:x?}");
    }
    let frame_moved = [through_frame[0], &clear, &[0x89, 0xe5], through_frame[3]]; // mov ebp, esp
    assert_eq!(i386_spill(&frame_moved), None);
}

/// A comparison says how long the table is; a mask or a byte's width only how long it can be.
#[test]
fn a_bound_no_comparison_gives_is_open_ended() {
    let dispatch = |code: &[&[u8]]| {
        let mut decoder = decoder_for(Arch::X86_64).unwrap();
        let mut address = 0x1000;
        step(decoder.as_mut(), &[0x48, 0x8d, 0x15, 0xf9, 0x0f, 0, 0], &mut address); // lea rdx, [rip + 0xff9]
        for bytes in code.iter().copied().chain([&[0xff, 0x24, 0xc2][..]]) {
            step(decoder.as_mut(), bytes, &mut address); // jmp [rdx + rax*8]
        }
        decoder.jump_table().map(|table| (table.entries, table.open_ended))
    };
    let byte = [0x0f, 0xb6, 0x07]; // movzx eax, byte ptr [rdi]
    assert_eq!(dispatch(&[&byte]), Some((256, true)));
    assert_eq!(dispatch(&[&byte, &[0x83, 0xe0, 0x7f]]), Some((128, true))); // and eax, 0x7f
    assert_eq!(dispatch(&[&byte, &CMP_AL, &JA]), Some((8, false)));
    assert_eq!(dispatch(&[&[0x8b, 0x07]]), None); // mov eax, [rdi]
    // Nothing shows where a table of offsets ends, but in 64-bit code the jump is enough to know it for one.
    let offsets = |code: &[&[u8]]| x64_offsets(code).map(|table| (table.entries, table.open_ended));
    assert_eq!(offsets(&[&byte]), Some((256, true)));
    assert_eq!(offsets(&[&[0x8b, 0x07]]), Some((MAX_JUMP_TABLE_ENTRIES, true)));
    // movzx edx, byte ptr [edi]
    assert_eq!(self::dispatch(&PC_BASE, &[0x0f, 0xb6, 0x17], &[], &ADD_MEMORY, &[]), None);
}
