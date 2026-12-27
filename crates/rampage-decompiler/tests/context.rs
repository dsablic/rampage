use rampage_arch::Arch;
use rampage_decompiler::{Decompiler, Segment};

#[test]
fn branches_can_reach_mapped_code_before_the_requested_entry() {
    let cases: &[(Arch, &[u8], &[u8])] = &[
        (Arch::X86_64, &[0xb8, 7, 0, 0, 0, 0xc3], &[0xe9, 0xfb, 0xef, 0xff, 0xff]),
        (Arch::Aarch64, &[0xe0, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6], &[0x00, 0xfc, 0xff, 0x17]),
    ];
    for &(arch, body, branch) in cases {
        let segments = [
            Segment { base: 0x1000, bytes: body, writable: false },
            Segment { base: 0x2000, bytes: branch, writable: false },
        ];
        let mut decompiler = Decompiler::open(arch, false, &segments).unwrap();
        let code = decompiler.decompile(0x2000, "later_entry", false).unwrap();
        assert!(code.contains("return 7;"), "{arch:?}: {code}");
    }
}

#[test]
fn mixed_arm_thumb_functions_do_not_depend_on_query_order() {
    let thumb = [0x07, 0x20, 0x70, 0x47];
    let arm = [0x05, 0x00, 0xa0, 0xe3, 0x1e, 0xff, 0x2f, 0xe1];
    let segments = [
        Segment { base: 0x1000, bytes: &thumb, writable: false },
        Segment { base: 0x1010, bytes: &arm, writable: false },
    ];
    for order in [[true, false, true, false], [false, true, false, true]] {
        let mut decompiler = Decompiler::open(Arch::Arm, false, &segments).unwrap();
        for thumb in order {
            let (address, name, expected) =
                if thumb { (0x1000, "thumb_fn", "return 7;") } else { (0x1010, "arm_fn", "return 5;") };
            let code = decompiler.decompile(address, name, thumb).unwrap();
            assert!(code.contains(expected), "{code}");
        }
    }
}

/// What one function finds stays out of the next: the globals it reads, typed as it reads them, and the place of a pair
/// of registers in the order of the variables. So each function reads as it does on an engine of its own.
#[test]
fn a_function_reads_the_same_whatever_was_decompiled_before() {
    #[rustfmt::skip]
    let code: &[(u64, &[u8])] = &[
        // push rbx; mov rbx, rdi; call 0x1040; mov [rbx], rax; mov [rbx + 8], edx;
        // call 0x1050; mov [rbx + 16], rax; mov [rbx + 24], rdx; pop rbx; ret
        (0x1000, &[0x53, 0x48, 0x89, 0xfb, 0xe8, 0x37, 0, 0, 0, 0x48, 0x89, 0x03, 0x89, 0x53, 8,
                   0xe8, 0x3c, 0, 0, 0, 0x48, 0x89, 0x43, 0x10, 0x48, 0x89, 0x53, 0x18, 0x5b, 0xc3]),
        // The same with the second call alone.
        (0x1020, &[0x53, 0x48, 0x89, 0xfb, 0xe8, 0x27, 0, 0, 0,
                   0x48, 0x89, 0x43, 0x10, 0x48, 0x89, 0x53, 0x18, 0x5b, 0xc3]),
        (0x1040, &[0xff, 0x25, 0, 0, 0x10, 0]), // jmp [rip + 0x100000]
        (0x1050, &[0xff, 0x25, 0, 0, 0x10, 0]),
        (0x1060, &[0x48, 0xc7, 0xc0, 0, 0x30, 0, 0, 0x48, 0x8b, 0, 0xc3]), // mov rax, 0x3000; mov rax, [rax]; ret
        (0x1070, &[0x48, 0xc7, 0xc0, 4, 0x30, 0, 0, 0x8b, 0, 0xc3]), // mov rax, 0x3004; mov eax, [rax]; ret
        // sub rsp, 8; call 0x1040; cmp edx, 1; jne 1f; cvtsi2sd xmm0, rax; movq rax, xmm0;
        // 1: mov edx, edx; add rsp, 8; ret
        (0x1080, &[0x48, 0x83, 0xec, 8, 0xe8, 0xb7, 0xff, 0xff, 0xff, 0x83, 0xfa, 1, 0x75, 0x0a, 0xf2, 0x48, 0x0f, 0x2a,
                   0xc0, 0x66, 0x48, 0x0f, 0x7e, 0xc0, 0x89, 0xd2, 0x48, 0x83, 0xc4, 8, 0xc3]),
    ];
    let mut text = vec![0xcc; 0xa0];
    for (address, bytes) in code {
        text[(address - 0x1000) as usize..][..bytes.len()].copy_from_slice(bytes);
    }
    let segments = [
        Segment { base: 0x1000, bytes: &text, writable: false },
        Segment { base: 0x3000, bytes: &[0; 8], writable: true },
    ];
    let open = || Decompiler::open(Arch::X86_64, false, &segments).unwrap();
    let functions = [0x1000, 0x1020, 0x1060, 0x1070, 0x1080];
    let alone = functions.map(|address| open().decompile(address, "fixture", false).unwrap());
    for first in 0..functions.len() {
        let mut engine = open();
        for at in [first, 0, 1, 2, 3, 4, 0] {
            let code = engine.decompile(functions[at], "fixture", false).unwrap();
            assert_eq!(code, alone[at], "{:#x} after {:#x}", functions[at], functions[first]);
        }
    }
}

#[test]
fn same_language_handles_keep_their_own_images_and_context() {
    let one = [0xb8, 1, 0, 0, 0, 0xc3];
    let two = [0xb8, 2, 0, 0, 0, 0xc3];
    let mut first =
        Decompiler::open(Arch::X86_64, false, &[Segment { base: 0x1000, bytes: &one, writable: false }]).unwrap();
    let mut second =
        Decompiler::open(Arch::X86_64, false, &[Segment { base: 0x1000, bytes: &two, writable: false }]).unwrap();
    for _ in 0..3 {
        let code = first.decompile(0x1000, "one", false).unwrap();
        assert!(code.contains("return 1;"), "{code}");
        let code = second.decompile(0x1000, "two", false).unwrap();
        assert!(code.contains("return 2;"), "{code}");
    }
    drop(second);
    assert!(first.decompile(0x1000, "one", false).unwrap().contains("return 1;"));
}

#[test]
fn mode_changes_invalidate_decoded_instructions_after_a_failed_request() {
    let bytes = [1, 0x20, 0x70, 0x47];
    let mut decompiler =
        Decompiler::open(Arch::Arm, false, &[Segment { base: 0x1000, bytes: &bytes, writable: false }]).unwrap();
    assert!(decompiler.decompile(0x1000, "fixture", false).is_err());
    let code = decompiler.decompile(0x1000, "fixture", true).unwrap();
    assert!(code.contains("return 1;"), "{code}");
    assert!(decompiler.decompile(0x1000, "fixture", false).is_err());
}

#[test]
fn explicit_context_points_support_arm_to_thumb_calls() {
    let arm = [0x04, 0xe0, 0x2d, 0xe5, 0x02, 0, 0, 0xfa, 0x04, 0xf0, 0x9d, 0xe4];
    let thumb = [0x07, 0x20, 0x70, 0x47];
    let mut decompiler = Decompiler::open(
        Arch::Arm,
        false,
        &[
            Segment { base: 0x1000, bytes: &arm, writable: false },
            Segment { base: 0x1014, bytes: &thumb, writable: false },
        ],
    )
    .unwrap();
    decompiler.set_code_modes(&[(0x1000, false), (0x1014, true), (0x1018, false)]).unwrap();
    decompiler.add_symbol(0x1014, "thumb_fn");
    let code = decompiler.decompile(0x1000, "caller", false).unwrap();
    assert!(code.contains("thumb_fn("), "{code}");
    assert!(decompiler.decompile(0x1014, "thumb_fn", true).unwrap().contains("return 7;"));
    decompiler.set_code_modes(&[(0x1018, false), (0x1019, true)]).unwrap();
    for invalid in
        [vec![(0x1000, true), (0x1000, false)], vec![(0x1004, false), (0x1000, true)], vec![(0x1_0000_0000, true)]]
    {
        assert!(decompiler.set_code_modes(&invalid).is_err());
    }
}

#[test]
fn independently_decoded_equal_modes_remain_context_barriers() {
    let mut bytes = vec![0u8; 0x34];
    bytes[..12].copy_from_slice(&[0x04, 0xe0, 0x2d, 0xe5, 1, 0, 0, 0xfa, 4, 0xf0, 0x9d, 0xe4]);
    bytes[0x10..0x12].copy_from_slice(&[0x0e, 0xe0]);
    bytes[0x20..0x28].copy_from_slice(&[5, 0, 0xa0, 0xe3, 0x1e, 0xff, 0x2f, 0xe1]);
    bytes[0x30..0x34].copy_from_slice(&[7, 0x20, 0x70, 0x47]);
    let mut decompiler =
        Decompiler::open(Arch::Arm, false, &[Segment { base: 0xff0, bytes: &bytes, writable: false }]).unwrap();
    decompiler.set_code_modes(&[(0xff0, false), (0x1000, true), (0x1020, true)]).unwrap();
    for _ in 0..3 {
        assert!(decompiler.decompile(0x1000, "thumb_branch", true).unwrap().contains("return 7;"));
        assert!(decompiler.decompile(0x1010, "unseeded_arm", false).unwrap().contains("return 5;"));
    }
}

fn check_many_mode_points(count: usize) {
    let bytes = [7, 0x20, 0x70, 0x47];
    let mut decompiler =
        Decompiler::open(Arch::Arm, false, &[Segment { base: 0x1000, bytes: &bytes, writable: false }]).unwrap();
    let modes: Vec<_> = (0..count).map(|index| (index as u64 * 2, true)).collect();
    decompiler.set_code_modes(&modes).unwrap();
    assert!(decompiler.decompile(0x1000, "fixture", true).unwrap().contains("return 7;"));
}

#[test]
fn mode_context_is_installed_across_multiple_bounded_batches() {
    check_many_mode_points(8193);
    let branch = [2, 0xf0, 0xfe, 0xbf];
    let callee = [7, 0x20, 0x70, 0x47];
    let mut decompiler = Decompiler::open(
        Arch::Arm,
        false,
        &[
            Segment { base: 0x1000, bytes: &branch, writable: false },
            Segment { base: 0x4000, bytes: &callee, writable: false },
        ],
    )
    .unwrap();
    let mut modes: Vec<_> = (0..8193).map(|index| (index * 2, false)).collect();
    modes.last_mut().unwrap().1 = true;
    decompiler.set_code_modes(&modes).unwrap();
    let code = decompiler.decompile(0x1000, "branch_to_final_batch", true).unwrap();
    assert!(code.contains("return 7;"), "{code}");
}

#[test]
#[ignore = "million-point context scale gate; run explicitly with --ignored"]
fn large_context_does_not_reject_a_small_function() {
    check_many_mode_points(1_000_001);
}
