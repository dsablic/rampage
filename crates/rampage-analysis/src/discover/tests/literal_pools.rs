use rampage_arch::{Arch, decoder_for};

use crate::discover::{Program, Xref, XrefKind, discover};
use crate::memory::FlatMemory;

const BASE: u64 = 0x10000;
const BX_LR: u32 = 0xe12f_ff1e;

/// A32 code at `BASE`, which images based this high treat immediates in as possible addresses.
fn run(words: &[u32]) -> Program {
    let bytes = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    discover(&FlatMemory { base: BASE, bytes }, || decoder_for(Arch::Arm).unwrap(), &[BASE])
}

#[test]
fn a_literal_load_seeds_the_function_its_pool_word_points_at_but_not_the_pool() {
    // 0: ldr r0, [pc, #4]; 4: bx lr; 8: 0; c: .word 0x10010 (decodes as `andeq`); 10: bx lr
    let program = run(&[0xe59f_0004, BX_LR, 0, 0x0001_0010, BX_LR]);
    assert!(program.function_at(BASE + 0x10).is_some());
    assert!(program.function_at(BASE + 0xc).is_none());
    assert!(program.xrefs_to(BASE + 0xc).contains(&Xref { to: BASE + 0xc, from: BASE, kind: XrefKind::Data }));
}

#[test]
fn an_address_formed_into_code_still_seeds_a_function() {
    // 0: adr r0, 0x10010; 4: bx lr; 8, c: 0; 10: bx lr
    let program = run(&[0xe28f_0008, BX_LR, 0, 0, BX_LR]);
    assert!(program.function_at(BASE + 0x10).is_some());
}

#[test]
fn an_address_formed_into_a_pool_the_function_loads_from_is_data() {
    // 0: adr r2, 0x1000c; 4: ldr r1, [pc, #0] (0x1000c); 8: bx lr; c: .word 0 (decodes as `andeq`)
    let program = run(&[0xe28f_2004, 0xe59f_1000, BX_LR, 0]);
    assert!(program.function_at(BASE + 0xc).is_none());
    assert_eq!(program.xrefs_to(BASE + 0xc).len(), 2);
}

/// Fourth field run: a stripped ARM library's Thumb virtual methods, named only by vtable slots with the Thumb bit,
/// were decoded as A32 (or not seeded at all), since the loader knows no Thumb code there.
#[test]
fn a_seed_with_a_stated_mode_decodes_in_it() {
    // 0: A32 bx lr; 4: Thumb `movs r0, #1; bx lr`, which reads as one A32 word otherwise.
    let bytes: Vec<u8> = BX_LR.to_le_bytes().into_iter().chain([0x01, 0x20, 0x70, 0x47]).collect();
    let memory = FlatMemory { base: BASE, bytes };
    let facts = crate::discover::ReturnFacts { seed_modes: [(BASE + 4, true)].into(), ..Default::default() };
    let program =
        crate::discover::discover_with_noreturn(&memory, || decoder_for(Arch::Arm).unwrap(), &[BASE, BASE + 4], &facts);
    let thumb = program.function_at(BASE + 4).expect("the Thumb seed");
    assert_eq!(thumb.blocks.iter().map(|block| block.end - block.start).sum::<u64>(), 4);
    assert!(program.code_modes.contains(&(BASE + 4, true)), "{:?}", program.code_modes);
    // Without the mode the same bytes decode as A32.
    let plain = discover(&memory, || decoder_for(Arch::Arm).unwrap(), &[BASE, BASE + 4]);
    assert!(!plain.code_modes.contains(&(BASE + 4, true)), "{:?}", plain.code_modes);
}

/// Thirteenth field run: a reset handler's last call was followed by its literal pool, which discovery (and the
/// decompiler after it) read on as code.
#[test]
fn a_call_followed_by_the_callers_literal_pool_never_returns() {
    // 0: ldr r0, [pc, #0] (the word at 8); 4: bl 0xc; 8: .word 0x12345;
    // c: bl 0x14; 10: b 0xc (a loop that calls); 14: bx lr
    let program = run(&[0xe59f_0000, 0xeb00_0000, 0x0001_2345, 0xeb00_0000, 0xeaff_fffd, BX_LR]);
    let caller = program.function_at(BASE).unwrap();
    assert_eq!(caller.blocks.iter().map(|block| block.end).max(), Some(BASE + 8), "{:?}", caller.blocks);
    assert_eq!(program.noreturn_calls, [BASE + 4]);
    // The caller, whose only path ends in that call, too.
    assert_eq!(program.inferred_noreturn, [BASE, BASE + 0xc]);
    // A callee with a path that returns is not inferred, though the caller still stops before its pool.
    let program = run(&[0xe59f_0000, 0xeb00_0000, 0x0001_2345, BX_LR]);
    let caller = program.function_at(BASE).unwrap();
    assert_eq!(caller.blocks.iter().map(|block| block.end).max(), Some(BASE + 8), "{:?}", caller.blocks);
    assert_eq!(program.inferred_noreturn, [BASE]);
}
