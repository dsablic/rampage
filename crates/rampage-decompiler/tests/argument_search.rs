//! Looking for the arguments calls leave out decompiles the caller again. Whatever ends that, the decompilation there
//! already was is the result.
use rampage_arch::Arch;
use rampage_decompiler::{ArgumentSearch, CalleeInference, Decompiler, Segment};

const TAKES_TWO: u64 = 0x1000;
const CALLER: u64 = 0x1040;
const LARGE_CALLER: u64 = 0x1060;

/// `takes_two(a, b)` stores both and calls through a pointer; both callers pass theirs on in place, the large one
/// before 5,000 additions.
fn code() -> Vec<u8> {
    let relative = |next: u64, target: u64| u32::try_from(target).unwrap().wrapping_sub(next as u32).to_le_bytes();
    let mut code = vec![0x50];
    for (opcode, target) in [([0x89, 0x35], 0x8000), ([0x89, 0x3d], 0x8004), ([0xff, 0x15], 0x8008)] {
        code.extend(opcode);
        let next = TAKES_TWO + code.len() as u64 + 4;
        code.extend(relative(next, target));
    }
    code.extend([0x58, 0xc3]);
    for (caller, additions) in [(CALLER, 1), (LARGE_CALLER, 5000)] {
        code.resize((caller - TAKES_TWO) as usize, 0xcc);
        code.extend([0x50, 0xe8]);
        code.extend(relative(caller + 6, TAKES_TWO));
        code.extend([0x83, 0xc0, 0x01].repeat(additions));
        code.extend([0x59, 0xc3]);
    }
    code
}

/// What decompiling `address` gives, with its tokens' texts as they stand in the code.
fn decompile(address: u64, search: Option<ArgumentSearch>) -> String {
    let bytes = code();
    let mut engine =
        Decompiler::open(Arch::X86_64, false, &[Segment { base: TAKES_TWO, bytes: &bytes, writable: false }]).unwrap();
    engine.set_symbol(TAKES_TWO, "takes_two").unwrap();
    engine.set_callee_inference(CalleeInference { register_effects: true, prototypes: true }).unwrap();
    engine.set_parameter_evidence(true).unwrap();
    if let Some(search) = search {
        engine.set_argument_search(search);
    }
    let text = engine.decompile(address, "caller", false).unwrap();
    for token in engine.tokens() {
        if let Some((start, end)) = token.span {
            assert_eq!(&text[start..end], token.text, "{text}");
        }
    }
    text
}

#[test]
fn a_search_that_fails_or_does_not_run_keeps_the_decompilation() {
    let warning = "/* WARNING: Looking for arguments calls leave out did not finish */";
    let found = decompile(CALLER, None);
    assert!(
        found.contains("takes_two(param_1 /* inferred */,param_2 /* inferred */)") && !found.contains("WARNING"),
        "{found}"
    );
    for search in [
        ArgumentSearch::Skipped,
        ArgumentSearch::Failing,
        ArgumentSearch::On { limit: Some(std::time::Duration::ZERO) },
    ] {
        let kept = decompile(CALLER, Some(search));
        assert!(kept.starts_with(warning) && kept.contains("takes_two()"), "{search:?}: {kept}");
    }
    // In time or not, one whole result.
    let hurried = decompile(CALLER, Some(ArgumentSearch::On { limit: Some(std::time::Duration::from_millis(1)) }));
    assert!(hurried == found || hurried.starts_with(warning) && hurried.contains("takes_two()"), "{hurried}");
}

#[test]
fn a_large_function_is_decompiled_once_and_says_so() {
    let large = decompile(LARGE_CALLER, None);
    let warning = "/* WARNING: Function too large to look for arguments its calls leave out */";
    assert!(large.starts_with(warning) && large.contains("takes_two()"), "{large}");
}

/// `caller` passes a value it also stores to `reads`, which takes it on one path itself and on the other through
/// `takes_two`, a large one; before, it calls four large functions, which use up what may be decompiled for one caller.
/// `other` calls `takes_two` alone.
fn crowded() -> (Vec<u8>, [(u64, &'static str); 8]) {
    const STRIDE: u64 = 0x2000;
    let relative = |next: u64, target: u64| u32::try_from(target).unwrap().wrapping_sub(next as u32).to_le_bytes();
    let at = |index: u64| TAKES_TWO + index * STRIDE;
    let mut code = Vec::new();
    let start = |code: &mut Vec<u8>, index: u64| code.resize((index * STRIDE) as usize, 0xcc);
    let store = |code: &mut Vec<u8>, opcode: [u8; 2], slot: u64| {
        code.extend(opcode);
        let next = TAKES_TWO + code.len() as u64 + 4;
        code.extend(relative(next, 0x10_0000 + slot));
    };
    let call = |code: &mut Vec<u8>, target: u64| {
        code.push(0xe8);
        let next = TAKES_TWO + code.len() as u64 + 4;
        code.extend(relative(next, target));
    };
    // Close to the most p-code of a function that is still read as a callee.
    let additions = [0x83, 0xc0, 0x01].repeat(680);
    // takes_two: mov eax,edi; add eax,1 ...; mov [..],esi; mov [..],eax; call [..]; ret
    code.extend([0x89, 0xf8]);
    code.extend(&additions);
    store(&mut code, [0x89, 0x35], 8);
    store(&mut code, [0x89, 0x05], 0);
    store(&mut code, [0xff, 0x15], 0x40);
    code.push(0xc3);
    // Four large ones: test edi,edi; je +6; mov [..],esi; mov eax,edi; add eax,1 ...; mov [..],eax; call [..]; ret
    for index in 1..5 {
        start(&mut code, index);
        code.extend([0x85, 0xff, 0x74, 0x06]);
        store(&mut code, [0x89, 0x35], 0);
        code.extend([0x89, 0xf8]);
        code.extend(&additions);
        store(&mut code, [0x89, 0x05], 0);
        store(&mut code, [0xff, 0x15], 0x40);
        code.push(0xc3);
    }
    // reads: test edi,edi; je +13; mov [..],esi; call [..]; ret; call takes_two; ret
    start(&mut code, 5);
    code.extend([0x85, 0xff, 0x74, 0x0d]);
    store(&mut code, [0x89, 0x35], 4);
    store(&mut code, [0xff, 0x15], 0x40);
    code.push(0xc3);
    call(&mut code, at(0));
    code.push(0xc3);
    // caller: push rbx; mov ebx,edi; (mov edi,ebx; call large)*4; mov edi,ebx; imul esi,ebx,7; mov [..],esi; call reads
    start(&mut code, 6);
    code.extend([0x53, 0x89, 0xfb]);
    for index in 1..5 {
        code.extend([0x89, 0xdf]);
        call(&mut code, at(index));
    }
    code.extend([0x89, 0xdf, 0x6b, 0xf3, 0x07]);
    store(&mut code, [0x89, 0x35], 12);
    call(&mut code, at(5));
    code.extend([0x31, 0xc0, 0x5b, 0xc3]);
    // other: push rbx; call takes_two; xor eax,eax; pop rbx; ret
    start(&mut code, 7);
    code.push(0x53);
    call(&mut code, at(0));
    code.extend([0x31, 0xc0, 0x5b, 0xc3]);
    let names = ["takes_two", "large_1", "large_2", "large_3", "large_4", "reads", "caller", "other"];
    (code, std::array::from_fn(|index| (at(index as u64), names[index])))
}

#[test]
fn what_was_decompiled_before_does_not_change_the_arguments_found() {
    let (code, functions) = crowded();
    let segments = [Segment { base: TAKES_TWO, bytes: &code, writable: false }];
    let engine = || {
        let mut engine = Decompiler::open(Arch::X86_64, false, &segments).unwrap();
        for (address, name) in functions {
            engine.set_symbol(address, name).unwrap();
        }
        engine.set_callee_inference(CalleeInference { register_effects: true, prototypes: true }).unwrap();
        engine.set_parameter_evidence(true).unwrap();
        engine
    };
    let [.., (caller, _), (other, _)] = functions;
    let alone = engine().decompile(caller, "caller", false).unwrap();
    assert!(alone.contains("Callees too large to look for arguments"), "{alone}");
    let mut engine = engine();
    let before = engine.decompile(other, "other", false).unwrap();
    assert!(before.contains("takes_two(param_1 /* inferred */,param_2 /* inferred */)"), "{before}");
    assert_eq!(engine.decompile(caller, "caller", false).unwrap(), alone);
}
