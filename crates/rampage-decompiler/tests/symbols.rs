use rampage_arch::Arch;
use rampage_decompiler::{CalleeInference, Decompiler, MemoryRegion};

#[test]
fn indirect_import_slots_have_typed_calls_without_inventing_a_pointer_value() {
    let caller = [0xbf, 0, 0x20, 0, 0, 0xff, 0x15, 0xf5, 0x1f, 0, 0, 0x31, 0xc0, 0xc3];
    let regions = [
        MemoryRegion {
            base: 0x1000,
            bytes: &caller,
            size: caller.len() as u64,
            readable: true,
            writable: false,
            executable: true,
        },
        MemoryRegion {
            base: 0x2000,
            bytes: b"greeting\0",
            size: 9,
            readable: true,
            writable: false,
            executable: false,
        },
        MemoryRegion { base: 0x3000, bytes: &[0; 8], size: 8, readable: true, writable: true, executable: false },
    ];
    let mut engine = Decompiler::open_regions(Arch::X86_64, false, &regions).unwrap();
    engine.add_import(0x3000, None, "puts@got").unwrap();
    assert!(engine.add_import(0x3000, None, "replacement").is_err());
    engine.apply_prototype(0x3000, true, &engine.c_prototype("puts").unwrap()).unwrap();
    let code = engine.decompile(0x1000, "caller", false).unwrap();
    assert!(code.contains("puts@got(\"greeting\")"), "{code}");
    for token in engine.tokens().iter().filter(|token| matches!(token.kind.as_str(), "function" | "call")) {
        assert!(matches!(token.address, Some(0x1000) | Some(0x3000)), "{token:?}");
    }
    assert!(engine.apply_prototype(0x5000, false, "int4 x(void);").is_err());
    assert!(engine.apply_prototype(0x3000, true, "invalid declaration").is_err());
}

#[test]
fn external_symbols_reserve_aligned_ranges_on_fixed_width_architectures() {
    for arch in [Arch::Arm, Arch::Aarch64, Arch::Mips, Arch::PowerPc] {
        let regions = [MemoryRegion {
            base: 0x1000,
            bytes: &[0; 16],
            size: 16,
            readable: true,
            writable: false,
            executable: true,
        }];
        let mut engine = Decompiler::open_regions(arch, false, &regions).unwrap();
        if arch == Arch::Arm {
            engine.set_symbol(0xffff_fffd, "existing").unwrap();
        }
        engine.add_import(0x3000, None, "first").unwrap();
        engine.add_import(0x3010, None, "second").unwrap();
        let first = engine.import_target(0x3000).unwrap();
        let second = engine.import_target(0x3010).unwrap();
        assert_ne!(first, second);
        if arch == Arch::Arm {
            assert!(first < 0xffff_fffd && second < first, "{first:x}/{second:x}");
        }
        engine.apply_prototype(0x3000, true, "int4 first(char *s);").unwrap();
        engine.apply_prototype(0x3010, true, "int4 second(int4 x);").unwrap();
    }
}

#[test]
fn signatures_bind_to_addresses_not_display_names_and_updates_are_visible() {
    let bytes = [0x89, 0xf8, 0xc3];
    let regions =
        [MemoryRegion { base: 0x1000, bytes: &bytes, size: 3, readable: true, writable: false, executable: true }];
    let mut engine = Decompiler::open_regions(Arch::X86_64, false, &regions).unwrap();
    engine.set_symbol(0x1000, "display@name").unwrap();
    engine.add_import(0x3000, Some(0x1000), "display@name").unwrap();
    engine.apply_prototype(0x1000, false, "int4 canonical(int4 value);").unwrap();
    let code = engine.decompile(0x1000, "display@name", false).unwrap();
    assert!(code.contains("display@name(int4 value)"), "{code}");
    assert!(engine.tokens().iter().any(|token| token.kind == "function" && token.address == Some(0x1000)));
    engine.set_symbol(0x1000, "renamed").unwrap();
    let code = engine.decompile(0x1000, "renamed", false).unwrap();
    assert!(code.contains("renamed(int4 value)"), "{code}");
}

#[test]
fn output_limit_errors_clear_tokens_and_allow_a_clean_retry() {
    let bytes = [0x31, 0xc0, 0xc3];
    let regions =
        [MemoryRegion { base: 0x1000, bytes: &bytes, size: 3, readable: true, writable: false, executable: true }];
    let mut engine = Decompiler::open_regions(Arch::X86_64, false, &regions).unwrap();
    engine.set_symbol(0x1000, &"x".repeat(4 * 1024 * 1024 + 1)).unwrap();
    assert!(engine.decompile(0x1000, "fixture", false).is_err());
    assert!(engine.tokens().is_empty());
    engine.set_symbol(0x1000, "recovered").unwrap();
    let code = engine.decompile(0x1000, "recovered", false).unwrap();
    assert!(code.contains("recovered(void)"), "{code}");
    assert_eq!(code.matches("recovered").count(), 1);
}

/// `caller` passes 0x2345 (a string's start) and 0x2346 (inside it) to `sink` at 0x1020, whose body is `body`.
fn string_engine(body: &[u8], writable: bool) -> Decompiler {
    // mov edi, 0x2345; call sink; mov edi, 0x2346; call sink; xor eax, eax; ret; nops; sink: body
    let mut code = vec![
        0xbf, 0x45, 0x23, 0, 0, 0xe8, 0x16, 0, 0, 0, 0xbf, 0x46, 0x23, 0, 0, 0xe8, 0x0c, 0, 0, 0, 0x31, 0xc0, 0xc3,
    ];
    code.resize(0x20, 0x90);
    code.extend_from_slice(body);
    let text = b"\0\0\0\0\0hello\0";
    let regions = [
        MemoryRegion {
            base: 0x1000,
            bytes: &code,
            size: code.len() as u64,
            readable: true,
            writable: false,
            executable: true,
        },
        MemoryRegion { base: 0x2340, bytes: text, size: 12, readable: true, writable, executable: false },
    ];
    let mut engine = Decompiler::open_regions(Arch::X86_64, false, &regions).unwrap();
    engine.add_symbol(0x1020, "sink");
    engine.set_callee_inference(CalleeInference { register_effects: false, prototypes: true }).unwrap();
    engine
}

/// `lea rax, [rdi + 1]; ret`: callee inference derives a pointer-sized integer parameter.
const ADDS_ONE: [u8; 5] = [0x48, 0x8d, 0x47, 0x01, 0xc3];

/// A known string's address passed where a derived prototype says pointer-sized integer reads as the literal while
/// the bytes are read-only, and by the string's name where they are writable; an address inside the string stays
/// the integer it is.
#[test]
fn known_strings_read_as_literals_through_derived_integer_parameters() {
    for (writable, expected) in [(false, "\"hello\")"), (true, "s_hello_2345")] {
        let mut engine = string_engine(&ADDS_ONE, writable);
        let plain = engine.decompile(0x1000, "caller", false).unwrap();
        assert!(plain.contains("sink(0x2345)"), "{plain}");
        engine.add_strings(&[(0x2345, 6)], Some(0)).unwrap();
        let code = engine.decompile(0x1000, "caller", false).unwrap();
        assert!(code.contains(expected), "{code}");
        assert!(code.contains("sink(0x2346)"), "{code}");
    }
}

/// An integer stays an integer where the image's constants are no addresses (based at zero, `usleep(5000)`), below
/// the floor, where the parameter is narrower than a pointer, and where the prototype was given rather than derived.
#[test]
fn integer_arguments_stay_integers_unless_derived_and_address_shaped() {
    let integer = |engine: &mut Decompiler| {
        let code = engine.decompile(0x1000, "caller", false).unwrap();
        assert!(code.contains("sink(0x2345)") && !code.contains("hello"), "{code}");
    };
    for floor in [None, Some(0x10000)] {
        let mut engine = string_engine(&ADDS_ONE, false);
        engine.add_strings(&[(0x2345, 6)], floor).unwrap();
        integer(&mut engine);
    }
    // lea eax, [rdi + 1]; ret: a 4-byte parameter on x86-64.
    let mut engine = string_engine(&[0x8d, 0x47, 0x01, 0xc3], false);
    engine.add_strings(&[(0x2345, 6)], Some(0)).unwrap();
    integer(&mut engine);
    let mut engine = string_engine(&[0xc3], false);
    engine.apply_prototype(0x1020, false, "void sink(int8 value);").unwrap();
    engine.add_strings(&[(0x2345, 6)], Some(0)).unwrap();
    integer(&mut engine);
}
