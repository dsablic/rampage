use rampage_arch::Arch;
use rampage_decompiler::{DataOrganization, Decompiler, DecompilerOptions, MemoryRegion, Platform};

fn open(arch: Arch, bytes: &[u8], platform: Platform) -> Decompiler {
    Decompiler::open_with_options(
        arch,
        false,
        &[MemoryRegion {
            base: 0x1000,
            bytes,
            size: bytes.len() as u64,
            readable: true,
            writable: false,
            executable: true,
        }],
        &DecompilerOptions { platform, compiler: None, arm_be8: false },
    )
    .unwrap()
}

#[test]
fn windows_x64_uses_two_register_arguments_not_four_system_v_slots() {
    let bytes = [0x89, 0xc8, 0x01, 0xd0, 0xc3];
    let code = open(Arch::X86_64, &bytes, Platform::Windows).decompile(0x1000, "sum", false).unwrap();
    assert!(code.contains("param_1 + param_2") || code.contains("param_2 + param_1"), "{code}");
    assert!(!code.contains("param_3"), "{code}");
}

#[test]
fn runtime_sizes_follow_ilp32_lp64_and_llp64_specs() {
    for (arch, platform, pointer, long) in [
        (Arch::X86, Platform::Default, 4, 4),
        (Arch::X86, Platform::Windows, 4, 4),
        (Arch::X86_64, Platform::Default, 8, 8),
        (Arch::X86_64, Platform::Windows, 8, 4),
        (Arch::Aarch64, Platform::Windows, 8, 4),
    ] {
        let mut decompiler = open(arch, &[0xc3], platform);
        assert_eq!(decompiler.data_organization(), DataOrganization { pointer, int: 4, long });
        for (index, (name, expected)) in [
            ("malloc", format!("uint{pointer} n")),
            ("strlen", format!("uint{pointer} ")),
            ("strtol", format!("int{long} ")),
            ("strtoul", format!("uint{long} ")),
            ("fseek", format!("int{long} off")),
        ]
        .into_iter()
        .enumerate()
        {
            let prototype = decompiler.c_prototype(name).unwrap();
            assert!(prototype.contains(&expected), "{arch}/{platform:?}: {prototype}");
            decompiler.add_symbol(0x1000 + index as u64 * 16, name);
            decompiler.parse_c(&prototype).unwrap();
        }
        // time_t and off_t follow the `long` width: the exported 32-bit glibc `lseek` and the MSVC CRT
        // `_lseek` both take a `long`, and a 64-bit argument there would shift every later argument.
        let time = decompiler.c_prototype("time").unwrap();
        assert!(time.contains(&format!("int{long} time(int{long} *tloc)")), "{arch}/{platform:?}: {time}");
        let lseek = decompiler.c_prototype("lseek").unwrap();
        let expected = format!("int{long} lseek(int4 fd, int{long} offset, int4 whence)");
        assert!(lseek.contains(&expected), "{arch}/{platform:?}: {lseek}");
        decompiler.add_symbol(0x2000, "time");
        decompiler.parse_c(&time).unwrap();
        decompiler.add_symbol(0x2010, "lseek");
        decompiler.parse_c(&lseek).unwrap();
    }
}

#[test]
fn darwin_off_t_is_64_bit_and_mode_t_16_bit_even_on_ilp32() {
    for (arch, big_endian, long) in [(Arch::Aarch64, false, 8), (Arch::PowerPc, true, 4)] {
        let regions =
            [MemoryRegion { base: 0x1000, bytes: &[0], size: 1, readable: true, writable: false, executable: true }];
        let options = DecompilerOptions { platform: Platform::Darwin, compiler: None, arm_be8: false };
        let mut decompiler = Decompiler::open_with_options(arch, big_endian, &regions, &options).unwrap();
        assert_eq!(decompiler.data_organization().long, long);
        for (index, (name, expected)) in [
            ("lseek", "int8 lseek(int4 fd, int8 offset, int4 whence)".to_owned()),
            ("chmod", "int4 chmod(char *path, uint2 mode)".to_owned()),
            ("time", format!("int{long} time(int{long} *tloc)")),
        ]
        .into_iter()
        .enumerate()
        {
            let prototype = decompiler.c_prototype(name).unwrap();
            assert!(prototype.contains(&expected), "{arch}: {prototype}");
            decompiler.add_symbol(0x2000 + index as u64 * 16, name);
            decompiler.parse_c(&prototype).unwrap();
        }
    }
}

#[test]
fn windows_x86_runtime_prototypes_are_cdecl_not_the_specs_stdcall_default() {
    let mut decompiler = open(Arch::X86, &[0x31, 0xc0, 0xc3], Platform::Windows);
    decompiler.add_symbol(0x1000, "ftell");
    let prototype = decompiler.c_prototype("ftell").unwrap();
    assert_eq!(prototype, "extern __cdecl int4 ftell(void *stream);");
    decompiler.parse_c(&prototype).unwrap();
    let code = decompiler.decompile(0x1000, "ftell", false).unwrap();
    assert!(code.contains("int4 __cdecl ftell("), "{code}");
    assert!(!code.contains("__stdcall"), "{code}");
}

/// Winsock exports the BSD socket names as `__stdcall` with a pointer-sized `SOCKET`: the POSIX prototypes are not
/// applied on Windows, on either width.
#[test]
fn windows_socket_imports_get_no_posix_prototype() {
    for arch in [Arch::X86, Arch::X86_64] {
        let decompiler = open(arch, &[0xc3], Platform::Windows);
        for name in ["bind", "listen", "socket", "select", "sendto"] {
            assert_eq!(decompiler.c_prototype(name), None, "{arch} {name}");
        }
        let linux = open(arch, &[0xc3], Platform::Default);
        assert!(linux.c_prototype("bind").is_some(), "{arch}");
    }
}

#[test]
fn a_32_bit_malloc_call_uses_one_size_argument() {
    let bytes = [0x6a, 0x20, 0xe8, 9, 0, 0, 0, 0x83, 0xc4, 4, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3];
    let mut decompiler = open(Arch::X86, &bytes, Platform::Default);
    decompiler.add_symbol(0x1010, "malloc");
    decompiler.parse_c(&decompiler.c_prototype("malloc").unwrap()).unwrap();
    let code = decompiler.decompile(0x1000, "caller", false).unwrap();
    assert!(code.contains("malloc(0x20)"), "{code}");
}

#[test]
#[ignore = "run in an isolated child with an owned external GHIDRA_INSTALL_DIR containing owned_alias"]
fn external_custom_compiler_alias_keeps_legacy_native_open_without_automatic_c_facts() {
    assert!(std::env::var_os("GHIDRA_INSTALL_DIR").is_some());
    let regions =
        [MemoryRegion { base: 0x1000, bytes: &[0xc3], size: 1, readable: true, writable: false, executable: true }];
    let options = DecompilerOptions { compiler: Some("owned_alias".into()), ..Default::default() };
    let mut engine = Decompiler::open_with_options(Arch::X86_64, false, &regions, &options).unwrap();
    assert_eq!(engine.language_id(), "x86:LE:64:default:owned_alias");
    assert_eq!(engine.data_organization(), DataOrganization { pointer: 8, int: 4, long: 8 });
    assert_eq!(rampage_decompiler::c_data_organization(engine.language_id()), None);
    engine.add_symbol(0x1000, "owned_entry");
    engine.parse_c("extern int4 owned_entry(void);").unwrap();
    assert!(!engine.decompile(0x1000, "owned_entry", false).unwrap().is_empty());
    assert!(rampage_decompiler::require_verified_bundled_native_context().is_err());
    drop(engine);
    let missing = DecompilerOptions { compiler: Some("owned_missing_alias".into()), ..Default::default() };
    assert!(Decompiler::open_with_options(Arch::X86_64, false, &regions, &missing).is_err());
}

#[test]
fn explicit_compiler_ids_override_defaults_and_invalid_ids_are_errors() {
    let regions =
        [MemoryRegion { base: 0x1000, bytes: &[0xc3], size: 1, readable: true, writable: false, executable: true }];
    let options = DecompilerOptions { platform: Platform::Windows, compiler: Some("gcc".to_owned()), arm_be8: false };
    let decompiler = Decompiler::open_with_options(Arch::X86_64, false, &regions, &options).unwrap();
    assert!(decompiler.language_id().ends_with(":gcc"));
    assert_eq!(decompiler.data_organization().long, 8);
    for compiler in ["not_a_spec", "", "gcc:windows", "gcc\0"] {
        let options = DecompilerOptions { compiler: Some(compiler.to_owned()), ..Default::default() };
        assert!(Decompiler::open_with_options(Arch::X86_64, false, &regions, &options).is_err());
    }
}

#[test]
fn default_c_models_cover_all_bundled_targets_and_powerpc_darwin() {
    for (arch, big_endian, platform, width) in [
        (Arch::X86, false, Platform::Default, 4),
        (Arch::X86_64, false, Platform::Default, 8),
        (Arch::Arm, false, Platform::Default, 4),
        (Arch::Aarch64, false, Platform::Default, 8),
        (Arch::Mips, false, Platform::Default, 4),
        (Arch::Mips, true, Platform::Default, 4),
        (Arch::Mips64, false, Platform::Default, 8),
        (Arch::Mips64, true, Platform::Default, 8),
        (Arch::PowerPc, true, Platform::Default, 4),
        (Arch::PowerPc64, true, Platform::Default, 8),
        (Arch::PowerPc, true, Platform::Darwin, 4),
        (Arch::PowerPc64, true, Platform::Darwin, 8),
        (Arch::Riscv32, false, Platform::Default, 4),
        (Arch::Riscv64, false, Platform::Default, 8),
        (Arch::Sparc, true, Platform::Default, 4),
        (Arch::Sparc64, true, Platform::Default, 8),
        (Arch::M68k, true, Platform::Default, 4),
    ] {
        let regions =
            [MemoryRegion { base: 0x1000, bytes: &[0], size: 1, readable: true, writable: false, executable: true }];
        let options = DecompilerOptions { platform, compiler: None, arm_be8: false };
        let decompiler = Decompiler::open_with_options(arch, big_endian, &regions, &options).unwrap();
        assert_eq!(
            decompiler.data_organization(),
            DataOrganization { pointer: width, int: 4, long: width },
            "{arch}/{platform:?}"
        );
        assert_eq!(
            rampage_decompiler::c_data_organization(decompiler.language_id()),
            Some(decompiler.data_organization()),
        );
        assert!(decompiler.c_prototype("strtol").unwrap().starts_with(&format!("extern int{width} ")));
    }
}

#[test]
fn clang_windows_alias_keeps_crt_types_strings_and_x86_cdecl() {
    let caller = [0xb9, 0, 0x20, 0, 0, 0xe8, 0xf6, 0x1f, 0, 0, 0x31, 0xc0, 0xc3];
    for compiler in ["windows", "clangwindows"] {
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
        ];
        let options = DecompilerOptions { compiler: Some(compiler.to_owned()), ..Default::default() };
        let mut decompiler = Decompiler::open_with_options(Arch::X86_64, false, &regions, &options).unwrap();
        decompiler.add_symbol(0x3000, "puts");
        decompiler.parse_c(&decompiler.c_prototype("puts").unwrap()).unwrap();
        let code = decompiler.decompile(0x1000, "caller", false).unwrap();
        assert!(code.contains("puts(\"greeting\")"), "{compiler}: {code}");
        assert!(decompiler.c_prototype("read").is_none());
        let mut x86 = Decompiler::open_with_options(Arch::X86, false, &regions, &options).unwrap();
        x86.add_symbol(0x3000, "malloc");
        let prototype = x86.c_prototype("malloc").unwrap();
        assert!(prototype.contains("__cdecl"));
        x86.parse_c(&prototype).unwrap();
    }
}

/// `xmm0` and `rcx` are both the first argument of the Windows convention, and a function that reads both (such as one
/// that passes on a `rcx` it was not given) takes the one the specification lists first. Ghidra compared where the two
/// entries lie in memory, so now and then the same function got the other one: open engines on a well-worn heap.
#[test]
fn the_first_windows_argument_does_not_depend_on_the_heap() {
    // addsd xmm0, xmm0; mov [rdx], rcx; ret
    let bytes = [0xf2, 0x0f, 0x58, 0xc0, 0x48, 0x89, 0x0a, 0xc3];
    let mut kept = Vec::new();
    for round in 0..24 {
        let mut engine = open(Arch::X86_64, &bytes, Platform::Windows);
        let code = engine.decompile(0x1000, "both", false).unwrap();
        assert!(code.contains("both(float8 param_1,") && code.contains("in_RCX"), "round {round}: {code}");
        kept.push(engine);
        if round % 3 == 2 {
            kept.remove(round % kept.len());
        }
    }
}
