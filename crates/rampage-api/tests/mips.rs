//! MIPS Linux userland (tests/fixtures/mips, built from router.c): position-independent code reaches its imports,
//! strings and data through the GOT and `$gp`, which LLVM computes from `$t9` and keeps in a callee-saved register,
//! and GCC restores from the stack after each call. Each fixture's -sym copy keeps the symbols as the truth.

use rampage_api::{Project, XrefQuery};
use rampage_loaders::Binary;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/mips/");

/// The o32 userland fixtures: LLVM (lld) big- and little-endian, unoptimised, static musl, and GCC (GNU ld) PIEs
/// with lazy-binding stubs.
const O32: [&str; 6] =
    ["router-mips", "router-mipsel", "router-mipsel-O0", "router-mips-static", "router-gnu-mips", "router-gnu-mipsel"];
const DYNAMIC: [&str; 5] = ["router-mips", "router-mipsel", "router-mipsel-O0", "router-gnu-mips", "router-mips64"];

fn project(name: &str) -> Project {
    Project::new(Binary::open(format!("{DIR}{name}.elf")).unwrap())
}

fn truth(name: &str, symbol: &str) -> u64 {
    let binary = Binary::open(format!("{DIR}{name}-sym.elf")).unwrap();
    binary.symbol_by_name(symbol).unwrap_or_else(|| panic!("{name}: no {symbol}")).address
}

/// The address of the NUL-terminated string `text` in the image.
fn string(project: &Project, text: &str) -> u64 {
    let binary = &project.binary;
    let needle = [text.as_bytes(), &[0]].concat();
    binary
        .segments
        .iter()
        .find_map(|segment| {
            let bytes = binary.read(segment.address, segment.size.min(1 << 20))?;
            let at = bytes.windows(needle.len()).position(|window| window == needle)?;
            Some(segment.address + at as u64)
        })
        .unwrap_or_else(|| panic!("{text:?} not in the image"))
}

fn referencing_functions(project: &Project, address: u64) -> Vec<String> {
    let rows = project.xrefs(XrefQuery::To(address), None, None).unwrap();
    rows.items.into_iter().filter_map(|row| row.from_function).collect()
}

/// `lw $at, %got(page)($gp); addiu $a0, $at, %lo(string)`: the local GOT entry holds the string's page, so the
/// string is referenced from the function that passes it, whether `$gp` lives in `$gp` (GCC), in a callee-saved
/// register computed from `$t9` (LLVM) or in a stack slot (LLVM -O0).
#[test]
fn strings_are_referenced_through_the_got() {
    for name in O32.into_iter().chain(["router-mips64"]) {
        let project = project(name);
        let main = format!("sub_{:x}", truth(name, "main"));
        let request = format!("sub_{:x}", truth(name, "handle_request"));
        for (text, function) in [("ROUTER_USER", &main), ("login ok", &main), ("/cgi-bin/", &request)] {
            let from = referencing_functions(&project, string(&project, text));
            let named = project.function_name(truth(name, if function == &main { "main" } else { "handle_request" }));
            assert!(from.contains(function) || from.contains(&named), "{name}: {text:?} referenced from {from:?}");
        }
    }
}

/// `lw $t9, %call16(getenv)($gp); jalr $t9`: the call goes through the import's GOT entry, so the call site
/// references the import, as x86's `call [slot]` does.
#[test]
fn calls_through_import_got_entries_reference_the_import() {
    for name in ["router-mips", "router-mipsel", "router-mipsel-O0", "router-mips64"] {
        let project = project(name);
        let slot = project.binary.import_slots.iter().find(|slot| slot.name == "getenv").unwrap().address;
        let from = referencing_functions(&project, slot);
        assert!(from.contains(&project.function_name(truth(name, "main"))), "{name}: getenv slot from {from:?}");
    }
}

/// GNU ld's lazy-binding stubs take the name of the import whose GOT entry holds their address.
#[test]
fn lazy_binding_stubs_are_named_after_their_imports() {
    for name in ["router-gnu-mips", "router-gnu-mipsel"] {
        let project = project(name);
        let stubs: Vec<(u64, String)> = rampage_analysis::functions::stub_names(&project.binary);
        let getenv = stubs.iter().find(|(_, stub)| stub == "getenv@plt").unwrap_or_else(|| panic!("{stubs:?}"));
        let stubs_section = project.binary.sections.iter().find(|section| section.name == ".MIPS.stubs").unwrap();
        assert!(getenv.0 >= stubs_section.address && getenv.0 < stubs_section.address + stubs_section.size);
        assert_eq!(project.function_name(getenv.0), "getenv@plt", "{name}");
        // The dynamic linker that the stub calls enters the import, and never comes back to run into the next stub.
        let code = project.decompile(getenv.0).unwrap().code;
        assert_eq!((code.matches("getenv(").count(), code.matches(")(").count()), (1, 0), "{name}: {code}");
        assert!(!code.contains("WARNING"), "{name}: {code}");
    }
}

/// With `$t9` the entry address and `$gp` the global pointer at every function's entry, GOT loads fold: imports by
/// name, strings as literals, and no `in_t9` input is left.
#[test]
fn decompiled_pic_code_names_imports_and_strings() {
    for name in DYNAMIC {
        let project = project(name);
        let main = project.decompile(truth(name, "main")).unwrap().code;
        assert!(main.contains("getenv(\"ROUTER_USER\")"), "{name}: {main}");
        assert!(main.contains("puts(\"login ok\")"), "{name}: {main}");
        assert!(!main.contains("in_t9") && !main.contains("code *"), "{name}: {main}");
        let request = project.decompile(truth(name, "handle_request")).unwrap().code;
        assert!(request.contains("strncmp(param_1,\"/cgi-bin/\",9)"), "{name}: {request}");
    }
}

/// Acceptance (zlib's `deflateInit_` decompiled to `(*pcRam000300d4)(...)`): a shared library calls its own exported
/// functions through global GOT entries, and such a call renders by the function's name. The fixture is
/// router-mips.elf with `strlen` made a definition: its dynamic symbol gets a section and a function's address, and
/// its GOT entry a stored value. The dynamic linker fills the entry from the symbol, so a name is bound only when
/// the symbol is a defined function and the stored value agrees with it (review: a file whose bytes and symbol
/// disagree must not show the stored bytes' function).
#[test]
fn calls_through_got_entries_of_defined_functions_render_by_name() {
    let decode_secret = truth("router-mips", "decode_secret") as u32;
    let check_login = truth("router-mips", "check_login") as u32;
    // .dynsym is at file offset 0x1f8 with 16-byte entries; strlen is entry 9 (st_info at +12: binding << 4 | type).
    // .got is at 0x31030 (file 0x1030) and strlen's global entry is at 0x31088.
    let (symbol, entry) = (0x1f8 + 9 * 16, 0x1088);
    let main_with = |value: u32, stored: u32, kind: u8| {
        let mut bytes = std::fs::read(format!("{DIR}router-mips.elf")).unwrap();
        assert_eq!((&bytes[symbol + 4..symbol + 8], &bytes[entry..entry + 4]), (&[0u8; 4][..], &[0u8; 4][..]));
        assert_eq!(&bytes[symbol + 14..symbol + 16], [0; 2]);
        bytes[symbol + 4..symbol + 8].copy_from_slice(&value.to_be_bytes());
        bytes[symbol + 12] = 0x10 | kind;
        bytes[symbol + 14..symbol + 16].copy_from_slice(&12u16.to_be_bytes());
        bytes[entry..entry + 4].copy_from_slice(&stored.to_be_bytes());
        let project = Project::new(Binary::from_owned_native_bytes(bytes, rampage_arch::Arch::Mips).unwrap());
        assert!(project.binary.import_slots.iter().all(|slot| slot.name != "strlen"));
        let secret = project.function_name(u64::from(decode_secret));
        (project.decompile(truth("router-mips", "main")).unwrap().code, secret)
    };
    // Symbol and entry agree: the call names the function.
    let (main, secret) = main_with(decode_secret, decode_secret, 2);
    assert!(main.contains(&format!("{secret}(")), "{main}");
    assert!(!main.contains("code *") && !main.contains("pcRam"), "{main}");
    // The entry's bytes say decode_secret but its symbol says check_login: decode_secret is not shown there.
    let (main, secret) = main_with(check_login, decode_secret, 2);
    assert!(!main.contains(&format!("{secret}(")), "{main}");
    // A data symbol on the slot binds no function name.
    let (main, secret) = main_with(decode_secret, decode_secret, 1);
    assert!(!main.contains(&format!("{secret}(")), "{main}");
}

/// main is the first argument to __libc_start_main: glibc's `__start` loads it from the GOT, and musl's `_start`
/// reaches `_start_c` through a `.gpword`, which passes it in a call's delay slot.
#[test]
fn find_main_follows_the_mips_startup_code() {
    for name in O32.into_iter().chain(["router-mips64"]) {
        let project = project(name);
        let report = project.find_main(rampage_api::ReportLimits::default(), false).unwrap();
        let report = serde_json::to_value(&report).unwrap();
        let candidate = &report["sections"][0]["findings"][0];
        assert_eq!(candidate["address"], format!("{:#x}", truth(name, "main")), "{name}: {report:#}");
        assert!(candidate.to_string().contains("first argument"), "{name}: {candidate:#}");
        // Twelfth field run: the chosen main's size is shown.
        assert!(candidate["observation"].as_str().unwrap().contains(" bytes in "), "{name}: {candidate:#}");
        assert!(report["summary"].to_string().contains(" bytes in "), "{name}: {report:#}");
    }
}

/// A GCC PIE is linked at 0, so its first functions lie in page 0: they run, while loads there still fault.
#[test]
fn evaluation_runs_pie_code_in_page_zero() {
    for name in ["router-gnu-mips", "router-gnu-mipsel", "router-mips", "router-mips64"] {
        let project = project(name);
        let request = serde_json::json!({ "at": format!("{:#x}", truth(name, "scale_add")), "args": [5, 2, 1] });
        let report = project.evaluate_function(&serde_json::from_value(request).unwrap()).unwrap();
        let report = serde_json::to_value(report).unwrap();
        assert_eq!(report["stop"], "returned", "{name}: {report}");
        assert_eq!(report["result"]["unsigned"], 16, "{name}: {report}");
    }
    // A call through a null pointer, or into the headers before the code, still faults.
    let project = project("router-gnu-mips");
    for at in ["0x0", "0x40"] {
        let request = serde_json::json!({ "at": at, "args": [] });
        let report = project.evaluate_function(&serde_json::from_value(request).unwrap()).unwrap();
        let report = serde_json::to_value(report).unwrap();
        assert_eq!(report["stop"], "unmapped_fetch", "{at}: {report}");
    }
}

/// Router firmware often ships binaries without section headers: the dynamic section's DT_PLTGOT and
/// DT_MIPS_LOCAL_GOTNO still give the GOT and the global pointer.
#[test]
fn the_got_is_found_without_section_headers() {
    let mut bytes = std::fs::read(format!("{DIR}router-mips.elf")).unwrap();
    // e_shoff, e_shentsize, e_shnum and e_shstrndx of a big-endian ELF32 header.
    bytes[0x20..0x24].fill(0);
    bytes[0x2e..0x34].fill(0);
    let binary = Binary::from_owned_native_bytes(bytes, rampage_arch::Arch::Mips).unwrap();
    assert!(binary.sections.is_empty());
    let target = binary.target();
    assert_eq!(target.global_pointer, Some(truth("router-mips", "_gp")));
    assert_eq!(target.got.unwrap().local_entries, 14);
    let project = Project::new(binary);
    let main = format!("sub_{:x}", truth("router-mips", "main"));
    let from = referencing_functions(&project, string(&project, "ROUTER_USER"));
    assert!(from.contains(&main), "{from:?}");
}

/// MIPS16e in a 32-bit image is decoded (see mips16.rs). microMIPS, and MIPS16e in a 64-bit image, are not: their
/// ELF header flag (`EF_MIPS_MICROMIPS`, or `EF_MIPS_ARCH_ASE_M16` on MIPS64) makes `binary_info` warn and
/// `list_functions` say so, rather than leaving a short function list to read as the whole program. The fixtures
/// are router-mips.elf and router-mips64.elf with only that flag set.
#[test]
fn compressed_instruction_sets_are_reported_as_not_decoded() {
    let plain = project("router-mips");
    assert_eq!(plain.binary.undecoded_isa(), None);
    let plain_total = plain.functions_page(&rampage_api::FunctionsQuery::default()).unwrap().page.total;
    assert!(plain.functions_page(&rampage_api::FunctionsQuery::default()).unwrap().note.is_none());
    let flagged = |name: &str, flag: u32, big_endian: bool| {
        let mut bytes = std::fs::read(format!("{DIR}{name}.elf")).unwrap();
        // e_flags of a 32-bit (0x24) or 64-bit (0x30) ELF header.
        let at = if bytes[4] == 2 { 0x30 } else { 0x24 };
        let word: [u8; 4] = bytes[at..at + 4].try_into().unwrap();
        let flags = if big_endian { u32::from_be_bytes(word) } else { u32::from_le_bytes(word) } | flag;
        bytes[at..at + 4].copy_from_slice(&if big_endian { flags.to_be_bytes() } else { flags.to_le_bytes() });
        let arch = if bytes[4] == 2 { rampage_arch::Arch::Mips64 } else { rampage_arch::Arch::Mips };
        Project::new(Binary::from_owned_native_bytes(bytes, arch).unwrap())
    };
    for (name, flag, isa, what) in [
        ("router-mips", 0x0200_0000u32, "microMIPS", "microMIPS code"),
        ("router-mips64", 0x0400_0000, "MIPS16e", "64-bit MIPS16e code"),
    ] {
        let project = flagged(name, flag, true);
        assert_eq!(project.binary.undecoded_isa(), Some(isa));
        assert!(!project.binary.mips16());
        let warning = format!("marks {what}, which rampage does not decode");
        assert!(project.binary.warnings.iter().any(|text| text.contains(&warning)), "{:?}", project.binary.warnings);
        let page = project.functions_page(&rampage_api::FunctionsQuery::default()).unwrap();
        assert!(page.note.as_deref().is_some_and(|note| note.contains(&warning)), "{:?}", page.note);
        // The MIPS32 code is still analysed.
        assert!(page.page.total > 0);
        // A code pointer with the ISA bit names its function: its instruction set is not known, so either parity does.
        if isa == "microMIPS" {
            let function = page.page.items[0].address;
            let xrefs = |to: u64| {
                let args = serde_json::json!({"to": format!("{to:#x}")});
                rampage_api::tools::call(&rampage_api::tools::tools(), &project, "xrefs", args).0
            };
            assert!(xrefs(function | 1).contains("ISA bit set"), "{}", xrefs(function | 1));
        }
    }
    // The MIPS16e flag on a 32-bit image turns MIPS16e decoding on, with no warning; a program with no MIPS16e code
    // analyses as before.
    let project = flagged("router-mips", 0x0400_0000, true);
    assert!(project.binary.mips16() && project.binary.undecoded_isa().is_none());
    assert!(project.binary.warnings.iter().all(|text| !text.contains("does not decode")));
    let page = project.functions_page(&rampage_api::FunctionsQuery::default()).unwrap();
    assert!(page.note.is_none(), "{:?}", page.note);
    assert_eq!(page.page.total, plain_total);
}

/// Review: a MIPS16e or microMIPS function symbol carries the ISA bit (an odd address). In an image whose header
/// does not mark MIPS16e it must not seed a function whose bytes are then decoded as MIPS32. The fixture is
/// router-mips-sym.elf with `scale_add`'s symbol made odd.
#[test]
fn odd_mips_symbols_seed_no_function() {
    let mut bytes = std::fs::read(format!("{DIR}router-mips-sym.elf")).unwrap();
    let scale_add = truth("router-mips", "scale_add") as u32;
    // .symtab is at file offset 0x108c with 16-byte entries; scale_add is entry 30, st_value at +4.
    let value = 0x108c + 30 * 16 + 4;
    assert_eq!(&bytes[value..value + 4], scale_add.to_be_bytes());
    bytes[value..value + 4].copy_from_slice(&(scale_add | 1).to_be_bytes());
    let project = Project::new(Binary::from_owned_native_bytes(bytes, rampage_arch::Arch::Mips).unwrap());
    let functions = project.functions(&rampage_api::FunctionsQuery::default()).unwrap();
    let starts: Vec<u64> = functions.items.iter().map(|function| function.address).collect();
    assert!(starts.iter().all(|start| start & 3 == 0), "{starts:x?}");
    // The real, even start is still found from its caller.
    assert!(starts.contains(&u64::from(scale_add)), "{starts:x?}");
}

fn boot_rom() -> Project {
    let image = std::fs::read(format!("{DIR}boot-mips.bin")).unwrap();
    let options = rampage_loaders::RawCodeOptions {
        profile: rampage_loaders::RawProfile::Mips32Be,
        base: 0xbfc0_0000,
        entry: None,
        seeds: vec![],
        vector_table: None,
        pointer_tables: false,
        vector_table_search: false,
    };
    Project::new(Binary::from_raw_code(image, options).unwrap())
}

fn boot_truth(symbol: &str) -> u64 {
    Binary::open(format!("{DIR}boot-mips.elf")).unwrap().symbol_by_name(symbol).unwrap().address
}

/// A MIPS32 boot ROM mapped at the reset vector: the entry defaults to the base, discovery finds every function
/// from it, find_main follows the reset code's jump to its C entry, and the code decompiles and runs.
#[test]
fn raw_mips_boot_rom_at_the_reset_vector() {
    let project = boot_rom();
    assert_eq!(project.binary.entry, Some(0xbfc0_0000));
    let functions = project.functions(&rampage_api::FunctionsQuery::default()).unwrap();
    let starts: Vec<u64> = functions.items.iter().map(|function| function.address).collect();
    for symbol in ["uart_putc", "uart_puts", "crc32_bitwise", "mix", "boot_fail", "boot_main"] {
        assert!(starts.contains(&boot_truth(symbol)), "{symbol}: {starts:x?}");
    }
    let report = project.find_main(rampage_api::ReportLimits::default(), false).unwrap();
    let report = serde_json::to_value(&report).unwrap();
    assert_eq!(report["sections"][0]["findings"][0]["address"], format!("{:#x}", boot_truth("boot_main")));
    let code = project.decompile(boot_truth("boot_main")).unwrap().code;
    assert!(code.contains("0x27051956"), "{code}");
    let from = referencing_functions(&project, string(&project, "MIPS boot ROM v1.2\r\n"));
    assert_eq!(from, [format!("sub_{:x}", boot_truth("boot_main"))]);
    let request = serde_json::json!({ "at": format!("{:#x}", boot_truth("mix")), "args": [1, 16] });
    let report = serde_json::to_value(project.evaluate_function(&serde_json::from_value(request).unwrap()).unwrap());
    assert_eq!(report.unwrap()["result"]["unsigned"], (1 << 5) + (16 >> 3) + 0x1234);
    // The CRC routines: CRC-32 by its lui/ori polynomial, CRC-16 by `xori 0xa001` in a loop that shifts by one;
    // uart_divisor's `xori 0x1021`, with no such loop, is no CRC.
    let mut project = std::sync::Arc::new(project);
    let report = rampage_api::tools::call_shared(
        &rampage_api::tools::tools(),
        &mut project,
        "integrity_checks",
        serde_json::json!({}),
    );
    assert!(!report.1, "{}", report.0);
    let report: serde_json::Value = serde_json::from_str(&report.0).unwrap();
    let routines: Vec<String> =
        report["routines"].as_array().unwrap().iter().map(|routine| routine["address"].to_string()).collect();
    for (symbol, expected) in [("crc32_bitwise", true), ("crc16_modbus", true), ("uart_divisor", false)] {
        let address = format!("\"{:#x}\"", boot_truth(symbol));
        assert_eq!(routines.contains(&address), expected, "{symbol}: {report:#}");
    }
}

/// The CRC-32 polynomial MIPS code builds with `lui` and `ori` is found by constant search (`loaded_constant`) and
/// names the routine in integrity_checks; a small `addiu` immediate is a typed operand.
#[test]
fn constants_mips_code_builds_are_searchable() {
    let registry = rampage_api::tools::tools();
    for name in ["router-gnu-mips", "router-gnu-mipsel"] {
        let mut project = std::sync::Arc::new(project(name));
        let mode = serde_json::json!({ "kind": "functions_referencing", "reference": { "kind": "constant", "immediate": { "value": { "kind": "unsigned", "value": 0xedb8_8320u32 } } } });
        let (text, failed) =
            rampage_api::tools::call_shared(&registry, &mut project, "search", serde_json::json!({ "mode": mode }));
        assert!(!failed, "{text}");
        let report: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(report["hits"][0]["address"], format!("{:#x}", truth(name, "crc32_init")), "{report:#}");
        let (text, failed) =
            rampage_api::tools::call_shared(&registry, &mut project, "integrity_checks", serde_json::json!({}));
        assert!(!failed && text.contains("polynomial 0xedb88320 formed by lui and ori"), "{text}");
    }
    let mut project = std::sync::Arc::new(project("router-mips"));
    let mode = serde_json::json!({ "kind": "immediate", "immediate": { "value": { "kind": "unsigned", "value": 9 } } });
    let (text, failed) =
        rampage_api::tools::call_shared(&registry, &mut project, "search", serde_json::json!({ "mode": mode }));
    assert!(!failed && text.contains("addiu $a2, $zero, 9"), "{text}");
}

/// Review: per-block runs (search, signatures) on GCC's `deregister_tm_clones` once took the block at `jr $t9` for a
/// function entry, giving a jump to itself and a fake reference.
#[test]
fn block_runs_do_not_assume_t9() {
    let project = project("router-gnu-mipsel");
    let block = 0x9c8;
    let mut decoder = project.binary.decoder().unwrap();
    decoder.begin_run();
    let insn = decoder.decode(project.binary.code_from(block).unwrap(), block);
    assert_eq!(insn.flow, rampage_arch::Flow::IndirectJump);
    let mode =
        serde_json::json!({ "kind": "functions_referencing", "reference": { "kind": "address", "target": block } });
    let registry = rampage_api::tools::tools();
    let mut project = std::sync::Arc::new(project);
    let (text, failed) =
        rampage_api::tools::call_shared(&registry, &mut project, "search", serde_json::json!({ "mode": mode }));
    assert!(!failed, "{text}");
    assert_eq!(serde_json::from_str::<serde_json::Value>(&text).unwrap()["hits"], serde_json::json!([]), "{text}");
}

/// Review: a MIPS boot ROM's first instruction is usually `b reset` over the exception vectors (0x200 and 0x380); that
/// jump is followed, and the C entry is the jump taken after the reset code sets the stack.
#[test]
fn raw_mips_find_main_follows_the_branch_over_the_exception_vectors() {
    let mut image = vec![0u8; 0x600];
    let mut word = |offset: usize, value: u32| image[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    word(0x000, 0x1000_00ff); // b 0xbfc00400
    word(0x380, 0x4200_0018); // eret (the general exception vector)
    word(0x400, 0x3c1d_8001); // lui $sp, 0x8001
    word(0x404, 0x3c08_bfc0); // lui $t0, 0xbfc0
    word(0x408, 0x2508_0500); // addiu $t0, $t0, 0x500
    word(0x40c, 0x0100_0008); // jr $t0
    word(0x500, 0x1000_ffff); // b . (main)
    let options = rampage_loaders::RawCodeOptions {
        profile: rampage_loaders::RawProfile::Mips32Be,
        base: 0xbfc0_0000,
        entry: None,
        seeds: vec![],
        vector_table: None,
        pointer_tables: false,
        vector_table_search: false,
    };
    let project = Project::new(Binary::from_raw_code(image, options).unwrap());
    let report = project.find_main(rampage_api::ReportLimits::default(), false).unwrap();
    let report = serde_json::to_value(&report).unwrap();
    let candidate = &report["sections"][0]["findings"][0];
    assert_eq!(candidate["address"], "0xbfc00500", "{report:#}");
    assert!(candidate["evidence"].to_string().contains("followed"), "{candidate:#}");
}

/// When the chosen entry's body runs into bytes that do not decode (an unrecognised inline table, say), the
/// candidate says so: discovery stopped there and the rest of the function is missing.
#[test]
fn find_main_flags_a_candidate_that_runs_into_undecodable_bytes() {
    let mut image = vec![0u8; 0x600];
    let mut word = |offset: usize, value: u32| image[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    word(0x000, 0x3c1d_8001); // lui $sp, 0x8001
    word(0x004, 0x3c08_bfc0); // lui $t0, 0xbfc0
    word(0x008, 0x2508_0500); // addiu $t0, $t0, 0x500
    word(0x00c, 0x0100_0008); // jr $t0
    word(0x500, 0x2402_0001); // li $v0, 1 (main)
    word(0x504, 0x2403_0002); // li $v1, 2
    word(0x508, 0x066d_00f9); // a reserved REGIMM encoding
    let options = rampage_loaders::RawCodeOptions {
        profile: rampage_loaders::RawProfile::Mips32Be,
        base: 0xbfc0_0000,
        entry: None,
        seeds: vec![],
        vector_table: None,
        pointer_tables: false,
        vector_table_search: false,
    };
    let project = Project::new(Binary::from_raw_code(image, options).unwrap());
    let report = serde_json::to_value(project.find_main(rampage_api::ReportLimits::default(), false).unwrap()).unwrap();
    let candidate = &report["sections"][0]["findings"][0];
    assert_eq!(candidate["address"], "0xbfc00500", "{report:#}");
    assert!(candidate["evidence"].to_string().contains("do not decode at 0xbfc00508"), "{candidate:#}");
}

/// `$zero` as the base of a store reads as 0, as musl's `sb $zero, 0($zero)`, there to crash, does. It read as a pointer
/// that the function's caller set.
#[test]
fn a_store_at_the_zero_register_is_one_at_address_zero() {
    let mut image = vec![0u8; 0x200];
    let mut word = |offset: usize, value: u32| image[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    word(0x000, 0x1000_003f); // b 0xbfc00100
    word(0x100, 0x27bd_fff8); // addiu $sp, $sp, -8
    word(0x104, 0xafbf_0004); // sw $ra, 4($sp)
    word(0x108, 0x0ff0_0050); // jal 0xbfc00140
    word(0x110, 0xa000_0000); // sb $zero, 0($zero), after a call
    word(0x114, 0x8fbf_0004); // lw $ra, 4($sp)
    word(0x118, 0x03e0_0008); // jr $ra
    word(0x11c, 0x27bd_0008); // addiu $sp, $sp, 8
    word(0x140, 0x03e0_0008); // jr $ra
    let options = rampage_loaders::RawCodeOptions {
        profile: rampage_loaders::RawProfile::Mips32Be,
        base: 0xbfc0_0000,
        entry: None,
        seeds: vec![0xbfc0_0100],
        vector_table: None,
        pointer_tables: false,
        vector_table_search: false,
    };
    let project = Project::new(Binary::from_raw_code(image, options).unwrap());
    let code = project.decompile(0xbfc0_0100).unwrap().code;
    assert!(!code.contains("in_zero") && !code.contains("extraout"), "{code}");
    assert!(code.contains("Ram00000000 = 0;"), "{code}");
}

/// No dynamic linker fills the offset table of a statically linked program, so what it holds is known: functions,
/// strings and the place of a jump table. A named constant keeps its name.
#[test]
fn a_static_programs_offset_table_is_constant() {
    for target in ["mips", "mips64el"] {
        let path = format!("{}/../../tests/fixtures/bin/static-got-{target}.elf", env!("CARGO_MANIFEST_DIR"));
        let project = Project::new(Binary::open(path).unwrap());
        let code = |name: &str| {
            let address = project.binary.symbol_by_name(name).unwrap().address;
            project.decompile(address).unwrap().code
        };
        assert!(code("start_record").contains("apply(record,"), "{target}: {}", code("start_record"));
        let greet = code("greet");
        assert!(greet.contains("record(output,\"greeting\")"), "{target}: {greet}");
        let choose = code("choose");
        assert!(choose.contains("case 6:") && choose.contains("\"four\""), "{target}: {choose}");
        assert!(!choose.contains("WARNING"), "{target}: {choose}");
    }
}

/// Thirteenth field run: on a stripped MIPS PIC executable `function_summary` of main counted 2 calls and no
/// imports while `find_main` listed 39 calls: the brief read only direct calls, not the calls the analysis resolves
/// through the GOT (`lw $t9, ...($gp); jalr $t9`), and without section headers the lazy-binding stubs those calls
/// reach had no import names. Both fixtures lose their section headers here.
#[test]
fn a_brief_counts_calls_through_the_got_without_section_headers() {
    for name in ["router-gnu-mips", "router-mips"] {
        let mut bytes = std::fs::read(format!("{DIR}{name}.elf")).unwrap();
        bytes[0x20..0x24].fill(0);
        bytes[0x2e..0x34].fill(0);
        let binary = Binary::from_owned_native_bytes(bytes, rampage_arch::Arch::Mips).unwrap();
        assert!(binary.sections.is_empty());
        let project = Project::new(binary);
        let brief = project.function_brief(truth(name, "main")).unwrap();
        let imports: Vec<&str> =
            brief["imports"].as_array().unwrap().iter().filter_map(|import| import.as_str()).collect();
        assert!(imports.contains(&"getenv") && imports.contains(&"puts"), "{name}: {brief}");
        assert!(brief["calls_total"].as_u64().unwrap() >= 3, "{name}: {brief}");
        if name == "router-gnu-mips" {
            let stubs = rampage_analysis::functions::stub_names(&project.binary);
            assert!(stubs.iter().any(|(_, stub)| stub == "getenv@plt"), "{stubs:?}");
        }
    }
}

/// Two blocks load the address of the function that a third calls. That one never returns, so its caller does not
/// either, and neither goes on into the function behind it (tests/fixtures/src/joined-calls-mips.S).
#[test]
fn a_call_of_what_each_path_loaded_is_a_call_of_that_function() {
    for (name, call, stop, behind) in
        [("joined-calls-mips", 0x20184, 0x20194, 0x2018c), ("joined-calls-mips64el", 0x2024c, 0x2025c, 0x20254)]
    {
        let project = Project::new(Binary::open(format!("{DIR}../bin/{name}.elf")).unwrap());
        let program = rampage_analysis::functions::analyze(&project.binary).unwrap();
        assert!(program.xrefs.iter().any(|xref| (xref.from, xref.to) == (call, stop)), "{name}");
        let leave = program.functions.iter().find(|function| function.blocks.iter().any(|block| block.end == behind));
        assert!(leave.is_some_and(|leave| program.noreturn.contains(&leave.address)), "{name}");
        let entry = project.decompile(project.binary.entry.unwrap()).unwrap().code;
        assert!(entry.contains("Subroutine does not return") && !entry.contains("if ("), "{name}: {entry}");
    }
}

/// GCC's MIPS16e code copies the global pointer before the switch, and each case calls through the copy
/// (tests/fixtures/mips/switch.c).
#[test]
fn mips16_cases_call_their_functions_through_a_copy_of_the_global_pointer() {
    let project = project("switch16-gnu-mips-sym");
    let code = project.decompile(truth("switch16-gnu-mips", "dispatch")).unwrap().code;
    for mode in ["xor", "mul", "sub", "or", "and", "shl", "shr", "neg"] {
        assert!(code.contains(&format!("mode_{mode}(param_2)")), "{mode}: {code}");
    }
}
