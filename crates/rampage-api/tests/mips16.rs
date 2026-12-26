//! MIPS16e userland (tests/fixtures/mips, built by build-mips16.sh): most functions MIPS16e, the `nomips16` ones
//! MIPS32, calls crossing between them through `jalx` and through GOT entries whose low bit names the mode, and a
//! shared library shipped without section headers. Each -sym copy keeps the symbols as the truth.

use std::collections::BTreeMap;
use std::ops::Range;

use object::{Object, ObjectSection, ObjectSymbol, SymbolFlags, SymbolKind};
use rampage_api::{Project, XrefQuery};
use rampage_loaders::Binary;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/mips/");

/// Big-endian PIE and little-endian non-PIC programs.
const PROGRAMS: [&str; 2] = ["router16-gnu-mips", "router16-gnu-mipsel"];

fn open(file: &str) -> Project {
    Project::new(Binary::open(format!("{DIR}{file}")).unwrap())
}

/// The truth: each function symbol's code range and whether it is MIPS16e, read with `object` from the -sym copy.
/// GNU tools mark MIPS16e functions with an odd value or with `STO_MIPS16` (0xf0) in `st_other`.
fn truth(file: &str) -> BTreeMap<String, (Range<u64>, bool)> {
    let data = std::fs::read(format!("{DIR}{file}")).unwrap();
    let parsed = object::File::parse(&*data).unwrap();
    let mut functions = BTreeMap::new();
    for symbol in parsed.symbols().filter(|symbol| symbol.kind() == SymbolKind::Text && !symbol.is_undefined()) {
        let flagged = matches!(symbol.flags(), SymbolFlags::Elf { st_other, .. } if st_other.0 & 0xf0 == 0xf0);
        let mips16 = symbol.address() & 1 == 1 || flagged;
        let start = symbol.address() & !1;
        let name = symbol.name().unwrap().to_owned();
        functions.insert(name, (start..start + symbol.size().max(2), mips16));
    }
    functions
}

/// The address range of the -sym copy's `.MIPS.stubs`, GNU ld's lazy-binding stubs, which have no symbols.
fn stubs(file: &str) -> Range<u64> {
    let data = std::fs::read(format!("{DIR}{file}")).unwrap();
    let parsed = object::File::parse(&*data).unwrap();
    parsed.section_by_name(".MIPS.stubs").map_or(0..0, |section| section.address()..section.address() + section.size())
}

/// Review: every function listed is a truth function or a lazy-binding stub, so nothing is seeded from data that
/// only looks like code pointers (hash buckets, symbol indices, small integer arrays).
fn assert_precise(project: &Project, sym_file: &str) {
    let truth = truth(sym_file);
    let stubs = stubs(sym_file);
    let starts: Vec<u64> = truth.values().map(|(range, _)| range.start).collect();
    let functions = project.functions(&rampage_api::FunctionsQuery::default()).unwrap();
    for function in &functions.items {
        assert!(
            starts.contains(&function.address) || stubs.contains(&function.address),
            "{sym_file}: {:#x} is no function of the truth",
            function.address
        );
    }
}

fn address(truth: &BTreeMap<String, (Range<u64>, bool)>, name: &str) -> u64 {
    truth.get(name).unwrap_or_else(|| panic!("no {name}")).0.start
}

/// Every function of the stripped programs is found, in its own instruction set: each instruction discovery decoded
/// inside a function the truth sizes was decoded in that function's mode, so no MIPS32 decoding is shown as MIPS16e
/// code or the reverse.
#[test]
fn functions_are_found_and_decoded_in_their_own_instruction_set() {
    for name in PROGRAMS {
        let project = open(&format!("{name}.elf"));
        assert!(project.binary.mips16() && project.binary.undecoded_isa().is_none(), "{name}");
        let truth = truth(&format!("{name}-sym.elf"));
        let program = rampage_analysis::functions::analyze(&project.binary).unwrap();
        let starts: Vec<u64> = program.functions.iter().map(|function| function.address).collect();
        for (symbol, (range, _)) in &truth {
            // GNU ld's lazy-binding stubs are listed under their imports' names; register_tm_clones is reached only
            // by frame_dummy's tail jump in the non-PIC build, which discovery keeps inside frame_dummy.
            if symbol == "_MIPS_STUBS_" || symbol == "register_tm_clones" && name.ends_with("el") {
                continue;
            }
            assert!(starts.contains(&range.start), "{name}: {symbol} at {:#x} not found in {starts:x?}", range.start);
        }
        let modes: BTreeMap<u64, bool> = program.code_modes.iter().copied().collect();
        let mut checked = 0;
        for (symbol, (range, mips16)) in truth.iter().filter(|(_, (range, _))| range.end - range.start > 2) {
            for (&at, &mode) in modes.range(range.clone()) {
                let decoded = program
                    .functions
                    .iter()
                    .any(|function| function.blocks.iter().any(|block| block.start <= at && at < block.end));
                if decoded {
                    assert_eq!(mode, *mips16, "{name}: {at:#x} in {symbol} decoded with mips16 = {mode}");
                    checked += 1;
                }
            }
        }
        assert!(checked > 100, "{name}: only {checked} instructions checked");
        assert_precise(&project, &format!("{name}-sym.elf"));
        // Both instruction sets are present.
        assert!(truth.values().any(|(_, mips16)| *mips16) && truth.values().any(|(_, mips16)| !*mips16));
    }
}

/// Calls cross between the instruction sets in both directions and are cross-referenced: main (MIPS16e) calls
/// crc32_update (MIPS32), and scale_twice (MIPS32) calls scale_add (MIPS16e). The non-PIC build uses `jalx`; the
/// PIE goes through GOT entries holding odd (MIPS16e) or even (MIPS32) addresses.
#[test]
fn calls_between_instruction_sets_are_followed() {
    for name in PROGRAMS {
        let project = open(&format!("{name}.elf"));
        let truth = truth(&format!("{name}-sym.elf"));
        for (caller, callee) in [("main", "crc32_update"), ("main", "crc32_init"), ("scale_twice", "scale_add")] {
            let rows = project.xrefs(XrefQuery::To(address(&truth, callee)), None, None).unwrap();
            let callers: Vec<String> = rows.items.iter().filter_map(|row| row.from_function.clone()).collect();
            let expected = project.function_name(address(&truth, caller));
            assert!(callers.contains(&expected), "{name}: {callee} called from {callers:?}, not {expected}");
        }
    }
}

#[test]
fn mips16e_code_disassembles_with_extended_instructions_and_save() {
    for (name, save) in [("router16-gnu-mips", "save $a0, 80, $ra, $s0-$s1"), ("router16-gnu-mipsel", "save $a0, 64")] {
        let project = open(&format!("{name}.elf"));
        let truth = truth(&format!("{name}-sym.elf"));
        let listing = project.function_listing(address(&truth, "main")).unwrap();
        let lines: Vec<&rampage_api::DisassemblyLine> = listing.blocks.iter().flatten().collect();
        assert!(lines.iter().any(|line| line.text.starts_with(save)), "{name}: {:?}", lines.first());
        assert!(lines.iter().all(|line| line.flow != rampage_arch::Flow::Invalid), "{name}");
        // Two-byte instructions are the common case.
        assert!(lines.iter().filter(|line| line.bytes.len() == 4).count() * 2 > lines.len(), "{name}");
    }
}

#[test]
fn mips16e_functions_decompile() {
    for name in PROGRAMS {
        let project = open(&format!("{name}.elf"));
        let truth = truth(&format!("{name}-sym.elf"));
        let scale_add = project.decompile(address(&truth, "scale_add")).unwrap().code;
        assert!(scale_add.contains("* 3"), "{name}: {scale_add}");
        let crc = project.decompile(address(&truth, "crc32_init")).unwrap().code;
        assert!(crc.contains("0xedb88320"), "{name}: {crc}");
        let request = project.decompile(address(&truth, "handle_request")).unwrap().code;
        for text in ["strncmp", "\"/cgi-bin/\"", "puts"] {
            assert!(request.contains(text), "{name}: {text} in {request}");
        }
    }
}

/// GCC keeps the global pointer in a register across a call to a function that it knows leaves the register alone:
/// what the caller reads from the GOT after the call still has a name.
#[test]
fn the_global_pointer_is_followed_across_calls() {
    let switch = "switch16-gnu-mips";
    let code = |name: &str| {
        let main = address(&truth(&format!("{name}-sym.elf")), "main");
        open(&format!("{name}-sym.elf")).decompile(main).unwrap().code
    };
    let main = code(switch);
    assert!(main.contains("printf(\"%d\\n\","), "{main}");
    for name in PROGRAMS {
        let main = code(name);
        assert!(main.contains(" + ready;"), "{name}: {main}");
    }
}

/// MIPS16e code calls through any register it can load, also an argument register the callee does not read
/// (`lw $a1, 48($sp); jalr $a1`), and reloads `$gp` through one: neither value is an argument.
#[test]
fn what_a_call_is_made_through_is_no_argument() {
    for name in PROGRAMS {
        let main = address(&truth(&format!("{name}-sym.elf")), "main");
        let main = open(&format!("{name}-sym.elf")).decompile(main).unwrap().code;
        for call in ["crc32_update(0,s,uVar1);", "handle_request(s);", "scale_twice(param_1);"] {
            assert!(main.contains(call), "{name}: {call} in {main}");
        }
        // `$gp` is kept in the stack slot of a fifth argument.
        let request = address(&truth(&format!("{name}-sym.elf")), "handle_request");
        let request = open(&format!("{name}-sym.elf")).decompile(request).unwrap().code;
        for text in ["handle_request(char *param_1)", "%s\\n\",param_1 + 9);", "%s\\n\",param_1);"] {
            assert!(request.contains(text), "{name}: {text} in {request}");
        }
    }
    let name = "switch16-gnu-mips-sym.elf";
    let main = open(name).decompile(address(&truth(name), "main")).unwrap().code;
    assert!(main.contains("main(int4 param_1,xunknown1 *param_2)") && main.contains(",param_1);"), "{main}");
}

/// GCC keeps a function's address in `$t1` while a loop calls it: it knows that the function leaves the register alone.
#[test]
fn a_loop_that_calls_through_a_register_names_the_function() {
    let name = "switch16-gnu-mips-sym.elf";
    let main = open(name).decompile(address(&truth(name), "main")).unwrap().code;
    assert!(main.contains("= dispatch((int4)*") && !main.contains("(*"), "{main}");
}

/// glibc's `__start` (MIPS32) passes main's GOT entry, an odd MIPS16e address, to `__libc_start_main`.
#[test]
fn find_main_reaches_a_mips16e_main() {
    for name in PROGRAMS {
        let project = open(&format!("{name}.elf"));
        let truth = truth(&format!("{name}-sym.elf"));
        let report = project.find_main(rampage_api::ReportLimits::default(), false).unwrap();
        let report = serde_json::to_value(&report).unwrap();
        let candidate = &report["sections"][0]["findings"][0];
        assert_eq!(candidate["address"], format!("{:#x}", address(&truth, "main")), "{name}: {report:#}");
    }
}

/// A MIPS16e shared library without section headers (as OpenWrt's sstrip leaves it): exports and imports come
/// through PT_DYNAMIC, MIPS16e exports are functions at the even address, and the constructor its DT_INIT_ARRAY
/// names, a static MIPS16e function, is found.
#[test]
fn a_sectionless_mips16e_library_lists_its_functions() {
    let project = open("libmips16-gnu-mipsel.so");
    let binary = &project.binary;
    assert!(binary.sections.is_empty() && binary.mips16());
    let truth = truth("libmips16-gnu-mipsel-sym.so");
    for export in ["lib_add", "lib_mul32", "lib_length"] {
        let found = binary.exports.iter().find(|row| row.name == export).unwrap_or_else(|| panic!("{export}"));
        assert_eq!(found.address, address(&truth, export), "{export}");
    }
    assert!(binary.imports.iter().any(|import| import.name == "strlen"), "{:?}", binary.imports);
    let functions = project.functions(&rampage_api::FunctionsQuery::default()).unwrap();
    let starts: Vec<u64> = functions.items.iter().map(|function| function.address).collect();
    for symbol in ["lib_add", "lib_mul32", "lib_length", "library_setup", "frame_dummy", "_init", "_fini"] {
        assert!(starts.contains(&address(&truth, symbol)), "{symbol}: {starts:x?}");
    }
    let page = project.functions_page(&rampage_api::FunctionsQuery::default()).unwrap();
    assert!(page.note.is_none(), "{:?}", page.note);
    assert_precise(&project, "libmips16-gnu-mipsel-sym.so");
    // lib_length calls the MIPS32 export and the MIPS16e one through their GOT entries.
    for callee in ["lib_mul32", "lib_add"] {
        let rows = project.xrefs(XrefQuery::To(address(&truth, callee)), None, None).unwrap();
        assert!(rows.items.iter().any(|row| row.from_function.as_deref() == Some("lib_length")), "{callee}");
    }
}

/// evaluate_function runs MIPS16e code, and MIPS32 code that calls into it (scale_twice calls scale_add:
/// (5 * 3 + 5 - 1) * 2).
#[test]
fn mips16e_functions_evaluate() {
    for name in PROGRAMS {
        let project = open(&format!("{name}.elf"));
        let truth = truth(&format!("{name}-sym.elf"));
        for (function, args, result) in [("scale_add", vec![5, 2, 1], 16), ("scale_twice", vec![5], 38)] {
            let request = serde_json::json!({ "at": format!("{:#x}", address(&truth, function)), "args": args });
            let report = project.evaluate_function(&serde_json::from_value(request).unwrap()).unwrap();
            let report = serde_json::to_value(report).unwrap();
            assert_eq!(report["stop"], "returned", "{name} {function}: {report}");
            assert_eq!(report["result"]["unsigned"], result, "{name} {function}: {report}");
        }
    }
}

/// Review: a MIPS16e function known only from an unsized pointer (here the constructor `setup`, named only by
/// DT_INIT_ARRAY) has a loader range of one instruction; discovery, decompilation and evaluation still read all of
/// it as MIPS16e.
#[test]
fn a_function_seeded_by_a_bare_pointer_decompiles_and_evaluates_as_mips16e() {
    for name in PROGRAMS {
        let project = open(&format!("{name}.elf"));
        let truth = truth(&format!("{name}-sym.elf"));
        let setup = address(&truth, "setup");
        assert!(project.binary.target().is_thumb(setup) && !project.binary.target().is_thumb(setup + 2), "{name}");
        let listing = project.function_listing(setup).unwrap();
        assert!(listing.blocks.iter().flatten().all(|line| line.flow != rampage_arch::Flow::Invalid), "{name}");
        let code = project.decompile(setup).unwrap().code;
        assert!(code.contains("= 1;"), "{name}: {code}");
        let request = serde_json::json!({ "at": format!("{setup:#x}"), "args": [] });
        let report = project.evaluate_function(&serde_json::from_value(request).unwrap()).unwrap();
        let report = serde_json::to_value(report).unwrap();
        assert_eq!(report["stop"], "returned", "{name}: {report}");
    }
}

/// Review: fuzzy feature extraction treats MIPS16e functions as it treats MIPS32 ones (both refused today, for their
/// delay slots), never with a mode or profile error of their own.
#[test]
fn fuzzy_signatures_treat_mips16e_functions_as_mips32_ones() {
    let project = open("router16-gnu-mips-sym.elf");
    let request: rampage_api::FuzzyBuildRequest = serde_json::from_value(serde_json::json!({
        "owned_names": ["crc32_init", "handle_request", "crc32_update"],
        "provenance": {"library": "owned", "source": "router16.c", "cohort": "source"}
    }))
    .unwrap();
    let build = project.build_fuzzy_signatures(&request).unwrap();
    let reasons: Vec<&str> = build.rejected.iter().map(|rejection| rejection.reason.as_str()).collect();
    assert_eq!(build.references + reasons.len(), 3, "{:?}", build.rejected);
    assert!(reasons.iter().all(|reason| *reason == reasons[0] && !reason.contains("mode")), "{reasons:?}");
}

/// `data` with its section headers gone, as `sstrip` leaves a file.
fn sectionless(mut data: Vec<u8>) -> Vec<u8> {
    for range in [32..36, 48..50, 50..52] {
        data[range].fill(0);
    }
    data
}

/// A program without section headers keeps `.rodata` in its R-X segment: its strings are found there (no code
/// section says the segment is all code), and a MIPS16e function keeps the global pointer it copied into `$s0`
/// past an epilogue's `restore` that discovery decodes before the function's later blocks, so its calls through
/// the GOT are references to the imports.
#[test]
fn a_sectionless_mips16e_program_has_strings_and_import_references() {
    for name in PROGRAMS {
        let data = std::fs::read(format!("{DIR}{name}.elf")).unwrap();
        let binary = Binary::from_owned_native_bytes(sectionless(data), rampage_arch::Arch::Mips).unwrap();
        assert!(binary.sections.is_empty(), "{name}");
        let project = Project::new(binary);
        let strings = project.strings(&rampage_api::StringsQuery::default());
        let texts: Vec<&str> = strings.items.iter().map(|string| string.text.as_str()).collect();
        for expected in ["firmware upgrade requested", "/firmware/upgrade", "not found: %s"] {
            assert!(texts.contains(&expected), "{name}: {expected:?} in {texts:?}");
        }
        // ELF names the libraries it needs, not which one defines each import.
        let report = serde_json::to_string(&project.triage_report(rampage_api::ReportLimits::default()).unwrap());
        let report = report.unwrap();
        assert!(report.contains("libc.so.6 (the only needed library): "), "{name}: {report}");
        let truth = truth(&format!("{name}-sym.elf"));
        let handler = truth["handle_request"].0.clone();
        for import in ["strncmp", "printf", "strcmp", "puts", "fprintf"] {
            let slots: Vec<u64> = project
                .binary
                .import_slots
                .iter()
                .filter(|slot| slot.name == import)
                .map(|slot| slot.address)
                .collect();
            let from: Vec<u64> = slots
                .iter()
                .flat_map(|&slot| project.xrefs(XrefQuery::To(slot), None, None).unwrap().items)
                .map(|row| row.from)
                .collect();
            assert!(
                from.iter().any(|at| handler.contains(at)),
                "{name}: {import} slots {slots:x?} referenced from {from:x?}"
            );
        }
    }
}

/// A MIPS16e decoder over code at 0x1000 whose global pointer is `GP`.
fn mips16_decoder() -> Box<dyn rampage_arch::Disassembler> {
    let mut target = rampage_arch::Target::new(rampage_arch::Arch::Mips);
    target.big_endian = true;
    target.data_big_endian = true;
    target.mips16 = true;
    let modes = std::iter::once(0x1000..0x2000).collect::<Vec<std::ops::Range<u64>>>();
    target.thumb = std::sync::Arc::from(modes);
    target.global_pointer = Some(GP);
    rampage_arch::decoder(&target).unwrap()
}

const GP: u64 = 0x28000;

/// Decodes `code` (big-endian MIPS16e) from the function entry 0x1000 as one run, then `later` as the run of a
/// block discovery reaches by a branch, and returns the data reference of `later`'s first instruction.
fn later_reference(code: &[u8], later: &[u8]) -> Option<u64> {
    let mut decoder = mips16_decoder();
    decoder.begin_function(0x1000);
    let mut address = 0x1000;
    let mut at = 0;
    while at < code.len() {
        let insn = decoder.decode(&code[at..], address);
        at += usize::from(insn.len);
        address += u64::from(insn.len);
    }
    decoder.reset();
    decoder.decode(later, 0x1800).data_ref
}

/// `move $s0, $gp`, then `lw $s0, -0x7fac($s0)`: the path's last use of the global pointer when a call through `$s0`
/// follows (other blocks still hold it), but data when `$s0` is read first, as a loop over a GOT-addressed object
/// reads it (`lw $a0, 4($s0)`): then no later block takes `$s0` for the global pointer, so it makes no GOT reference.
#[test]
fn a_global_pointer_register_reloaded_through_itself_stays_only_for_a_call_through_it() {
    const SETUP: [u8; 6] = [0x67, 0x1c, 0xf0, 0x50, 0x98, 0x14];
    const READ: [u8; 2] = [0x98, 0x81]; // lw $a0, 4($s0)
    const CALL: [u8; 4] = [0xe8, 0x40, 0x65, 0x38]; // jalr $s0; move $t9, $s0
    let called = [&SETUP[..], &CALL].concat();
    assert_eq!(later_reference(&called, &READ), Some(GP + 4));
    let read = [&SETUP[..], &READ].concat();
    assert_eq!(later_reference(&read, &READ), None);
}

/// Switch jump tables (switch.c, built by build-switches.sh) are followed in both instruction sets: MIPS16e's inline
/// halfword tables relative to themselves (entries carry the ISA bit), MIPS32 PIC `.gpword` tables relative to the
/// global pointer and non-PIC absolute tables. The table is neither a function nor decoded as code, and
/// `inspect_jump_table` at the jump reads the same table. Where discovery follows the cases' calls (MIPS32 PIC
/// through `$gp`, non-PIC tail jumps), each helper gets its reference from `dispatch`; MIPS16e cases call through a
/// copy of the global pointer made before the dispatch, which their blocks do not know. Non-PIC helpers reached only
/// by those tail jumps are taken for part of `dispatch`, so that build is not held to the precision gate.
#[test]
fn switch_tables_are_followed_in_both_instruction_sets() {
    for (name, encoding, follows_calls, precise) in [
        ("switch16-gnu-mips", "signed_relative16_isa_bit", false, true),
        ("switch-gnu-mips", "signed_relative32", true, true),
        ("switch-gnu-mipsel", "absolute32", true, false),
    ] {
        let project = open(&format!("{name}.elf"));
        let truth = truth(&format!("{name}-sym.elf"));
        let dispatch = address(&truth, "dispatch");
        let program = rampage_analysis::functions::analyze(&project.binary).unwrap();
        let function = program.function_at(dispatch).unwrap();
        let [switch] = &function.switches[..] else { panic!("{name}: switches {:?}", function.switches) };
        // `case 'a'` to `case 'm'`: thirteen entries, the gaps going to the default.
        assert_eq!(switch.table.len(), 13, "{name}");
        let caller = project.function_name(dispatch);
        let helpers = ["mode_add", "mode_xor", "mode_mul", "mode_sub", "mode_or", "mode_and", "mode_shl", "mode_neg"];
        for helper in helpers.into_iter().filter(|_| follows_calls) {
            let rows = project.xrefs(XrefQuery::To(address(&truth, helper)), None, None).unwrap();
            assert!(
                rows.items.iter().any(|row| row.from_function.as_deref() == Some(caller.as_str())),
                "{name}: {helper} has no reference from {caller}"
            );
        }
        if precise {
            assert_precise(&project, &format!("{name}-sym.elf"));
        }
        let table = project.inspect_jump_table(switch.jump, None, None).unwrap();
        assert_eq!(table.encoding, encoding, "{name}");
        assert_eq!(table.entries.iter().map(|entry| entry.target).collect::<Vec<_>>(), switch.table, "{name}");
        let bytes = table.address..table.address + table.entries.len() as u64 * (table.entries[1].slot - table.address);
        for function in &program.functions {
            assert!(
                function.blocks.iter().all(|block| block.end <= bytes.start || bytes.end <= block.start),
                "{name}: {:#x} decodes the table at {bytes:x?}",
                function.address
            );
        }
        let report =
            serde_json::to_value(project.find_main(rampage_api::ReportLimits::default(), false).unwrap()).unwrap();
        assert_eq!(
            report["sections"][0]["findings"][0]["address"],
            format!("{:#x}", address(&truth, "main")),
            "{name}"
        );
    }
}
