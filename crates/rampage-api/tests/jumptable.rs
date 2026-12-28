use rampage_api::Project;
use rampage_loaders::Binary;

#[test]
fn explicit_tables_validate_every_target_without_modifying_discovery() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/data/runtime-jumptable.snapshot.json");
    let functions = |project: &Project| project.functions(&Default::default()).unwrap().total;
    let untouched = functions(&Project::new(Binary::open(&path).unwrap()));
    let project = Project::new(Binary::open(&path).unwrap());
    for (at, base) in [(0x3000, None), (0x4000, Some(0x3000))] {
        let table = project.inspect_jump_table(at, Some(2), base).unwrap();
        assert_eq!(table.entries.iter().map(|entry| entry.target).collect::<Vec<_>>(), [0x1000, 0x1004]);
    }
    assert_eq!(functions(&project), untouched);
    for (at, count, base) in
        [(0x3001, 2, None), (0x3000, 3, None), (0x3000, 0, None), (0x4000, 2, Some(0)), (0x3000, 4097, None)]
    {
        assert!(project.inspect_jump_table(at, Some(count), base).is_err());
    }
    let mut binary = Binary::open(path).unwrap();
    binary.segments[1].perms.write = true;
    assert!(Project::new(binary).inspect_jump_table(0x3000, Some(2), None).is_err());
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/data/runtime-jumptable.snapshot.json");
    let mut binary = Binary::open(path).unwrap();
    binary.segments[0].perms.write = true;
    assert!(Project::new(binary).inspect_jump_table(0x3000, Some(2), None).is_err());
}

fn raw(profile: rampage_loaders::RawProfile, words: &[(usize, &[u8])]) -> Project {
    raw_seeded(profile, words, &[0x100])
}

fn raw_seeded(profile: rampage_loaders::RawProfile, words: &[(usize, &[u8])], seeds: &[u64]) -> Project {
    raw_at(profile, words, seeds, 0)
}

/// A raw image loaded at `base`; `words` are at offsets into it, `seeds` are addresses.
fn raw_at(profile: rampage_loaders::RawProfile, words: &[(usize, &[u8])], seeds: &[u64], base: u64) -> Project {
    let mut image = vec![0u8; 0x600];
    for (offset, bytes) in words {
        image[*offset..*offset + bytes.len()].copy_from_slice(bytes);
    }
    let options = rampage_loaders::RawCodeOptions {
        profile,
        base,
        entry: None,
        seeds: seeds.to_vec(),
        vector_table: None,
        pointer_tables: false,
        vector_table_search: false,
    };
    Project::new(Binary::from_raw_code(image, options).unwrap())
}

/// A 32-bit ARM dispatch instruction fixes its inline table and encoding; the analyst gives the count.
#[test]
fn arm_dispatch_instructions_read_their_inline_tables() {
    // Thumb: tbb [pc, r0]; offsets 2 and 3 halfwords from the table after it; bx lr at both targets.
    let thumb = raw(
        rampage_loaders::RawProfile::CortexM,
        &[(0x100, &[0xdf, 0xe8, 0x00, 0xf0]), (0x104, &[2, 3]), (0x108, &[0x70, 0x47, 0x70, 0x47])],
    );
    let table = thumb.inspect_jump_table(0x100, Some(2), None).unwrap();
    assert_eq!((table.address, table.dispatch, table.encoding.as_str()), (0x104, Some(0x100), "relative8_shl1"));
    let entries: Vec<(u64, u64)> = table.entries.iter().map(|entry| (entry.slot, entry.target)).collect();
    assert_eq!(entries, [(0x104, 0x108), (0x105, 0x10a)]);
    assert!(thumb.inspect_jump_table(0x100, None, None).is_err());
    // A32: ldr pc, [pc, r0, lsl #2] over absolute words (bit 0 selects Thumb), and addls pc, pc, r0, lsl #2 over
    // branch instructions.
    let a32 = raw(
        rampage_loaders::RawProfile::ArmA32,
        &[
            (0x100, &0xe79f_f100u32.to_le_bytes()),
            (0x108, &[0x00, 0x02, 0, 0, 0x05, 0x02, 0, 0]),
            (0x200, &0xe12f_ff1eu32.to_le_bytes()),
            (0x204, &[0x70, 0x47]),
            (0x300, &0x908f_f100u32.to_le_bytes()),
            (0x308, &[0x3c, 0, 0, 0xea, 0x3c, 0, 0, 0xea]),
            (0x400, &[0x1e, 0xff, 0x2f, 0xe1, 0x1e, 0xff, 0x2f, 0xe1]),
        ],
    );
    let table = a32.inspect_jump_table(0x100, Some(2), None).unwrap();
    assert_eq!((table.address, table.encoding.as_str()), (0x108, "absolute32_isa_bit"));
    assert_eq!(table.entries.iter().map(|entry| entry.target).collect::<Vec<_>>(), [0x200, 0x204]);
    let table = a32.inspect_jump_table(0x300, Some(2), None).unwrap();
    assert_eq!((table.address, table.encoding.as_str()), (0x308, "branch_instructions"));
    assert_eq!(table.entries.iter().map(|entry| entry.target).collect::<Vec<_>>(), [0x400, 0x404]);
}

/// Discovery follows 32-bit ARM inline switches bounded by the compare right before them: A32 `cmp r0, #1;
/// ldrls pc, [pc, r0, lsl #2]; b default` over the words after the branch, and Thumb `cmp r0, #1; bhi default;
/// tbb [pc, r0]`. The table is data, and `inspect_jump_table` reads it from the dispatch without a count.
#[test]
fn arm_inline_switches_are_followed_from_their_compare() {
    let a32 = raw(
        rampage_loaders::RawProfile::ArmA32,
        &[
            (0x100, &0xe350_0001u32.to_le_bytes()), // cmp r0, #1
            (0x104, &0x979f_f100u32.to_le_bytes()), // ldrls pc, [pc, r0, lsl #2]
            (0x108, &0xea00_003cu32.to_le_bytes()), // b 0x200
            (0x10c, &[0x20, 0x01, 0, 0, 0x28, 0x01, 0, 0]),
            (0x120, &[0x01, 0x00, 0xa0, 0xe3, 0x1e, 0xff, 0x2f, 0xe1]), // mov r0, #1; bx lr
            (0x128, &[0x02, 0x00, 0xa0, 0xe3, 0x1e, 0xff, 0x2f, 0xe1]), // mov r0, #2; bx lr
            (0x200, &0xe12f_ff1eu32.to_le_bytes()),
        ],
    );
    let thumb = raw(
        rampage_loaders::RawProfile::CortexM,
        &[
            (0x100, &[0x01, 0x28, 0x05, 0xd8]),             // cmp r0, #1; bhi 0x110
            (0x104, &[0xdf, 0xe8, 0x00, 0xf0, 0x01, 0x02]), // tbb [pc, r0]; offsets 1 and 2
            (0x10a, &[0x70, 0x47, 0x02, 0x20, 0x70, 0x47]), // bx lr; movs r0, #2; bx lr
            (0x110, &[0x70, 0x47]),
        ],
    );
    let cases = [(a32, 0x10c..0x114, [0x120, 0x128], 0x200), (thumb, 0x108..0x10a, [0x10a, 0x10c], 0x110)];
    for (project, table, targets, default) in cases {
        let program = rampage_analysis::functions::analyze(&project.binary).unwrap();
        let function = program.function_at(0x100).unwrap();
        let [switch] = &function.switches[..] else { panic!("switches {:?}", function.switches) };
        assert_eq!((switch.jump, switch.guard, &switch.cases[..]), (0x104, 0x100, &targets[..]));
        assert!(function.blocks.iter().all(|block| block.end <= table.start || table.end <= block.start));
        assert!(function.contains(default), "the default is part of the function");
        let read = project.inspect_jump_table(0x104, None, None).unwrap();
        assert_eq!(read.entries.iter().map(|entry| entry.target).collect::<Vec<_>>(), targets);
    }
}

/// The A32 switch GCC writes in position-independent code, `cmp r0, #1; addls pc, pc, r0, lsl #2; b default; b case0; b
/// case1`, jumps to a branch for each case. The branches are code of the function, and `inspect_jump_table` gives where
/// they lead. A row that is not all branches is no such table.
#[test]
fn an_arm_switch_into_branches_is_followed_through_them() {
    let image = |second: u32| {
        raw(
            rampage_loaders::RawProfile::ArmA32,
            &[
                (0x100, &0xe350_0001u32.to_le_bytes()), // cmp r0, #1
                (0x104, &0x908f_f100u32.to_le_bytes()), // addls pc, pc, r0, lsl #2
                (0x108, &0xea00_003cu32.to_le_bytes()), // b 0x200
                (0x10c, &0xea00_0003u32.to_le_bytes()), // b 0x120
                (0x110, &second.to_le_bytes()),
                (0x120, &[0x01, 0x00, 0xa0, 0xe3, 0x1e, 0xff, 0x2f, 0xe1]), // mov r0, #1; bx lr
                (0x128, &[0x02, 0x00, 0xa0, 0xe3, 0x1e, 0xff, 0x2f, 0xe1]), // mov r0, #2; bx lr
                (0x200, &0xe12f_ff1eu32.to_le_bytes()),
            ],
        )
    };
    // b 0x128
    let project = image(0xea00_0004);
    let program = rampage_analysis::functions::analyze(&project.binary).unwrap();
    assert_eq!(program.functions.len(), 1);
    let [switch] = &program.functions[0].switches[..] else { panic!("{:?}", program.functions[0]) };
    assert_eq!((switch.jump, switch.guard, &switch.table[..]), (0x104, 0x100, &[0x10c, 0x110][..]));
    assert!(switch.table_bytes().is_empty());
    for address in [0x108, 0x10c, 0x110, 0x120, 0x128, 0x200] {
        assert!(program.functions[0].contains(address), "{address:#x}");
    }
    let read = project.inspect_jump_table(0x104, None, None).unwrap();
    assert_eq!((read.address, read.encoding.as_str()), (0x10c, "branch_instructions"));
    let entries: Vec<_> = read.entries.iter().map(|entry| (entry.slot, entry.target)).collect();
    assert_eq!(entries, [(0x10c, 0x120), (0x110, 0x128)]);
    // mov r0, #1 in place of the second branch.
    let program = rampage_analysis::functions::analyze(&image(0xe3a0_0001).binary).unwrap();
    assert!(program.functions[0].switches.is_empty());
}

/// A start inside a switch table, not only at its first entry, is data: the A32 switch of
/// `arm_inline_switches_are_followed_from_their_compare` with a seed at its second entry.
#[test]
fn no_function_starts_inside_a_switch_table() {
    let a32 = raw_seeded(
        rampage_loaders::RawProfile::ArmA32,
        &[
            (0x100, &0xe350_0001u32.to_le_bytes()), // cmp r0, #1
            (0x104, &0x979f_f100u32.to_le_bytes()), // ldrls pc, [pc, r0, lsl #2]
            (0x108, &0xea00_003cu32.to_le_bytes()), // b 0x200
            (0x10c, &[0x20, 0x01, 0, 0, 0x28, 0x01, 0, 0]),
            (0x120, &[0x01, 0x00, 0xa0, 0xe3, 0x1e, 0xff, 0x2f, 0xe1]), // mov r0, #1; bx lr
            (0x128, &[0x02, 0x00, 0xa0, 0xe3, 0x1e, 0xff, 0x2f, 0xe1]), // mov r0, #2; bx lr
            (0x200, &0xe12f_ff1eu32.to_le_bytes()),
        ],
        &[0x100, 0x110],
    );
    let program = rampage_analysis::functions::analyze(&a32.binary).unwrap();
    assert_eq!(program.function_at(0x100).unwrap().switches.len(), 1);
    assert!(program.function_at(0x110).is_none(), "a start inside the table");
}

fn mips(words: &[(usize, u32)]) -> Project {
    let words: Vec<(usize, [u8; 4])> = words.iter().map(|&(at, word)| (at, word.to_be_bytes())).collect();
    let words: Vec<(usize, &[u8])> = words.iter().map(|(at, bytes)| (*at, &bytes[..])).collect();
    raw(rampage_loaders::RawProfile::Mips32Be, &words)
}

/// A switch whose range check is in another block than its dispatch, which a branch joins: discovery proves it
/// across the blocks, and `inspect_jump_table` reads the table it resolved without a count. A count given there is
/// reported as ignored; one out of range is refused.
#[test]
fn a_switch_proven_across_blocks_is_inspected_from_its_dispatch() {
    let project = mips(&[
        (0x100, 0x1000_000f), // b 0x140
        (0x118, 0x0004_1080), // sll $v0, $a0, 2
        (0x11c, 0x2403_0200), // li $v1, 0x200
        (0x120, 0x0062_1021), // addu $v0, $v1, $v0
        (0x124, 0x8c42_0000), // lw $v0, 0($v0)
        (0x128, 0x0040_0008), // jr $v0
        (0x140, 0x2c88_0002), // sltiu $t0, $a0, 2
        (0x144, 0x1100_000e), // beqz $t0, 0x180
        (0x14c, 0x1000_fff2), // b 0x118
        (0x180, 0x03e0_0008), // jr $ra
        (0x190, 0x03e0_0008),
        (0x1a0, 0x03e0_0008),
        (0x200, 0x190),
        (0x204, 0x1a0),
    ]);
    let program = rampage_analysis::functions::analyze(&project.binary).unwrap();
    let function = program.function_at(0x100).unwrap();
    let [switch] = &function.switches[..] else { panic!("switches {:?}", function.switches) };
    assert_eq!((switch.jump, switch.guard, &switch.cases[..]), (0x128, 0x140, &[0x190, 0x1a0][..]));
    assert_eq!(switch.table_bytes(), 0x200..0x208);
    let read = project.inspect_jump_table(0x128, None, None).unwrap();
    assert_eq!((read.address, read.encoding.as_str()), (0x200, "absolute32"));
    assert_eq!(read.entries.iter().map(|entry| entry.target).collect::<Vec<_>>(), [0x190, 0x1a0]);
    assert!(read.limitations.iter().all(|line| !line.contains("ignored")));
    let read = project.inspect_jump_table(0x128, Some(5), None).unwrap();
    assert_eq!(read.entries.len(), 2);
    assert!(read.limitations.iter().any(|line| line.contains("count 5 was ignored")), "{:?}", read.limitations);
    for count in [0, 4097] {
        assert!(project.inspect_jump_table(0x128, Some(count), None).is_err());
    }
    // Twelfth field run: the function's summary names the dispatch to inspect.
    let brief = project.function_brief(0x100).unwrap();
    assert_eq!(
        brief["switches"],
        serde_json::json!([{"dispatch": "0x128", "cases": 2, "entries": 2, "table": "0x200", "encoding": "absolute32"}])
    );
}

/// Fourteenth field run: a brief listed 32 of 39 callees and 32 of 58 data references with no way to the rest.
#[test]
fn a_brief_pages_its_callees_and_references() {
    let mut words = Vec::new();
    for index in 0..40u32 {
        let (at, callee, literal) = (0x100 + 8 * index, 0x300 + 4 * index, 0x400 + 4 * index);
        words.push((at, 0xeb00_0000 | ((callee - at - 8) / 4))); // bl callee
        words.push((at + 4, 0xe59f_0000 | (literal - at - 12))); // ldr r0, [pc, #n] (the literal)
        words.push((callee, 0xe12f_ff1e)); // bx lr
        words.push((literal, 0x0100_0000 + index));
    }
    words.push((0x100 + 8 * 40, 0xe12f_ff1e));
    let words: Vec<(usize, [u8; 4])> = words.iter().map(|&(at, word)| (at as usize, word.to_le_bytes())).collect();
    let words: Vec<(usize, &[u8])> = words.iter().map(|(at, bytes)| (*at, &bytes[..])).collect();
    let project = raw_at(rampage_loaders::RawProfile::ArmA32, &words, &[0x1_0100], 0x1_0000);
    let first = project.function_brief(0x1_0100).unwrap();
    assert_eq!((first["calls_total"].as_u64(), first["data_total"].as_u64()), (Some(40), Some(40)), "{first}");
    assert_eq!((first["calls_next_offset"].as_u64(), first["references_next_offset"].as_u64()), (Some(32), Some(32)));
    let list = |brief: &serde_json::Value, key: &str| brief[key].as_array().cloned().unwrap_or_default();
    let calls = project.function_brief_page(0x1_0100, rampage_api::BriefPage { calls: 32, references: 0 }).unwrap();
    let data = project.function_brief_page(0x1_0100, rampage_api::BriefPage { calls: 0, references: 32 }).unwrap();
    // A later page holds only the lists it pages, and ends.
    assert!(calls.get("data").is_none() && calls.get("calls_next_offset").is_none(), "{calls}");
    assert!(data.get("calls").is_none() && data.get("references_next_offset").is_none(), "{data}");
    for (key, rest) in [("calls", &calls), ("data", &data)] {
        let all: Vec<_> = [list(&first, key), list(rest, key)].concat();
        let distinct: std::collections::BTreeSet<&str> = all.iter().filter_map(|row| row["address"].as_str()).collect();
        assert_eq!((all.len(), distinct.len()), (40, 40), "{key}: {all:?}");
    }
}

/// An odd literal that names Thumb code halfway into an A32 instruction an explored function decoded is a
/// constant, not a pointer: no function starts there, and the A32 function stays whole. A direct `blx` to the
/// same address still makes it a start. The image is based where literals may be addresses.
#[test]
fn odd_literals_inside_a32_instructions_start_no_thumb_function() {
    let words = |call: u32| {
        vec![
            (0x100, call),        // bl 0x180, or blx 0x18a
            (0x104, 0xe59f_0004), // ldr r0, [pc, #4] (the literal at 0x110)
            (0x108, 0xe12f_ff1e), // bx lr
            (0x110, 0x0001_018b), // Thumb at 0x1018a, inside the instruction at 0x10188
            (0x180, 0xe3a0_0001), // mov r0, #1
            (0x184, 0xe3a0_1002), // mov r1, #2
            (0x188, 0xe080_0001), // add r0, r0, r1
            (0x18c, 0xe12f_ff1e), // bx lr
        ]
    };
    let arm = |words: Vec<(usize, u32)>| {
        let words: Vec<(usize, [u8; 4])> = words.iter().map(|&(at, word)| (at, word.to_le_bytes())).collect();
        let words: Vec<(usize, &[u8])> = words.iter().map(|(at, bytes)| (*at, &bytes[..])).collect();
        raw_at(rampage_loaders::RawProfile::ArmA32, &words, &[0x1_0100], 0x1_0000)
    };
    let project = arm(words(0xeb00_001e));
    let program = rampage_analysis::functions::analyze(&project.binary).unwrap();
    assert!(program.function_at(0x1_018a).is_none(), "{:x?}", program.functions);
    let callee = program.function_at(0x1_0180).unwrap();
    assert!(callee.contains(0x1_0188) && callee.contains(0x1_018c), "{callee:x?}");
    // blx 0x1018a: H (bit 24) adds the halfword.
    let project = arm(words(0xfb00_0020));
    let program = rampage_analysis::functions::analyze(&project.binary).unwrap();
    assert!(program.function_at(0x1_018a).is_some(), "{:x?}", program.functions);
}
