use rampage_api::Project;
use rampage_loaders::Binary;

#[test]
fn explicit_tables_validate_every_target_without_modifying_discovery() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/data/runtime-jumptable.snapshot.json");
    let project = Project::new(Binary::open(&path).unwrap());
    for (at, base) in [(0x3000, None), (0x4000, Some(0x3000))] {
        let table = project.inspect_jump_table(at, Some(2), base).unwrap();
        assert_eq!(table.entries.iter().map(|entry| entry.target).collect::<Vec<_>>(), [0x1000, 0x1004]);
    }
    assert_eq!(project.functions(&Default::default()).unwrap().total, 1);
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
    let mut image = vec![0u8; 0x600];
    for (offset, bytes) in words {
        image[*offset..*offset + bytes.len()].copy_from_slice(bytes);
    }
    let options = rampage_loaders::RawCodeOptions {
        profile,
        base: 0,
        entry: None,
        seeds: vec![0x100],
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
