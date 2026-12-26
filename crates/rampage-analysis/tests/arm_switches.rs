//! 32-bit ARM switches whose dispatch takes several instructions: tests/fixtures/src/arm-switches.c.

use std::path::PathBuf;

use rampage_analysis::{discover::XrefKind, functions};
use rampage_loaders::Binary;

/// Every form is read: four cases in order, each returning its own value, inside the function of the switch. No table
/// is taken for a function.
#[test]
fn each_form_of_dispatch_leads_to_its_cases() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin/arm-switches.elf");
    let binary = Binary::open(path).unwrap();
    let program = functions::analyze(&binary).unwrap();
    let forms = [
        "offsets_from_the_table",
        "code_pointers",
        "default_in_an_it_block",
        "scheduled",
        "a32_offsets_from_the_table",
        "a32_branches",
        "bound_in_a_register",
        "a32_bound_from_the_literal_pool",
    ];
    for name in forms {
        let function = program.function_at(binary.symbol_by_name(name).unwrap().address).unwrap();
        assert_eq!(function.switches.len(), 1, "{name}: {function:?}");
        // The immediate is the first byte of both `movs r0, #N` encodings.
        let table = &function.switches[0].table;
        let returned: Vec<u8> = table
            .iter()
            .map(|&case| {
                // `addls pc, pc, r0, lsl #2` jumps to a branch to the case.
                let branch = program.xrefs.iter().find(|xref| xref.from == case && xref.kind == XrefKind::Jump);
                binary.read(branch.map_or(case, |branch| branch.to), 1).unwrap()[0]
            })
            .collect();
        assert_eq!(returned, [1, 11, 21, 31], "{name}");
        assert!(table.iter().all(|&case| function.contains(case)), "{name}: {function:?}");
    }
    assert_eq!(program.functions.len(), forms.len() + 1);
}
