//! Which functions only the processor calls. A Cortex-M core enters a function its vector table names on an exception
//! and takes nothing back: exception return restores `r0` to `r3` from the stack. What such a function leaves in `r0`
//! is scratch, and what it finds there belongs to the code it interrupted, but both read as a result and an argument.

use std::collections::BTreeSet;

use rampage_analysis::discover::{Program, XrefKind};
use rampage_loaders::Binary;

/// The prototype of each of [`vector_handlers`].
pub(super) const PROTOTYPE: &str = "void handler(void);";

/// The functions of `program` that `binary`'s vector table names and no other function calls or jumps to. One that code
/// calls too may return something to it.
pub(super) fn vector_handlers(binary: &Binary, program: &Program) -> BTreeSet<u64> {
    let Some(table) = rampage_loaders::raw_vectors::image_table(binary) else { return BTreeSet::new() };
    let handlers: BTreeSet<u64> = table.handlers().collect();
    handlers
        .into_iter()
        .filter(|&handler| {
            let Some(function) = program.function_at(handler) else { return false };
            // A loop back to its own start (`b .`) is no use by another.
            let own = |at: u64| function.blocks.iter().any(|block| block.start <= at && at < block.end);
            !program
                .xrefs_to(handler)
                .iter()
                .any(|xref| matches!(xref.kind, XrefKind::Call | XrefKind::Jump) && !own(xref.from))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rampage_loaders::{RawCodeOptions, RawProfile};

    #[test]
    fn a_handler_that_code_calls_is_left_out() {
        // The vector table: SP, Reset 0x41, NMI 0x51, HardFault 0x61; then `udf` throughout.
        let mut image = vec![0u8; 0x40];
        for (slot, word) in [0x2000_1000u32, 0x41, 0x51, 0x61].into_iter().enumerate() {
            image[4 * slot..][..4].copy_from_slice(&word.to_le_bytes());
        }
        let mut code = [0xDE00u16; 0x18];
        // 0x40: push {r4, lr}; bl 0x60; pop {r4, pc}. 0x50: b 0x50. 0x60: bx lr.
        code[..4].copy_from_slice(&[0xB510, 0xF000, 0xF80D, 0xBD10]);
        code[8] = 0xE7FE;
        code[16] = 0x4770;
        image.extend(code.iter().flat_map(|half| half.to_le_bytes()));
        let options = RawCodeOptions {
            profile: RawProfile::CortexM,
            base: 0,
            entry: None,
            seeds: Vec::new(),
            vector_table: Some(0),
            pointer_tables: false,
            vector_table_search: false,
        };
        let binary = Binary::from_raw_code(image, options).unwrap();
        let program = rampage_analysis::functions::analyze(&binary).unwrap();
        assert_eq!(program.functions.iter().map(|f| f.address).collect::<Vec<_>>(), [0x40, 0x50, 0x60]);
        // Reset calls the HardFault handler; the NMI handler only loops.
        assert_eq!(vector_handlers(&binary, &program), BTreeSet::from([0x40, 0x50]));
    }
}
