//! Where calls that do not name their function go. A shared library calls the functions it exports as if they were
//! another's, through a PLT stub or the global offset table, so that a program may put its own in their place. The
//! decompiler then sees a call to a stub, or through a register, and learns nothing from the function's own code: which
//! arguments a caller only passes on, and whether the function returns something.

use std::collections::{BTreeMap, BTreeSet};

use rampage_analysis::discover::{Program, XrefKind};
use rampage_analysis::functions::{mips_stub_jumps, stub_names};
use rampage_arch::{Arch, LOCAL_ENTRY};
use rampage_decompiler::worker::{WorkerOperation, pack_addresses};
use rampage_loaders::Binary;

use super::context;
use crate::{Project, annotations::Annotations};

/// Pairs of addresses, in order: stubs and calls, each with the function it leads to.
pub(super) struct CallTargets {
    stubs: Vec<(u64, u64)>,
    sites: Vec<(u64, u64)>,
    /// The calls through a register of an import that never returns.
    last: Vec<u64>,
    /// The calls of MIPS's lazy-binding stubs, each with its import's slot.
    slots: Vec<(u64, u64)>,
}

impl CallTargets {
    /// The functions among them that something reaches through a register, which therefore are functions of their own,
    /// not pieces of the one that jumps to them.
    pub(super) fn through_registers(&self) -> impl Iterator<Item = u64> + '_ {
        self.sites.iter().map(|&(_, target)| target)
    }

    pub(super) fn operations(self) -> impl Iterator<Item = WorkerOperation> {
        let Self { stubs, sites, last, slots } = self;
        let targets = (!stubs.is_empty() || !sites.is_empty()).then_some(WorkerOperation::CallTargets { stubs, sites });
        let last = (!last.is_empty()).then(|| WorkerOperation::FinalCalls { packed: pack_addresses(&last) });
        let slots = (!slots.is_empty()).then_some(WorkerOperation::SlotJumps { sites: slots });
        targets.into_iter().chain(last).chain(slots)
    }
}

/// Where the program's calls through stubs and registers go. `functions` are those the decompiler has, by address.
pub(super) fn known(
    project: &Project,
    annotations: &Annotations,
    program: &Program,
    functions: &BTreeMap<u64, String>,
) -> CallTargets {
    let binary = &project.binary;
    // What the analyst says of a stub is about the calls to it, which must then stay calls to it.
    let mut stubs = own_stubs(binary, functions);
    stubs.retain(|(stub, _)| annotations.name(*stub).is_none() && !annotations.signatures().contains_key(stub));
    // The second entry of a PowerPC64 function.
    stubs.extend(binary.target().local_entries.iter().map(|&first| (first + LOCAL_ENTRY, first)));
    stubs.sort_unstable();
    stubs.dedup_by_key(|&mut (from, _)| from);
    let (sites, last) = register_calls(binary, program, functions);
    CallTargets { stubs, sites, last, slots: mips_stub_jumps(binary) }
}

/// The PLT stubs of functions the image itself exports, with the function, in address order.
fn own_stubs(binary: &Binary, functions: &BTreeMap<u64, String>) -> Vec<(u64, u64)> {
    let mut exports: BTreeMap<&str, BTreeSet<u64>> = BTreeMap::new();
    for export in &binary.exports {
        exports.entry(&export.name).or_default().insert(export.address);
    }
    let stubs: BTreeMap<u64, String> = stub_names(binary).into_iter().collect();
    stubs
        .iter()
        .filter_map(|(&stub, name)| {
            let targets = exports.get(name.strip_suffix("@plt")?)?;
            let &target = targets.first().filter(|_| targets.len() == 1)?;
            (functions.contains_key(&target) && !stubs.contains_key(&target)).then_some((stub, target))
        })
        .collect()
}

/// Calls and jumps through a register with the function discovery found each to go to, in address order: MIPS's through
/// the one that holds the callee's address in position-independent code, and RISC-V's `auipc` and `jalr`,
/// and m68k's `jsr (a2)`. Those of imports are left out; the second list has the ones among them that never return.
fn register_calls(
    binary: &Binary,
    program: &Program,
    functions: &BTreeMap<u64, String>,
) -> (Vec<(u64, u64)>, Vec<u64>) {
    if !matches!(binary.arch, Arch::Mips | Arch::Mips64 | Arch::Riscv32 | Arch::Riscv64 | Arch::M68k) {
        return (Vec::new(), Vec::new());
    }
    let mut targets: BTreeMap<u64, Option<u64>> = BTreeMap::new();
    for xref in program.xrefs.iter().filter(|xref| matches!(xref.kind, XrefKind::Call | XrefKind::Jump)) {
        // One with several targets has none that is known.
        targets.entry(xref.from).and_modify(|to| *to = to.filter(|&to| to == xref.to)).or_insert(Some(xref.to));
    }
    let stubs: BTreeSet<u64> = stub_names(binary).into_iter().map(|(address, _)| address).collect();
    let replaced = replaced_entries(binary);
    let context_target = binary.target();
    let mut calls: Vec<(u64, u64)> = targets
        .into_iter()
        .filter_map(|(site, target)| Some((site, target?)))
        .filter(|(site, _)| {
            through_register(binary, *site, context::mode_at(&context_target, &program.code_modes, *site))
        })
        .collect();
    // An import is left for Ghidra to find, which names it by its slot. That is too late for one that never returns: the
    // code behind the call has been followed by then.
    let last = calls
        .iter()
        .filter(|(_, target)| stubs.contains(target) && program.noreturn.binary_search(target).is_ok())
        .map(|&(site, _)| site)
        .collect();
    calls.retain(|(_, target)| functions.contains_key(target) && !stubs.contains(target) && !replaced.contains(target));
    (calls, last)
}

/// What the global entries of a MIPS global offset table hold in the file, where their symbol is not that function. The
/// dynamic linker fills these entries from their symbols, but discovery reads what the file stores, so where it found a
/// call to go to one of these addresses, the call may go elsewhere. On other architectures those are the
/// slots of imports.
fn replaced_entries(binary: &Binary) -> BTreeSet<u64> {
    let Some(got) = binary.target().got.filter(|_| binary.relocated().is_none()) else { return BTreeSet::new() };
    let pointer = binary.arch.default_pointer_size().unwrap_or(4);
    if !matches!(binary.arch, Arch::Mips | Arch::Mips64) {
        // Until it is bound, an import's slot holds the address of the code that binds it.
        return binary.import_slots.iter().filter_map(|slot| got.value(slot.address, pointer)).collect();
    }
    let width = u64::from(pointer);
    let own: BTreeSet<(u64, u64)> = binary.got_functions.iter().map(|entry| (entry.slot, entry.address)).collect();
    let slots = (got.address..).step_by(width as usize);
    slots
        .zip(got.entries.iter().copied())
        .skip(got.local_entries)
        .filter(|entry| !own.contains(entry))
        .map(|(_, value)| value)
        .collect()
}

/// Whether the instruction at `site` is MIPS's `jalr $t9` or `jr $t9`, or one of MIPS16e's, RISC-V's or m68k's through
/// a register that passes no argument: one that does would look like an argument of the call.
fn through_register(binary: &Binary, site: u64, mips16: bool) -> bool {
    let bytes = |count| binary.read(site, count);
    if mips16 {
        let half = bytes(2).and_then(|bytes| bytes.first_chunk::<2>()).map(|&bytes| match binary.big_endian {
            true => u16::from_be_bytes(bytes),
            false => u16::from_le_bytes(bytes),
        });
        // RR format: 11101 rx nd l ra 00000; `ra` set names $ra in place of rx.
        return half.is_some_and(|half| half & 0xf83f == 0xe800 && half >> 8 & 7 < 4);
    }
    if binary.arch == Arch::M68k {
        // `jsr (a0)` and `jmp (a0)`, to those with a7; arguments are on the stack.
        return bytes(2).is_some_and(|code| code[0] == 0x4e && matches!(code[1], 0x90..=0x97 | 0xd0..=0xd7));
    }
    let passes_argument = |register: u32| (10..=17).contains(&register);
    if matches!(binary.arch, Arch::Riscv32 | Arch::Riscv64)
        && let Some(half) = bytes(2).and_then(|bytes| bytes.first_chunk::<2>()).map(|&bytes| u16::from_le_bytes(bytes))
        && half & 3 != 3
    {
        // `c.jr rs1` and `c.jalr rs1`: 100 x rs1 00000 10.
        let register = u32::from(half >> 7 & 31);
        return half & 0xe07f == 0x8002 && register != 0 && !passes_argument(register);
    }
    let word = bytes(4).and_then(|bytes| bytes.first_chunk::<4>()).map(|&bytes| match binary.big_endian {
        true => u32::from_be_bytes(bytes),
        false => u32::from_le_bytes(bytes),
    });
    if !matches!(binary.arch, Arch::Mips | Arch::Mips64) {
        // `jalr rd, imm(rs1)`, with an argument in x10 to x17.
        return word.is_some_and(|word| word & 0x707f == 0x67 && !passes_argument(word >> 15 & 31));
    }
    matches!(word, Some(0x0320_f809 | 0x0320_0008))
}
