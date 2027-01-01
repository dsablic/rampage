//! Adding starts to a finished discovery (`discover::try_extend`) gives exactly the program discovering everything
//! again from all the seeds gives, or declines. Each fixture is discovered from its function starts less some, and
//! then extended with the ones left out: a left-out start often lies inside code a caller explored as its own (a
//! tail call, a fall-through), so the frozen functions it touches must be explored again for the results to agree.

use std::ops::Range;
use std::path::PathBuf;

use rampage_analysis::code_integrity::ExcludingMemory;
use rampage_analysis::discover::{self, Program, ReturnFacts};
use rampage_analysis::memory::Memory;
use rampage_analysis::{functions, noreturn};
use rampage_loaders::Binary;

/// Every committed 32-bit ARM ELF with code to discover, three x86 and two AArch64 programs, and three MIPS programs:
/// one of tail calls, two whose switches discovery follows (MIPS16e halfword tables, MIPS32 absolute word tables).
const FIXTURES: [&str; 23] = [
    "bin/ctor-classes-arm.elf",
    "bin/thumb-classes-arm.so",
    "bin/hello-thumb.elf",
    "bin/hello-arm.elf",
    "bin/lone-tail-calls-arm-stripped.elf",
    "bin/lone-tail-calls-thumb-stripped.elf",
    "bin/lone-tail-calls-mips-stripped.elf",
    "bin/lone-tail-calls-aarch64-stripped.elf",
    "bin/lone-tail-calls-x86-stripped.elf",
    "bin/lone-tail-calls-x86_64-stripped.elf",
    "bench-v3/bin/semantics-arm32.elf",
    "bench-v4/twins/boot-cm4.elf",
    "bench-v4/twins/guard-cm4.elf",
    "firmware/tail-calls-stripped.elf",
    "firmware/embedded-libs-m0.elf",
    "firmware/embedded-libs-m4f.elf",
    "firmware/raw-cortex-m-locks.elf",
    "firmware/raw-cortex-m-decompile.elf",
    "firmware/elf-cortex-m-crc32.elf",
    "bin/hello-x64.elf",
    "bin/musl-static-aarch64.elf",
    "mips/switch16-gnu-mips.elf",
    "mips/switch-gnu-mipsel.elf",
];

fn fixture(path: &str) -> Binary {
    Binary::open(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures").join(path)).unwrap()
}

/// The fixture's discovered starts, and the facts to discover with: the callees named never to return, and Thumb
/// as the seed mode of every start discovery decoded as Thumb where the loader knows no Thumb range.
fn starts_and_facts(binary: &Binary) -> (Vec<u64>, ReturnFacts) {
    let program = functions::analyze(binary).unwrap();
    let starts: Vec<u64> = program.functions.iter().map(|function| function.address).collect();
    let mut facts = noreturn::return_facts(binary);
    let target = binary.target();
    for &(at, thumb) in &program.code_modes {
        if thumb && !target.is_thumb(at) && starts.binary_search(&at).is_ok() {
            facts.seed_modes.insert(at, true);
        }
    }
    (starts, facts)
}

fn full(memory: &impl Memory, binary: &Binary, seeds: &[u64], facts: &ReturnFacts) -> Program {
    discover::try_discover_with_noreturn(memory, || binary.decoder(), seeds, facts).unwrap()
}

/// What extending a discovery gave.
#[derive(Default)]
struct Tally {
    extended: usize,
    declined: usize,
    /// Extensions that changed a function the first discovery found.
    changing: usize,
}

/// Extends the discovery from `seeds` less `added` by `added`, checking the program against a full discovery.
fn extend(memory: &impl Memory, binary: &Binary, seeds: &[u64], added: &[u64], facts: &ReturnFacts, tally: &mut Tally) {
    let kept: Vec<u64> = seeds.iter().copied().filter(|seed| !added.contains(seed)).collect();
    let (first, base) = discover::try_discover_extensible(memory, || binary.decoder(), &kept, facts).unwrap();
    let Some(extended) = discover::try_extend(memory, || binary.decoder(), &base, added, facts).unwrap() else {
        tally.declined += 1;
        return;
    };
    let all = full(memory, binary, seeds, facts);
    assert!(extended == all, "extending by {added:x?} differs from a full discovery");
    tally.extended += 1;
    let changed = first.functions.iter().any(|old| all.function_at(old.address).is_some_and(|new| new != old));
    tally.changing += usize::from(changed);
}

#[test]
fn extending_a_discovery_matches_discovering_everything_again() {
    let mut tally = Tally::default();
    for path in FIXTURES {
        let binary = fixture(path);
        let (seeds, facts) = starts_and_facts(&binary);
        for (stride, offset) in [(2, 0), (2, 1), (3, 2), (5, 3), (11, 7)] {
            let added: Vec<u64> = seeds.iter().copied().skip(offset).step_by(stride).collect();
            extend(&binary, &binary, &seeds, &added, &facts, &mut tally);
        }
        // One start at a time, for the first dozen, also without the named noreturn callees and seed modes.
        for &start in seeds.iter().take(12) {
            extend(&binary, &binary, &seeds, &[start], &facts, &mut tally);
            extend(&binary, &binary, &seeds, &[start], &ReturnFacts::default(), &mut tally);
        }
    }
    // An extension declines only where new starts infer a callee never to return that a frozen function reaches
    // (its dead code's contributions are not tracked), so most do not. A new start right behind a call says so of a
    // callee that only loops, which is why leaving out every second or third start declines more often than programs do.
    assert!(tally.extended >= 300 && tally.declined * 10 <= tally.extended, "{} {}", tally.extended, tally.declined);
    // Many extensions split or shorten functions of the first discovery, which must be explored again to agree.
    assert!(tally.changing >= 20, "only {} extensions changed a function the first discovery found", tally.changing);
}

/// The same through memory that hides a code region (as one judged packed is hidden).
#[test]
fn extending_through_excluding_memory_matches_too() {
    let binary = fixture("bin/hello-thumb.elf");
    let (seeds, facts) = starts_and_facts(&binary);
    let program = functions::analyze(&binary).unwrap();
    let hidden = program.functions.iter().find(|function| function.blocks.len() > 2).unwrap();
    let excluded: Vec<Range<u64>> = std::iter::once(hidden.address..hidden.end()).collect();
    let memory = ExcludingMemory { inner: &binary, excluded: &excluded };
    let mut tally = Tally::default();
    for (stride, offset) in [(2, 0), (2, 1), (5, 3)] {
        let added: Vec<u64> = seeds.iter().copied().skip(offset).step_by(stride).collect();
        extend(&memory, &binary, &seeds, &added, &facts, &mut tally);
    }
    assert_eq!((tally.extended, tally.declined), (3, 0));
}

/// A new Thumb start inside A32 code: the frozen function holding it stops there and names the address A32, which
/// outranks the stated mode, as in a full discovery.
#[test]
fn a_thumb_start_inside_a32_code_matches_a_full_discovery() {
    let binary = fixture("bin/hello-arm.elf");
    let (seeds, facts) = starts_and_facts(&binary);
    let (program, base) = discover::try_discover_extensible(&binary, || binary.decoder(), &seeds, &facts).unwrap();
    let function = program.functions.iter().find(|function| function.instruction_count > 4).unwrap();
    let inside = function.address + 8;
    assert!(program.code_modes.contains(&(inside, false)));
    let mut thumb = facts.clone();
    thumb.seed_modes.insert(inside, true);
    let extended = discover::try_extend(&binary, || binary.decoder(), &base, &[inside], &thumb).unwrap().unwrap();
    let all: Vec<u64> = seeds.iter().copied().chain([inside]).collect();
    assert!(extended == full(&binary, &binary, &all, &thumb));
}

/// Extending by nothing, or by starts the discovery already knows, gives the discovery unchanged.
#[test]
fn extending_by_known_starts_changes_nothing() {
    let binary = fixture("bin/ctor-classes-arm.elf");
    let (seeds, facts) = starts_and_facts(&binary);
    let (program, base) = discover::try_discover_extensible(&binary, || binary.decoder(), &seeds, &facts).unwrap();
    assert_eq!(program, full(&binary, &binary, &seeds, &facts));
    for added in [&[][..], &seeds[..3]] {
        let extended = discover::try_extend(&binary, || binary.decoder(), &base, added, &facts).unwrap();
        assert_eq!(extended.as_ref(), Some(&program));
    }
}

/// A new start that never returns (a trap), which a function of the finished discovery reaches, declines: that
/// function would stop there, and what its dropped code gave the finished discovery is not tracked.
#[test]
fn a_new_noreturn_callee_of_a_frozen_function_declines() {
    let binary = fixture("bin/thumb-classes-arm.so");
    let (seeds, facts) = starts_and_facts(&binary);
    let program = full(&binary, &binary, &seeds, &facts);
    let mut declined = Vec::new();
    for &start in &seeds {
        let kept: Vec<u64> = seeds.iter().copied().filter(|&seed| seed != start).collect();
        let (_, base) = discover::try_discover_extensible(&binary, || binary.decoder(), &kept, &facts).unwrap();
        if discover::try_extend(&binary, || binary.decoder(), &base, &[start], &facts).unwrap().is_none() {
            declined.push(start);
        }
    }
    assert!(!declined.is_empty());
    assert!(declined.iter().all(|start| program.noreturn.contains(start)), "{declined:x?}");
}
