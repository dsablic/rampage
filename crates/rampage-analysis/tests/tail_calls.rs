//! Functions a caller's tail call reaches before any direct call to them, on a generated headerless Cortex-M image
//! (`tests/fixtures/firmware/build-tail-calls.sh`): discovery finds exactly the ELF's functions, with no starts at
//! their internal join points, from the raw image and from the stripped ELF alike. The stripped ELF is M-profile by
//! its build attributes, so its vector table seeds the handler only the table names, as the Raw selector's does.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use rampage_analysis::functions;
use rampage_arch::Arch;
use rampage_loaders::{Binary, RawCodeOptions, RawProfile, SymbolKind};

const BASE: u64 = 0x0800_0000;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/firmware").join(name)
}

fn truth(elf: &Path) -> BTreeSet<u64> {
    let elf = Binary::open(elf).unwrap();
    // The lowest bit of an ARM function's address says that it is Thumb code.
    let mode = u64::from(elf.arch == Arch::Arm);
    let functions = elf.symbols.iter().filter(|symbol| symbol.kind == SymbolKind::Function);
    functions.map(|symbol| symbol.address & !mode).collect()
}

fn vector_table_only(elf: &Path) -> u64 {
    Binary::open(elf).unwrap().symbol_by_name("default_handler").unwrap().address & !1
}

fn starts(binary: &Binary) -> BTreeSet<u64> {
    functions::analyze(binary).unwrap().functions.iter().map(|function| function.address).collect()
}

fn raw(image: Vec<u8>) -> Binary {
    let options = RawCodeOptions {
        profile: RawProfile::CortexM,
        base: BASE,
        entry: None,
        seeds: vec![],
        vector_table: Some(BASE),
        pointer_tables: false,
        vector_table_search: false,
    };
    Binary::from_raw_code(image, options).unwrap()
}

fn raw_starts(image: &Path) -> BTreeSet<u64> {
    starts(&raw(std::fs::read(image).unwrap()))
}

fn report(what: &str, found: &BTreeSet<u64>, truth: &BTreeSet<u64>) -> String {
    let listed = |set: Vec<&u64>| {
        let first: Vec<_> = set.iter().take(10).map(|at| format!("{at:#x}")).collect();
        format!("{} {first:?}", set.len())
    };
    let extra = listed(found.difference(truth).collect());
    let missing = listed(truth.difference(found).collect());
    format!("{what}: {} starts, {} true, extra {extra}, missing {missing}", found.len(), truth.len())
}

#[test]
fn functions_first_reached_by_a_tail_call_are_not_split_at_their_joins() {
    let elf = fixture("tail-calls.elf");
    let truth = truth(&elf);
    assert_eq!(truth.len(), 50, "{truth:x?}");
    let raw = raw_starts(&fixture("tail-calls.bin"));
    assert_eq!(raw, truth, "{}", report("raw image", &raw, &truth));
    assert!(truth.contains(&vector_table_only(&elf)));
    let stripped = starts(&Binary::open(fixture("tail-calls-stripped.elf")).unwrap());
    assert_eq!(stripped, truth, "{}", report("stripped ELF", &stripped, &truth));
}

/// Functions one tail call reaches, and nothing else (`tests/fixtures/build-lone-tail-calls.sh`): a leaf and a function
/// with a frame past others, one that ends in the same way, and the next one past the caller's literals; and three
/// functions nothing refers to. The default case of a `switch`, which opens a frame of its own behind a jump, stays in
/// its function.
#[test]
fn functions_only_one_tail_call_or_nothing_reaches_are_found() {
    let fixture = |name: &str| fixture("../bin").join(name);
    for mode in ["arm", "thumb", "mips", "mips64", "aarch64", "x86", "x86_64", "riscv32", "riscv64", "ppc", "ppc64le"] {
        let truth = truth(&fixture(&format!("lone-tail-calls-{mode}.elf")));
        assert_eq!(truth.len(), 19, "{truth:x?}");
        let found = starts(&Binary::open(fixture(&format!("lone-tail-calls-{mode}-stripped.elf"))).unwrap());
        assert_eq!(found, truth, "{}", report(mode, &found, &truth));
    }
}

/// Code compiled without optimisation jumps to the very next instruction, where no function starts
/// (`tests/fixtures/build-unoptimised.sh`). Two functions nothing refers to are found.
#[test]
fn the_blocks_of_unoptimised_code_are_no_functions() {
    let fixture = |name: &str| fixture("../bin").join(name);
    for mode in ["aarch64", "arm", "mips", "mips64", "x86", "x86_64", "riscv64", "ppc", "ppc64le"] {
        let truth = truth(&fixture(&format!("unoptimised-{mode}.elf")));
        assert_eq!(truth.len(), 8, "{truth:x?}");
        let found = starts(&Binary::open(fixture(&format!("unoptimised-{mode}-stripped.elf"))).unwrap());
        assert_eq!(found, truth, "{}", report(mode, &found, &truth));
    }
}

/// Data behind the code gives no functions.
#[test]
fn data_after_the_code_gives_no_functions() {
    let image = std::fs::read(fixture("tail-calls.bin")).unwrap();
    let plain = raw_starts(&fixture("tail-calls.bin"));
    let mut state = 7u32;
    let mut noise = || {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        state >> 16
    };
    let random: Vec<u8> = (0..20_000).flat_map(|_| (noise() as u16).to_le_bytes()).collect();
    let small: Vec<u8> = (0..20_000).flat_map(|_| ((noise() % 300) as u16).to_le_bytes()).collect();
    let text = b"assertion failed: %s:%d in function ".repeat(1_000);
    for data in [random, small, text] {
        let mut bytes = image.clone();
        bytes.resize(bytes.len().next_multiple_of(4), 0);
        bytes.extend(data);
        assert_eq!(starts(&raw(bytes)), plain);
    }
}

/// Measures a larger generated image: `RAMPAGE_TAIL_CALLS=<image.bin>:<image.elf>`, the ELF built with symbols and
/// its stripped copy beside it as `<image>-stripped.elf`.
#[test]
#[ignore = "measurement on an image built outside the repository"]
fn measure_a_generated_image() {
    let Ok(paths) = std::env::var("RAMPAGE_TAIL_CALLS") else { return };
    let (image, elf) = paths.split_once(':').unwrap();
    let truth = truth(Path::new(elf));
    println!("{}", report("raw image", &raw_starts(Path::new(image)), &truth));
    let stripped = elf.replace(".elf", "-stripped.elf");
    println!("{}", report("stripped ELF", &starts(&Binary::open(stripped).unwrap()), &truth));
}
