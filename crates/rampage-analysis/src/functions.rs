use std::collections::{BTreeMap, BTreeSet, HashMap};

use rampage_arch::Arch;
use rampage_arch::{Flow, UnsupportedArch};
use rampage_loaders::{Binary, Format, SectionKind, SymbolKind};
use serde::Serialize;

use crate::code_integrity;
use crate::discover::{Program, try_discover_with_noreturn};
use crate::noreturn::return_facts_with_stub_names;
use crate::record_pointers;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Function {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub address: u64,
    pub size: u64,
    pub name: String,
}

/// The name analysis makes up for a function that has no other: `sub_` and the lowercase hex address, without
/// leading zeros (`sub_401000`).
pub fn default_name(address: u64) -> String {
    format!("sub_{address:x}")
}

/// Whether `name` is exactly [`default_name`] of `address`. A real symbol that merely starts with `sub_`
/// (`sub_menu_init`), or the default name of another address, is not.
pub fn is_default_name(name: &str, address: u64) -> bool {
    name == default_name(address)
}

/// Functions known from metadata alone: function symbols, exports into code, and the entry point.
pub fn from_symbols(binary: &Binary) -> Vec<Function> {
    let mut by_address: BTreeMap<u64, Function> = BTreeMap::new();

    let symbols = binary
        .symbols
        .iter()
        .filter(|symbol| symbol.kind == SymbolKind::Function)
        .map(|symbol| (symbol.address, symbol.size, symbol.name.as_str()));
    let exports = binary.exports.iter().map(|export| (export.address, 0, export.name.as_str()));
    let entry = binary.entry.map(|entry| (entry, 0, "entry"));

    // MIPS32 code is 4-byte aligned. In a MIPS16e image the loader has cleared the ISA bit GNU tools set on MIPS16e
    // functions, which are 2-byte aligned. Elsewhere (microMIPS) a symbol, export or entry with the low bits set
    // names code that is not decoded, so it seeds nothing rather than MIPS32 garbage.
    let mips = matches!(binary.arch, rampage_arch::Arch::Mips | rampage_arch::Arch::Mips64);
    let misaligned = |address: u64| match (mips, binary.mips16()) {
        (false, _) => false,
        (true, true) => {
            let ranges = binary.mips16_ranges();
            let index = ranges.partition_point(|range| range.start <= address);
            let in_mips16 = index > 0 && address < ranges[index - 1].end;
            address & 1 != 0 || (address & 3 == 2 && !in_mips16)
        }
        (true, false) => address & 3 != 0,
    };
    for (address, size, name) in symbols.chain(exports).chain(entry) {
        if !binary.is_code(address) || misaligned(address) {
            continue;
        }
        by_address
            .entry(address)
            .and_modify(|function| function.size = function.size.max(size))
            .or_insert_with(|| Function { address, size, name: name.to_owned() });
    }
    by_address.into_values().collect()
}

/// Discovers functions by recursive descent from every metadata seed, with the callees named in
/// [`crate::noreturn`] known not to return.
pub fn analyze(binary: &Binary) -> Result<Program, UnsupportedArch> {
    analyze_with_factory(binary, || binary.decoder())
}

pub fn analyze_with_factory<F, E>(binary: &Binary, new_decoder: F) -> Result<Program, E>
where
    F: Fn() -> Result<Box<dyn rampage_arch::Disassembler>, E> + Sync,
    E: Send,
{
    analyze_with_carried_seeds(binary, new_decoder, &[])
}

/// Most discovery passes Xtensa prologue seeds take to settle.
const XTENSA_PROLOGUE_PASSES: usize = 3;

/// [`analyze_with_factory`], with `carried`: record-pass starts an earlier interpretation of the same bytes found,
/// judged again and seeded with the first record round instead of being found again round by round.
pub fn analyze_with_carried_seeds<F, E>(binary: &Binary, new_decoder: F, carried: &[u64]) -> Result<Program, E>
where
    F: Fn() -> Result<Box<dyn rampage_arch::Disassembler>, E> + Sync,
    E: Send,
{
    let stubs = try_stub_names(binary, &new_decoder)?;
    let mut seeds: Vec<u64> = from_symbols(binary).iter().map(|function| function.address).collect();
    seeds.extend(&binary.function_starts);
    seeds.extend(stub_seeds(binary, &stubs));
    seeds.extend(thunk_seeds(binary));
    let facts = return_facts_with_stub_names(binary, stubs);
    // Code regions judged encrypted or packed are not explored: what they decode to is noise, not functions.
    let excluded = code_integrity::flagged_ranges(&code_integrity::assess(binary, &new_decoder));
    let memory = code_integrity::ExcludingMemory { inner: binary, excluded: &excluded };
    let discover = |seeds: &[u64]| {
        if excluded.is_empty() {
            try_discover_with_noreturn(binary, &new_decoder, seeds, &facts)
        } else {
            try_discover_with_noreturn(&memory, &new_decoder, seeds, &facts)
        }
    };
    let mut program = discover(&seeds)?;
    // Xtensa: prologue matches seed further passes, less those inside a block another function holds (instruction
    // bytes that happen to spell `entry`), until the set they leave holds still.
    let prologues = crate::xtensa_starts::prologue_seeds(binary);
    if !prologues.is_empty() {
        let metadata = seeds.clone();
        let mut accepted: Vec<u64> = Vec::new();
        for _ in 0..XTENSA_PROLOGUE_PASSES {
            let mut blocks: Vec<(u64, u64, u64)> = program
                .functions
                .iter()
                .flat_map(|function| function.blocks.iter().map(|block| (block.start, block.end, function.address)))
                .collect();
            blocks.sort_unstable();
            let inside = |address: u64| {
                let index = blocks.partition_point(|&(start, ..)| start < address);
                blocks[..index]
                    .iter()
                    .rev()
                    .take(8)
                    .any(|&(start, end, owner)| owner != address && start < address && address < end)
            };
            let next: Vec<u64> = prologues.iter().copied().filter(|&address| !inside(address)).collect();
            if next == accepted {
                break;
            }
            accepted = next;
            seeds = metadata.iter().copied().chain(accepted.iter().copied()).collect();
            program = discover(&seeds)?;
        }
    }
    // Raw Cortex-M: functions named only inside records the discovered code addresses (thread definitions,
    // descriptors), a few rounds while each finds more.
    if record_pointers::applies(binary) {
        let mut decoder = new_decoder()?;
        let mut pass = record_pointers::RecordPass::new();
        let mut carried = pass.carried(binary, &program, decoder.as_mut(), carried);
        for _ in 0..record_pointers::MAX_ROUNDS {
            let mut found = std::mem::take(&mut carried);
            found.extend(pass.round(binary, &program, decoder.as_mut()));
            found.retain(|target| excluded.iter().all(|range| !range.contains(target)));
            found.sort_unstable();
            found.dedup();
            if found.is_empty() {
                break;
            }
            pass.accept(&found);
            seeds.extend(found);
            program = discover(&seeds)?;
        }
        program.record_seeds = pass.report();
    }
    Ok(program)
}

/// Function entries in the stub sections: each section's first stub (the ELF PLT[0] resolver) and every named
/// import stub. These are real functions even when nothing in the discovered code calls them directly, such as
/// the resolver or a lazily-bound or otherwise unreferenced stub, so seeding them improves discovery recall.
fn stub_seeds(binary: &Binary, stubs: &[(u64, String)]) -> Vec<u64> {
    let mut seeds: Vec<u64> = binary
        .sections
        .iter()
        .filter(|section| STUB_SECTIONS.contains(&section.name.as_str()) && section.size > 0)
        .map(|section| section.address)
        .collect();
    seeds.extend(stubs.iter().map(|(address, _)| *address));
    seeds
}

/// Sections that hold one small jump-through-a-slot stub per import.
const STUB_SECTIONS: [&str; 6] = ["__stubs", "__auth_stubs", ".plt", ".plt.sec", ".plt.got", ".iplt"];

/// Padding before a stub: a nop (s390x spells it `bcr 0, %r0`), or fill of one repeated byte (lld's 0xd4 traps on
/// ARM, int3, zeros).
fn is_padding(code: &[u8], text: &str) -> bool {
    text.starts_with("nop") || text.starts_with("bcr 0,") || code.iter().all(|&byte| Some(&byte) == code.first())
}

/// Names the stubs in stub sections (Mach-O `__stubs`, ELF `.plt`) after the import whose slot each one jumps
/// through. A stub runs from just after the previous one's final jump (skipping NOP padding) to its own.
pub fn stub_names(binary: &Binary) -> Vec<(u64, String)> {
    try_stub_names(binary, &|| binary.decoder()).unwrap_or_default()
}

pub fn try_stub_names<F, E>(binary: &Binary, new_decoder: &F) -> Result<Vec<(u64, String)>, E>
where
    F: Fn() -> Result<Box<dyn rampage_arch::Disassembler>, E>,
{
    let mut decoder = new_decoder()?;
    let slot_name = |address| binary.import_slot(address).map(|slot| slot.name.as_str());
    let got_base = i386_got_base(binary);
    let mut names = Vec::new();
    for section in binary.sections.iter().filter(|section| STUB_SECTIONS.contains(&section.name.as_str())) {
        let end = section.address.saturating_add(section.size);
        let mut address = section.address;
        let mut stub_start = address;
        let mut named = false;
        decoder.reset();
        while address < end {
            let Some(bytes) = binary.code_from(address) else { break };
            let insn = decoder.decode(bytes, address);
            let gate = decoder.decode_gate();
            if gate.is_some() {
                break;
            }
            let next = address + u64::from(insn.len.max(1));
            if stub_start == address
                && is_padding(&bytes[..usize::from(insn.len).min(bytes.len())], &decoder.format(bytes, address))
            {
                stub_start = next;
            } else if let Some(name) = insn
                .data_ref
                .or_else(|| {
                    got_base.and_then(|base| ebx_relative_jump(&bytes[..usize::from(insn.len).min(bytes.len())], base))
                })
                .and_then(slot_name)
                .filter(|_| !named)
            {
                // ELF stubs take objdump's `@plt` suffix: in a shared library the import may be one of its own
                // exported functions, whose name the stub must not take.
                let name = if binary.format == Format::Elf { format!("{name}@plt") } else { name.to_owned() };
                names.push((stub_start, name));
                named = true;
            }
            if matches!(insn.flow, Flow::IndirectJump | Flow::Jump(_) | Flow::Return | Flow::Halt | Flow::Invalid) {
                stub_start = next;
                named = false;
                decoder.reset();
            }
            address = next;
        }
    }
    names.extend(mips_stub_names(binary));
    Ok(names)
}

/// Names the lazy-binding stubs in a MIPS `.MIPS.stubs` section (GNU ld's), which jump to the dynamic linker
/// rather than through the import's slot: until it is bound, an import's global GOT entry holds the address of its
/// stub, so each stub takes the name of the import whose entry points at it.
fn mips_stub_names(binary: &Binary) -> Vec<(u64, String)> {
    if !matches!(binary.arch, Arch::Mips | Arch::Mips64) {
        return Vec::new();
    }
    let Some(stubs) = binary.sections.iter().find(|section| section.name == ".MIPS.stubs" && section.size > 0) else {
        return Vec::new();
    };
    let Some(got) = binary.target().got else { return Vec::new() };
    let width = binary.arch.default_pointer_size().unwrap_or(4);
    let mut names: Vec<(u64, String)> = binary
        .import_slots
        .iter()
        .filter_map(|slot| {
            let stub = got.entry(slot.address, width).filter(|&stub| stub.wrapping_sub(stubs.address) < stubs.size)?;
            Some((stub, format!("{}@plt", slot.name)))
        })
        .collect();
    names.sort();
    names.dedup_by_key(|(stub, _)| *stub);
    names
}

/// The GOT base a 32-bit x86 ELF's position-independent PLT reaches its slots through: `ebx` holds
/// `_GLOBAL_OFFSET_TABLE_`, the start of `.got.plt` (or of `.got` when the linker made no `.got.plt`).
fn i386_got_base(binary: &Binary) -> Option<u64> {
    if binary.format != Format::Elf || binary.arch != Arch::X86 {
        return None;
    }
    let section = |name: &str| binary.sections.iter().find(|section| section.name == name && section.size > 0);
    section(".got.plt").or_else(|| section(".got")).map(|section| section.address)
}

/// The slot a PIC PLT stub's `jmp [ebx+disp]` (`FF A3 disp32` or `FF 63 disp8`) jumps through, given the GOT base
/// in `ebx`.
fn ebx_relative_jump(code: &[u8], got_base: u64) -> Option<u64> {
    let displacement = match code {
        [0xff, 0xa3, a, b, c, d] => i64::from(i32::from_le_bytes([*a, *b, *c, *d])),
        [0xff, 0x63, displacement] => i64::from(*displacement as i8),
        _ => return None,
    };
    Some(got_base.wrapping_add(displacement as u64) & 0xffff_ffff)
}

/// Names PE import thunks outside stub sections after their import: `jmp [slot]` instructions in code
/// (MinGW and incrementally linked images put these in `.text`). Found by scanning, so names never depend on
/// whether analysis has run.
pub fn thunk_names(binary: &Binary) -> Vec<(u64, String)> {
    if binary.format != Format::Pe || !matches!(binary.arch, Arch::X86 | Arch::X86_64) {
        return Vec::new();
    }
    let slot_name = |address| binary.import_slot(address).map(|slot| slot.name.clone());
    let mut names = Vec::new();
    for section in binary.sections.iter().filter(|section| section.kind == SectionKind::Code) {
        let Some(bytes) = binary.read(section.address, section.size) else { continue };
        for (offset, window) in bytes.windows(6).enumerate() {
            // FF 25 disp32: jmp [rip + disp32] on x86-64, jmp [disp32] on x86.
            if window[0] != 0xff || window[1] != 0x25 {
                continue;
            }
            let displacement = i32::from_le_bytes(window[2..6].try_into().unwrap());
            let address = section.address + offset as u64;
            let slot = match binary.arch {
                Arch::X86_64 => address.wrapping_add(6).wrapping_add(displacement as i64 as u64),
                _ => u64::from(displacement as u32),
            };
            if let Some(name) = slot_name(slot) {
                names.push((address, name));
            }
        }
    }
    names
}

/// The PE import thunks that are functions of their own, so a jump to one is a tail call to the import rather than
/// a block of the one function that jumps there. A thunk follows padding (`int3`, `nop`), another thunk or the
/// start of its section; a `jmp [slot]` right after other code ends that code's function instead.
fn thunk_seeds(binary: &Binary) -> Vec<u64> {
    let thunks: BTreeSet<u64> = thunk_names(binary).into_iter().map(|(address, _)| address).collect();
    let starts_function = |address: u64| {
        let previous = address.checked_sub(1).filter(|&previous| binary.is_code(previous));
        match previous.and_then(|previous| binary.read(previous, 1)) {
            None => true,
            Some(&[byte]) => matches!(byte, 0xcc | 0x90) || thunks.contains(&address.wrapping_sub(6)),
            Some(_) => false,
        }
    };
    thunks.iter().copied().filter(|&address| starts_function(address)).collect()
}

/// Names for addresses: function symbols first, then exports, the entry point and other symbols, then import
/// stubs and thunks (named after their import, with `@plt` on ELF) and import slots (`__imp_` and the import's
/// name).
pub struct Names {
    names: BTreeMap<u64, String>,
    /// Each name's lowest address.
    addresses: HashMap<String, u64>,
}

impl Names {
    pub fn new(binary: &Binary) -> Self {
        let mut names: BTreeMap<u64, String> =
            from_symbols(binary).into_iter().map(|function| (function.address, function.name)).collect();
        for symbol in &binary.symbols {
            names.entry(symbol.address).or_insert_with(|| symbol.name.clone());
        }
        let stubs = stub_names(binary).into_iter().chain(thunk_names(binary));
        for (address, name) in stubs.chain(crate::objc_dispatch::selector_stub_names(binary)) {
            names.entry(address).or_insert(name);
        }
        for slot in &binary.import_slots {
            names.entry(slot.address).or_insert_with(|| format!("__imp_{}", slot.name));
        }
        let mut addresses = HashMap::with_capacity(names.len());
        for (&address, name) in &names {
            addresses.entry(name.clone()).or_insert(address);
        }
        let count = |displays: &BTreeMap<u64, String>| {
            let mut counts = HashMap::new();
            for display in displays.values() {
                *counts.entry(display.clone()).or_insert(0usize) += 1;
            }
            counts
        };
        let mut displays: BTreeMap<_, _> = names
            .iter()
            .filter_map(|(&address, name)| crate::language::demangle(name).map(|display| (address, display)))
            .collect();
        // Simplified Swift names drop modules, types and argument types, so overloads and witnesses of the same
        // requirement collide; those take the full form (still kept only where it is unique).
        let simplified_counts = count(&displays);
        for (address, display) in &mut displays {
            if simplified_counts[display.as_str()] > 1
                && let Some(full) = names.get(address).and_then(|name| crate::language::demangle_swift_full(name))
            {
                *display = full;
            }
        }
        let display_counts = count(&displays);
        for (&address, name) in &names {
            addresses.entry(name.clone()).or_insert(address);
            if let Some(display) = displays.get(&address).filter(|display| {
                display_counts[*display] == 1 && addresses.get(*display).is_none_or(|at| *at == address)
            }) {
                addresses.entry(display.clone()).or_insert(address);
            }
        }
        for (address, name) in &mut names {
            if let Some(display) = displays
                .get(address)
                .filter(|display| display_counts[*display] == 1 && addresses.get(*display) == Some(address))
            {
                *name = display.clone();
            }
        }
        Self { names, addresses }
    }

    pub fn get(&self, address: u64) -> Option<&str> {
        self.names.get(&address).map(String::as_str)
    }

    /// Actual rendered constructor names, borrowed in canonical address order without rebuilding the namer.
    pub fn entries(&self) -> impl ExactSizeIterator<Item = (u64, &str)> {
        self.names.iter().map(|(&address, name)| (address, name.as_str()))
    }

    pub fn function_name(&self, address: u64) -> String {
        self.get(address).map_or_else(|| default_name(address), str::to_owned)
    }

    /// Resolves a name back to its address.
    pub fn address_of(&self, name: &str) -> Option<u64> {
        self.addresses.get(name).copied()
    }
}
