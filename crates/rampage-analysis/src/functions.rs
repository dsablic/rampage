use std::collections::{BTreeMap, BTreeSet, HashMap};

use rampage_arch::Arch;
use rampage_arch::{Flow, UnsupportedArch};
use rampage_loaders::{Binary, Format, ImportSlot, SectionKind, SymbolKind};
use serde::Serialize;

use crate::code_integrity;
use crate::discover::{Program, try_discover_extensible, try_discover_with_noreturn, try_extend};
use crate::noreturn::return_facts_with_stub_names;
use crate::{gap_starts, record_pointers, relocated_pointers, table_pointers, tail_starts};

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
    seeds.extend(own_exidx_starts(binary));
    let (virtual_methods, seed_modes, address_points) = vtable_seeds(binary);
    seeds.extend(virtual_methods);
    let mut facts = return_facts_with_stub_names(binary, stubs);
    facts.seed_modes = seed_modes;
    // An `.ARM.exidx` range address with the Thumb bit starts Thumb code, which a stripped image's loader may not
    // know without mapping symbols.
    let target = binary.target();
    for range in binary.arm_exidx_ranges.iter().filter(|range| range.thumb && !target.is_thumb(range.start)) {
        facts.seed_modes.entry(range.start).or_insert(true);
    }
    // Code regions judged encrypted or packed are not explored: what they decode to is noise, not functions.
    let excluded = code_integrity::flagged_ranges(&code_integrity::assess(binary, &new_decoder));
    let memory = code_integrity::ExcludingMemory { inner: binary, excluded: &excluded };
    // 32-bit ARM and MIPS: functions only relocated data names.
    let relocated = relocated_pointers::applies(binary).then(|| relocated_pointers::RelocatedPass::new(binary));
    if let Some(pass) = &relocated {
        for (start, thumb) in pass.proven(binary, new_decoder()?.as_mut()) {
            seeds.push(start);
            if thumb && !target.is_thumb(start) {
                facts.seed_modes.insert(start, true);
            }
        }
    }
    let discover_with = |seeds: &[u64], facts: &crate::discover::ReturnFacts| {
        if excluded.is_empty() {
            try_discover_with_noreturn(binary, &new_decoder, seeds, facts)
        } else {
            try_discover_with_noreturn(&memory, &new_decoder, seeds, facts)
        }
    };
    // 32-bit ARM with vtables can seed constructors later, and an M-profile ELF or relocated data the functions the
    // data names; keep what extending the discovery needs.
    let extensible = binary.arch == Arch::Arm && (!address_points.is_empty() || table_pointers::applies(binary))
        || relocated.is_some();
    let (mut program, base) = if !extensible {
        (discover_with(&seeds, &facts)?, None)
    } else if excluded.is_empty() {
        let (program, base) = try_discover_extensible(binary, &new_decoder, &seeds, &facts)?;
        (program, Some(base))
    } else {
        let (program, base) = try_discover_extensible(&memory, &new_decoder, &seeds, &facts)?;
        (program, Some(base))
    };
    // 32-bit ARM: code in undiscovered gaps that loads a vtable's address point from a literal pool (a constructor
    // or destructor reached only indirectly) is offered as a function start, once.
    let writers = {
        let mut decoder = new_decoder()?;
        crate::vtable_writers::gap_seeds(binary, &program, &address_points, decoder.as_mut())
    };
    let pools_truncated = writers.pools_truncated;
    // Discovery again with `seeds`, of which `added` came after the first one: only those and what they touch are
    // explored, and everything when that cannot match a full discovery.
    let extend_or_discover = |seeds: &[u64], added: &[u64], facts: &crate::discover::ReturnFacts| {
        let extended = match &base {
            #[cfg(test)]
            Some(_) if tests_support::FULL_REDISCOVERY.get() => None,
            Some(base) if excluded.is_empty() => try_extend(binary, &new_decoder, base, added, facts)?,
            Some(base) => try_extend(&memory, &new_decoder, base, added, facts)?,
            None => None,
        };
        #[cfg(test)]
        tests_support::EXTENDED.set(extended.is_some());
        match extended {
            Some(program) => Ok(program),
            None => discover_with(seeds, facts),
        }
    };
    let mut added: Vec<u64> = Vec::new();
    let writers: Vec<(u64, bool)> =
        writers.seeds.into_iter().filter(|(start, _)| excluded.iter().all(|range| !range.contains(start))).collect();
    #[cfg(test)]
    tests_support::WRITER_SEEDS.set(writers.len());
    if !writers.is_empty() {
        for &(start, thumb) in &writers {
            seeds.push(start);
            if thumb && !target.is_thumb(start) {
                facts.seed_modes.insert(start, true);
            }
        }
        added.extend(writers.iter().map(|&(start, _)| start));
        program = extend_or_discover(&seeds, &added, &facts)?;
    }
    let discover = |seeds: &[u64]| discover_with(seeds, &facts);
    // Xtensa: prologue matches seed further passes, less those inside a block another function holds (instruction
    // bytes that happen to spell `entry`) and does not run into past a call, until the set they leave holds still.
    if binary.arch == Arch::Xtensa {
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
            let prologues = crate::xtensa_starts::prologue_seeds(binary, &program);
            let next: Vec<u64> = prologues
                .into_iter()
                .filter(|&address| !inside(address) || crate::xtensa_starts::follows_a_last_call(binary, address))
                .collect();
            if next == accepted {
                break;
            }
            accepted = next;
            seeds = metadata.iter().copied().chain(accepted.iter().copied()).collect();
            program = discover(&seeds)?;
        }
    }
    for _ in 0..crate::xtensa_starts::MAX_TABLE_ROUNDS {
        let mut found = crate::xtensa_starts::table_seeds(binary, &program);
        found.retain(|start| excluded.iter().all(|range| !range.contains(start)));
        if found.is_empty() {
            break;
        }
        seeds.extend(found);
        program = discover(&seeds)?;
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
    // An M-profile ELF: functions only the image's data names, a few rounds while each finds more.
    if table_pointers::applies(binary) {
        let mut decoder = new_decoder()?;
        let pass = table_pointers::TablePass::new(binary);
        for _ in 0..table_pointers::MAX_ROUNDS {
            let mut found = pass.round(binary, &program, decoder.as_mut());
            found.retain(|target| excluded.iter().all(|range| !range.contains(target)));
            if found.is_empty() {
                break;
            }
            seeds.extend(&found);
            added.extend(found);
            program = extend_or_discover(&seeds, &added, &facts)?;
        }
    }
    // The rest of the functions only relocated data names, a few rounds while each finds more.
    if let Some(pass) = relocated {
        let mut decoder = new_decoder()?;
        for _ in 0..relocated_pointers::MAX_ROUNDS {
            let mut found = pass.round(binary, &program, decoder.as_mut());
            found.retain(|(start, _)| excluded.iter().all(|range| !range.contains(start)));
            if found.is_empty() {
                break;
            }
            for (start, thumb) in found {
                seeds.push(start);
                added.push(start);
                if thumb && !target.is_thumb(start) {
                    facts.seed_modes.insert(start, true);
                }
            }
            program = extend_or_discover(&seeds, &added, &facts)?;
        }
    }
    // Functions others only tail-call, then those nothing refers to, a few rounds while each finds more.
    if tail_starts::applies(binary) {
        let mut decoder = new_decoder()?;
        let bounds: BTreeSet<u64> = program.functions.iter().map(|function| function.address).collect();
        for _ in 0..tail_starts::MAX_ROUNDS {
            let mut found = tail_starts::round(binary, &program, &bounds, decoder.as_mut());
            if found.is_empty() {
                found = gap_starts::round(binary, &program, decoder.as_mut());
            }
            found.retain(|(start, _)| excluded.iter().all(|range| !range.contains(start)));
            if found.is_empty() {
                break;
            }
            for (start, thumb) in found {
                seeds.push(start);
                added.push(start);
                if thumb && !target.is_thumb(start) {
                    facts.seed_modes.insert(start, true);
                }
            }
            let record_seeds = std::mem::take(&mut program.record_seeds);
            program = extend_or_discover(&seeds, &added, &facts)?;
            program.record_seeds = record_seeds;
        }
    }
    program.vtable_writer_pools_truncated = pools_truncated;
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

/// 32-bit ARM: the start of every `.ARM.exidx` range with an `.ARM.extab` entry of its own, whatever its
/// personality. Linkers merge only adjacent ranges with equal inline descriptors, so such a range is exactly one
/// function (or one cold part of one); the loader admits only the compact personalities to `function_starts`, which
/// leaves the functions of C++ code that unwinds through a personality routine (`__gxx_personality_v0`) unseeded.
fn own_exidx_starts(binary: &Binary) -> impl Iterator<Item = u64> + '_ {
    binary.arm_exidx_ranges.iter().filter(|range| range.own_entry).map(|range| range.start)
}

#[cfg(test)]
mod tests_support {
    thread_local! {
        /// Discover everything again after the constructor seeds rather than extending the discovery.
        pub(super) static FULL_REDISCOVERY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        /// Whether the last analysis extended its discovery by constructor seeds.
        pub(super) static EXTENDED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        /// How many constructor seeds the last analysis found in gaps.
        pub(super) static WRITER_SEEDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }
}

/// Sections that hold one small jump-through-a-slot stub per import.
const STUB_SECTIONS: [&str; 6] = ["__stubs", "__auth_stubs", ".plt", ".plt.sec", ".plt.got", ".iplt"];

/// Whether `code` starts with the 32-bit ARM jump that ends a PLT's header, `ldr pc, [lr, #8]!` (in A32 also without
/// the writeback). The word after it is the GOT's offset, not the first instruction of the first stub.
fn ends_arm_plt_header(binary: &Binary, code: &[u8]) -> bool {
    let a32 = |bytes: [u8; 4]| u32::from_le_bytes(bytes) & !0x0020_0000 == 0xe59e_f008;
    let thumb = |bytes: [u8; 4]| u32::from_le_bytes(bytes) == 0xff08_f85e;
    binary.arch == Arch::Arm
        && code
            .first_chunk()
            .is_some_and(|&bytes| a32(bytes) || a32([bytes[3], bytes[2], bytes[1], bytes[0]]) || thumb(bytes))
}

/// Padding before a stub: a nop (s390x spells it `bcr 0, %r0`, x86 `xchg ax, ax` between the stubs of a `.plt.got`),
/// or fill of one repeated byte (lld's 0xd4 traps on ARM, int3, zeros).
fn is_padding(code: &[u8], text: &str) -> bool {
    ["nop", "bcr 0,", "xchg ax, ax"].iter().any(|nop| text.starts_with(nop))
        || code.iter().all(|&byte| Some(&byte) == code.first())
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
            let mut next = address + u64::from(insn.len.max(1));
            if ends_arm_plt_header(binary, bytes) {
                next += 4;
            }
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
            // The header of a MIPS PLT calls the resolver, and a jump's delay slot belongs to its stub.
            let mips = matches!(binary.arch, Arch::Mips | Arch::Mips64);
            if matches!(insn.flow, Flow::IndirectJump | Flow::Jump(_) | Flow::Return | Flow::Halt | Flow::Invalid)
                || (mips && insn.flow == Flow::IndirectCall)
            {
                if mips {
                    next += u64::from(insn.len);
                }
                stub_start = next;
                named = false;
                decoder.reset();
            }
            address = next;
        }
    }
    names.extend(mips_stub_names(binary));
    names.extend(ppc64_stub_names(binary));
    names.extend(crate::ppc32_stubs::names(binary));
    names.extend(sparc_stub_names(binary));
    Ok(names)
}

/// Names SPARC's import stubs, which are the slots themselves: the dynamic linker writes code there.
fn sparc_stub_names(binary: &Binary) -> Vec<(u64, String)> {
    if !matches!(binary.arch, Arch::Sparc | Arch::Sparc64) || binary.format != Format::Elf {
        return Vec::new();
    }
    let stub = |address: u64| {
        binary
            .sections
            .iter()
            .any(|section| section.name == ".plt" && address.wrapping_sub(section.address) < section.size)
    };
    let slots = binary.import_slots.iter().filter(|slot| stub(slot.address));
    slots.map(|slot| (slot.address, format!("{}@plt", slot.name))).collect()
}

/// Names the stubs through which PowerPC64 code calls imports, which the linker places among the code: `std r2,
/// 24(r1)`, then `ld r12, lo(r2)`, or `addis r12, r2, hi; ld r12, lo(r12)` (r11 in some), `mtctr r12` and `bctr`. In
/// ELFv1 r2 goes to 40(r1), and the callee's is loaded from the word behind the slot before the jump.
fn ppc64_stub_names(binary: &Binary) -> Vec<(u64, String)> {
    let target = binary.target();
    let Some(table) = target.global_pointer.filter(|_| binary.arch == Arch::PowerPc64) else { return Vec::new() };
    let word = |bytes: &[u8]| {
        let bytes = bytes.try_into().unwrap_or_default();
        if target.big_endian { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) }
    };
    let mut names = Vec::new();
    for range in binary.code_ranges() {
        let start = range.start.next_multiple_of(4);
        let Some(code) = range.end.checked_sub(start).and_then(|size| binary.read(start, size)) else { continue };
        for (index, bytes) in code.chunks(4).enumerate().filter(|(_, bytes)| bytes.len() == 4) {
            // `std r2, 24(r1)`, or 40.
            let descriptor = match word(bytes) {
                0xF841_0018 => false,
                0xF841_0028 => true,
                _ => continue,
            };
            let words: Vec<u32> = code[index * 4 + 4..].chunks(4).take(5).map(&word).collect();
            let displacement = |word: u32| i64::from(word as u16 as i16);
            let (offset, rest) = match *words {
                [high, low, ref rest @ ..]
                    if matches!((high >> 16, low >> 16), (0x3D82, 0xE98C) | (0x3D62, 0xE98B)) && low & 3 == 0 =>
                {
                    ((displacement(high) << 16) + displacement(low), rest)
                }
                [low, ref rest @ ..] if low >> 16 == 0xE982 && low & 3 == 0 => (displacement(low), rest),
                _ => continue,
            };
            let jumps = match *rest {
                // `mtctr r12; bctr`.
                [0x7D89_03A6, 0x4E80_0420, ..] => !descriptor,
                // `mtctr r12; ld r2, lo+8(r11); bctr`, through the register that the slot was loaded through.
                [0x7D89_03A6, next, 0x4E80_0420, ..] => {
                    let load = words[words.len() - rest.len() - 1];
                    descriptor && next == ((load & 0xFC1F_FFFF) | 2 << 21).wrapping_add(8)
                }
                _ => false,
            };
            if !jumps {
                continue;
            }
            if let Some(slot) = binary.import_slot(table.wrapping_add_signed(offset)) {
                names.push((start + index as u64 * 4, format!("{}@plt", slot.name)));
            }
        }
    }
    names
}

/// Names the lazy-binding stubs in a MIPS `.MIPS.stubs` section (GNU ld's), which jump to the dynamic linker
/// rather than through the import's slot: until it is bound, an import's global GOT entry holds the address of its
/// stub, so each stub takes the name of the import whose entry points at it. Without section headers (a stripped
/// router binary) an entry's target counts as a stub when its code has a stub's shape ([`is_mips_lazy_stub`]).
fn mips_stub_names(binary: &Binary) -> Vec<(u64, String)> {
    let mut names: Vec<(u64, String)> =
        mips_stubs(binary).into_iter().map(|(stub, slot)| (stub, format!("{}@plt", slot.name))).collect();
    names.sort();
    names.dedup_by_key(|(stub, _)| *stub);
    names
}

/// The `jalr $t9` of each of a MIPS program's lazy-binding stubs, with its import's slot, in address order. The dynamic
/// linker that it calls enters the import, which returns to the stub's caller.
pub fn mips_stub_jumps(binary: &Binary) -> Vec<(u64, u64)> {
    let word = |address: u64| {
        let bytes = *binary.read(address, 4)?.first_chunk::<4>()?;
        Some(if binary.big_endian { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) })
    };
    let mut jumps: Vec<(u64, u64)> = mips_stubs(binary)
        .into_iter()
        .filter_map(|(stub, slot)| {
            let call = (1..4).map(|index| stub + 4 * index).find(|&at| word(at) == Some(0x0320_f809))?;
            Some((call, slot.address))
        })
        .collect();
    jumps.sort_unstable();
    jumps.dedup_by_key(|(call, _)| *call);
    jumps
}

/// The lazy-binding stubs that [`mips_stub_names`] names, each with its import's slot.
fn mips_stubs(binary: &Binary) -> Vec<(u64, &ImportSlot)> {
    if !matches!(binary.arch, Arch::Mips | Arch::Mips64) {
        return Vec::new();
    }
    let stubs = binary.sections.iter().find(|section| section.name == ".MIPS.stubs" && section.size > 0);
    if stubs.is_none() && !binary.sections.is_empty() {
        return Vec::new();
    }
    let Some(got) = binary.target().got else { return Vec::new() };
    let width = binary.arch.default_pointer_size().unwrap_or(4);
    binary
        .import_slots
        .iter()
        .filter_map(|slot| {
            let stub = got.entry(slot.address, width).filter(|&stub| match stubs {
                Some(stubs) => stub.wrapping_sub(stubs.address) < stubs.size,
                None => is_mips_lazy_stub(binary, stub),
            })?;
            Some((stub, slot))
        })
        .collect()
}

/// Whether the code at `address` is a GNU ld MIPS lazy-binding stub: `lw`/`ld $t9, off($gp)` (the GOT's resolver
/// entry), then within three instructions `jalr $t9` (`move $t7, $ra` and the `$t8` symbol index around it).
fn is_mips_lazy_stub(binary: &Binary, address: u64) -> bool {
    if !address.is_multiple_of(4) || !binary.is_code(address) {
        return false;
    }
    let Some(bytes) = binary.read(address, 16) else { return false };
    let word = |index: usize| {
        let bytes: [u8; 4] = bytes[index * 4..index * 4 + 4].try_into().expect("four bytes");
        if binary.big_endian { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) }
    };
    // lw (0x23) or ld (0x37) with base $gp (28) and target $t9 (25).
    let load = word(0) >> 16;
    let loads_t9 = load == (0x23 << 10 | 28 << 5 | 25) || load == (0x37 << 10 | 28 << 5 | 25);
    loads_t9 && (1..4).any(|index| word(index) == 0x0320_f809)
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

/// The value `ebx` holds in the PIC PLT stubs among `stubs` of a 32-bit x86 ELF, and those stubs. The caller sets it:
/// nothing in a stub does.
pub fn i386_pic_stubs(binary: &Binary, stubs: impl IntoIterator<Item = u64>) -> Option<(u64, Vec<u64>)> {
    let base = i386_got_base(binary)?;
    let is_pic = |&stub: &u64| {
        binary.code_from(stub).is_some_and(|code| {
            let code = code.strip_prefix(&[0xf3, 0x0f, 0x1e, 0xfb]).unwrap_or(code); // endbr32
            [6, 3].iter().any(|&length| code.get(..length).is_some_and(|jump| ebx_relative_jump(jump, base).is_some()))
        })
    };
    let stubs: Vec<u64> = stubs.into_iter().filter(is_pic).collect();
    (!stubs.is_empty()).then_some((base, stubs))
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

/// The slot targets of the Itanium vtables RTTI names (a word holding a recovered typeinfo's address after a zero
/// offset-to-top): virtual methods are reached only through their vtable, so recursive descent from code never
/// finds one. Field gap: a stripped ARM Linux C++ application's classes had their processing methods missing from
/// the function list. Slot targets must be executable and aligned; on ARM a slot with the Thumb bit is Thumb code
/// (a stripped library's loader knows no Thumb ranges), returned in the seed modes so discovery decodes it so.
/// Also returns every vtable's address point (slot 0), for [`crate::vtable_writers::gap_seeds`].
fn vtable_seeds(binary: &Binary) -> (Vec<u64>, BTreeMap<u64, bool>, BTreeSet<u64>) {
    if binary.format == Format::Pe {
        return Default::default();
    }
    let Ok(classes) = crate::rtti::recover(binary) else { return Default::default() };
    if classes.is_empty() {
        return Default::default();
    }
    let target = binary.target();
    // Slots keep the Thumb bit of their word here, so each seed's mode is read from it below.
    let arm = binary.arch == Arch::Arm;
    let code = |raw: u64| {
        let address = crate::classes::code_target(binary, &target, raw)?;
        Some(if arm { address | (raw & 1) } else { address })
    };
    let tables = crate::rtti::itanium_vtables(binary, &classes, &code);
    let address_points: BTreeSet<u64> = tables.iter().map(|table| table.address).collect();
    let words: BTreeSet<u64> =
        tables.into_iter().flat_map(|table| table.slots.into_iter().chain(table.later_slots)).collect();
    let mut seeds: Vec<u64> = words.iter().map(|&word| if arm { word & !1 } else { word }).collect();
    seeds.dedup();
    // Only Thumb seeds the loader does not already decode as Thumb need a mode of their own; a target both a Thumb
    // and an ARM word name gets none.
    let modes = words
        .iter()
        .filter(|&&word| arm && word & 1 == 1 && !words.contains(&(word & !1)) && !target.is_thumb(word & !1))
        .map(|&word| (word & !1, true))
        .collect();
    (seeds, modes, address_points)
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

#[cfg(test)]
mod plt_tests {
    use super::*;

    /// Field gap: in Debian's armhf `libruby-3.1`, half the stubs had the name of another import. A stub adds the
    /// slot's address up in steps, and in a GOT of more than 4 KiB the sum before its load is another import's slot.
    /// The first stub had its name on the last word of the header, which is data that reads as an instruction on `r12`.
    #[test]
    fn arm_stubs_take_the_name_of_the_slot_they_load() {
        let words: [u32; 11] = [
            0xE52D_E004, // 0x10000 push {lr}
            0xE59F_E004, // 0x10004 ldr lr, [pc, #4]
            0xE08F_E00E, // 0x10008 add lr, pc, lr
            0xE5BE_F008, // 0x1000c ldr pc, [lr, #8]!
            0x0005_571C, // 0x10010 the GOT's offset, `andeq r5, r5, r12, lsl r7`
            0xE28F_C600, // 0x10014 add r12, pc, #0, #12
            0xE28C_CA11, // 0x10018 add r12, r12, #0x11000 (0x2101c)
            0xE5BC_F010, // 0x1001c ldr pc, [r12, #16]! (0x2102c)
            0xE28F_C600, // 0x10020 add r12, pc, #0, #12
            0xE28C_CA11, // 0x10024 add r12, r12, #0x11000 (0x21028)
            0xE5BC_F7F4, // 0x10028 ldr pc, [r12, #0x7f4]! (0x2181c)
        ];
        let hex: String = words.iter().flat_map(|word| word.to_le_bytes()).map(|byte| format!("{byte:02x}")).collect();
        let snapshot = format!(
            r#"{{"format": "rampage-snapshot-v1", "arch": "arm", "big_endian": false,
                "provenance": "owned synthetic PLT fixture",
                "regions": [{{"name": ".plt", "address": "0x10000", "permissions": "r-x", "bytes": "{hex}"}}]}}"#
        );
        let mut binary = Binary::from_snapshot_bytes(snapshot.into_bytes()).unwrap();
        binary.format = Format::Elf;
        let slot = |address, name: &str| rampage_loaders::ImportSlot { address, name: name.into(), library: None };
        binary.import_slots =
            vec![slot(0x2101c, "a"), slot(0x21028, "b"), slot(0x2102c, "first"), slot(0x2181c, "last")];
        assert_eq!(stub_names(&binary), [(0x10014, "first@plt".to_owned()), (0x10020, "last@plt".to_owned())]);
    }

    fn x86_stubs(arch: &str, sections: &str) -> Binary {
        let snapshot = format!(
            r#"{{"format": "rampage-snapshot-v1", "arch": "{arch}", "big_endian": false,
                "provenance": "owned synthetic PLT fixture", "regions": [{sections}]}}"#
        );
        let mut binary = Binary::from_snapshot_bytes(snapshot.into_bytes()).unwrap();
        binary.format = Format::Elf;
        binary
    }

    fn slots(slots: &[(u64, &str)]) -> Vec<rampage_loaders::ImportSlot> {
        let slot = |&(address, name): &(u64, &str)| (address, name.to_owned());
        slots
            .iter()
            .map(slot)
            .map(|(address, name)| rampage_loaders::ImportSlot { address, name, library: None })
            .collect()
    }

    /// GNU ld pads the stubs of a `.plt.got` with a two-byte nop. The stub after it had its name on the nop, and its
    /// callers called a function without a name.
    #[test]
    fn a_stub_behind_a_two_byte_nop_starts_after_it() {
        // 1000: jmp [rip+0x1ffa] (0x3000); xchg ax, ax; 1008: jmp [rip+0x1ffa] (0x3008); xchg ax, ax
        let code = "ff25fa1f00006690ff25fa1f00006690";
        let region = format!(r#"{{"name": ".plt.got", "address": "0x1000", "permissions": "r-x", "bytes": "{code}"}}"#);
        let mut binary = x86_stubs("x86_64", &region);
        binary.import_slots = slots(&[(0x3000, "first"), (0x3008, "second")]);
        assert_eq!(stub_names(&binary), [(0x1000, "first@plt".to_owned()), (0x1008, "second@plt".to_owned())]);
    }

    #[test]
    fn i386_stubs_that_need_the_offset_table_in_ebx_are_told_from_others() {
        // 1000: jmp [ebx+0xc]; xchg ax, ax; 1008: endbr32; jmp [ebx+0x10]; 1012: jmp [0x300c]
        let code = "ffa30c0000006690f30f1efbffa310000000ff250c300000";
        let region = format!(
            r#"{{"name": ".plt", "address": "0x1000", "permissions": "r-x", "bytes": "{code}"}},
                {{"name": ".got.plt", "address": "0x3000", "permissions": "rw-", "bytes": "{}"}}"#,
            "00".repeat(0x20)
        );
        let mut binary = x86_stubs("x86", &region);
        assert_eq!(i386_pic_stubs(&binary, [0x1000, 0x1008, 0x1012]), Some((0x3000, vec![0x1000, 0x1008])));
        assert_eq!(i386_pic_stubs(&binary, [0x1012]), None);
        binary.arch = Arch::X86_64;
        assert_eq!(i386_pic_stubs(&binary, [0x1000]), None);
    }

    /// The first import's name was on the header, and the others' on the delay slot before their stub.
    #[test]
    fn mips_stubs_start_behind_the_header_and_the_delay_slot_of_the_one_before() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin/import-stubs-mips.elf");
        let binary = Binary::open(path).unwrap();
        let start = binary.sections.iter().find(|section| section.name == ".plt").unwrap().address;
        let expected = ["printf", "snprintf", "fprintf", "sscanf", "__snprintf_chk", "input"];
        let expected = expected.iter().zip(2..).map(|(name, index)| (start + index * 16, format!("{name}@plt")));
        assert_eq!(stub_names(&binary), expected.collect::<Vec<_>>());
    }

    /// The header of a PLT for a processor with Thumb alone ends with the same jump and word.
    #[test]
    fn the_word_after_a_thumb_plt_header_starts_no_stub() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin/double-args-m4.elf");
        let names = stub_names(&Binary::open(path).unwrap());
        assert_eq!(names.first(), Some(&(0x205f0, "__aeabi_dadd@plt".to_owned())), "{names:?}");
    }
}

#[cfg(test)]
mod exidx_tests {
    use super::*;

    /// A32 code at 0x10000: a leaf nothing reaches, then a function whose literal pool holds 0x10010, an address
    /// inside its own body.
    fn image() -> Binary {
        let words: [u32; 7] = [
            0xE3A0_0001, // 0x10000 mov r0, #1
            0xE12F_FF1E, // 0x10004 bx lr
            0xE92D_4010, // 0x10008 push {r4, lr}
            0xE59F_0004, // 0x1000c ldr r0, [pc, #4] -> 0x10018
            0xE3A0_1000, // 0x10010 mov r1, #0
            0xE8BD_8010, // 0x10014 pop {r4, pc}
            0x0001_0010, // 0x10018 pool: 0x10010
        ];
        snapshot("arm", &words)
    }

    /// `words` as the code of an image at 0x10000, little-endian.
    fn snapshot(arch: &str, words: &[u32]) -> Binary {
        let hex: String = words.iter().flat_map(|word| word.to_le_bytes()).map(|byte| format!("{byte:02x}")).collect();
        let snapshot = format!(
            r#"{{"format": "rampage-snapshot-v1", "arch": "{arch}", "big_endian": false,
                "provenance": "owned synthetic code fixture",
                "regions": [{{"name": "text", "address": "0x10000", "permissions": "r-x", "bytes": "{hex}"}}]}}"#
        );
        Binary::from_snapshot_bytes(snapshot.into_bytes()).unwrap()
    }

    /// The starts found from the one at 0x10000.
    fn starts_of(arch: &str, words: &[u32]) -> Vec<u64> {
        let mut binary = snapshot(arch, words);
        binary.function_starts = vec![0x10000];
        starts(&binary)
    }

    /// A constant that code adds to its own address is an offset, though its value names code as well.
    #[test]
    fn an_offset_from_the_code_is_no_function() {
        // 0x10000 ldr r0, [pc, #16]; add r0, pc, r0; ldr r1, [r0]; mov r0, r1; 0x10010 add r0, r0, #1; bx lr;
        // 0x10018 pool: 0x10010
        let pool = [0xE59F_0010, 0xE08F_0000, 0xE590_1000, 0xE1A0_0001, 0xE280_0001, 0xE12F_FF1E, 0x0001_0010];
        assert_eq!(starts_of("arm", &pool), [0x10000]);
        // The same with ldr r0, [pc, r0].
        let pool = [0xE59F_0010, 0xE79F_0000, 0xE590_1000, 0xE1A0_0001, 0xE280_0001, 0xE12F_FF1E, 0x0001_0010];
        assert_eq!(starts_of("arm", &pool), [0x10000]);
        // Not added, it may be an address: mov r2, r0; mov r1, r0.
        let pool = [0xE59F_0010, 0xE1A0_2000, 0xE1A0_1000, 0xE1A0_0001, 0xE280_0001, 0xE12F_FF1E, 0x0001_0010];
        assert_eq!(starts_of("arm", &pool), [0x10000, 0x10010]);
        // lui $v0, 1; addiu $v0, $v0, 0x18; addu $a1, $v0, $t9; lw $v0, 0($a1); addu $v0, $v0, $a0; nop;
        // 0x10018 jr $ra; nop
        let gp = [0x3C02_0001, 0x2442_0018, 0x0059_2821, 0x8CA2_0000, 0x0044_1021, 0, 0x03E0_0008, 0];
        assert_eq!(starts_of("mips", &gp), [0x10000]);
    }

    /// Seeding constructors found in gaps extends the first discovery; the program is the one a full discovery
    /// from every seed gives.
    #[test]
    fn extending_by_constructor_seeds_matches_a_full_rediscovery() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin/ctor-classes-arm.elf");
        let binary = Binary::open(path).unwrap();
        let extended = analyze(&binary).unwrap();
        assert!(super::tests_support::WRITER_SEEDS.get() > 0, "the fixture has constructors only gaps hold");
        assert!(super::tests_support::EXTENDED.get(), "the discovery was extended, not redone");
        super::tests_support::FULL_REDISCOVERY.set(true);
        let full = analyze(&binary).unwrap();
        assert!(extended == full, "extending by constructor seeds differs from a full discovery");
    }

    /// So does seeding, over several rounds, the functions only an image's data names.
    #[test]
    fn extending_by_functions_data_names_matches_a_full_rediscovery() {
        for name in ["handler-tables-m0", "handler-tables-m4"] {
            let path =
                std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../../tests/fixtures/bin/{name}.elf"));
            let binary = Binary::open(path).unwrap();
            super::tests_support::EXTENDED.set(false);
            super::tests_support::FULL_REDISCOVERY.set(false);
            let extended = analyze(&binary).unwrap();
            assert!(super::tests_support::EXTENDED.get(), "{name}: the discovery was extended, not redone");
            super::tests_support::FULL_REDISCOVERY.set(true);
            assert!(extended == analyze(&binary).unwrap(), "{name}: extending differs from a full discovery");
        }
    }

    /// A Thumb leaf (`movs r0, #1; bx lr`) at 0x10000 in an image whose loader knows no Thumb ranges: the range's
    /// Thumb bit makes discovery decode it as Thumb.
    #[test]
    fn a_thumb_unwind_range_is_decoded_as_thumb() {
        let hex = "0120704700000000";
        let snapshot = format!(
            r#"{{"format": "rampage-snapshot-v1", "arch": "arm", "big_endian": false,
                "provenance": "owned synthetic exidx fixture",
                "regions": [{{"name": "text", "address": "0x10000", "permissions": "r-x", "bytes": "{hex}"}}]}}"#
        );
        let mut binary = Binary::from_snapshot_bytes(snapshot.into_bytes()).unwrap();
        binary.arm_exidx_ranges = vec![
            rampage_loaders::ExidxRange { start: 0x10000, own_entry: true, thumb: true },
            rampage_loaders::ExidxRange { start: 0x10008, own_entry: false, thumb: false },
        ];
        let program = analyze(&binary).unwrap();
        let function = program.function_at(0x10000).unwrap();
        assert_eq!((function.instruction_count, function.end()), (2, 0x10004));
        assert!(program.code_modes.contains(&(0x10000, true)), "{:?}", program.code_modes);
    }

    fn starts(binary: &Binary) -> Vec<u64> {
        analyze(binary).unwrap().functions.iter().map(|function| function.address).collect()
    }

    /// Without unwind ranges the pool word seeds a start inside the function; with `.ARM.exidx` ranges that have
    /// entries of their own, both ranges start functions and the interior word seeds nothing. A range with an inline
    /// descriptor may be several functions, so the word still seeds a start there.
    #[test]
    fn own_unwind_ranges_start_functions_and_refuse_interior_constants() {
        let mut binary = image();
        binary.function_starts = vec![0x10008];
        // The one before it is found in the gap at the start of the code.
        assert_eq!(starts(&binary), [0x10000, 0x10008, 0x10010]);
        binary.function_starts.clear();
        let range = |start, own_entry| rampage_loaders::ExidxRange { start, own_entry, thumb: false };
        binary.arm_exidx_ranges = vec![range(0x10000, true), range(0x10008, true), range(0x1001c, false)];
        assert_eq!(starts(&binary), [0x10000, 0x10008]);
        binary.arm_exidx_ranges = vec![range(0x10000, true), range(0x10008, false)];
        binary.function_starts = vec![0x10008];
        assert_eq!(starts(&binary), [0x10000, 0x10008, 0x10010]);
    }
}
