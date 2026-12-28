//! Linux system calls as the decompiler sees them: `syscall`, `svc` and the like read as calls of the kernel's
//! functions, `sys_write(1,"ready",5)`. The processor specifications give these instructions no effects, so without
//! this the call's number, or its first argument, reads as its result.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use rampage_analysis::discover::DiscoveredFunction;
use rampage_arch::Arch;
use rampage_decompiler::worker::WorkerOperation;
use rampage_decompiler::{SystemCall, SystemCallRegisters};
use rampage_loaders::{Binary, Details};

use crate::peripherals::{Values, decode_function, emulation_setup, entry_values};
use crate::{ApiError, Project};

/// Instructions of a function whose constants are followed to its system calls.
const MAX_FUNCTION_INSTRUCTIONS: usize = 100_000;

/// How one architecture calls the kernel.
struct Convention {
    /// Its column in [`TABLE`].
    column: &'static str,
    /// The bytes of the instructions that do.
    instructions: &'static [&'static [u8]],
    /// Alignment of instructions; 1 where a match may lie in the middle of one.
    alignment: u64,
    number: &'static str,
    arguments: &'static str,
    result: &'static str,
    error: &'static str,
    clobbered: &'static str,
    stack: u32,
    /// A 64-bit argument starts at an even place.
    even_pairs: bool,
}

const X86_64: Convention = Convention {
    column: "x86_64",
    instructions: &[&[0x0f, 0x05]],
    alignment: 1,
    number: "RAX",
    arguments: "RDI RSI RDX R10 R8 R9",
    result: "RAX",
    error: "",
    clobbered: "RCX R11",
    stack: 0,
    even_pairs: false,
};

const MIPS: Convention = Convention {
    column: "mips",
    instructions: &[&[0x00, 0x00, 0x00, 0x0c]],
    alignment: 4,
    number: "v0",
    arguments: "a0 a1 a2 a3",
    result: "v0",
    error: "a3",
    clobbered: "at v1 t0 t1 t2 t3 t4 t5 t6 t7 t8 t9 hi lo",
    stack: 16,
    even_pairs: true,
};

const POWERPC: Convention = Convention {
    column: "powerpc",
    instructions: &[&[0x44, 0x00, 0x00, 0x02]],
    alignment: 4,
    number: "r0",
    arguments: "r3 r4 r5 r6 r7 r8",
    result: "r3",
    // The summary overflow bit, the lowest of the field.
    error: "cr0",
    clobbered: "r0 r9 r10 r11 r12 CTR",
    stack: 0,
    even_pairs: true,
};

const RISCV: Convention = Convention {
    column: "riscv64",
    instructions: &[&[0x00, 0x00, 0x00, 0x73]],
    alignment: 2,
    number: "a7",
    arguments: "a0 a1 a2 a3 a4 a5",
    result: "a0",
    error: "",
    clobbered: "",
    stack: 0,
    even_pairs: true,
};

const ARM: Convention = Convention {
    column: "arm",
    instructions: &[&[0xef, 0x00, 0x00, 0x00]],
    alignment: 2,
    number: "r7",
    arguments: "r0 r1 r2 r3 r4 r5",
    result: "r0",
    ..RISCV
};

/// `svc 0` in Thumb code.
const THUMB_CALLS: &[&[u8]] = &[&[0xdf, 0x00]];

impl Convention {
    fn of(arch: Arch) -> Option<Self> {
        Some(match arch {
            Arch::X86_64 => X86_64,
            Arch::X86 => Self {
                column: "i386",
                // `int 0x80`, or `call gs:[0x10]`, where the C library keeps the kernel's own way in.
                instructions: &[&[0xcd, 0x80], &[0x65, 0xff, 0x15, 0x10, 0x00, 0x00, 0x00]],
                number: "EAX",
                arguments: "EBX ECX EDX ESI EDI EBP",
                result: "EAX",
                clobbered: "",
                ..X86_64
            },
            Arch::Arm => ARM,
            Arch::Aarch64 => Self {
                column: "aarch64",
                instructions: &[&[0xd4, 0x00, 0x00, 0x01]],
                alignment: 4,
                number: "x8",
                arguments: "x0 x1 x2 x3 x4 x5",
                result: "x0",
                ..RISCV
            },
            Arch::Mips => MIPS,
            // The n64 convention's fifth and sixth arguments, by the names of the 32-bit one.
            Arch::Mips64 => Self {
                column: "mips64",
                arguments: "a0 a1 a2 a3 t0 t1",
                clobbered: "at v1 t2 t3 t4 t5 t6 t7 t8 t9 hi lo",
                stack: 0,
                ..MIPS
            },
            Arch::PowerPc => POWERPC,
            Arch::PowerPc64 => Self { column: "powerpc64", ..POWERPC },
            Arch::Riscv32 => Self { column: "riscv32", ..RISCV },
            Arch::Riscv64 => RISCV,
            _ => return None,
        })
    }

    fn registers(&self) -> SystemCallRegisters {
        SystemCallRegisters {
            number: self.number.to_owned(),
            arguments: self.arguments.to_owned(),
            result: self.result.to_owned(),
            error: self.error.to_owned(),
            clobbered: self.clobbered.to_owned(),
            stack: self.stack,
        }
    }

    /// Where `code`, mapped at `start`, may have such instructions.
    fn matches(&self, code: &[u8], start: u64, big_endian: bool, thumb: bool) -> Vec<u64> {
        let instructions = if thumb { THUMB_CALLS } else { self.instructions };
        let mut found = Vec::new();
        for instruction in instructions {
            let mut wanted = instruction.to_vec();
            // Written as the instruction's words are read, apart from x86's.
            if self.alignment != 1 && !big_endian {
                wanted.reverse();
            }
            let places = code.windows(wanted.len()).enumerate().filter(|(_, bytes)| *bytes == wanted);
            found.extend(places.map(|(at, _)| start + at as u64).filter(|at| at.is_multiple_of(self.alignment)));
        }
        found
    }
}

/// The names, numbers and parameters of the calls, as its own first lines say.
const TABLE: &str = include_str!("linux_system_calls.tsv");

/// The calls of one architecture by number: name and parameters.
fn known_calls(column: &str) -> BTreeMap<u64, (&'static str, &'static str)> {
    let mut lines = TABLE.lines().filter(|line| !line.starts_with('#'));
    let titles = lines.next().unwrap_or_default();
    let Some(at) = titles.split('\t').position(|title| title == column) else { return BTreeMap::new() };
    lines
        .filter_map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            Some((fields.get(at)?.parse().ok()?, (*fields.first()?, *fields.last()?)))
        })
        .collect()
}

/// `declaration` with C's integers under the names the decompiler knows, `long` as wide as a register.
fn sized(declaration: &str, wide: bool) -> String {
    let long = if wide { "int8 " } else { "int4 " };
    declaration
        .replace("unsigned long ", &format!("u{long}"))
        .replace("unsigned int ", "uint4 ")
        .replace("long ", long)
        .replace("int ", "int4 ")
}

/// The declaration of the call `name` with the parameters `text` as `convention` passes them, on an architecture with
/// `wide` registers or not, and how many arguments it has at most if that depends on its operation, 0 if not.
fn declare(name: &str, text: &str, convention: &Convention, wide: bool, big_endian: bool) -> (String, u32) {
    // Ghidra finds out how many of the unnamed ones are passed.
    let text = if text == "?" { "long a, [long b, long c, long d, long e, long f]" } else { text };
    let (always, sometimes) = text.split_once(", [").unwrap_or((text, ""));
    let mut places: Vec<String> = Vec::new();
    for parameter in always.split(", ") {
        let Some(name) = parameter.strip_prefix("loff_t ") else {
            places.push(parameter.to_owned());
            continue;
        };
        if wide {
            places.push(format!("long {name}"));
            continue;
        }
        if convention.even_pairs && !places.len().is_multiple_of(2) {
            places.push("int unused".to_owned());
        }
        let halves = if big_endian { ["high", "low"] } else { ["low", "high"] };
        places.extend(halves.map(|half| format!("unsigned long {name}_{half}")));
    }
    let mut most = 0;
    if !sometimes.is_empty() {
        most = places.len() + sometimes.split(", ").count();
        places.push("...".to_owned());
    }
    (sized(&format!("long {name}({});", places.join(", ")), wide), most as u32)
}

/// Whether the image says that it runs on Linux: by its dynamic linker, C library or ABI. `None` if it may but does not
/// say so, `Some(false)` if it does not.
pub(super) fn names_linux(binary: &Binary) -> Option<bool> {
    let Details::Elf(details) = &binary.details else { return Some(false) };
    if binary.m_profile() {
        return Some(false);
    }
    // EI_OSABI: 0 is System V, which most systems leave there, and 3 GNU.
    match binary.image_bytes().get(7) {
        Some(3) => return Some(true),
        Some(0) => {}
        _ => return Some(false),
    }
    if binary.sections.iter().any(|section| matches!(&*section.name, ".note.netbsd.ident" | ".note.openbsd.ident")) {
        return Some(false);
    }
    let linker = |path: &str| {
        let name = path.rsplit('/').next().unwrap_or(path);
        ["ld-linux", "ld-musl-", "ld-uClibc", "ld64-uClibc", "ld.so.1", "ld64.so"]
            .iter()
            .any(|known| name.starts_with(known))
            || matches!(path, "/system/bin/linker" | "/system/bin/linker64")
    };
    if let Some(interpreter) = &details.interpreter {
        return Some(linker(interpreter));
    }
    let library = |name: &String| name == "libc.so.6" || name.starts_with("libc.musl-") || linker(name);
    details.needed.iter().any(library).then_some(true)
}

/// Whether `numbers` are those of a program or library for Linux that does not say what it runs on, as static ones do
/// not. Every C library's `_exit` makes one of these calls, but the number may come from its caller.
fn calls_linux(numbers: &BTreeSet<u64>, known: &BTreeMap<u64, (&str, &str)>) -> bool {
    let named = |wanted: &str| numbers.iter().any(|number| known.get(number).is_some_and(|(name, _)| *name == wanted));
    // MIPS numbers start at 4000 or 5000, apart from those of other systems.
    let distinct = known.keys().next().is_some_and(|&first| first >= 4000);
    let enough = if distinct { 1 } else { 4 };
    named("exit_group") || (numbers.len() >= enough && numbers.iter().all(|number| known.contains_key(number)))
}

/// The number of each system call in `functions` where their constants fix it.
fn numbers(
    project: &Project,
    convention: &Convention,
    functions: &BTreeMap<u64, (&DiscoveredFunction, Vec<u64>)>,
) -> Result<BTreeMap<u64, Option<u64>>, ApiError> {
    let binary = &project.binary;
    let modes = &project.analysis()?.program.code_modes;
    let (mut decoder, evaluator) = emulation_setup(binary, "system calls")?;
    let node = |name: &str| decoder.register(name).map(|storage| (storage.space, storage.offset, storage.size));
    let Some(number) = node(convention.number) else { return Ok(BTreeMap::new()) };
    let changed: Vec<_> = [convention.result, convention.error]
        .into_iter()
        .chain(convention.clobbered.split(' '))
        .filter_map(node)
        .collect();
    let mut found: BTreeMap<u64, Option<u64>> = BTreeMap::new();
    for (function, candidates) in functions.values() {
        let limit = MAX_FUNCTION_INSTRUCTIONS;
        let Some(blocks) = decode_function(binary, &mut decoder, &evaluator, modes, function, limit) else { continue };
        let after = |address: u64, values: &mut Values| {
            if candidates.binary_search(&address).is_ok() {
                values.retain(|&(space, offset, size), _| {
                    !changed.iter().any(|&(other, start, length)| {
                        space == other && offset < start + u64::from(length) && start < offset + u64::from(size)
                    })
                });
            }
        };
        let entry = entry_values(&evaluator, function.address, &blocks, after);
        for (block, values) in blocks.iter().zip(entry) {
            let mut values = values.unwrap_or_default();
            for (address, ops) in &block.instructions {
                if candidates.binary_search(address).is_ok() {
                    let value = evaluator.register_value(number, &values);
                    // Functions that share a block may enter it with different numbers.
                    let known = found.entry(*address).or_insert(value);
                    *known = known.filter(|_| *known == value);
                }
                evaluator.step(ops, &mut values, |_, _, _| {});
                after(*address, &mut values);
            }
        }
    }
    Ok(found)
}

fn find(project: &Project) -> Result<Option<WorkerOperation>, ApiError> {
    let binary = &project.binary;
    let Some(convention) = Convention::of(binary.arch) else { return Ok(None) };
    let linux = names_linux(binary);
    if linux == Some(false) {
        return Ok(None);
    }
    let program = &project.analysis()?.program;
    let target = binary.target();
    let mut functions: BTreeMap<u64, (&DiscoveredFunction, Vec<u64>)> = BTreeMap::new();
    for function in &program.functions {
        let mut candidates: BTreeSet<u64> = BTreeSet::new();
        for block in &function.blocks {
            let Some(code) = binary.read_to_segment_end(block.start) else { continue };
            let length = usize::try_from(block.end - block.start).unwrap_or(usize::MAX).min(code.len());
            let thumb =
                binary.arch == Arch::Arm && crate::peripherals::thumb_at(binary, &program.code_modes, block.start);
            candidates.extend(convention.matches(&code[..length], block.start, target.big_endian, thumb));
        }
        if !candidates.is_empty() {
            functions.insert(function.address, (function, candidates.into_iter().collect()));
        }
    }
    if functions.is_empty() {
        return Ok(None);
    }
    let numbers = numbers(project, &convention, &functions)?;
    let known = known_calls(convention.column);
    if linux.is_none() && !calls_linux(&numbers.values().copied().flatten().collect(), &known) {
        return Ok(None);
    }
    let wide = binary.arch.default_pointer_size() == Some(8);
    let mut calls: BTreeMap<Option<u64>, SystemCall> = BTreeMap::new();
    for (site, number) in numbers {
        let named = number.and_then(|number| known.get(&number));
        let call = calls.entry(number.filter(|_| named.is_some())).or_insert_with(|| {
            // Not `syscall`, which is the name of a calling convention to the decompiler.
            let (name, text) = named.map_or(
                ("sys_call".to_owned(), "long number, [long a, long b, long c, long d, long e, long f]"),
                |(name, text)| (format!("sys_{name}"), *text),
            );
            let (declaration, most) = declare(&name, text, &convention, wide, target.data_big_endian);
            SystemCall {
                declaration,
                most,
                numbered: named.is_none(),
                no_return: matches!(&*name, "sys_exit" | "sys_exit_group" | "sys_sigreturn" | "sys_rt_sigreturn"),
                sites: Vec::new(),
            }
        });
        call.sites.push(site);
    }
    let calls = calls.into_values().collect();
    Ok(Some(WorkerOperation::SystemCalls { registers: convention.registers(), calls }))
}

/// Says where the image's code calls Linux, and what.
pub(super) fn operation(project: &Project) -> Result<Option<WorkerOperation>, ApiError> {
    let cached: &OnceLock<_> = &project.system_calls;
    if let Some(known) = cached.get() {
        return Ok(known.clone());
    }
    let found = find(project)?;
    Ok(cached.get_or_init(|| found).clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ARCHITECTURES: [Arch; 10] = [
        Arch::X86_64,
        Arch::X86,
        Arch::Arm,
        Arch::Aarch64,
        Arch::Mips,
        Arch::Mips64,
        Arch::PowerPc,
        Arch::PowerPc64,
        Arch::Riscv32,
        Arch::Riscv64,
    ];

    fn declaration(arch: Arch, name: &str, big_endian: bool) -> (String, u32) {
        let convention = Convention::of(arch).unwrap();
        let calls = known_calls(convention.column);
        let (name, text) = calls.values().find(|(known, _)| *known == name).unwrap();
        declare(name, text, &convention, arch.default_pointer_size() == Some(8), big_endian)
    }

    #[test]
    fn every_architecture_has_its_numbers() {
        for arch in ARCHITECTURES {
            let convention = Convention::of(arch).unwrap();
            let calls = known_calls(convention.column);
            assert!(calls.len() > 280, "{arch}: {}", calls.len());
            for wanted in ["read", "write", "exit_group", "openat"] {
                assert!(calls.values().any(|(name, _)| *name == wanted), "{arch}: {wanted}");
            }
        }
        assert_eq!(known_calls("aarch64")[&64].0, "write");
        assert_eq!(known_calls("i386")[&4].0, "write");
        assert_eq!(known_calls("mips")[&4004].0, "write");
    }

    #[test]
    fn a_wide_argument_takes_two_registers_where_the_architecture_puts_them() {
        let pread = |arch, big_endian| declaration(arch, "pread64", big_endian).0;
        let start = "long pread64(int fd, void *buf, unsigned long count, ";
        let expected = |rest: &str, wide| sized(&format!("{start}{rest});"), wide);
        assert_eq!(pread(Arch::X86_64, false), expected("long offset", true));
        let halves = "unsigned long offset_low, unsigned long offset_high";
        assert_eq!(pread(Arch::X86, false), expected(halves, false));
        assert_eq!(pread(Arch::Arm, false), expected(&format!("int unused, {halves}"), false));
        let halves = "unsigned long offset_high, unsigned long offset_low";
        assert_eq!(pread(Arch::Mips, true), expected(&format!("int unused, {halves}"), false));
    }

    #[test]
    fn a_call_has_at_most_the_arguments_of_all_its_operations() {
        assert_eq!(declaration(Arch::Arm, "fcntl64", false), ("int4 fcntl64(int4 fd, int4 command, ...);".into(), 3));
        assert_eq!(declaration(Arch::X86_64, "getpid", false), ("int8 getpid(void);".into(), 0));
        let (text, most) = declaration(Arch::X86, "vm86old", false);
        assert_eq!((text.as_str(), most), ("int4 vm86old(int4 a, ...);", 6));
    }

    #[test]
    fn a_program_that_does_not_name_linux_needs_calls_that_are_its_own() {
        let known = known_calls("arm");
        let calls = |numbers: &[u64]| calls_linux(&numbers.iter().copied().collect(), &known);
        assert!(calls(&[248]));
        assert!(calls(&[1, 3, 4, 5]));
        // Firmware with a supervisor call of its own, or several.
        assert!(!calls(&[]) && !calls(&[1, 3]) && !calls(&[1, 3, 4, 5, 0x1234]));
        assert!(calls_linux(&BTreeSet::from([4004]), &known_calls("mips")));
        assert!(!calls_linux(&BTreeSet::from([4]), &known_calls("mips")));
    }
}
