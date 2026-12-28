//! What functions return in registers, from their callers. Its own code does not say it of a function that stores its
//! result and leaves it in the first register too, which reads as `void`, nor of one that ends with something in the
//! second register (`rdx`, `x1`, `r1`): that may be the other half of a result, a struct of 16 bytes or two values as
//! Rust returns them, or what some computation left there. A call may change both registers, so a caller that reads one
//! after the call, before anything writes it, reads the callee's result. One that uses the first and writes the second
//! without reading it takes a result of one register. A function called through pointers only stays as its own code
//! reads.

use std::collections::{BTreeMap, HashMap, HashSet};

use rampage_analysis::discover::{Program, XrefKind};
use rampage_arch::registers::{RegisterAccess, X86Registers, a64_access, gpr, x};
use rampage_arch::system_call::calls_system;
use rampage_arch::{Arch, Flow};
use rampage_decompiler::sleigh_decode::{DecodeStatus, DecodedInstruction, RegisterStorage, SleighDecoder, Varnode};
use rampage_decompiler::worker::WorkerOperation;
use rampage_loaders::{Binary, Format};

use crate::Project;

/// Call sites read for one function.
const MAX_SITES: usize = 64;
/// Places in the code read after one call.
const MAX_PLACES: usize = 256;
/// Callers looked at in turn, each returning the result of the one before, and functions a value is passed on through.
const MAX_DEPTH: usize = 3;
/// Instructions kept decoded.
const MAX_DECODED: usize = 1 << 16;

/// How an architecture returns a result of two registers.
struct Convention {
    /// The names of the registers.
    names: [&'static str; 2],
    /// Which arguments they hold in a call.
    arguments: [Option<usize>; 2],
}

fn convention(binary: &Binary) -> Option<Convention> {
    let (names, arguments) = match binary.arch {
        // The Windows x64 convention returns no more than one register holds.
        Arch::X86_64 if binary.format == Format::Pe => return None,
        Arch::X86_64 => (["RAX", "RDX"], [None, Some(2)]),
        Arch::X86 => (["EAX", "EDX"], [None, None]),
        Arch::Aarch64 => (["x0", "x1"], [Some(0), Some(1)]),
        Arch::Arm => (["r0", "r1"], [Some(0), Some(1)]),
        Arch::Riscv32 | Arch::Riscv64 => (["a0", "a1"], [Some(0), Some(1)]),
        Arch::PowerPc | Arch::PowerPc64 => (["r3", "r4"], [Some(0), Some(1)]),
        Arch::Mips | Arch::Mips64 => (["v0", "v1"], [None, None]),
        _ => return None,
    };
    Some(Convention { names, arguments })
}

/// `ResultRegister` operations for those of `functions` whose callers read a result, and `IgnoredResult` ones for those
/// whose callers take a result of one register.
pub(super) fn plan(project: &Project, functions: &[u64]) -> Vec<WorkerOperation> {
    let binary = &project.binary;
    let Some(Convention { names, arguments }) = convention(binary) else { return Vec::new() };
    let Ok(analysis) = project.analysis() else { return Vec::new() };
    let program = &analysis.program;
    let called = |&function: &u64| program.xrefs_to(function).iter().any(|xref| xref.kind != XrefKind::Data);
    if !functions.iter().any(called) {
        return Vec::new();
    }
    let mut kept = project.result_decoder.lock().unwrap_or_else(|poison| poison.into_inner());
    let Some(mut registers) = Registers::new(binary, names, &mut kept) else { return Vec::new() };
    let imports = rampage_analysis::functions::stub_names(binary).into_iter().collect();
    let mut reader = Reader {
        project,
        program,
        registers: &mut registers,
        arguments,
        imports,
        decoded: HashMap::new(),
        verdicts: HashMap::new(),
        taken: HashMap::new(),
    };
    let mut operations = Vec::new();
    for &address in functions {
        // What is known of one function never depends on which others were asked for.
        reader.verdicts.clear();
        reader.taken.clear();
        let verdict = reader.verdict(address, 0);
        for (_, name) in [(1, names[0]), (3, names[1])].iter().filter(|(bits, _)| verdict.read & bits == *bits) {
            operations.push(WorkerOperation::ResultRegister { address, register: (*name).to_owned() });
        }
        if verdict.read & 2 == 0 && verdict.one {
            operations.push(WorkerOperation::IgnoredResult { address, register: names[1].to_owned() });
        }
    }
    operations
}

/// Says which of the two registers an instruction reads and writes.
enum Registers<'a> {
    X86(X86Registers, Box<dyn rampage_arch::Disassembler>),
    Aarch64(Box<dyn rampage_arch::Disassembler>),
    /// By the instruction's p-code, for the others.
    Sleigh(&'a mut SleighDecoder, [RegisterStorage; 2]),
}

impl<'a> Registers<'a> {
    /// `kept` is the p-code decoder from the last time, which takes a while to load.
    fn new(binary: &Binary, names: [&str; 2], kept: &'a mut Option<SleighDecoder>) -> Option<Self> {
        let native = || rampage_arch::decoder(&binary.target()).ok();
        Some(match binary.arch {
            Arch::X86_64 => Self::X86(X86Registers::default(), native()?),
            Arch::Aarch64 => Self::Aarch64(native()?),
            _ => {
                if kept.is_none() {
                    *kept = crate::peripherals::emulation_setup(binary, "result").ok().map(|(decoder, _)| decoder);
                }
                let decoder = kept.as_mut()?;
                let [first, second] = names.map(|name| decoder.register(name));
                Self::Sleigh(decoder, [first?, second?])
            }
        })
    }

    fn decode(&mut self, bytes: &[u8], address: u64) -> Option<Instruction> {
        let native =
            |decoder: &mut dyn rampage_arch::Disassembler, access: RegisterAccess, [first, second]: [u64; 2]| {
                let insn = decoder.decode(bytes, address);
                let bits = |mask: u64| u8::from(mask & first != 0) | u8::from(mask & second != 0) << 1;
                (insn.len != 0 && insn.flow != Flow::Invalid).then(|| Instruction {
                    next: address + u64::from(insn.len),
                    flow: insn.flow,
                    conditional: false,
                    read: bits(access.reads),
                    written: bits(access.writes),
                    may_write: 0,
                    system: false,
                    saves: false,
                })
            };
        match self {
            Self::X86(registers, decoder) => {
                native(&mut **decoder, registers.access(bytes, address)?.1, [gpr(0), gpr(2)])
            }
            Self::Aarch64(decoder) => {
                native(&mut **decoder, a64_access(u32::from_le_bytes(*bytes.first_chunk()?))?, [x(0), x(1)])
            }
            Self::Sleigh(decoder, registers) => {
                let instruction = decoder.decode_instruction(&bytes[..bytes.len().min(16)], address);
                let valid = instruction.status == DecodeStatus::Valid && instruction.length != 0;
                valid.then(|| from_pcode(&instruction, registers))
            }
        }
    }
}

fn from_pcode(instruction: &DecodedInstruction, registers: &[RegisterStorage; 2]) -> Instruction {
    let mut found = Instruction {
        // With the instruction in the delay slot.
        next: instruction.address + u64::from(instruction.length.max(instruction.translated_extent)),
        flow: Flow::Next,
        conditional: false,
        read: 0,
        written: 0,
        may_write: 0,
        system: false,
        saves: instruction.mnemonic.starts_with("push") || instruction.mnemonic.starts_with("stmdb"),
    };
    let touched = |node: &Varnode| {
        let touches = |register: &RegisterStorage| {
            node.space == register.space
                && node.offset.is_some_and(|at| {
                    at < register.offset + u64::from(register.size) && register.offset < at + u64::from(node.size)
                })
        };
        u8::from(touches(&registers[0])) | u8::from(touches(&registers[1])) << 1
    };
    for op in &instruction.pcode {
        // `xor edx, edx` reads nothing.
        if !matches!(&op.inputs[..], [left, right] if left == right) {
            let own = found.written | found.may_write;
            found.read |= op.inputs.iter().fold(0, |bits, input| bits | touched(input)) & !own;
        }
        // A condition may skip the rest of the instruction.
        let written = if found.conditional { &mut found.may_write } else { &mut found.written };
        *written |= op.output.as_ref().map_or(0, touched);
        let target =
            op.inputs.first().filter(|input| input.space == instruction.code_space).and_then(|input| input.offset);
        match (op.name.as_str(), target) {
            // On to the next instruction, or within this one.
            ("CBRANCH", target) if target.is_none_or(|target| target == found.next) => found.conditional = true,
            ("BRANCH", None) => found.conditional = true,
            ("CBRANCH", Some(target)) => found.flow = Flow::ConditionalJump(target),
            ("BRANCH", Some(target)) => found.flow = Flow::Jump(target),
            ("CALL", Some(target)) => found.flow = Flow::Call(target),
            ("CALL" | "CALLIND", _) => found.flow = Flow::IndirectCall,
            ("BRANCHIND", _) => found.flow = Flow::IndirectJump,
            ("RETURN", _) => found.flow = Flow::Return,
            _ => {}
        }
    }
    found
}

/// What the callers of a function do with what it leaves in the registers.
#[derive(Debug, Clone, Copy)]
struct Verdict {
    /// Those some caller reads.
    read: u8,
    /// Where none reads the second one: whether that says that it holds no result.
    one: bool,
}

/// What code does with what the registers held before it. Bit 0 is the first one, bit 1 the second.
#[derive(Debug, Clone, Copy, Default)]
struct Use {
    read: u8,
    /// Still there at a return.
    returned: u8,
    /// Not known: a call through a pointer, a place that is not known, or too much code.
    unknown: u8,
}

/// An instruction, with the registers it reads and writes (`Use`).
#[derive(Debug, Clone, Copy)]
struct Instruction {
    next: u64,
    flow: Flow,
    /// Whether the next one may follow whatever `flow` says.
    conditional: bool,
    read: u8,
    written: u8,
    /// Those it writes under a condition.
    may_write: u8,
    /// It calls the kernel.
    system: bool,
    /// It saves registers on the stack.
    saves: bool,
}

struct Reader<'a> {
    project: &'a Project,
    program: &'a Program,
    registers: &'a mut Registers<'a>,
    arguments: [Option<usize>; 2],
    imports: HashMap<u64, String>,
    decoded: HashMap<u64, Option<Instruction>>,
    verdicts: HashMap<u64, Verdict>,
    taken: HashMap<u64, Use>,
}

impl Reader<'_> {
    fn decode(&mut self, address: u64) -> Option<Instruction> {
        if let Some(&instruction) = self.decoded.get(&address) {
            return instruction;
        }
        let instruction = self.decode_code(address);
        if self.decoded.len() >= MAX_DECODED {
            self.decoded.clear();
        }
        self.decoded.insert(address, instruction);
        instruction
    }

    fn decode_code(&mut self, address: u64) -> Option<Instruction> {
        let binary = &self.project.binary;
        let bytes = binary.code_from(address)?;
        let instruction = self.registers.decode(bytes, address)?;
        let system = calls_system(binary.arch, bytes, binary.big_endian, instruction.next - address == 2);
        Some(Instruction { system, ..instruction })
    }

    /// Has code read as at `address`, in a function or a discovered block.
    fn set_mode(&mut self, address: u64) {
        let binary = &self.project.binary;
        if let Registers::Sleigh(decoder, _) = &mut *self.registers
            && binary.has_code_modes()
        {
            let start = super::float_results::mode_start(self.project, address);
            let compressed = super::context::mode_at(&binary.target(), &self.program.code_modes, start);
            decoder.set_context_variable(
                if binary.arch == Arch::Arm { "TMode" } else { "ISA_MODE" },
                u32::from(compressed),
            );
        }
    }

    /// What the callers of `function` do with the registers.
    fn verdict(&mut self, function: u64, depth: usize) -> Verdict {
        if let Some(&verdict) = self.verdicts.get(&function) {
            return verdict;
        }
        if depth > MAX_DEPTH {
            return Verdict { read: 0, one: false };
        }
        // A cycle of callers says nothing new.
        self.verdicts.insert(function, Verdict { read: 0, one: true });
        let verdict = self.callers(function, depth);
        self.verdicts.insert(function, verdict);
        verdict
    }

    fn callers(&mut self, function: u64, depth: usize) -> Verdict {
        let program = self.program;
        let references = program.xrefs_to(function);
        let sites = references.iter().filter(|xref| xref.kind != XrefKind::Data).take(MAX_SITES);
        // Whether some caller takes the first register only, and whether all is known of every caller.
        let (mut one, mut any, mut all) = (false, false, true);
        let mut read = 0;
        let mut returning: BTreeMap<u64, u8> = BTreeMap::new();
        for site in sites {
            if program.is_noreturn_call(site.from) {
                continue;
            }
            any = true;
            let after = if site.kind == XrefKind::Call {
                self.set_mode(site.from);
                match self.decode(site.from) {
                    // One under a condition may not have run.
                    Some(call) if !call.conditional => self.follow(call.next, 3, depth),
                    _ => Use { unknown: 3, ..Use::default() },
                }
            } else {
                // A tail call: the result is the caller's. A loop back to the function's start is none.
                Use { returned: 3, ..Use::default() }
            };
            read |= after.read;
            if read == 3 {
                return Verdict { read, one: false };
            }
            if after.returned != 0 {
                match self.project.function_containing(site.from) {
                    Ok(Some(caller)) if caller != function => *returning.entry(caller).or_default() |= after.returned,
                    Ok(Some(_)) => {}
                    _ => all = false,
                }
            }
            one |= after.read & 1 != 0 && (after.returned | after.unknown) & 2 == 0;
            all &= after.unknown & 2 == 0;
        }
        for (caller, returned) in returning {
            let verdict = self.verdict(caller, depth + 1);
            read |= verdict.read & returned;
            all &= verdict.one || returned & 2 == 0;
        }
        Verdict { read, one: any && (one || all) }
    }

    /// What the function at `entry` does with what its caller left in the registers.
    fn takes(&mut self, entry: u64, depth: usize) -> Use {
        if let Some(name) = self.imports.get(&entry) {
            return import_takes(name, self.arguments);
        }
        if let Some(&taken) = self.taken.get(&entry) {
            return taken;
        }
        if depth > MAX_DEPTH {
            return Use { unknown: 3, ..Use::default() };
        }
        // One that calls itself says nothing new.
        self.taken.insert(entry, Use::default());
        let live = u8::from(self.arguments[0].is_some()) | u8::from(self.arguments[1].is_some()) << 1;
        // What a function does not touch is not its result.
        self.set_mode(entry);
        let taken = Use { returned: 0, ..self.follow(entry, live, depth) };
        self.taken.insert(entry, taken);
        taken
    }

    /// Follows every path from `start`, where the registers of `live` hold what is asked about.
    fn follow(&mut self, start: u64, live: u8, depth: usize) -> Use {
        let mut found = Use::default();
        let mut visited = HashSet::from([(start, live)]);
        let mut pending = vec![(start, live)];
        while let Some((address, mut live)) = pending.pop() {
            if visited.len() > MAX_PLACES {
                found.unknown |= live;
                break;
            }
            let Some(instruction) = self.decode(address) else {
                found.unknown |= live;
                continue;
            };
            // GCC pushes any registers to make room on the stack.
            let read =
                if instruction.saves && self.arguments[0].is_some() { &mut found.unknown } else { &mut found.read };
            *read |= instruction.read & live;
            live &= !(instruction.read | instruction.written);
            // What comes after it under the same condition reads what it wrote.
            found.unknown |= instruction.may_write & live;
            live &= !instruction.may_write;
            if instruction.system {
                found.unknown |= live;
                continue;
            }
            let mut follow = Vec::new();
            match instruction.flow {
                Flow::Next => follow.push(instruction.next),
                Flow::ConditionalJump(target) => follow.extend([instruction.next, target]),
                Flow::Jump(target) if !self.is_function(target) => follow.push(target),
                Flow::Call(target) | Flow::Jump(target) => {
                    let taken = self.takes(target, depth + 1);
                    self.set_mode(address);
                    // `g(f())` passes a result on in place. A function that saves all registers, as an unwinder does,
                    // reads the second one too.
                    found.read |= taken.read & live & 1;
                    found.unknown |= (taken.unknown | taken.read & 2) & live;
                }
                Flow::IndirectCall | Flow::IndirectJump => found.unknown |= live,
                Flow::Return => found.returned |= live,
                Flow::Halt | Flow::Invalid => {}
            }
            if instruction.conditional && !follow.contains(&instruction.next) {
                follow.push(instruction.next);
            }
            // Nothing is left to ask about where every register has been written.
            pending.extend(
                follow.into_iter().map(|next| (next, live)).filter(|&place| place.1 != 0 && visited.insert(place)),
            );
        }
        found
    }

    fn is_function(&self, address: u64) -> bool {
        self.imports.contains_key(&address) || self.program.function_at(address).is_some()
    }
}

/// What the C library's prototype for the import `name` says of the registers, which hold these `arguments`.
fn import_takes(name: &str, arguments: [Option<usize>; 2]) -> Use {
    let name = name.split('@').next().unwrap_or(name);
    let parameters = rampage_decompiler::c_prototype(name)
        .and_then(|prototype| Some(prototype.split_once('(')?.1.trim_end_matches([')', ';', ' ']).to_owned()));
    let is_float = |parameter: &str| {
        !parameter.contains('*')
            && parameter.split_whitespace().any(|word| word.starts_with("float") || word == "double")
    };
    // Which registers the parameters after a float are in depends on the convention.
    let parameters = parameters.filter(|list| !list.split(',').any(is_float));
    let mut taken = Use::default();
    for (bit, argument) in arguments.into_iter().enumerate() {
        let Some(argument) = argument else { continue };
        match parameters.as_deref() {
            Some(list) => match list.split(',').map(str::trim).nth(argument) {
                Some("..." | "void" | "") | None if list.contains("...") => taken.unknown |= 1 << bit,
                Some("void" | "") | None => {}
                Some(_) => taken.read |= 1 << bit,
            },
            None => taken.unknown |= 1 << bit,
        }
    }
    taken
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_library_prototype_says_how_many_registers_it_takes() {
        let taken = |name| {
            let taken = import_takes(name, [Some(0), Some(1)]);
            (taken.read, taken.unknown)
        };
        assert_eq!(taken("strlen@plt"), (1, 0));
        assert_eq!(taken("strcmp"), (3, 0));
        assert_eq!(taken("getpid"), (0, 0));
        assert_eq!(taken("ceilf"), (0, 3));
        // Its further arguments are any number.
        assert_eq!(taken("printf"), (1, 2));
        assert_eq!(taken("mixer_level"), (0, 3));
    }
}
