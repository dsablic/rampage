//! What 32-bit x86 code may do from a function's entry on, which tells an entry from code in the middle of a
//! function. An entry's callee-saved registers hold its caller's values, so it only saves them until it has written
//! them; code inside a function reads its frame pointer and its variables in them. And an entry pops no more than it
//! pushed: the word above is its return address.

use iced_x86::{Decoder, DecoderOptions, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register};

/// The state of straight-line 32-bit x86 code since an entry.
pub struct X86Entry {
    info: InstructionInfoFactory,
    /// Callee-saved registers pushed, and written, as bits of [`callee_saved`].
    pushed: u8,
    written: u8,
    /// Bytes pushed and not popped; `None` once something may have changed it unseen.
    depth: Option<i64>,
    called: bool,
    opened: bool,
    proven: bool,
}

/// Whether an entry could have run an instruction, and whether the code may go on after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryStep {
    Possible,
    /// Padding or another function's prologue: the call before it did not return.
    PastEnd,
    Impossible,
}

/// Instructions of a callee read to tell whether it builds its caller's frame.
const FRAME_HELPER_INSTRUCTIONS: usize = 4;

fn callee_saved(register: Register) -> u8 {
    match register.full_register32() {
        Register::EBX => 1,
        Register::EBP => 2,
        Register::ESI => 4,
        Register::EDI => 8,
        _ => 0,
    }
}

/// `push dword ptr fs:[0]`, which links an exception handler.
fn links_handler(instruction: &Instruction) -> bool {
    instruction.mnemonic() == Mnemonic::Push
        && instruction.op0_kind() == OpKind::Memory
        && instruction.memory_segment() == Register::FS
        && instruction.memory_base() == Register::None
        && instruction.memory_displacement32() == 0
}

/// Whether `code`, a callee's, builds the frame of the function that calls it, as `__SEH_prolog4` and
/// `__EH_prolog3` do: it links an exception handler before anything else.
fn builds_frame(code: &[u8]) -> bool {
    let mut decoder = Decoder::new(32, code, DecoderOptions::NONE);
    for _ in 0..FRAME_HELPER_INSTRUCTIONS {
        let instruction = decoder.decode();
        if links_handler(&instruction) {
            return true;
        }
        if instruction.mnemonic() != Mnemonic::Push {
            return false;
        }
    }
    false
}

impl Default for X86Entry {
    fn default() -> Self {
        Self {
            info: InstructionInfoFactory::new(),
            pushed: 0,
            written: 0,
            depth: Some(0),
            called: false,
            opened: false,
            proven: false,
        }
    }
}

impl X86Entry {
    /// Whether the code has saved a callee-saved register and then used it for its own.
    pub fn opened(&self) -> bool {
        self.opened
    }

    /// Whether the code has made its own frame (`push ebp; mov ebp, esp`, or a call to a helper that does), which
    /// nothing but an entry does.
    pub fn proven(&self) -> bool {
        self.proven
    }

    /// Whether the return address is on top of the stack, as far as the code tells.
    pub fn may_return(&self) -> bool {
        self.depth.is_none_or(|depth| depth == 0) || self.called
    }

    /// Takes the instruction at the start of `bytes`; `callee` reads the code at an address.
    pub fn step<'a>(&mut self, bytes: &[u8], address: u64, callee: impl FnOnce(u64) -> Option<&'a [u8]>) -> EntryStep {
        let instruction = Decoder::with_ip(32, bytes, address, DecoderOptions::NONE).decode();
        if instruction.is_invalid() {
            return EntryStep::Impossible;
        }
        let mnemonic = instruction.mnemonic();
        if mnemonic == Mnemonic::Int3 {
            return if self.called { EntryStep::PastEnd } else { EntryStep::Impossible };
        }
        let register = |operand| {
            if instruction.op_kind(operand) == OpKind::Register {
                instruction.op_register(operand)
            } else {
                Register::None
            }
        };
        // `mov edi, edi`, which leaves room for a hot patch.
        if mnemonic == Mnemonic::Mov && register(0) == register(1) && register(0) != Register::None {
            return EntryStep::Possible;
        }
        let saved = if mnemonic == Mnemonic::Push { callee_saved(register(0)) } else { 0 };
        let unwritten = !self.written;
        let mut written = 0;
        for used in self.info.info(&instruction).used_registers() {
            let bit = callee_saved(used.register());
            if bit == 0 {
                continue;
            }
            let (reads, writes) = match used.access() {
                OpAccess::Read | OpAccess::CondRead => (true, false),
                OpAccess::Write => (false, true),
                OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite => (true, true),
                _ => (false, false),
            };
            // `mov [esp+n], esi` saves the register as `push esi` does, in the stack the code has taken: above it lie
            // the return address and the caller's frame.
            let own = self.depth.is_none_or(|depth| i64::from(instruction.memory_displacement32() as i32) < depth);
            let stores = mnemonic == Mnemonic::Mov
                && own
                && instruction.op0_kind() == OpKind::Memory
                && instruction.memory_base() == Register::ESP
                && callee_saved(register(1)) == bit;
            if reads && bit & unwritten != 0 && saved != bit && !stores {
                return EntryStep::Impossible;
            }
            if stores && bit & unwritten != 0 {
                self.pushed |= bit;
            }
            if writes {
                written |= bit;
            }
        }
        let frame = mnemonic == Mnemonic::Mov && register(0) == Register::EBP && register(1) == Register::ESP;
        if frame && self.pushed & callee_saved(Register::EBP) != 0 {
            // After a call, this is the prologue of the function behind one that never returns.
            if self.called {
                return EntryStep::PastEnd;
            }
            self.proven = true;
        }
        if written & self.pushed != 0 && mnemonic != Mnemonic::Pop && !self.called {
            self.opened = true;
        }
        self.written |= written;
        if saved & unwritten != 0 {
            self.pushed |= saved;
        }
        if matches!(mnemonic, Mnemonic::Call) {
            if instruction.is_call_near() && callee(instruction.near_branch_target()).is_some_and(builds_frame) {
                if !self.called {
                    self.proven = true;
                }
                self.written = u8::MAX;
            }
            self.called = true;
            // `mov eax, 1000h; call __chkstk` moves the stack pointer too.
            self.depth = self.depth.filter(|&depth| depth > 0);
            return EntryStep::Possible;
        }
        self.move_stack(&instruction)
    }

    fn move_stack(&mut self, instruction: &Instruction) -> EntryStep {
        if instruction.is_stack_instruction() {
            let returns = matches!(instruction.mnemonic(), Mnemonic::Ret | Mnemonic::Iretd);
            if !returns {
                self.depth = self.depth.map(|depth| depth - i64::from(instruction.stack_pointer_increment()));
            }
        } else if instruction.op_count() > 0
            && instruction.op0_kind() == OpKind::Register
            && instruction.op0_register() == Register::ESP
            && !matches!(instruction.mnemonic(), Mnemonic::Cmp | Mnemonic::Test)
        {
            let immediate = instruction.op_count() == 2
                && matches!(instruction.op1_kind(), OpKind::Immediate8to32 | OpKind::Immediate32);
            self.depth = match instruction.mnemonic() {
                Mnemonic::Sub if immediate => {
                    self.depth.map(|depth| depth + i64::from(instruction.immediate32() as i32))
                }
                Mnemonic::Add if immediate => {
                    self.depth.map(|depth| depth - i64::from(instruction.immediate32() as i32))
                }
                _ => None,
            };
        }
        if self.depth.is_some_and(|depth| depth < 0) { EntryStep::Impossible } else { EntryStep::Possible }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The state after `code`, and what the last instruction taken was.
    fn run(code: &[u8]) -> (X86Entry, EntryStep) {
        let mut entry = X86Entry::default();
        let mut at = 0;
        while at < code.len() {
            let len = Decoder::new(32, &code[at..], DecoderOptions::NONE).decode().len();
            let step = entry.step(&code[at..], 0x1000 + at as u64, |_| None);
            if step != EntryStep::Possible {
                return (entry, step);
            }
            at += len;
        }
        (entry, EntryStep::Possible)
    }

    #[test]
    fn a_frame_proves_an_entry() {
        // mov edi, edi; push ebp; mov ebp, esp
        let (entry, step) = run(&[0x8b, 0xff, 0x55, 0x8b, 0xec]);
        assert!(step == EntryStep::Possible && entry.proven());
        // push esi; mov esi, [esp+8]
        let (entry, _) = run(&[0x56, 0x8b, 0x74, 0x24, 0x08]);
        assert!(entry.opened() && !entry.proven());
    }

    #[test]
    fn code_inside_a_function_reads_what_an_entry_cannot() {
        // mov esp, [ebp-18h]: an `__except` block.
        assert_eq!(run(&[0x8b, 0x65, 0xe8]).1, EntryStep::Impossible);
        // push esi; mov eax, [esi]: an argument, not a save.
        assert_eq!(run(&[0x56, 0x8b, 0x06]).1, EntryStep::Impossible);
        // xor eax, eax; pop esi; ret: an epilogue.
        assert_eq!(run(&[0x33, 0xc0, 0x5e, 0xc3]).1, EntryStep::Impossible);
        // mov [esp+1Ch], edi: a spill into the frame of the function around it, but a save in a frame of its own.
        assert_eq!(run(&[0x89, 0x7c, 0x24, 0x1c]).1, EntryStep::Impossible);
        assert_eq!(run(&[0x83, 0xec, 0x20, 0x89, 0x7c, 0x24, 0x1c]).1, EntryStep::Possible);
        // xor esi, esi writes the register whatever it held.
        assert_eq!(run(&[0x33, 0xf6]).1, EntryStep::Possible);
    }

    #[test]
    fn a_call_that_does_not_return_ends_the_code() {
        // push 3; call +0; push ebp; mov ebp, esp
        assert_eq!(run(&[0x6a, 0x03, 0xe8, 0, 0, 0, 0, 0x55, 0x8b, 0xec]).1, EntryStep::PastEnd);
        // push 3; call +0; int3
        assert_eq!(run(&[0x6a, 0x03, 0xe8, 0, 0, 0, 0, 0xcc]).1, EntryStep::PastEnd);
    }

    #[test]
    fn a_helper_that_links_a_handler_builds_the_frame() {
        // __SEH_prolog4: push handler; push dword ptr fs:[0]
        assert!(builds_frame(&[0x68, 0, 0x10, 0x40, 0, 0x64, 0xff, 0x35, 0, 0, 0, 0]));
        // __EH_prolog3: push eax; push dword ptr fs:[0]
        assert!(builds_frame(&[0x50, 0x64, 0xff, 0x35, 0, 0, 0, 0]));
        assert!(!builds_frame(&[0x55, 0x8b, 0xec, 0x5d, 0xc3]));
    }
}
