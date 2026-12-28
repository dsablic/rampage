//! What x86 code, 32-bit and (by the System V rules) 64-bit, may do from a function's entry on, which tells an entry from code in the middle of a
//! function. An entry's callee-saved registers hold its caller's values, so it only saves them until it has written
//! them; code inside a function reads its frame pointer and its variables in them. And an entry pops no more than it
//! pushed: the word above is its return address.

use iced_x86::{Decoder, DecoderOptions, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register};

/// The state of straight-line x86 code since an entry.
pub struct X86Entry {
    /// 64-bit code.
    wide: bool,
    /// The code never writes a callee-saved register it has not saved. Windows exception handlers may.
    strict: bool,
    /// The code has given back all the stack it took.
    closed: bool,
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

fn callee_saved(register: Register, wide: bool) -> u8 {
    match register.full_register() {
        Register::RBX => 1,
        Register::RBP => 2,
        Register::RSI if !wide => 4,
        Register::RDI if !wide => 8,
        Register::R12 => 16,
        Register::R13 => 32,
        Register::R14 => 64,
        Register::R15 => 128,
        _ => 0,
    }
}

/// The length of the padding at the start of `code`, as assemblers and linkers put between functions: one `nop` of any
/// length, `int3` or zero byte.
pub fn x86_padding(code: &[u8], wide: bool) -> Option<usize> {
    if code.first() == Some(&0) {
        return Some(1);
    }
    let instruction = Decoder::new(if wide { 64 } else { 32 }, code, DecoderOptions::NONE).decode();
    let destination = instruction.op0_register();
    let idle = match instruction.mnemonic() {
        Mnemonic::Nop | Mnemonic::Int3 => true,
        // `lea esi, [esi+0]` and `mov esi, esi`, the older forms. `mov edi, edi` starts a function.
        Mnemonic::Lea if !wide => {
            instruction.memory_base() == destination
                && instruction.memory_index() == Register::None
                && instruction.memory_displacement32() == 0
        }
        Mnemonic::Mov if !wide => destination == Register::ESI && instruction.op1_register() == Register::ESI,
        _ => false,
    };
    (idle && !instruction.is_invalid()).then(|| instruction.len())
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

impl X86Entry {
    pub fn new(wide: bool, strict: bool) -> Self {
        Self {
            wide,
            strict,
            closed: false,
            info: InstructionInfoFactory::new(),
            pushed: 0,
            written: 0,
            depth: Some(0),
            called: false,
            opened: false,
            proven: false,
        }
    }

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

    /// Whether a jump through a register here leaves the function: it has closed its frame.
    pub fn may_leave(&self) -> bool {
        self.closed && self.depth == Some(0)
    }

    /// Takes the instruction at the start of `bytes`; `callee` reads the code at an address.
    pub fn step<'a>(&mut self, bytes: &[u8], address: u64, callee: impl FnOnce(u64) -> Option<&'a [u8]>) -> EntryStep {
        let wide = self.wide;
        let instruction = Decoder::with_ip(if wide { 64 } else { 32 }, bytes, address, DecoderOptions::NONE).decode();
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
        // `xchg edx, ebx` saves one register in another, around a system call.
        if mnemonic == Mnemonic::Xchg && register(0) != Register::None && register(1) != Register::None {
            let (left, right) = (callee_saved(register(0), wide), callee_saved(register(1), wide));
            if (left == 0) != (right == 0) {
                self.written |= left | right;
                return EntryStep::Possible;
            }
        }
        let saved = if mnemonic == Mnemonic::Push { callee_saved(register(0), wide) } else { 0 };
        let unwritten = !self.written;
        let mut written = 0;
        for used in self.info.info(&instruction).used_registers() {
            let bit = callee_saved(used.register(), wide);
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
            let own = self.depth.is_none_or(|depth| (instruction.memory_displacement32() as i32 as i64) < depth);
            let stores = mnemonic == Mnemonic::Mov
                && own
                && instruction.op0_kind() == OpKind::Memory
                && instruction.memory_base().full_register() == Register::RSP
                && callee_saved(register(1), wide) == bit;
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
        let whole = |operand, wanted: Register| register(operand).full_register() == wanted;
        let frame = mnemonic == Mnemonic::Mov && whole(0, Register::RBP) && whole(1, Register::RSP);
        if frame && self.pushed & callee_saved(Register::RBP, wide) != 0 {
            // After a call, this is the prologue of the function behind one that never returns.
            if self.called {
                return EntryStep::PastEnd;
            }
            self.proven = true;
        }
        if self.strict && written & unwritten & !self.pushed != 0 {
            return EntryStep::Impossible;
        }
        if written & self.pushed != 0 && mnemonic != Mnemonic::Pop && !self.called {
            self.opened = true;
        }
        self.written |= written;
        if saved & unwritten != 0 {
            self.pushed |= saved;
        }
        // `call` to the next instruction pushes its address.
        if mnemonic == Mnemonic::Call
            && instruction.is_call_near()
            && instruction.near_branch_target() == instruction.next_ip()
        {
            self.depth = self.depth.map(|depth| depth + if wide { 8 } else { 4 });
            return EntryStep::Possible;
        }
        if matches!(mnemonic, Mnemonic::Call) {
            // A 64-bit function calls with its stack aligned to 16 bytes, of which its return address takes 8.
            if wide && self.depth.is_some_and(|depth| depth & 15 != 8) {
                return EntryStep::Impossible;
            }
            if !wide && instruction.is_call_near() && callee(instruction.near_branch_target()).is_some_and(builds_frame)
            {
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
        let before = self.depth;
        if instruction.is_stack_instruction() {
            let returns = matches!(instruction.mnemonic(), Mnemonic::Ret | Mnemonic::Iretd);
            if !returns {
                self.depth = self.depth.map(|depth| depth - i64::from(instruction.stack_pointer_increment()));
            }
        } else if instruction.op_count() > 0
            && instruction.op0_kind() == OpKind::Register
            && instruction.op0_register().full_register() == Register::RSP
            && !matches!(instruction.mnemonic(), Mnemonic::Cmp | Mnemonic::Test)
        {
            let immediate = instruction.op_count() == 2
                && matches!(
                    instruction.op1_kind(),
                    OpKind::Immediate8to32 | OpKind::Immediate32 | OpKind::Immediate8to64 | OpKind::Immediate32to64
                );
            self.depth = match instruction.mnemonic() {
                Mnemonic::Sub if immediate => self.depth.map(|depth| depth + instruction.immediate(1) as i64),
                Mnemonic::Add if immediate => self.depth.map(|depth| depth - instruction.immediate(1) as i64),
                _ => None,
            };
        }
        self.closed |= self.depth == Some(0) && before.is_some_and(|before| before > 0);
        if self.depth.is_some_and(|depth| depth < 0) { EntryStep::Impossible } else { EntryStep::Possible }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl X86Entry {
        /// Whether an entry could have run all of `code`.
        fn step_all(mut self, code: &[u8]) -> bool {
            let mut at = 0;
            while at < code.len() {
                let bits = if self.wide { 64 } else { 32 };
                let len = Decoder::new(bits, &code[at..], DecoderOptions::NONE).decode().len();
                if self.step(&code[at..], 0x1000 + at as u64, |_| None) != EntryStep::Possible {
                    return false;
                }
                at += len;
            }
            true
        }
    }

    /// The state after `code`, and what the last instruction taken was.
    fn run(code: &[u8]) -> (X86Entry, EntryStep) {
        let mut entry = X86Entry::new(false, false);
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
    fn a_64_bit_entry_calls_with_its_stack_aligned() {
        let possible = |code: &[u8]| X86Entry::new(true, true).step_all(code);
        // push rax; call +9
        assert!(possible(&[0x50, 0xe8, 9, 0, 0, 0]));
        // call +9, and sub rsp, 16; call +9
        assert!(!possible(&[0xe8, 9, 0, 0, 0]) && !possible(&[0x48, 0x83, 0xec, 0x10, 0xe8, 9, 0, 0, 0]));
        // mov eax, [rsi]; mov eax, [rbx]; mov rdi, r12; add rsp, 8: only the first uses what an entry has.
        assert!(possible(&[0x8b, 0x06]));
        assert!(!possible(&[0x8b, 0x03]) && !possible(&[0x4c, 0x89, 0xe7]) && !possible(&[0x48, 0x83, 0xc4, 0x08]));
    }

    #[test]
    fn an_elf_entry_saves_what_it_writes() {
        let run = |code: &[u8]| X86Entry::new(false, true).step_all(code);
        // mov esi, eax: a C++ landing pad. push esi; mov esi, eax
        assert!(!run(&[0x89, 0xc6]) && run(&[0x56, 0x89, 0xc6]));
        // mov edx, 5; xchg edx, ebx; int 80h; xchg edx, ebx; ret
        assert!(run(&[0xba, 5, 0, 0, 0, 0x87, 0xda, 0xcd, 0x80, 0x87, 0xda, 0xc3]));
        // push ebx; sub esp, 8; call +0; pop ebx; add esp, 8; pop ebx, and one pop more
        let code = [0x53, 0x83, 0xec, 8, 0xe8, 0, 0, 0, 0, 0x5b, 0x83, 0xc4, 8, 0x5b, 0x5b];
        assert!(run(&code[..14]) && !run(&code));
    }

    #[test]
    fn a_function_leaves_by_a_register_once_its_frame_is_closed() {
        let leaves = |code: &[u8]| {
            let mut entry = X86Entry::new(true, true);
            let mut at = 0;
            while at < code.len() {
                assert_eq!(entry.step(&code[at..], at as u64, |_| None), EntryStep::Possible);
                at += Decoder::new(64, &code[at..], DecoderOptions::NONE).decode().len();
            }
            entry.may_leave()
        };
        // push rax; and add rsp, 8
        assert!(!leaves(&[]) && !leaves(&[0x50]) && leaves(&[0x50, 0x48, 0x83, 0xc4, 8]));
    }

    #[test]
    fn padding_is_what_does_nothing() {
        // nop; nop word ptr cs:[rax+rax+0]; int3
        assert_eq!(x86_padding(&[0x90, 0xc3], true), Some(1));
        assert_eq!(x86_padding(&[0x66, 0x2e, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0], true), Some(10));
        assert_eq!(x86_padding(&[0xcc], false), Some(1));
        // lea esi, [esi+0]; mov esi, esi; mov edi, edi; endbr64; ret
        assert_eq!(x86_padding(&[0x8d, 0x76, 0x00], false), Some(3));
        assert_eq!(x86_padding(&[0x89, 0xf6], false), Some(2));
        assert_eq!(x86_padding(&[0x8b, 0xff], false), None);
        assert_eq!(x86_padding(&[0xf3, 0x0f, 0x1e, 0xfa], true), None);
        assert_eq!(x86_padding(&[0xc3], true), None);
    }

    #[test]
    fn a_call_that_does_not_return_ends_the_code() {
        // push 3; call +9; push ebp; mov ebp, esp
        assert_eq!(run(&[0x6a, 0x03, 0xe8, 9, 0, 0, 0, 0x55, 0x8b, 0xec]).1, EntryStep::PastEnd);
        // push 3; call +9; int3
        assert_eq!(run(&[0x6a, 0x03, 0xe8, 9, 0, 0, 0, 0xcc]).1, EntryStep::PastEnd);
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
