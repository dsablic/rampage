//! Where each corpus processor's calling convention puts a declared signature's parameters.
//!
//! A decompiled parameter has a storage (a register or stack word), not a declared identity, so telling a dropped
//! parameter from an invented one needs the declared ones' storage. `argument-truth` checks what is computed here
//! against the registers clang's machine code names for each parameter.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use super::Processor;

/// One argument register or stack word. The index counts registers of the bank in argument order: `r0` is the first
/// integer register (`rdi`, `x0`, `a0`); `f0` is the first float register, in single-precision halves on 32-bit
/// ARM and MIPS; `s0` is the first stack word of the caller's argument area.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub struct Slot {
    pub bank: Bank,
    pub index: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Bank {
    Integer,
    Float,
    Stack,
}

impl Slot {
    pub fn integer(index: u32) -> Slot {
        Slot { bank: Bank::Integer, index }
    }

    pub fn float(index: u32) -> Slot {
        Slot { bank: Bank::Float, index }
    }

    pub fn stack(index: u32) -> Slot {
        Slot { bank: Bank::Stack, index }
    }
}

impl fmt::Display for Slot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bank = match self.bank {
            Bank::Integer => 'r',
            Bank::Float => 'f',
            Bank::Stack => 's',
        };
        write!(f, "{bank}{}", self.index)
    }
}

impl From<Slot> for String {
    fn from(slot: Slot) -> String {
        slot.to_string()
    }
}

impl TryFrom<String> for Slot {
    type Error = String;

    fn try_from(text: String) -> Result<Slot, String> {
        text.parse()
    }
}

impl FromStr for Slot {
    type Err = String;

    fn from_str(text: &str) -> Result<Slot, String> {
        let error = || format!("{text:?} is not an argument slot");
        let bank = match text.chars().next() {
            Some('r') => Bank::Integer,
            Some('f') => Bank::Float,
            Some('s') => Bank::Stack,
            _ => return Err(error()),
        };
        Ok(Slot { bank, index: text[1..].parse().map_err(|_| error())? })
    }
}

/// A declared type as far as argument passing needs it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Layout {
    pub size: u64,
    pub align: u64,
    /// A struct, class or union passed by value.
    pub aggregate: bool,
    /// Every scalar in it: offset, size and whether it is floating point.
    pub leaves: Vec<(u64, u64, bool)>,
}

impl Layout {
    pub fn scalar(size: u64, float: bool) -> Layout {
        Layout { size, align: size.max(1), aggregate: false, leaves: vec![(0, size, float)] }
    }

    fn is_float(&self) -> bool {
        !self.aggregate && self.leaves.iter().all(|leaf| leaf.2) && !self.leaves.is_empty()
    }

    /// The element size and count of a homogeneous float aggregate (one to four floats of one size) or a scalar.
    fn homogeneous(&self) -> Option<(u64, u32)> {
        let first = self.leaves.first()?;
        let uniform = self.leaves.iter().all(|leaf| leaf.2 && leaf.1 == first.1);
        (uniform && self.leaves.len() <= 4).then_some((first.1, self.leaves.len() as u32))
    }
}

/// How a function returns its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultPlace {
    Registers,
    /// Through a pointer the caller passes in this register.
    Hidden(Slot),
}

fn result_place(processor: Processor, result: &Layout) -> ResultPlace {
    if !result.aggregate {
        return ResultPlace::Registers;
    }
    let hidden = ResultPlace::Hidden(Slot::integer(0));
    match processor {
        Processor::X86_64 if result.size > 16 => hidden,
        Processor::Aarch64 if result.size > 16 && result.homogeneous().is_none() => {
            ResultPlace::Hidden(Slot::integer(8))
        }
        Processor::ArmHard | Processor::ThumbHard if result.homogeneous().is_some() => ResultPlace::Registers,
        Processor::ArmHard | Processor::ThumbHard | Processor::ThumbSoft if result.size > 4 => hidden,
        Processor::Mips32 => hidden,
        _ => ResultPlace::Registers,
    }
}

/// The slots of each parameter, in order, and where the result goes. `variadic` functions pass their fixed
/// parameters by the base convention: 32-bit ARM and MIPS then use no float registers.
pub fn assign(
    processor: Processor,
    parameters: &[Layout],
    result: &Layout,
    variadic: bool,
) -> (ResultPlace, Vec<Vec<Slot>>) {
    let place = result_place(processor, result);
    let hidden_first = place == ResultPlace::Hidden(Slot::integer(0));
    let slots = match processor {
        Processor::X86_64 => sysv(parameters, u32::from(hidden_first)),
        Processor::Aarch64 => aapcs64(parameters),
        Processor::ArmHard | Processor::ThumbHard => aapcs32(parameters, u32::from(hidden_first), !variadic),
        Processor::ThumbSoft => aapcs32(parameters, u32::from(hidden_first), false),
        Processor::Mips32 => o32(parameters, u32::from(hidden_first), !variadic),
    };
    (place, slots)
}

/// The slots of the scalars a variadic call passes after the fixed parameters, which take `fixed` (a hidden result
/// pointer included). `wide` marks a 64-bit scalar and `float` a floating-point one.
pub fn assign_extra(processor: Processor, fixed: &[Slot], extra: &[(bool, bool)]) -> Vec<Vec<Slot>> {
    let used = |bank: Bank| fixed.iter().filter(|slot| slot.bank == bank).map(|slot| slot.index + 1).max().unwrap_or(0);
    let (mut integers, mut floats, mut next) = (used(Bank::Integer), used(Bank::Float), used(Bank::Stack));
    if processor.word() == 8 {
        let registers = if processor == Processor::X86_64 { 6 } else { 8 };
        let place = |&(_, float): &(bool, bool)| {
            let (counter, limit, slot): (&mut u32, u32, fn(u32) -> Slot) =
                if float { (&mut floats, 8, Slot::float) } else { (&mut integers, registers, Slot::integer) };
            if *counter < limit {
                *counter += 1;
                return vec![slot(*counter - 1)];
            }
            stack(&mut next, 1, 1)
        };
        return extra.iter().map(place).collect();
    }
    // One run of words, the first four in the core registers. The o32 argument area numbers those four too.
    let first_stack = if processor == Processor::Mips32 { 4 } else { 0 };
    let mut word = if next > first_stack { next - first_stack + 4 } else { integers };
    let place = |&(wide, _): &(bool, bool)| {
        let count = if wide { 2 } else { 1 };
        word = word.next_multiple_of(count);
        word += count;
        let slot = |index| if index < 4 { Slot::integer(index) } else { Slot::stack(index - 4 + first_stack) };
        (word - count..word).map(slot).collect()
    };
    extra.iter().map(place).collect()
}

/// `count` stack words after rounding the next one up to `align` words.
fn stack(next: &mut u32, count: u32, align: u32) -> Vec<Slot> {
    *next = next.next_multiple_of(align.max(1));
    let first = *next;
    *next += count;
    (first..*next).map(Slot::stack).collect()
}

fn words(bytes: u64, word: u64) -> u32 {
    bytes.div_ceil(word) as u32
}

fn sysv(parameters: &[Layout], used: u32) -> Vec<Vec<Slot>> {
    let (mut integers, mut floats, mut next) = (used, 0, 0);
    let mut place = |layout: &Layout| {
        let eightbytes = words(layout.size, 8);
        let in_memory = layout.size > 16 || layout.is_float() && layout.size > 8;
        if !in_memory {
            let float = |index: u32| {
                let range = u64::from(index) * 8..u64::from(index + 1) * 8;
                layout.leaves.iter().filter(|leaf| range.contains(&leaf.0)).all(|leaf| leaf.2)
            };
            let wanted_floats = (0..eightbytes).filter(|&index| float(index)).count() as u32;
            let wanted_integers = eightbytes - wanted_floats;
            if integers + wanted_integers <= 6 && floats + wanted_floats <= 8 {
                return (0..eightbytes)
                    .map(|index| {
                        let (counter, slot): (&mut u32, fn(u32) -> Slot) =
                            if float(index) { (&mut floats, Slot::float) } else { (&mut integers, Slot::integer) };
                        *counter += 1;
                        slot(*counter - 1)
                    })
                    .collect();
            }
        }
        stack(&mut next, eightbytes, (layout.align / 8) as u32)
    };
    parameters.iter().map(&mut place).collect()
}

fn aapcs64(parameters: &[Layout]) -> Vec<Vec<Slot>> {
    let (mut integers, mut floats, mut next) = (0, 0, 0);
    let mut place = |layout: &Layout| {
        if let Some((_, count)) = layout.homogeneous() {
            if floats + count <= 8 {
                floats += count;
                return (floats - count..floats).map(Slot::float).collect();
            }
            floats = 8;
            return stack(&mut next, words(layout.size, 8), (layout.align / 8) as u32);
        }
        // A larger aggregate is copied and passed by address.
        let count = if layout.size > 16 { 1 } else { words(layout.size, 8) };
        if integers + count <= 8 {
            integers += count;
            return (integers - count..integers).map(Slot::integer).collect();
        }
        integers = 8;
        stack(&mut next, count, 1)
    };
    parameters.iter().map(&mut place).collect()
}

fn aapcs32(parameters: &[Layout], used: u32, float_registers: bool) -> Vec<Vec<Slot>> {
    let (mut core, mut next) = (used, 0);
    let mut free = [float_registers; 16];
    let mut place = |layout: &Layout| {
        let align = if layout.align >= 8 { 2 } else { 1 };
        if float_registers && let Some((size, count)) = layout.homogeneous() {
            let unit = (size / 4) as usize;
            let length = unit * count as usize;
            let start = (0..=16 - length).step_by(unit).find(|&start| free[start..start + length].iter().all(|f| *f));
            if let Some(start) = start {
                free[start..start + length].fill(false);
                return (start..start + length).map(|index| Slot::float(index as u32)).collect();
            }
            free.fill(false);
            return stack(&mut next, length as u32, align);
        }
        let count = words(layout.size, 4);
        core = core.next_multiple_of(align);
        if core + count <= 4 {
            core += count;
            return (core - count..core).map(Slot::integer).collect();
        }
        if core < 4 && next == 0 {
            // Split between the last core registers and the stack.
            let mut slots: Vec<Slot> = (core..4).map(Slot::integer).collect();
            slots.extend(stack(&mut next, count - (4 - core), 1));
            core = 4;
            return slots;
        }
        core = 4;
        stack(&mut next, count, align)
    };
    parameters.iter().map(&mut place).collect()
}

/// The o32 argument area has a word for every argument, the first four of which travel in `$a0`-`$a3`; leading floats
/// (at most two) travel in `$f12` and `$f14` instead, still taking their words.
fn o32(parameters: &[Layout], used: u32, float_registers: bool) -> Vec<Vec<Slot>> {
    let mut word = used;
    let mut leading_floats = if float_registers && used == 0 { 0 } else { 2 };
    let mut place = |layout: &Layout| {
        let count = words(layout.size, 4);
        word = word.next_multiple_of(if layout.align >= 8 { 2 } else { 1 });
        let first = word;
        word += count;
        if layout.is_float() && leading_floats < 2 {
            leading_floats += 1;
            let start = (leading_floats - 1) * 2;
            return (start..start + count).map(Slot::float).collect();
        }
        leading_floats = 2;
        (first..word).map(|index| if index < 4 { Slot::integer(index) } else { Slot::stack(index) }).collect()
    };
    parameters.iter().map(&mut place).collect()
}

/// The slot of a register by the name clang's machine code gives it; empty for one that holds no argument.
pub fn register_slots(processor: Processor, name: &str) -> Vec<Slot> {
    let numbered = |prefix: &str| name.strip_prefix(prefix).and_then(|digits| digits.parse::<u32>().ok());
    match processor {
        Processor::X86_64 => {
            const NAMES: [[&str; 4]; 6] = [
                ["rdi", "edi", "di", "dil"],
                ["rsi", "esi", "si", "sil"],
                ["rdx", "edx", "dx", "dl"],
                ["rcx", "ecx", "cx", "cl"],
                ["r8", "r8d", "r8w", "r8b"],
                ["r9", "r9d", "r9w", "r9b"],
            ];
            let integer = NAMES.iter().position(|names| names.contains(&name)).map(|index| Slot::integer(index as u32));
            integer.or_else(|| numbered("xmm").map(Slot::float)).into_iter().collect()
        }
        Processor::Aarch64 => {
            let integer = numbered("x").or_else(|| numbered("w")).map(Slot::integer);
            let float = || ["s", "d", "q"].iter().find_map(|prefix| numbered(prefix)).map(Slot::float);
            integer.or_else(float).into_iter().collect()
        }
        Processor::ArmHard | Processor::ThumbHard | Processor::ThumbSoft => {
            if let Some(index) = numbered("r") {
                vec![Slot::integer(index)]
            } else if let Some(index) = numbered("s") {
                vec![Slot::float(index)]
            } else if let Some(index) = numbered("d") {
                vec![Slot::float(index * 2), Slot::float(index * 2 + 1)]
            } else {
                Vec::new()
            }
        }
        Processor::Mips32 => {
            if let Some(index) = numbered("a") {
                vec![Slot::integer(index)]
            } else if let Some(index @ 12..=15) = numbered("f") {
                vec![Slot::float(index - 12)]
            } else if let Some(index @ 6..=7) = numbered("d") {
                vec![Slot::float(index * 2 - 12), Slot::float(index * 2 - 11)]
            } else {
                Vec::new()
            }
        }
    }
}

/// The slots a decompiled parameter's storage covers, from its Sleigh address space, offset and size: the register
/// layout of the bundled processor specifications. `None` for storage that is no argument register or stack word.
pub fn storage_slots(processor: Processor, space: &str, offset: u64, size: u64) -> Option<Vec<Slot>> {
    let word = processor.word();
    let covered = |first: u64, stride: u64, limit: u64, slot: fn(u32) -> Slot| {
        let start = offset.checked_sub(first)? / stride;
        let end = (offset - first + size.max(1)).div_ceil(stride);
        (start < limit).then(|| (start as u32..end.min(limit) as u32).map(slot).collect::<Vec<_>>())
    };
    match space {
        "stack" => {
            // The return address sits below the first x86-64 stack argument.
            let first = if processor == Processor::X86_64 { 8 } else { 0 };
            covered(first, word, u64::from(u32::MAX), Slot::stack)
        }
        "register" => match processor {
            Processor::X86_64 => {
                const OFFSETS: [u64; 6] = [0x38, 0x30, 0x10, 0x08, 0x80, 0x88];
                let integer = OFFSETS.iter().position(|&register| (register..register + 8).contains(&offset));
                integer
                    .map(|index| vec![Slot::integer(index as u32)])
                    .or_else(|| covered(0x1200, 0x40, 16, Slot::float).map(|slots| slots[..1].to_vec()))
            }
            Processor::Aarch64 => {
                covered(0x4000, 8, 9, Slot::integer).or_else(|| covered(0x5000, 0x20, 8, Slot::float))
            }
            Processor::ArmHard | Processor::ThumbHard | Processor::ThumbSoft => {
                covered(0x20, 4, 4, Slot::integer).or_else(|| covered(0x300, 4, 16, Slot::float))
            }
            Processor::Mips32 => {
                // Big-endian: the registers of an even/odd pair are swapped so that the pair reads as one double.
                let float = |index: u32| Slot::float(index ^ 1);
                covered(0x10, 4, 4, Slot::integer).or_else(|| covered(0x1000 + 12 * 4, 4, 4, float))
            }
        },
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn int() -> Layout {
        Layout::scalar(4, false)
    }
    fn wide() -> Layout {
        Layout::scalar(8, false)
    }
    fn float() -> Layout {
        Layout::scalar(4, true)
    }
    fn double() -> Layout {
        Layout::scalar(8, true)
    }

    fn slots(processor: Processor, parameters: &[Layout], variadic: bool) -> String {
        let (_, slots) = assign(processor, parameters, &Layout::default(), variadic);
        let join = |slots: &Vec<Slot>| slots.iter().map(Slot::to_string).collect::<Vec<_>>().join("+");
        slots.iter().map(join).collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn mixed_parameters_go_where_each_convention_puts_them() {
        let mixed = [int(), float(), double(), int()];
        assert_eq!(slots(Processor::X86_64, &mixed, false), "r0 f0 f1 r1");
        assert_eq!(slots(Processor::Aarch64, &mixed, false), "r0 f0 f1 r1");
        // The double skips s1, which stays free.
        assert_eq!(slots(Processor::ArmHard, &mixed, false), "r0 f0 f2+f3 r1");
        assert_eq!(slots(Processor::ThumbSoft, &mixed, false), "r0 r1 r2+r3 s0");
        // An integer first leaves no float registers under o32.
        assert_eq!(slots(Processor::Mips32, &mixed, false), "r0 r1 r2+r3 s4");
        assert_eq!(slots(Processor::Mips32, &[double(), float(), int()], false), "f0+f1 f2 r3");
        assert_eq!(slots(Processor::ArmHard, &mixed, true), "r0 r1 r2+r3 s0");
    }

    #[test]
    fn wide_values_take_aligned_pairs_and_late_floats_back_fill() {
        assert_eq!(slots(Processor::ArmHard, &[int(), wide()], false), "r0 r2+r3");
        assert_eq!(slots(Processor::ArmHard, &[int(), wide(), int()], false), "r0 r2+r3 s0");
        assert_eq!(slots(Processor::Mips32, &[int(), wide(), int()], false), "r0 r2+r3 s4");
        assert_eq!(slots(Processor::ArmHard, &[float(), double(), float()], false), "f0 f2+f3 f1");
    }

    #[test]
    fn variadic_extras_follow_the_fixed_parameters() {
        let slots = |processor, fixed: &[Slot]| {
            let slots = assign_extra(processor, fixed, &[(false, false), (true, true), (false, false)]);
            let join = |slots: &Vec<Slot>| slots.iter().map(Slot::to_string).collect::<Vec<_>>().join("+");
            slots.iter().map(join).collect::<Vec<_>>().join(" ")
        };
        let fixed = [Slot::integer(0), Slot::integer(1)];
        assert_eq!(slots(Processor::X86_64, &fixed), "r2 f0 r3");
        assert_eq!(slots(Processor::Aarch64, &fixed), "r2 f0 r3");
        // The double skips r3.
        assert_eq!(slots(Processor::ThumbSoft, &fixed), "r2 s0+s1 s2");
        assert_eq!(slots(Processor::Mips32, &fixed), "r2 s4+s5 s6");
        assert_eq!(slots(Processor::ArmHard, &fixed[..1]), "r1 r2+r3 s0");
    }

    #[test]
    fn large_results_are_returned_through_a_hidden_pointer() {
        let big = Layout { size: 24, align: 4, aggregate: true, leaves: (0..6).map(|i| (i * 4, 4, true)).collect() };
        let place = |processor| assign(processor, &[int()], &big, false);
        assert_eq!(place(Processor::X86_64), (ResultPlace::Hidden(Slot::integer(0)), vec![vec![Slot::integer(1)]]));
        assert_eq!(place(Processor::Aarch64), (ResultPlace::Hidden(Slot::integer(8)), vec![vec![Slot::integer(0)]]));
        let small = Layout { size: 8, align: 4, aggregate: true, leaves: vec![(0, 4, false), (4, 4, false)] };
        assert_eq!(assign(Processor::X86_64, &[], &small, false).0, ResultPlace::Registers);
        assert_eq!(assign(Processor::ArmHard, &[], &small, false).0, ResultPlace::Hidden(Slot::integer(0)));
    }

    #[test]
    fn decompiled_storage_maps_to_argument_slots() {
        let slots = |processor, space, offset, size| {
            let slots = storage_slots(processor, space, offset, size)?;
            Some(slots.iter().map(Slot::to_string).collect::<Vec<_>>().join("+"))
        };
        assert_eq!(slots(Processor::X86_64, "register", 0x38, 4).as_deref(), Some("r0"));
        assert_eq!(slots(Processor::X86_64, "register", 0x1240, 8).as_deref(), Some("f1"));
        assert_eq!(slots(Processor::X86_64, "register", 0x0, 8), None);
        assert_eq!(slots(Processor::X86_64, "stack", 0x10, 4).as_deref(), Some("s1"));
        assert_eq!(slots(Processor::Aarch64, "register", 0x4040, 8).as_deref(), Some("r8"));
        assert_eq!(slots(Processor::Aarch64, "register", 0x5020, 4).as_deref(), Some("f1"));
        assert_eq!(slots(Processor::ArmHard, "register", 0x308, 8).as_deref(), Some("f2+f3"));
        assert_eq!(slots(Processor::Mips32, "register", 0x1034, 4).as_deref(), Some("f0"));
        assert_eq!(slots(Processor::Mips32, "register", 0x103c, 4).as_deref(), Some("f2"));
        assert_eq!(slots(Processor::Mips32, "stack", 0x10, 4).as_deref(), Some("s4"));
    }

    #[test]
    fn slots_read_back_from_text() {
        for slot in [Slot::integer(3), Slot::float(12), Slot::stack(4)] {
            assert_eq!(slot.to_string().parse(), Ok(slot));
        }
        assert!("q1".parse::<Slot>().is_err() && "r".parse::<Slot>().is_err() && "".parse::<Slot>().is_err());
    }
}
