//! The code side of `class_evidence` rows for Itanium classes found through RTTI: which functions store a class's
//! vptr (constructors and destructors), and what each vtable slot is (inherited from or overriding the primary
//! base's slot, the destructor pair, `this`-adjusting thunks, pure-virtual and empty slots). Read from the
//! discovered program and a few decoded instructions per function, so only for the rows a page lists.

use std::collections::{BTreeMap, BTreeSet};

use rampage_analysis::discover::XrefKind;
use rampage_analysis::rtti::{DecompileHint, RttiClass, SlotRoles, index_ranges};
use rampage_arch::{Disassembler, Flow};

use crate::call_abi::CallAbi;
use crate::{ApiError, Project};

/// Instructions after a vtable address is formed in which its store must follow.
const STORE_WINDOW: usize = 12;
/// Instructions of a slot's function read to judge its role.
const ROLE_WINDOW: usize = 12;
/// Addresses one `decompile` call takes.
const DECOMPILE_LIST: usize = 16;

/// One vtable: its address point and every slot by number (`None` for a zero word between methods).
struct Table {
    address_point: u64,
    slots: Vec<Option<u64>>,
    /// The slot reading may have stopped before the table's end (a zero or unreadable word follows the last slot
    /// read), so a derived class's slots past these are not known to be added.
    partial: bool,
}

/// What every class's vtable says, for comparing a class's slots with its primary base's. RTTI classes are keyed
/// by typeinfo address, as two classes of one program can share a name.
pub(crate) struct ClassIndex {
    tables: BTreeMap<u64, Table>,
    /// Typeinfo address to class name.
    names: BTreeMap<u64, String>,
    /// The vtables of classes named by symbols, by name; `None` when two share the name.
    named: BTreeMap<String, Option<Table>>,
    /// Typeinfo address to its direct bases' typeinfo addresses.
    bases: BTreeMap<u64, Vec<u64>>,
    /// Every slot target of every vtable.
    slot_targets: BTreeSet<u64>,
}

impl ClassIndex {
    pub(crate) fn new(
        binary: &rampage_loaders::Binary,
        classes: &[RttiClass],
        named: &[rampage_analysis::classes::ClassEvidence],
    ) -> Self {
        let mut tables = BTreeMap::new();
        let mut names = BTreeMap::new();
        let mut bases = BTreeMap::new();
        let width = u64::from(binary.arch.default_pointer_size().unwrap_or(8));
        for class in classes {
            names.entry(class.type_info).or_insert_with(|| class.name.clone());
            bases.entry(class.type_info).or_insert_with(|| class.detail.base_type_infos.clone());
            let Some(vtable) = class.vtable else { continue };
            let slots = if class.detail.numbered_slots.is_empty() {
                class.slots.iter().copied().map(Some).collect()
            } else {
                class.detail.numbered_slots.clone()
            };
            let next = vtable + width * slots.len() as u64;
            let partial = slots.last().is_none_or(Option::is_none)
                || binary.read(next, width).is_none_or(|word| word.iter().all(|&byte| byte == 0));
            tables.entry(class.type_info).or_insert(Table { address_point: vtable, slots, partial });
        }
        let mut by_name: BTreeMap<String, Option<Table>> = BTreeMap::new();
        for class in named {
            let slots: Vec<Option<u64>> = class.slots.iter().map(|slot| slot.target).collect();
            if slots.is_empty() {
                continue;
            }
            // A named vtable's address point is two words past its symbol.
            let address_point = class.address + 2 * u64::from(class.pointer_size);
            let table = Table { address_point, slots, partial: false };
            by_name.entry(class.name.clone()).and_modify(|known| *known = None).or_insert(Some(table));
        }
        let slot_targets = tables
            .values()
            .chain(by_name.values().flatten())
            .flat_map(|table| table.slots.iter().flatten().copied())
            .collect();
        Self { tables, names, named: by_name, bases, slot_targets }
    }

    /// Whether `class` derives from `ancestor` (typeinfo addresses), through any chain of direct bases.
    fn derives_from(&self, class: u64, ancestor: u64) -> bool {
        let mut pending = vec![class];
        let mut seen = BTreeSet::new();
        while let Some(at) = pending.pop() {
            if !seen.insert(at) {
                continue;
            }
            for &base in self.bases.get(&at).into_iter().flatten() {
                if base == ancestor {
                    return true;
                }
                pending.push(base);
            }
        }
        false
    }

    /// `class`'s primary base, by name, with its vtable.
    fn primary_base(&self, class: &RttiClass) -> Option<(String, &Table)> {
        let base = class.detail.primary_base?;
        if let Some(table) = self.tables.get(&base) {
            return Some((self.names.get(&base)?.clone(), table));
        }
        // A base named by symbols is not among the RTTI rows: its name is the matching entry of `bases`.
        let position = class.detail.base_type_infos.iter().position(|&other| other == base)?;
        let name = class.bases.get(position).filter(|_| class.bases.len() == class.detail.base_type_infos.len())?;
        Some((name.clone(), self.named.get(name)?.as_ref()?))
    }
}

/// One decoded instruction: its flow and text.
struct Line {
    flow: Flow,
    conditional: bool,
    text: String,
}

struct Reader<'a> {
    project: &'a Project,
    decoder: Box<dyn Disassembler>,
}

impl Reader<'_> {
    fn lines(&mut self, start: u64, count: usize) -> Vec<Line> {
        let Some(code) = self.project.binary.code_from(start) else { return Vec::new() };
        self.decoder.begin_run();
        let mut lines = Vec::new();
        let mut offset = 0usize;
        while lines.len() < count && offset < code.len() {
            let address = start + offset as u64;
            let insn = self.decoder.decode(&code[offset..], address);
            let len = usize::from(insn.len.max(1));
            let bytes = &code[offset..(offset + len).min(code.len())];
            let text = self.decoder.format(bytes, address);
            let stop = insn.flow == Flow::Invalid;
            lines.push(Line { flow: insn.flow, conditional: insn.conditional, text });
            if stop {
                break;
            }
            offset += len;
        }
        lines
    }

    /// Whether the instruction at `site`, which forms or loads a vtable address into its first operand, is
    /// followed by a store of that register at offset 0 of another register (`str r3, [r0]`,
    /// `mov qword ptr [rbx], rax`) before any branch other than a call (a base constructor's call can come
    /// between the load and the store).
    fn stores_at_zero(&mut self, site: u64) -> bool {
        stores_at_zero(&self.lines(site, STORE_WINDOW))
    }
}

/// [`Reader::stores_at_zero`] over the decoded lines from the site on.
fn stores_at_zero(lines: &[Line]) -> bool {
    let Some(first) = lines.first() else { return false };
    let Some(register) = first_operand(&first.text) else { return false };
    // The register, and those copied or offset from it (`add r5, r12, #8` after loading the vtable's start).
    let mut registers = vec![register];
    for line in lines.iter().skip(1) {
        if registers.iter().any(|register| stores_register_at_zero(&line.text, register)) {
            return true;
        }
        let derived = derived_register(&line.text, &registers);
        if let Some(written) = written_register(&line.text) {
            registers.retain(|register| *register != written);
        }
        if let Some(derived) = derived {
            registers.push(derived);
        }
        match line.flow {
            Flow::Next => {}
            Flow::Call(_) | Flow::IndirectCall => {
                registers.retain(|register| !CALL_CLOBBERED.contains(&register.as_str()));
            }
            _ => return false,
        }
        if registers.is_empty() {
            return false;
        }
    }
    false
}

/// Registers a call may change: ARM r0-r3, r12 and lr; AArch64 x0-x18; x86-64's caller-saved registers.
const CALL_CLOBBERED: &[&str] = &[
    "r0", "r1", "r2", "r3", "r12", "ip", "lr", "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10",
    "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18", "w0", "w1", "w2", "w3", "w4", "w5", "w6", "w7", "w8",
    "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "eax", "ecx", "edx",
];

/// The register an instruction writes as its first operand (`ldr r3, [r0]` writes `r3`); `None` for stores,
/// compares and branches, which write none.
fn written_register(text: &str) -> Option<String> {
    let mnemonic = text.split_whitespace().next()?;
    let reads_only = ["st", "push", "cmp", "cmn", "tst", "teq", "test", "b", "cb", "j", "call", "ret", "nop"];
    if reads_only.iter().any(|prefix| mnemonic.starts_with(prefix)) {
        return None;
    }
    first_operand(text).filter(|operand| !operand.starts_with('{'))
}

/// The destination of `add rD, rS, #imm` or `mov rD, rS` when `rS` is one of `registers`.
fn derived_register(text: &str, registers: &[String]) -> Option<String> {
    let (mnemonic, operands) = text.trim().split_once(char::is_whitespace)?;
    let parts: Vec<&str> = operands.split(',').map(str::trim).collect();
    let source = match (mnemonic.trim_end_matches(".w"), parts.as_slice()) {
        ("add" | "sub", [_, source, amount]) if amount.starts_with('#') => *source,
        ("mov", [_, source]) => *source,
        _ => return None,
    };
    registers.iter().any(|register| register == source).then(|| parts[0].to_owned())
}

/// The first operand of `text` (`ldr r3, 0x1000` is `r3`).
fn first_operand(text: &str) -> Option<String> {
    let (_, operands) = text.split_once(char::is_whitespace)?;
    let operand = operands.split(',').next()?.trim();
    (!operand.is_empty() && !operand.contains('[')).then(|| operand.to_owned())
}

/// `str r3, [r0]`, `str r3, [r0], #8`, `str r3, [r0, #0]`, `str x8, [x0]`, `mov qword ptr [rdi], rax`.
fn stores_register_at_zero(text: &str, register: &str) -> bool {
    let Some((mnemonic, operands)) = text.trim().split_once(char::is_whitespace) else { return false };
    let operands = operands.trim();
    let mnemonic = mnemonic.trim_end_matches(".w");
    let zero_base = |memory: &str| {
        let Some(inner) = memory.strip_prefix('[').and_then(|rest| rest.split(']').next()) else { return false };
        let mut parts = inner.split(',').map(str::trim);
        let base = parts.next().unwrap_or("");
        let rest: Vec<&str> = parts.collect();
        // A stack slot is a spill, not an object.
        !base.contains(' ')
            && !base.is_empty()
            && !matches!(base, "sp" | "rsp" | "esp")
            && (rest.is_empty() || rest == ["#0"])
    };
    match mnemonic {
        "str" | "stur" => operands
            .strip_prefix(register)
            .and_then(|rest| rest.trim_start().strip_prefix(','))
            .is_some_and(|memory| zero_base(memory.trim_start())),
        "mov" => {
            let memory = operands.trim_start_matches("qword ptr ").trim_start_matches("dword ptr ");
            memory.strip_suffix(register).and_then(|rest| rest.trim_end().strip_suffix(',')).is_some_and(zero_base)
        }
        _ => false,
    }
}

/// `sub r0, r0, #8` / `add r0, r0, #8`, `sub x0, x0, #16`, `add rdi, -16` / `sub rdi, 16`, `add ecx, …`: an
/// adjustment of the first argument register by a constant.
fn adjusts_this(text: &str) -> bool {
    let Some((mnemonic, operands)) = text.trim().split_once(char::is_whitespace) else { return false };
    if !matches!(mnemonic.trim_end_matches(".w"), "add" | "sub" | "adds" | "subs") {
        return false;
    }
    let parts: Vec<&str> = operands.split(',').map(str::trim).collect();
    let this = ["r0", "x0", "rdi", "rcx", "ecx"];
    match parts.as_slice() {
        [destination, source, amount] => {
            destination == source && this.contains(destination) && amount.trim_start_matches('#').parse::<i64>().is_ok()
        }
        [destination, amount] => {
            this.contains(destination) && {
                let amount = amount.trim_start_matches('#');
                amount.parse::<i64>().is_ok()
                    || amount.strip_prefix("0x").is_some_and(|hex| u64::from_str_radix(hex, 16).is_ok())
            }
        }
        _ => false,
    }
}

/// What a slot's first instruction, followed by a return, does with a field of `this`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Accessor {
    /// Loads a field into the result register (`ldr r0, [r0, #8]`, `vldr s0, [r0, #8]`,
    /// `mov eax, dword ptr [rdi + 8]`).
    Getter,
    /// Stores the second argument into a field (`str r1, [r0, #8]`, `vstr s0, [r0, #8]`,
    /// `mov dword ptr [rdi + 8], esi`).
    Setter,
}

/// [`Accessor`] of `text` under the calling convention `abi` (its `this`, result and second-argument
/// registers); the vptr at offset 0 is no field.
fn accessor(text: &str, abi: Option<&CallAbi>) -> Option<Accessor> {
    let abi = abi?;
    let this = *abi.this.first()?;
    let (results, seconds) = (abi.results, abi.second);
    let (mnemonic, operands) = text.trim().split_once(char::is_whitespace)?;
    let mnemonic = mnemonic.trim_end_matches(".w").to_ascii_lowercase();
    let parts = crate::virtual_calls::split_operands(operands);
    let [first, second] = parts.as_slice() else { return None };
    let (first, second) = (first.trim(), second.trim());
    let field = |memory: &str| {
        crate::virtual_calls::memory_operand(memory).is_some_and(|(base, offset)| base == this && offset != 0)
    };
    let x86_move = mnemonic.starts_with("mov");
    let load = mnemonic.starts_with("ldr") || mnemonic.starts_with("vldr") || x86_move;
    if load && results.contains(&first) && field(second) {
        return Some(Accessor::Getter);
    }
    // ARM and AArch64 stores name the value first; x86 names the memory first.
    let store = mnemonic.starts_with("str") || mnemonic.starts_with("vstr");
    if store && seconds.contains(&first) && field(second) || x86_move && field(first) && seconds.contains(&second) {
        return Some(Accessor::Setter);
    }
    None
}

/// Whether a deleting destructor's code, `lines`, calls the complete destructor `complete` and then frees the
/// object: the next call is `operator delete` (`is_delete`), a tail call, or the last call before the return.
fn deletes_after(lines: &[Line], complete: u64, is_delete: impl Fn(u64) -> bool) -> bool {
    let Some(at) = lines.iter().position(|line| matches!(line.flow, Flow::Call(target) if target == complete)) else {
        return false;
    };
    let mut rest = lines[at + 1..].iter().skip_while(|line| line.flow == Flow::Next);
    match rest.next().map(|line| line.flow) {
        Some(Flow::Jump(target)) => target != complete,
        Some(Flow::Call(target)) if target != complete => {
            is_delete(target)
                || rest
                    .find(|line| line.flow != Flow::Next)
                    .is_some_and(|line| line.flow == Flow::Return && !line.conditional)
        }
        _ => false,
    }
}

impl Project {
    /// Fills `classes`' constructors, destructors and slot roles. Returns warnings: when the program or a decoder
    /// is unavailable, the rows keep no roles rather than failing the listing.
    pub(crate) fn describe_classes(&self, classes: &mut [RttiClass], index: &ClassIndex) -> Vec<String> {
        if classes.iter().all(|class| class.vtable.is_none()) {
            return Vec::new();
        }
        let unavailable = |error: ApiError| vec![format!("constructors and slot roles not judged: {error}")];
        let analysis = match self.analysis() {
            Ok(analysis) => analysis,
            Err(error) => return unavailable(error),
        };
        let program = &analysis.program;
        let mut warnings = Vec::new();
        if program.vtable_writer_pools_truncated {
            warnings.push(
                "constructor search cut short: more literal-pool words held vtable addresses than it judges, so \
                 some constructors in undiscovered code may be missing"
                    .to_owned(),
            );
        }
        let mut decoder = match crate::decoder::project_decoder(self) {
            Ok(decoder) => decoder,
            Err(error) => return unavailable(error),
        };
        if self.binary.has_code_modes() {
            decoder.set_code_modes(&program.code_modes);
        }
        let mut reader = Reader { project: self, decoder };
        let abi = crate::call_abi::call_abi(&self.binary);
        let this = crate::virtual_calls::this_register(&self.binary);
        let width = u64::from(self.binary.arch.default_pointer_size().unwrap_or(8));
        // Each function that stores a vptr at offset 0, by the typeinfo of the class whose vptr it stores.
        let mut cache: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
        let mut writers_of = |class: u64, reader: &mut Reader| -> BTreeSet<u64> {
            if let Some(found) = cache.get(&class) {
                return found.clone();
            }
            let mut found = BTreeSet::new();
            if let Some(table) = index.tables.get(&class) {
                // The address point itself, or the vtable's start two words before it, offset after loading.
                let start = table.address_point.saturating_sub(2 * width);
                let sites = program.xrefs_to(table.address_point).iter().chain(program.xrefs_to(start));
                for xref in sites.filter(|xref| xref.kind == XrefKind::Data).take(64) {
                    if let Some(function) = analysis.function_containing(xref.from)
                        && reader.stores_at_zero(xref.from)
                    {
                        found.insert(function);
                    }
                }
            }
            cache.insert(class, found.clone());
            found
        };
        let is_delete = |target: u64| {
            self.name_at(target).is_some_and(|name| name.starts_with("_ZdlPv") || name.starts_with("operator delete"))
        };
        for class in classes.iter_mut() {
            let Some(table) = index.tables.get(&class.type_info).filter(|_| class.vtable.is_some()) else {
                continue;
            };
            let numbered = &table.slots;
            let writers = writers_of(class.type_info, &mut reader);
            let mut constructors = Vec::new();
            let mut destructors: BTreeSet<u64> = BTreeSet::new();
            if !writers.is_empty() {
                // The classes derived from this one whose vptr the same function stores own it instead.
                let derived: Vec<u64> = index
                    .tables
                    .keys()
                    .copied()
                    .filter(|&other| other != class.type_info && index.derives_from(other, class.type_info))
                    .collect();
                for &function in &writers {
                    if numbered.contains(&Some(function)) {
                        destructors.insert(function);
                    } else if !index.slot_targets.contains(&function)
                        && !derived.iter().any(|&other| writers_of(other, &mut reader).contains(&function))
                    {
                        constructors.push(function);
                    }
                }
            }
            let mut roles = SlotRoles::default();
            for pair in 0..numbered.len().saturating_sub(1) {
                let (Some(complete), Some(deleting)) = (numbered[pair], numbered[pair + 1]) else { continue };
                // The deleting destructor calls the complete one, then `operator delete`; or both store the vptr.
                let lines = reader.lines(deleting, ROLE_WINDOW);
                if deletes_after(&lines, complete, is_delete)
                    || (writers.contains(&complete) && writers.contains(&deleting) && complete != deleting)
                {
                    roles.complete_destructor = Some(pair);
                    roles.deleting_destructor = Some(pair + 1);
                    destructors.insert(complete);
                    destructors.insert(deleting);
                    break;
                }
            }
            let (mut thunks, mut pure, mut empty) = (Vec::new(), Vec::new(), Vec::new());
            let (mut getters, mut setters, mut calls_slots) = (Vec::new(), Vec::new(), Vec::new());
            for (number, slot) in numbered.iter().enumerate() {
                let Some(target) = *slot else {
                    pure.push(number);
                    continue;
                };
                if self.name_at(target).is_some_and(|name| name.contains("pure_virtual") || name.contains("purecall")) {
                    pure.push(number);
                    continue;
                }
                let lines = reader.lines(target, ROLE_WINDOW);
                match lines.as_slice() {
                    [first, ..] if first.flow == Flow::Return && !first.conditional => empty.push(number),
                    [first, second, ..] if adjusts_this(&first.text) && matches!(second.flow, Flow::Jump(_)) => {
                        thunks.push(number)
                    }
                    [first, second, ..] if second.flow == Flow::Return && !second.conditional => {
                        match accessor(&first.text, abi.as_ref()) {
                            Some(Accessor::Getter) => getters.push(number),
                            Some(Accessor::Setter) => setters.push(number),
                            None => {}
                        }
                    }
                    _ => {}
                }
                if let Some(this) = this {
                    // Up to the first unconditional return or jump: the window can run into the next function.
                    let end = lines
                        .iter()
                        .position(|line| {
                            !line.conditional && matches!(line.flow, Flow::Return | Flow::Jump(_) | Flow::IndirectJump)
                        })
                        .map_or(lines.len(), |at| at + 1);
                    let numbered_lines: Vec<(u64, Flow, String)> =
                        lines[..end].iter().map(|line| (0, line.flow, line.text.clone())).collect();
                    let mut called: Vec<u64> = crate::virtual_calls::virtual_call_offsets(&numbered_lines, this)
                        .into_iter()
                        .filter(|(_, offset)| offset % width == 0)
                        .map(|(_, offset)| offset / width)
                        .collect();
                    called.sort_unstable();
                    called.dedup();
                    calls_slots.extend(called.into_iter().map(|called| format!("{number}:{called}")));
                }
            }
            roles.thunks = index_ranges(&thunks);
            roles.pure = index_ranges(&pure);
            roles.empty = index_ranges(&empty);
            roles.getters = index_ranges(&getters);
            roles.setters = index_ranges(&setters);
            roles.calls_slots = calls_slots.join(",");
            // Without a known base every slot is the class's own.
            let mut own: Vec<usize> = (0..numbered.len()).collect();
            if let Some((base, base_table)) = index.primary_base(class).filter(|(_, table)| !table.slots.is_empty()) {
                let (mut inherited, mut overrides, mut added) = (Vec::new(), Vec::new(), Vec::new());
                for (number, target) in numbered.iter().enumerate() {
                    match base_table.slots.get(number) {
                        Some(base_target) if base_target == target => inherited.push(number),
                        Some(_) => overrides.push(number),
                        // Past a partial base's slots, which slot is which is unknown.
                        None if !base_table.partial => added.push(number),
                        None => {}
                    }
                }
                roles.base = Some(base);
                roles.inherited = index_ranges(&inherited);
                roles.overrides = index_ranges(&overrides);
                roles.added = index_ranges(&added);
                own = overrides.into_iter().chain(added).collect();
            }
            // The class's own methods worth reading, as one `decompile` call.
            let trivial: BTreeSet<usize> = [&thunks, &pure, &empty, &getters, &setters]
                .into_iter()
                .flatten()
                .copied()
                .chain(roles.complete_destructor)
                .chain(roles.deleting_destructor)
                .collect();
            own.sort_unstable();
            let mut methods: Vec<u64> = Vec::new();
            for number in own.into_iter().filter(|number| !trivial.contains(number)) {
                if let Some(Some(target)) = numbered.get(number)
                    && !destructors.contains(target)
                    && !methods.contains(target)
                {
                    methods.push(*target);
                }
            }
            if !methods.is_empty() {
                let more = methods.len().saturating_sub(DECOMPILE_LIST);
                methods.truncate(DECOMPILE_LIST);
                class.detail.decompile_overrides = Some(DecompileHint { at: methods, more });
            }
            class.detail.constructors = constructors;
            class.detail.destructors = destructors.into_iter().collect();
            class.detail.slot_roles = (roles != SlotRoles::default()).then_some(roles);
        }
        warnings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_at_offset_zero_are_told_from_other_stores() {
        assert!(stores_register_at_zero("str r3, [r0]", "r3"));
        assert!(stores_register_at_zero("str r3, [r0], #1872", "r3"));
        assert!(stores_register_at_zero("str.w r3, [r4, #0]", "r3"));
        assert!(stores_register_at_zero("str x8, [x19]", "x8"));
        assert!(stores_register_at_zero("mov qword ptr [rdi], rax", "rax"));
        assert!(!stores_register_at_zero("str r3, [r0, #4]", "r3"));
        assert!(!stores_register_at_zero("str r2, [r0]", "r3"));
        assert!(!stores_register_at_zero("str r3, [sp, #8]", "r3"));
        assert!(!stores_register_at_zero("cmp r3, r2", "r3"));
        assert!(!stores_register_at_zero("mov qword ptr [rdi + 8], rax", "rax"));
        let tracked = vec!["r12".to_owned()];
        assert_eq!(derived_register("add r5, r12, #8", &tracked).as_deref(), Some("r5"));
        assert_eq!(derived_register("add r5, r4, #8", &tracked), None);
    }

    fn line(flow: Flow, text: &str) -> Line {
        Line { flow, conditional: false, text: text.to_owned() }
    }

    #[test]
    fn a_vptr_store_is_followed_through_calls_but_not_overwrites() {
        let next = |text: &str| line(Flow::Next, text);
        // Loaded into a callee-saved register before the base constructor's call, stored after it.
        let hoisted = [next("ldr r5, 0x2000"), line(Flow::Call(0x3000), "bl 0x3000"), next("str r5, [r0]")];
        assert!(stores_at_zero(&hoisted));
        // A caller-saved register does not survive the call.
        let clobbered = [next("ldr r3, 0x2000"), line(Flow::Call(0x3000), "bl 0x3000"), next("str r3, [r0]")];
        assert!(!stores_at_zero(&clobbered));
        // Overwritten before the store: the stored value is something else.
        let overwritten = [next("ldr r3, 0x2000"), next("ldr r3, [r1]"), next("str r3, [r0]")];
        assert!(!stores_at_zero(&overwritten));
        // Offset into another register, then stored; a spill to the stack is no vptr store.
        let offset = [next("ldr r12, 0x2000"), next("add r5, r12, #8"), next("str r5, [r0]")];
        assert!(stores_at_zero(&offset));
        let spilled = [next("ldr r3, 0x2000"), next("str r3, [sp]")];
        assert!(!stores_at_zero(&spilled));
        // A branch ends the search.
        let branched = [next("ldr r3, 0x2000"), line(Flow::Jump(0x3000), "b 0x3000"), next("str r3, [r0]")];
        assert!(!stores_at_zero(&branched));
    }

    #[test]
    fn a_deleting_destructor_frees_after_the_complete_one() {
        let next = |text: &str| line(Flow::Next, text);
        let call = |target: u64| line(Flow::Call(target), "bl");
        let unnamed = |_: u64| false;
        // Calls the complete destructor, then a last call before returning.
        let frees = [next("mov r4, r0"), call(0x100), next("mov r0, r4"), call(0x900), line(Flow::Return, "pop")];
        assert!(deletes_after(&frees, 0x100, unnamed));
        // Or tail-calls the free.
        let tail = [call(0x100), next("mov r0, r4"), line(Flow::Jump(0x900), "b 0x900")];
        assert!(deletes_after(&tail, 0x100, unnamed));
        // A call followed by more calls is not the free, unless it is named `operator delete`.
        let more = [call(0x100), call(0x800), call(0x900), line(Flow::Return, "pop")];
        assert!(!deletes_after(&more, 0x100, unnamed));
        assert!(deletes_after(&more, 0x100, |target| target == 0x800));
        // No call to the complete destructor at all.
        assert!(!deletes_after(&[call(0x900), line(Flow::Return, "pop")], 0x100, unnamed));
    }

    #[test]
    fn getters_and_setters_are_told_from_other_accesses() {
        use crate::call_abi::abi_for;
        use rampage_arch::Arch;
        let hard = abi_for(Arch::Arm, false, true);
        let arm = hard.as_ref();
        assert_eq!(accessor("ldr r0, [r0, #8]", arm), Some(Accessor::Getter));
        assert_eq!(accessor("vldr s0, [r0, #0x10]", arm), Some(Accessor::Getter));
        assert_eq!(accessor("ldrb r0, [r0, #4]", arm), Some(Accessor::Getter));
        assert_eq!(accessor("str r1, [r0, #8]", arm), Some(Accessor::Setter));
        assert_eq!(accessor("vstr s0, [r0, #12]", arm), Some(Accessor::Setter));
        // Soft-float passes a float in r1: s0 is nobody's argument.
        let soft = abi_for(Arch::Arm, false, false);
        assert_eq!(accessor("vstr s0, [r0, #12]", soft.as_ref()), None);
        assert_eq!(accessor("str r1, [r0, #8]", soft.as_ref()), Some(Accessor::Setter));
        // The vptr, another object's field, another register's value.
        assert_eq!(accessor("ldr r0, [r0]", arm), None);
        assert_eq!(accessor("ldr r0, [r1, #8]", arm), None);
        assert_eq!(accessor("str r2, [r0, #8]", arm), None);
        let arm64 = abi_for(Arch::Aarch64, false, false);
        assert_eq!(accessor("ldr w0, [x0, #8]", arm64.as_ref()), Some(Accessor::Getter));
        assert_eq!(accessor("str w1, [x0, #0x18]", arm64.as_ref()), Some(Accessor::Setter));
        let sysv = abi_for(Arch::X86_64, false, false);
        let x64 = sysv.as_ref();
        assert_eq!(accessor("mov eax, dword ptr [rdi + 8]", x64), Some(Accessor::Getter));
        assert_eq!(accessor("mov dword ptr [rdi + 8], esi", x64), Some(Accessor::Setter));
        assert_eq!(accessor("mov dword ptr [rdi + 8], 0", x64), None);
        // The System V second argument is rsi, never rdx; Microsoft x64's is rdx.
        assert_eq!(accessor("mov dword ptr [rdi + 8], edx", x64), None);
        let microsoft = abi_for(Arch::X86_64, true, false);
        assert_eq!(accessor("mov dword ptr [rcx + 8], edx", microsoft.as_ref()), Some(Accessor::Setter));
        assert_eq!(accessor("mov dword ptr [rcx + 8], esi", microsoft.as_ref()), None);
        assert_eq!(accessor("ldr r0, [r0, #8]", None), None);
    }

    #[test]
    fn this_adjustments_are_recognized() {
        assert!(adjusts_this("sub r0, r0, #8"));
        assert!(adjusts_this("add x0, x0, #16"));
        assert!(adjusts_this("add rdi, -16"));
        assert!(adjusts_this("sub rdi, 0x10"));
        assert!(!adjusts_this("sub r1, r1, #8"));
        assert!(!adjusts_this("sub r0, r1, #8"));
        assert!(!adjusts_this("ldr r0, [r0]"));
    }

    /// Each class of a stripped A32 fixture names the constructor that stores its vptr; a base's constructor,
    /// inlined or called by a derived one, stays the base's.
    #[test]
    fn constructors_and_slot_roles_of_a_stripped_fixture() {
        use crate::cpp_exceptions::ClassPage;
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin/ctor-classes-arm.elf");
        let project = Project::new(rampage_loaders::Binary::open(path).unwrap());
        let recovery = project.class_evidence(ClassPage::VFTABLES, ClassPage::RTTI_CLASSES, None, None, false).unwrap();
        let class = |name: &str| recovery.rtti_classes.iter().find(|class| class.name == name).unwrap();
        for (name, constructor) in [
            ("Timer", 0x206b4),
            ("Node", 0x206d8),
            ("OneShot", 0x206f0),
            ("Buffer", 0x20710),
            ("Latch", 0x2076c),
            ("Counter", 0x20788),
        ] {
            assert_eq!(class(name).detail.constructors, [constructor], "{name}");
        }
        let roles = class("OneShot").detail.slot_roles.clone().unwrap();
        assert_eq!(roles.base.as_deref(), Some("Timer"));
        assert_eq!((roles.inherited.as_str(), roles.overrides.as_str()), ("3-4", "0-2,5"));
        assert_eq!(class("Timer").detail.slot_roles.clone().unwrap().added, "5");
    }

    #[test]
    fn index_ranges_join_runs() {
        assert_eq!(index_ranges(&[0, 1, 2, 5, 7, 8]), "0-2,5,7-8");
        assert_eq!(index_ranges(&[]), "");
    }
}
