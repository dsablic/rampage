//! Calls through `this`'s vtable in a virtual method: `ldr r3, [r0]; ldr r3, [r3, #0x84]; blx r3` (and the AArch64
//! and x86-64 forms) read slot 0x84 / 4 of the receiver's vtable. When the function is itself a slot of known
//! vtables, the receiver is an object of one of those classes, so the call reaches that slot of each of their
//! tables. Read from decoded instruction text in address order, following `this` through register copies and
//! dropping what a call clobbers; paths through branches are not told apart.

use std::collections::{BTreeMap, BTreeSet};

use rampage_arch::Flow;

use crate::{ApiError, Project};

/// Targets one virtual call site resolves to at most; more classes sharing the method are counted, not listed.
pub(crate) const MAX_VIRTUAL_TARGETS: usize = 256;
/// Instructions of one function read for virtual calls.
const MAX_FUNCTION_INSTRUCTIONS: usize = 4096;

/// Every known vtable's slots, and the tables each function is a slot of.
pub(crate) struct VirtualIndex {
    tables: Vec<Vec<Option<u64>>>,
    /// Each table's addresses (slot 0) and the classes (with their bases) it belongs to.
    owners: Vec<TableOwners>,
    member_of: BTreeMap<u64, Vec<usize>>,
    width: u64,
    /// Pure-virtual stubs: targets an own-class reach drops, falling back to the overrides in derived tables.
    pure: BTreeSet<u64>,
    /// Some tables were found by their symbols, whose classes class recovery reports without RTTI bases.
    named: bool,
}

/// Who a vtable (one slot-0 address, from every source that found it) belongs to.
#[derive(Debug, Default, Clone)]
struct TableOwners {
    addresses: BTreeSet<u64>,
    classes: BTreeSet<String>,
    bases: BTreeSet<String>,
}

/// Which classes' tables a reach resolves calls through `this`'s vtable in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum VirtualScope {
    /// Every table holding the calling method.
    All,
    /// Only these tables (indices into the index), e.g. a named vtable.
    Tables(BTreeSet<usize>),
    /// The root method's own class: these tables, but a slot that holds only a pure-virtual stub there resolves
    /// to the real overrides in the other tables holding the calling method.
    Own(BTreeSet<usize>),
    /// Calls through the vtable are not followed.
    None,
}

/// One call through `this`'s vtable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VirtualCall {
    pub site: u64,
    /// The slot number (byte offset over the pointer width).
    pub slot: usize,
    /// That slot's distinct targets in the receiver's possible classes, at most [`MAX_VIRTUAL_TARGETS`].
    pub targets: Vec<u64>,
    /// Targets past the cap.
    pub cut: usize,
    /// Under [`VirtualScope::Own`], the own tables' slot was a pure-virtual stub, so the targets are the overrides
    /// in the other tables holding the method.
    pub fell_back: bool,
}

impl VirtualIndex {
    pub(crate) fn new(binary: &rampage_loaders::Binary) -> Self {
        let recovery = rampage_analysis::classes::recover(binary);
        let owners = |address: u64, class: &str, bases: &[String]| TableOwners {
            addresses: BTreeSet::from([address]),
            classes: (!class.is_empty()).then(|| class.to_owned()).into_iter().collect(),
            bases: bases.iter().cloned().collect(),
        };
        let mut found: Vec<(Vec<Option<u64>>, TableOwners)> = Vec::new();
        for class in &recovery.rtti_classes {
            let Some(vtable) = class.vtable else { continue };
            let slots = if class.detail.numbered_slots.is_empty() {
                class.slots.iter().copied().map(Some).collect()
            } else {
                class.detail.numbered_slots.clone()
            };
            found.push((slots, owners(vtable, &class.name, &class.bases)));
        }
        for class in &recovery.classes {
            // The symbol starts two words before slot 0 (offset-to-top, typeinfo).
            let slot0 = class.slots.first().map_or(class.address, |slot| slot.address);
            found.push((class.slots.iter().map(|slot| slot.target).collect(), owners(slot0, &class.name, &[])));
        }
        for table in &recovery.vftables {
            found.push((table.slots.iter().copied().map(Some).collect(), owners(table.address, &table.class, &[])));
        }
        let width = u64::from(binary.arch.default_pointer_size().unwrap_or(8));
        let mut index = Self::build(found, width);
        index.named = !recovery.classes.is_empty();
        index
    }

    /// Adds the RTTI bases of classes whose tables were found by symbol: class recovery leaves a named class out of
    /// `rtti_classes`, so without them every holder of a method would count as its own class.
    pub(crate) fn add_named_bases(&mut self, binary: &rampage_loaders::Binary) {
        if !self.named {
            return;
        }
        let Ok(classes) = rampage_analysis::rtti::recover(binary) else { return };
        let bases: BTreeMap<&str, &Vec<String>> =
            classes.iter().map(|class| (class.name.as_str(), &class.bases)).collect();
        for owner in &mut self.owners {
            let found: Vec<String> = owner
                .classes
                .iter()
                .filter_map(|class| bases.get(class.as_str()))
                .flat_map(|bases| bases.iter().cloned())
                .collect();
            owner.bases.extend(found);
        }
    }

    fn build(mut found: Vec<(Vec<Option<u64>>, TableOwners)>, width: u64) -> Self {
        found.retain(|(table, _)| !table.is_empty());
        // A table found by several sources (RTTI and a vtable symbol) is one table, keyed by its slot-0 address:
        // the first source's slots (RTTI's) are kept and the owners merge. Tables at different addresses stay apart
        // even when their slots are equal, so a derived class overriding nothing keeps its own bases.
        let mut tables: Vec<Vec<Option<u64>>> = Vec::new();
        let mut table_owners: Vec<TableOwners> = Vec::new();
        let mut by_address: BTreeMap<u64, usize> = BTreeMap::new();
        for (table, owner) in found {
            let address = owner.addresses.first().copied().expect("an address per table");
            match by_address.get(&address) {
                Some(&index) => {
                    let merged = &mut table_owners[index];
                    merged.classes.extend(owner.classes);
                    merged.bases.extend(owner.bases);
                }
                None => {
                    by_address.insert(address, tables.len());
                    tables.push(table);
                    table_owners.push(owner);
                }
            }
        }
        let mut member_of: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
        for (index, table) in tables.iter().enumerate() {
            for &target in table.iter().flatten() {
                let entry = member_of.entry(target).or_default();
                if entry.last() != Some(&index) {
                    entry.push(index);
                }
            }
        }
        Self { tables, owners: table_owners, member_of, width, pure: BTreeSet::new(), named: false }
    }

    /// An index of `(slot 0, slots, class, bases)` tables, for tests.
    #[cfg(test)]
    pub(crate) fn of(tables: &[(u64, &[u64], &str, &[&str])]) -> Self {
        let found = tables
            .iter()
            .map(|&(address, slots, class, bases)| {
                (
                    slots.iter().map(|&slot| (slot != 0).then_some(slot)).collect(),
                    TableOwners {
                        addresses: BTreeSet::from([address]),
                        classes: BTreeSet::from([class.to_owned()]),
                        bases: bases.iter().map(|&base| base.to_owned()).collect(),
                    },
                )
            })
            .collect();
        Self::build(found, 4)
    }

    /// Every distinct slot target.
    pub(crate) fn targets(&self) -> impl Iterator<Item = u64> + '_ {
        self.member_of.keys().copied()
    }

    /// Targets found at more than one slot index across the tables: a shared stub (a stripped image's pure-virtual
    /// handler) rather than a method.
    pub(crate) fn shared_targets(&self) -> BTreeSet<u64> {
        let mut slots: BTreeMap<u64, usize> = BTreeMap::new();
        let mut shared = BTreeSet::new();
        for table in &self.tables {
            for (slot, target) in table.iter().enumerate() {
                let Some(target) = target else { continue };
                match slots.get(target) {
                    Some(&first) if first != slot => {
                        shared.insert(*target);
                    }
                    Some(_) => {}
                    None => {
                        slots.insert(*target, slot);
                    }
                }
            }
        }
        shared
    }

    /// Sets the pure-virtual stubs an own-class reach drops.
    pub(crate) fn set_pure(&mut self, pure: BTreeSet<u64>) {
        self.pure = pure;
    }

    /// Whether `function` is a slot of a table `scope` admits, so its calls through `this`'s vtable resolve.
    pub(crate) fn admits(&self, function: u64, scope: &VirtualScope) -> bool {
        let holders = self.member_of.get(&function).map(Vec::as_slice).unwrap_or_default();
        match scope {
            VirtualScope::All => !holders.is_empty(),
            VirtualScope::Tables(tables) | VirtualScope::Own(tables) => {
                holders.iter().any(|index| tables.contains(index))
            }
            VirtualScope::None => false,
        }
    }

    /// The tables of `function`'s own class: those holding it whose classes derive from no class whose table
    /// holds it too (an inherited method's base class). Tables without base information count as own.
    pub(crate) fn own_tables(&self, function: u64) -> BTreeSet<usize> {
        let holders = self.member_of.get(&function).map(Vec::as_slice).unwrap_or_default();
        let holder_classes: BTreeSet<&String> = holders.iter().flat_map(|&index| &self.owners[index].classes).collect();
        // A base naming a class of the same table (owners merged from several sources) is no other class.
        let own: BTreeSet<usize> = holders
            .iter()
            .copied()
            .filter(|&index| {
                let owner = &self.owners[index];
                owner.bases.iter().all(|base| owner.classes.contains(base) || !holder_classes.contains(base))
            })
            .collect();
        if own.is_empty() { holders.iter().copied().collect() } else { own }
    }

    /// Every table holding `function`.
    pub(crate) fn holder_tables(&self, function: u64) -> BTreeSet<usize> {
        self.member_of.get(&function).into_iter().flatten().copied().collect()
    }

    /// The class and slot number of the table slot stored at `at`, which holds `function`.
    pub(crate) fn slot_at(&self, function: u64, at: u64) -> Option<(Option<&str>, u64)> {
        self.member_of.get(&function)?.iter().find_map(|&index| {
            let owner = &self.owners[index];
            owner.addresses.iter().find_map(|&address| {
                let offset = at.checked_sub(address).filter(|offset| offset.is_multiple_of(self.width))?;
                let slot = offset / self.width;
                let held = *self.tables[index].get(usize::try_from(slot).ok()?)?;
                (held == Some(function)).then(|| (owner.classes.iter().next().map(String::as_str), slot))
            })
        })
    }

    /// Whether `address` is a known table's slot 0, or the start of its symbol two words before.
    pub(crate) fn names_table(&self, address: u64) -> bool {
        self.table_at(address).is_some() || self.table_at(address.wrapping_add(2 * self.width)).is_some()
    }

    /// How many classes the calls `(calling method, slot)` were followed into together: the distinct sets of
    /// implementations the holding tables give those slots. A class that inherits all of them from another counts
    /// with that one, as does a class holding only some of the calling methods and agreeing on those.
    pub(crate) fn merged_classes(&self, calls: &BTreeSet<(u64, usize)>) -> usize {
        let mut bodies: BTreeMap<usize, BTreeMap<usize, u64>> = BTreeMap::new();
        for &(function, slot) in calls {
            for &table in self.member_of.get(&function).into_iter().flatten() {
                if let Some(&Some(target)) = self.tables[table].get(slot) {
                    bodies.entry(table).or_default().insert(slot, target);
                }
            }
        }
        let distinct: BTreeSet<&BTreeMap<usize, u64>> = bodies.values().collect();
        let contained = |part: &BTreeMap<usize, u64>| {
            distinct.iter().any(|whole| {
                whole.len() > part.len() && part.iter().all(|(slot, target)| whole.get(slot) == Some(target))
            })
        };
        distinct.iter().filter(|part| !contained(part)).count()
    }

    /// The table whose slot 0 is at `address`.
    pub(crate) fn table_at(&self, address: u64) -> Option<usize> {
        self.owners.iter().position(|owner| owner.addresses.contains(&address))
    }

    /// The addresses of the tables `indices` name, for a reach view.
    pub(crate) fn table_addresses(&self, indices: &BTreeSet<usize>) -> Vec<u64> {
        indices.iter().flat_map(|&index| self.owners[index].addresses.iter().copied()).collect()
    }

    /// Slot `slot`'s targets in the tables holding `function` (those `scope` admits), and whether an own-class
    /// scope fell back to the other tables because its own held only a pure-virtual stub there.
    pub(crate) fn resolve(&self, function: u64, slot: usize, scope: &VirtualScope) -> (Vec<u64>, usize, bool) {
        let holders = self.member_of.get(&function).map(Vec::as_slice).unwrap_or_default();
        let collect = |admitted: &dyn Fn(usize) -> bool, drop_pure: bool| -> BTreeSet<u64> {
            holders
                .iter()
                .filter(|&&index| admitted(index))
                .filter_map(|&index| *self.tables[index].get(slot)?)
                .filter(|target| !drop_pure || !self.pure.contains(target))
                .collect()
        };
        let (targets, fell_back) = match scope {
            VirtualScope::All => (collect(&|_| true, false), false),
            VirtualScope::None => (BTreeSet::new(), false),
            VirtualScope::Tables(tables) => (collect(&|index| tables.contains(&index), false), false),
            VirtualScope::Own(tables) => {
                let own = collect(&|index| tables.contains(&index), true);
                let stubbed =
                    own.is_empty() && collect(&|index| tables.contains(&index), false).iter().next().is_some();
                if stubbed { (collect(&|index| !tables.contains(&index), true), true) } else { (own, false) }
            }
        };
        let cut = targets.len().saturating_sub(MAX_VIRTUAL_TARGETS);
        (targets.into_iter().take(MAX_VIRTUAL_TARGETS).collect(), cut, fell_back)
    }

    pub(crate) fn width(&self) -> u64 {
        self.width
    }

    /// The distinct targets of table `index`'s slots.
    pub(crate) fn table_targets(&self, index: usize) -> BTreeSet<u64> {
        self.tables[index].iter().flatten().copied().collect()
    }

    /// The class names table `index` belongs to.
    pub(crate) fn table_classes(&self, index: usize) -> &BTreeSet<String> {
        &self.owners[index].classes
    }

    /// The class `name` names: one named exactly so, else the one class named so ignoring case, with every table
    /// of it (a class with several bases has several); otherwise the classes it could mean (named so ignoring case,
    /// or whose name contains it), each with its first table, for the caller to choose from.
    pub(crate) fn class_named(&self, name: &str) -> ClassMatch {
        let tables_of = |class: &str| -> BTreeSet<usize> {
            (0..self.owners.len()).filter(|&index| self.owners[index].classes.contains(class)).collect()
        };
        let exact = tables_of(name);
        if !exact.is_empty() {
            return ClassMatch::Found(name.to_owned(), exact);
        }
        let classes: BTreeSet<&String> = self.owners.iter().flat_map(|owner| &owner.classes).collect();
        let needle = name.to_lowercase();
        let folded: Vec<&String> = classes.iter().copied().filter(|class| class.to_lowercase() == needle).collect();
        if let [class] = folded.as_slice() {
            return ClassMatch::Found((*class).clone(), tables_of(class));
        }
        let candidates: Vec<&String> = if folded.is_empty() {
            classes.into_iter().filter(|class| class.to_lowercase().contains(&needle)).collect()
        } else {
            folded
        };
        ClassMatch::Candidates(
            candidates
                .into_iter()
                .map(|class| {
                    let first = tables_of(class).into_iter().next().unwrap_or_default();
                    (class.clone(), self.owners[first].addresses.first().copied().unwrap_or_default())
                })
                .collect(),
        )
    }
}

/// What a class name names: one class and its tables, or the classes it could mean (name, first vtable).
pub(crate) enum ClassMatch {
    Found(String, BTreeSet<usize>),
    Candidates(Vec<(String, u64)>),
}

/// The functions a field search scoped to one class visits: its vtable's slot targets and the functions that
/// reference the vtable (constructors and destructors storing the vptr).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct ClassScope {
    /// Its vtables (slot 0): one, or each of a class with several bases.
    pub vtables: Vec<u64>,
    /// Its class's name, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<String>,
    /// Slot targets that are discovered functions (pure-virtual stubs left out).
    pub slots: usize,
    /// Functions referencing the vtable that are not slots.
    pub vptr_writers: usize,
    /// Every function visited, sorted.
    pub functions: Vec<u64>,
}

/// Other classes a class name that matches several lists.
const MAX_LISTED_CLASS_MATCHES: usize = 8;

impl Project {
    /// The known vtables and their pure-virtual stubs, built once per project.
    pub(crate) fn class_index(&self) -> Result<&(VirtualIndex, BTreeSet<u64>), ApiError> {
        let analysis = self.analysis()?;
        Ok(self.class_index.get_or_init(|| {
            let index = VirtualIndex::new(&self.binary);
            let pure = self.pure_virtual_stubs(analysis, &index);
            (index, pure)
        }))
    }

    /// The class `selector` names (a vtable's slot 0 or the symbol two words before it, or a class name), as the
    /// functions a field search scoped to it visits.
    pub(crate) fn class_scope(&self, selector: &str) -> Result<ClassScope, ApiError> {
        let analysis = self.analysis()?;
        let program = &analysis.program;
        let (index, pure) = self.class_index()?;
        let width = index.width();
        let address = crate::search::bare_search_value(&serde_json::Value::String(selector.to_owned()))
            .ok()
            .flatten()
            .and_then(|value| match value {
                crate::search::SearchValue::Unsigned(value) => Some(value),
                crate::search::SearchValue::Signed(_) => None,
            });
        let (class, tables) = match address {
            Some(address) => {
                let table = index
                    .table_at(address)
                    .or_else(|| index.table_at(address.wrapping_add(2 * width)))
                    .ok_or_else(|| {
                        ApiError::Invalid(format!(
                            "no known vtable has slot 0 at {address:#x}: pass the `vtable` of a class_evidence \
                             rtti_classes row, or a class name"
                        ))
                    })?;
                (index.table_classes(table).iter().next().cloned(), BTreeSet::from([table]))
            }
            None => match index.class_named(selector) {
                ClassMatch::Found(class, tables) => (Some(class), tables),
                ClassMatch::Candidates(candidates) if candidates.is_empty() => {
                    return Err(ApiError::Invalid(format!(
                        "no vtable's class is named {selector:?}: class_evidence lists the classes with vtables"
                    )));
                }
                ClassMatch::Candidates(candidates) => {
                    let named: Vec<String> = candidates
                        .iter()
                        .take(MAX_LISTED_CLASS_MATCHES)
                        .map(|(name, vtable)| format!("{name} ({vtable:#x})"))
                        .collect();
                    let more = candidates.len().saturating_sub(MAX_LISTED_CLASS_MATCHES);
                    return Err(ApiError::Invalid(format!(
                        "no class is named exactly {selector:?}; pass one class's exact name or its vtable: {}{}",
                        named.join(", "),
                        if more > 0 { format!(" and {more} more") } else { String::new() }
                    )));
                }
            },
        };
        let vtables = index.table_addresses(&tables);
        let slots: BTreeSet<u64> = tables
            .iter()
            .flat_map(|&table| index.table_targets(table))
            .filter(|target| !pure.contains(target) && program.function_at(*target).is_some())
            .collect();
        // Code forming a vtable's address: its address point, or the symbol two words before it.
        let writers: BTreeSet<u64> = vtables
            .iter()
            .flat_map(|&vtable| [vtable, vtable.wrapping_sub(2 * width)])
            .flat_map(|target| program.xrefs_to(target))
            .filter_map(|xref| analysis.function_containing(xref.from))
            .filter(|function| !slots.contains(function))
            .collect();
        Ok(ClassScope {
            vtables,
            class,
            slots: slots.len(),
            vptr_writers: writers.len(),
            functions: slots.union(&writers).copied().collect(),
        })
    }
}

/// The first argument register, which holds `this`.
pub(crate) fn this_register(binary: &rampage_loaders::Binary) -> Option<&'static str> {
    crate::call_abi::call_abi(binary).and_then(|abi| abi.this.first().copied())
}

/// Registers a call may change: ARM r0-r3, r12 and lr; AArch64 x0-x18; x86-64's caller-saved registers.
fn call_clobbered(register: &str) -> bool {
    const CLOBBERED: &[&str] =
        &["r0", "r1", "r2", "r3", "r12", "ip", "lr", "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"];
    CLOBBERED.contains(&register)
        || register.strip_prefix('x').and_then(|number| number.parse::<u32>().ok()).is_some_and(|number| number <= 18)
}

/// A memory operand `[base]`, `[base, #off]`, `[base + 0x18]` (and `qword ptr [...]`): its base register and
/// byte offset. Writeback forms and index registers are refused.
pub(crate) fn memory_operand(operand: &str) -> Option<(String, u64)> {
    let operand = operand.trim();
    let operand = operand.split_once("ptr ").map_or(operand, |(_, rest)| rest).trim();
    let inner = operand.strip_prefix('[')?.strip_suffix(']')?;
    let number = |text: &str| -> Option<u64> {
        let text = text.trim().trim_start_matches('#');
        match text.strip_prefix("0x") {
            Some(hex) => u64::from_str_radix(hex, 16).ok(),
            None => text.parse().ok(),
        }
    };
    if let Some((base, offset)) = inner.split_once(',') {
        return Some((base.trim().to_owned(), number(offset)?));
    }
    if let Some((base, offset)) = inner.split_once('+') {
        return Some((base.trim().to_owned(), number(offset)?));
    }
    (!inner.contains(' ') && !inner.contains('-')).then(|| (inner.trim().to_owned(), 0))
}

/// What one instruction does to the tracked registers, from its text.
#[derive(Debug, Default)]
struct Tracking {
    this: BTreeSet<String>,
    vptr: BTreeSet<String>,
    /// Registers holding a slot's target, by slot byte offset.
    slot: BTreeMap<String, u64>,
}

impl Tracking {
    /// Forgets what `register` held; a narrower name (`w3`, `eax`) forgets its whole register.
    fn forget(&mut self, register: &str) {
        let whole = crate::call_abi::canonical_register(register);
        for name in [register, whole.as_str()] {
            self.this.remove(name);
            self.vptr.remove(name);
            self.slot.remove(name);
        }
    }

    fn forget_clobbered(&mut self) {
        self.this.retain(|register| !call_clobbered(register));
        self.vptr.retain(|register| !call_clobbered(register));
        self.slot.retain(|register, _| !call_clobbered(register));
    }
}

/// The calls through `this`'s vtable in `lines` (each instruction's address, flow and text, in address order),
/// `this` arriving in `this_register`: each call's site and slot byte offset.
pub(crate) fn virtual_call_offsets(lines: &[(u64, Flow, String)], this_register: &str) -> Vec<(u64, u64)> {
    let mut tracking = Tracking::default();
    tracking.this.insert(this_register.to_owned());
    let mut found = Vec::new();
    for (address, flow, text) in lines {
        let text = text.trim();
        let (mnemonic, operands) = text.split_once(char::is_whitespace).unwrap_or((text, ""));
        let mnemonic = mnemonic.trim_end_matches(".w").to_ascii_lowercase();
        let parts: Vec<&str> = split_operands(operands);
        match flow {
            Flow::IndirectCall | Flow::IndirectJump => {
                let operand = parts.first().copied().unwrap_or("").trim();
                if let Some(&offset) = tracking.slot.get(operand) {
                    found.push((*address, offset));
                } else if let Some((base, offset)) = memory_operand(operand)
                    && tracking.vptr.contains(&base)
                {
                    // `call qword ptr [rax + 0x18]`
                    found.push((*address, offset));
                } else if mnemonic.starts_with("ldr")
                    && parts.first().is_some_and(|first| first.trim() == "pc")
                    && let Some((base, offset)) = parts.get(1).and_then(|memory| memory_operand(memory))
                    && tracking.vptr.contains(&base)
                {
                    // `ldr pc, [r3, #0x84]`
                    found.push((*address, offset));
                } else if *flow == Flow::IndirectCall
                    && let Some(&offset) = tracking.slot.get("rax")
                    && memory_operand(operand).is_some_and(|(base, _)| base == "rip" || base.starts_with("0x"))
                {
                    // MSVC control-flow guard: `call qword ptr [rip + __guard_dispatch_icall_fptr]` calls the
                    // target loaded into rax.
                    found.push((*address, offset));
                }
                if *flow == Flow::IndirectCall {
                    tracking.forget_clobbered();
                }
                continue;
            }
            Flow::Call(_) => {
                tracking.forget_clobbered();
                continue;
            }
            _ => {}
        }
        let restores = mnemonic.starts_with("pop") || mnemonic.starts_with("ldm");
        if matches!(flow, Flow::Jump(_) | Flow::ConditionalJump(_) | Flow::Return | Flow::Halt) && !restores {
            continue;
        }
        let reads_only = ["st", "push", "cmp", "cmn", "tst", "teq", "test", "cb", "nop"];
        if reads_only.iter().any(|prefix| mnemonic.starts_with(prefix)) {
            continue;
        }
        let register = |part: &str| part.trim().trim_matches(['{', '}']).trim_end_matches('!').trim().to_owned();
        // Instructions writing several registers: each is forgotten, none tracked.
        let several: Option<Vec<String>> = if mnemonic.starts_with("pop") {
            Some(parts.iter().map(|part| register(part)).collect())
        } else if mnemonic.starts_with("ldm") {
            let base = parts.first().filter(|base| base.trim().ends_with('!')).map(|base| register(base));
            Some(parts.iter().skip(1).map(|part| register(part)).chain(base).collect())
        } else if ["ldrd", "ldrexd", "ldp", "ldnp", "ldxp", "ldaxp", "smull", "umull", "smlal", "umlal"]
            .iter()
            .any(|prefix| mnemonic.starts_with(prefix))
        {
            Some(parts.iter().take(2).map(|part| register(part)).collect())
        } else if ["mul", "imul", "div", "idiv"].contains(&mnemonic.as_str()) && parts.len() == 1 {
            // x86 one-operand forms write rdx:rax.
            Some(vec!["rax".to_owned(), "rdx".to_owned()])
        } else {
            None
        };
        if let Some(registers) = several {
            registers.iter().for_each(|written| tracking.forget(written));
            continue;
        }
        let Some(destination) = parts.first().map(|part| register(part)) else { continue };
        // A base register written back (`[r3, #4]!`, `[r3], #4`) changes too.
        if let Some(memory) = parts.iter().skip(1).find(|part| part.contains('['))
            && (memory.trim().ends_with('!') || parts.last().is_some_and(|last| !last.contains(']') && last != memory))
            && let Some(base) = memory.trim().trim_start_matches('[').split([',', ']', ' ']).next()
        {
            tracking.forget(base.trim());
        }
        let source = parts.get(1).map(|part| part.trim());
        let loaded = (mnemonic.starts_with("ldr") && !mnemonic.starts_with("ldrb") && !mnemonic.starts_with("ldrh")
            || mnemonic == "mov" && source.is_some_and(|source| source.contains('[')))
        .then(|| source.and_then(memory_operand))
        .flatten()
        .filter(|_| parts.len() == 2);
        let copied = matches!(mnemonic.as_str(), "mov" | "movs" | "cpy")
            .then_some(source)
            .flatten()
            .filter(|source| tracking.this.contains(*source) && parts.len() == 2);
        let is_this_copy = copied.is_some();
        let new_vptr = loaded.as_ref().is_some_and(|(base, offset)| *offset == 0 && tracking.this.contains(base));
        let new_slot = loaded.as_ref().filter(|(base, _)| tracking.vptr.contains(base)).map(|(_, offset)| *offset);
        tracking.forget(&destination);
        if is_this_copy {
            tracking.this.insert(destination);
        } else if new_vptr {
            tracking.vptr.insert(destination);
        } else if let Some(offset) = new_slot {
            tracking.slot.insert(destination, offset);
        }
    }
    found
}

/// Operands split at top-level commas (not those inside `[...]`).
pub(crate) fn split_operands(operands: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut depth, mut start) = (0usize, 0usize);
    for (index, character) in operands.char_indices() {
        match character {
            '[' => depth += 1,
            ']' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(&operands[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    if !operands.trim().is_empty() {
        parts.push(&operands[start..]);
    }
    parts
}

impl Project {
    /// The calls through `this`'s vtable in the discovered function at `function`, resolved through `index`
    /// when the function is a slot of known vtables (otherwise none).
    pub(crate) fn virtual_calls(
        &self,
        index: &VirtualIndex,
        function: u64,
        decoder: &mut dyn rampage_arch::Disassembler,
        scope: &VirtualScope,
    ) -> Result<Vec<VirtualCall>, ApiError> {
        if !index.admits(function, scope) {
            return Ok(Vec::new());
        }
        let Some(this) = this_register(&self.binary) else { return Ok(Vec::new()) };
        let analysis = self.analysis()?;
        let Some(discovered) = analysis.program.function_at(function) else { return Ok(Vec::new()) };
        let mut blocks: Vec<(u64, u64)> = discovered.blocks.iter().map(|block| (block.start, block.end)).collect();
        blocks.sort_unstable();
        let mut lines = Vec::new();
        'blocks: for (start, end) in blocks {
            let Some(code) = self.binary.code_from(start) else { continue };
            decoder.begin_run();
            let mut offset = 0usize;
            while start + (offset as u64) < end && offset < code.len() {
                if lines.len() >= MAX_FUNCTION_INSTRUCTIONS {
                    break 'blocks;
                }
                let address = start + offset as u64;
                let instruction = decoder.decode(&code[offset..], address);
                let length = usize::from(instruction.len.max(1));
                if instruction.flow == Flow::Invalid {
                    break;
                }
                let bytes = &code[offset..(offset + length).min(code.len())];
                lines.push((address, instruction.flow, decoder.format(bytes, address)));
                offset += length;
            }
        }
        Ok(virtual_call_offsets(&lines, this)
            .into_iter()
            .filter(|(_, offset)| offset % index.width() == 0)
            .map(|(site, offset)| {
                let slot = (offset / index.width()) as usize;
                let (targets, cut, fell_back) = index.resolve(function, slot, scope);
                VirtualCall { site, slot, targets, cut, fell_back }
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(texts: &[(Flow, &str)]) -> Vec<(u64, Flow, String)> {
        texts
            .iter()
            .enumerate()
            .map(|(index, (flow, text))| (0x1000 + 4 * index as u64, *flow, text.to_string()))
            .collect()
    }

    #[test]
    fn calls_through_this_vtable_are_found_on_each_architecture() {
        let next = Flow::Next;
        let arm = lines(&[
            (next, "push {r4, lr}"),
            (next, "ldr r3, [r0]"),
            (next, "ldr r3, [r3, #0x84]"),
            (Flow::IndirectCall, "blx r3"),
        ]);
        assert_eq!(virtual_call_offsets(&arm, "r0"), [(0x100c, 0x84)]);
        // Decimal offsets, a copy of `this` kept across a call, a tail call through the slot.
        let kept = lines(&[
            (next, "mov r4, r0"),
            (Flow::Call(0x2000), "bl 0x2000"),
            (next, "ldr r3, [r4]"),
            (next, "ldr.w r3, [r3, #12]"),
            (next, "mov r0, r4"),
            (Flow::IndirectJump, "bx r3"),
        ]);
        assert_eq!(virtual_call_offsets(&kept, "r0"), [(0x1014, 12)]);
        let arm64 = lines(&[(next, "ldr x8, [x0]"), (next, "ldr x8, [x8, #0x20]"), (Flow::IndirectCall, "blr x8")]);
        assert_eq!(virtual_call_offsets(&arm64, "x0"), [(0x1008, 0x20)]);
        let x64 = lines(&[(next, "mov rax, qword ptr [rdi]"), (Flow::IndirectCall, "call qword ptr [rax + 0x18]")]);
        assert_eq!(virtual_call_offsets(&x64, "rdi"), [(0x1004, 0x18)]);
    }

    #[test]
    fn other_indirect_calls_are_not_virtual() {
        let next = Flow::Next;
        // `this` clobbered by a call before the vptr load.
        let clobbered = lines(&[
            (Flow::Call(0x2000), "bl 0x2000"),
            (next, "ldr r3, [r0]"),
            (next, "ldr r3, [r3, #8]"),
            (Flow::IndirectCall, "blx r3"),
        ]);
        assert!(virtual_call_offsets(&clobbered, "r0").is_empty());
        // A field holding a function pointer, not the vptr.
        let field = lines(&[(next, "ldr r3, [r0, #4]"), (next, "ldr r3, [r3, #8]"), (Flow::IndirectCall, "blx r3")]);
        assert!(virtual_call_offsets(&field, "r0").is_empty());
        // The slot register overwritten before the call.
        let overwritten = lines(&[
            (next, "ldr r3, [r0]"),
            (next, "ldr r3, [r3, #8]"),
            (next, "mov r3, r1"),
            (Flow::IndirectCall, "blx r3"),
        ]);
        assert!(virtual_call_offsets(&overwritten, "r0").is_empty());
    }

    #[test]
    fn memory_operands_parse_in_both_radixes() {
        assert_eq!(memory_operand("[r3, #0x84]"), Some(("r3".to_owned(), 0x84)));
        assert_eq!(memory_operand("[r3, #132]"), Some(("r3".to_owned(), 132)));
        assert_eq!(memory_operand("qword ptr [rax + 0x18]"), Some(("rax".to_owned(), 0x18)));
        assert_eq!(memory_operand("[x0]"), Some(("x0".to_owned(), 0)));
        assert_eq!(memory_operand("[rax - 8]"), None);
        assert_eq!(memory_operand("r3"), None);
    }
}

/// The hard-float A32 fixture (tests/fixtures/src/vcall-classes.cpp): a base method's call through `this`'s vtable,
/// a constructor taking floats, getters and setters.
#[cfg(test)]
mod fixture_tests {
    use crate::Project;

    const STAGE_CONSTRUCTOR: u64 = 0x20438;
    const STAGE_SHAPE: u64 = 0x20474;
    const STAGE_RUN: u64 = 0x20480;
    const SMOOTH_SHAPE: u64 = 0x204b8;
    /// `_start`'s call of the Stage constructor.
    const CONSTRUCTOR_CALL: u64 = 0x20394;

    fn project() -> Project {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin/vcall-classes-arm.elf");
        Project::new(rampage_loaders::Binary::open(path).unwrap())
    }

    #[test]
    fn reach_follows_a_call_through_this_vtable_to_every_override() {
        let reach = project().function_reach(STAGE_RUN, 3).unwrap();
        assert_eq!(reach.virtual_calls, 1);
        let reached = |address: u64| reach.functions.iter().find(|function| function.address == address);
        for shape in [STAGE_SHAPE, SMOOTH_SHAPE] {
            assert!(reached(shape).is_some_and(|function| function.r#virtual && function.depth == 1), "{shape:#x}");
        }
    }

    /// Thirteenth field run: a field search over a whole app found 39 stores of 1 at offset 0. `class` keeps to
    /// one class's code: its vtable's slots and the functions referencing the vtable (its constructor).
    #[test]
    fn a_field_search_keeps_to_one_classes_code() {
        let project = project();
        let stage = project.class_scope("Stage").unwrap();
        for function in [STAGE_CONSTRUCTOR, STAGE_SHAPE, STAGE_RUN] {
            assert!(stage.functions.contains(&function), "{function:#x} in {stage:?}");
        }
        assert!(!stage.functions.contains(&SMOOTH_SHAPE) && stage.vptr_writers >= 1, "{stage:?}");
        // A name matching one class but for case names it.
        let smooth = project.class_scope("smooth").unwrap();
        assert_eq!(smooth.class.as_deref(), Some("Smooth"));
        assert!(smooth.functions.contains(&SMOOTH_SHAPE) && !smooth.functions.contains(&STAGE_SHAPE), "{smooth:?}");
        // The vtable's address names the same class; a name no class has is refused.
        let by_address = project.class_scope(&format!("{:#x}", stage.vtables[0])).unwrap();
        assert_eq!((&by_address.functions, by_address.class.as_deref()), (&stage.functions, Some("Stage")));
        assert!(project.class_scope("NoSuchClass").unwrap_err().to_string().contains("class_evidence"));
        // Part of a name is no class: refused, listing the classes it could mean.
        let part = project.class_scope("Smoo").unwrap_err().to_string();
        assert!(part.contains("Smooth (0x") && part.contains("exact name"), "{part}");
        let ambiguous = project.class_scope("S").unwrap_err().to_string();
        assert!(ambiguous.contains("Smooth (0x") && ambiguous.contains("Stage (0x"), "{ambiguous}");
        // `block` (offset 8) is stored by setBlock (the constructor stores it as half of a pair, which field mode
        // does not match); another class's code does not store it.
        let search = |class: &str| {
            let request =
                format!(r#"{{"mode": {{"kind": "field", "offset": 8, "access": "write", "class": "{class}"}}}}"#);
            project.search_page(&crate::SearchRequest::from_json(request.as_bytes()).unwrap()).unwrap()
        };
        let page = search("Stage");
        let functions: Vec<&str> =
            page["hits"].as_array().unwrap().iter().filter_map(|hit| hit["code"]["native_function"].as_str()).collect();
        assert_eq!(functions, ["0x204ac"], "{page}");
        assert!(stage.functions.contains(&0x204ac));
        assert!(page["limitations"][0].as_str().unwrap().starts_with("Only class"), "{page}");
        assert_eq!(page["class_scope"]["class"], "Stage", "{page}");
        assert_eq!(page["class_scope"]["vtables"][0], format!("{:#x}", stage.vtables[0]), "{page}");
        assert_eq!(search("Wide")["total"], 0);
    }

    #[test]
    fn a_hard_float_constructor_keeps_this_first() {
        let project = project();
        let code = project.decompile(STAGE_CONSTRUCTOR).unwrap().code;
        let signature = code.lines().find(|line| line.contains("sub_20438(")).unwrap();
        let first = signature.split_once('(').unwrap().1.split(',').next().unwrap();
        assert!(first.contains('*'), "this is the first parameter: {code}");
        let caller = project.decompile(CONSTRUCTOR_CALL).unwrap().code;
        let call = caller.lines().find(|line| line.contains("sub_20438(") && line.contains("plain")).unwrap();
        assert!(call.contains("\"plain\",0x20,"), "core arguments first, floats after: {call}");
    }

    /// tests/fixtures/src/float-args.cpp: a stripped constructor `(this, name, block, float, float)` called with
    /// arguments kept in callee-saved registers decompiles with its core parameters first, as its callers pass them.
    #[test]
    fn a_called_hard_float_constructor_lists_core_parameters_first() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin/float-args-arm.elf");
        let project = Project::new(rampage_loaders::Binary::open(path).unwrap());
        let decompilation = project.decompile(0x20310).unwrap();
        let code = &decompilation.code;
        let signature = code.lines().find(|line| line.contains("sub_20310(")).unwrap();
        assert!(signature.split_once('(').unwrap().1.split(',').next().unwrap().contains('*'), "this first: {code}");
        // Parameters in order by storage: r0, r1, r2, then s0 and s1 (only stored, typed float by their VFP
        // argument registers).
        assert_eq!(parameters(&decompilation), ["0x20", "0x24", "0x28", "0x300", "0x304"], "{code}");
        assert!(code.contains("float4 param_4,") && code.contains("float4 param_5)"), "{code}");
        let caller = project.decompile(0x201c8).unwrap().code;
        let call = caller.lines().find(|line| line.contains("sub_20310(") && line.contains("right")).unwrap();
        assert!(call.contains("\"right\",0x40,"), "core arguments first, floats after: {call}");
    }

    /// Each recovered parameter's storage address.
    fn parameters(decompilation: &crate::Decompilation) -> Vec<String> {
        let value = serde_json::to_value(decompilation).unwrap();
        value["structure"]["signature"]["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .map(|parameter| parameter["storage"]["address"].as_str().unwrap().to_owned())
            .collect()
    }

    /// Thirteenth field run: a hard-float parameter that is only copied (kept in s16 across a call, then passed on
    /// in s0) stayed `xunknown4`; and a callee taking seven floats, one unused, has nine parameters, s4 included,
    /// while its caller passes float constants that printed as hex words.
    #[test]
    fn hard_float_parameters_that_are_only_copied_are_floats() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin/float-args-arm.elf");
        let project = Project::new(rampage_loaders::Binary::open(path).unwrap());
        let pass_on = project.decompile(0x20294).unwrap().code;
        let signature = pass_on.lines().find(|line| line.contains("sub_20294(")).unwrap();
        assert!(signature.contains("float4 param_2"), "{pass_on}");
        let mix = project.decompile(0x202f4).unwrap();
        let expected = ["0x20", "0x24", "0x300", "0x304", "0x308", "0x30c", "0x310", "0x314", "0x318"];
        assert_eq!(parameters(&mix), expected, "{}", mix.code);
        assert!(mix.code.contains("float4 param_7,"), "the unread s4 is a float too: {}", mix.code);
        let setup = project.decompile(0x202bc).unwrap().code;
        let call = setup.lines().find(|line| line.contains("sub_202f4(")).unwrap();
        assert!(call.contains("1.0") && call.contains("3000.0") && !call.contains("0x3f800000"), "{setup}");
    }

    /// Only a hard-float ABI passes values in VFP registers: the same code in an ELF whose header does not declare
    /// it (softfp, where s-registers are scratch) keeps an untyped s-register value untyped.
    #[test]
    fn float_register_typing_needs_the_hard_float_abi() {
        let source =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin/float-args-arm.elf");
        let mut bytes = std::fs::read(source).unwrap();
        // e_flags (little-endian): clear EF_ARM_ABI_FLOAT_HARD.
        let flags = u32::from_le_bytes(bytes[0x24..0x28].try_into().unwrap()) & !0x400;
        bytes[0x24..0x28].copy_from_slice(&flags.to_le_bytes());
        let directory = std::env::temp_dir().join(format!("rampage-softfp-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("softfp.elf");
        std::fs::write(&path, &bytes).unwrap();
        let project = Project::new(rampage_loaders::Binary::open(&path).unwrap());
        let mix = project.decompile(0x202f4).unwrap().code;
        std::fs::remove_dir_all(&directory).ok();
        let signature: String = mix.lines().take_while(|line| !line.starts_with('{')).collect();
        assert!(!signature.contains("float4 param_7"), "an unread s-register is no float here: {mix}");
    }

    #[test]
    fn call_arguments_name_core_and_vfp_registers() {
        let project = project();
        let arguments = project.call_arguments(&[CONSTRUCTOR_CALL]).unwrap().remove(&CONSTRUCTOR_CALL).unwrap();
        let by_register = |name: &str| arguments.iter().find(|argument| argument.register == name).unwrap();
        assert!(by_register("r0").value.is_none() && by_register("r0").set_by.ends_with("r4"));
        assert_eq!(by_register("r1").string.as_deref(), Some("plain"));
        assert_eq!(by_register("r2").value, Some(32));
        assert_eq!(by_register("s0").float.as_deref(), Some("22050.0"));
        assert_eq!(by_register("s1").float.as_deref(), Some("0.25"));
    }

    #[test]
    fn slot_hints_and_the_decompile_list() {
        use crate::cpp_exceptions::ClassPage;
        let recovery =
            project().class_evidence(ClassPage::VFTABLES, ClassPage::RTTI_CLASSES, None, None, false).unwrap();
        let class = |name: &str| recovery.rtti_classes.iter().find(|class| class.name == name).unwrap();
        let stage = class("Stage");
        let roles = stage.detail.slot_roles.clone().unwrap();
        // Slots: D1, D0 (both empty here), shape, run, blockSize, setBlock, reset.
        assert_eq!((roles.getters.as_str(), roles.setters.as_str(), roles.empty.as_str()), ("4", "5", "0-1,6"));
        assert_eq!(roles.calls_slots, "3:2");
        assert_eq!(stage.detail.decompile_overrides.clone().unwrap().at, [STAGE_SHAPE, STAGE_RUN]);
        let smooth = class("Smooth");
        assert_eq!(smooth.detail.decompile_overrides.clone().unwrap().at, [SMOOTH_SHAPE]);
        // Eighteen methods: the list holds sixteen and counts the rest.
        let wide = class("Wide").detail.decompile_overrides.clone().unwrap();
        assert_eq!((wide.at.len(), wide.more), (16, 2));
    }

    /// Soft-float code passes floats in core registers: the core-first reorder leaves its prototypes and calls
    /// as the default model decompiles them.
    #[test]
    fn soft_float_prototypes_are_unchanged() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/evaluate-float-armel.elf");
        let project = Project::new(rampage_loaders::Binary::open(path).unwrap());
        let code = project.decompile(0x205dc).unwrap().code;
        assert!(
            code.contains("mixed(uint4 param_1,xunknown4 param_2,uint4 param_3,uint4 param_4,uint4 param_5,"),
            "{code}"
        );
        let caller = project.decompile(0x20674).unwrap().code;
        assert!(caller.contains("mixed(param_1,0x3e800000,0,0x3fe00000,0x3e800000,"), "{caller}");
    }
}
