//! Objective-C message sends resolved to the method implementations they reach.
//!
//! A send is a call (or tail jump) to `objc_msgSend` and its variants, to an arm64 selector stub
//! (`objc_msgSend$selector` in `__objc_stubs`), or to an allocation fast path (`objc_alloc`, `objc_alloc_init`,
//! `objc_opt_new`). Its selector is the `__objc_selrefs` entry loaded into the selector register (x1 / rsi), or the
//! one the stub loads. Its receiver class is what is statically evident in the receiver register (x0 / rdi): a
//! class reference, `self` in a method of a known class, the class of `super`, the result of `+alloc` / `+new` /
//! `-init…` / `-class` on a known class, or the declared class of an ivar, a property or a well-known framework
//! method's result. Registers and stack slots are followed by a forward dataflow over each function's blocks, in
//! rounds that carry what functions return and blocks capture to where it is used.
//!
//! Resolution walks the receiver's class up its superclass chain within the binary, categories before the class's
//! own methods. A receiver whose class is known only as a static type (`self`) may be a subclass, so every
//! override in a local subclass is a target too and the send is `ambiguous`. A receiver of unknown class gets the
//! selector's implementations in the binary as `candidates`, never one guessed target.

mod state;
mod types;

use std::collections::hash_map::Entry as Entries;
use std::collections::{BTreeSet, HashMap, HashSet};

use rampage_arch::moves::{Address, Move, Moves, Source, X86Moves, a64_moves};
use rampage_arch::registers::{X86Registers, a64_access};
use rampage_arch::{Arch, Disassembler, Flow};
use rampage_loaders::objc::{ObjcRefs, ObjcReport};
use rampage_loaders::{Binary, Format};
use rayon::prelude::*;
use serde::Serialize;

use crate::discover::{DiscoveredFunction, Program};
use state::State;

/// The most implementations a send of unknown receiver lists as candidate targets; more are only counted.
pub const MAX_CANDIDATES: usize = 8;
const MAX_SUPERCLASS_DEPTH: usize = 64;
/// Passes over a function's blocks before its dataflow is taken as settled.
const MAX_PASSES: usize = 16;
/// Rounds over the functions that follow what others return and blocks capture.
const MAX_ROUNDS: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// The receiver class is known and exactly one implementation in the binary answers the selector.
    Resolved,
    /// The receiver class is known, but a subclass override or several categories make more than one
    /// implementation reachable.
    Ambiguous,
    /// The receiver class is known and no implementation in the binary answers the selector: it is inherited from
    /// a class outside the binary (a framework).
    Framework,
    /// The receiver class is unknown, or a framework class whose superclasses are; `targets` lists the
    /// implementations in the binary the send may reach (when there are at most [`MAX_CANDIDATES`]).
    Candidates,
    /// The receiver class is unknown and the binary implements no method of that selector.
    UnknownReceiver,
    /// The selector register's value is not statically evident.
    UnknownSelector,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Confidence::Resolved => "resolved",
            Confidence::Ambiguous => "ambiguous",
            Confidence::Framework => "framework",
            Confidence::Candidates => "candidates",
            Confidence::UnknownReceiver => "unknown_receiver",
            Confidence::UnknownSelector => "unknown_selector",
        }
    }

    /// Whether the send's targets are call edges: the receiver's class is known (`resolved`, `ambiguous`). The
    /// candidates of an unknown receiver are listed by the send, not drawn as calls.
    pub fn has_edges(self) -> bool {
        matches!(self, Confidence::Resolved | Confidence::Ambiguous)
    }
}

/// What the send's receiver is known to be.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Receiver {
    pub class: String,
    /// The receiver is the class object itself, so class (`+`) methods answer.
    pub class_object: bool,
    /// The receiver is of exactly this class, not possibly a subclass.
    pub exact: bool,
    /// Where the class came from: `self`, `super`, `class_ref`, `alloc` (a `+alloc`/`+new`/`-init…` result) or
    /// `class_of` (`-class` / `objc_opt_class` of a known object).
    pub source: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Send {
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub site: u64,
    /// The function containing the site.
    #[serde(serialize_with = "rampage_arch::hex::address")]
    pub function: u64,
    /// The runtime entry called: `objc_msgSend`, `objc_msgSendSuper2`, `objc_msgSend$` (a selector stub),
    /// `objc_alloc_init`, and so on.
    pub via: &'static str,
    pub selector: Option<String>,
    pub receiver: Option<Receiver>,
    pub confidence: Confidence,
    /// Implementations the send may reach, the statically looked-up one first.
    #[serde(serialize_with = "rampage_arch::hex::addresses")]
    pub targets: Vec<u64>,
    /// For a receiver of unknown class, how many implementations of the selector the binary has (also when there
    /// are too many to list).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidates: Option<usize>,
    /// Whether a framework may have further implementations the send reaches.
    #[serde(skip)]
    framework: bool,
}

/// Every resolved send in a program, sorted by site, and the selector stubs found.
#[derive(Debug, Default, Clone)]
pub struct Dispatch {
    pub sends: Vec<Send>,
    /// `__objc_stubs` entries and the selector each sends, sorted by address.
    pub stubs: Vec<(u64, String)>,
    pub warnings: Vec<String>,
}

impl Dispatch {
    /// The send at `site`.
    pub fn send_at(&self, site: u64) -> Option<&Send> {
        self.sends.binary_search_by_key(&site, |send| send.site).ok().map(|index| &self.sends[index])
    }

    /// The sends whose sites lie in `[start, end)`.
    pub fn sends_in(&self, start: u64, end: u64) -> &[Send] {
        let first = self.sends.partition_point(|send| send.site < start);
        let last = self.sends.partition_point(|send| send.site < end);
        &self.sends[first..last]
    }
}

/// A runtime entry point a call can reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Entry {
    Send,
    SendStret,
    Super,
    SuperStret,
    /// A selector stub, with its selector's symbol.
    Stub(u32),
    Alloc,
    /// `objc_allocWithZone`, which Swift code calls: `+allocWithZone:`.
    AllocWithZone,
    AllocInit,
    New,
    ClassOf,
    /// Returns its first argument (`objc_retain`, `objc_claimAutoreleasedReturnValue`, `objc_opt_self`, ...).
    Keep,
    /// Copies a block, and may move the variables it shares to the heap.
    CopyBlock,
    /// Copies the weak variable its second argument points at to the one its first does.
    CopyWeak,
    /// Writes its second argument to the variable its first points at (`objc_storeStrong`, `objc_initWeak`, ...).
    Store,
    /// Returns the object in the weak variable its argument points at.
    LoadWeak,
    /// Uses its first argument and returns nothing (`objc_release`, `objc_destroyWeak`).
    Release,
}

impl Entry {
    fn named(name: &str) -> Option<Entry> {
        let name = name.strip_prefix('_').unwrap_or(name);
        Some(match name {
            "objc_msgSend" | "objc_msgSend_fpret" | "objc_msgSend_fp2ret" => Entry::Send,
            "objc_msgSend_stret" => Entry::SendStret,
            "objc_msgSendSuper2" | "objc_msgSendSuper" => Entry::Super,
            "objc_msgSendSuper2_stret" | "objc_msgSendSuper_stret" => Entry::SuperStret,
            "objc_alloc" => Entry::Alloc,
            "objc_alloc_init" => Entry::AllocInit,
            "objc_opt_new" => Entry::New,
            "objc_opt_class" => Entry::ClassOf,
            "objc_opt_self"
            | "objc_retain"
            | "objc_retainAutorelease"
            | "objc_retainAutoreleasedReturnValue"
            | "objc_claimAutoreleasedReturnValue"
            | "objc_unsafeClaimAutoreleasedReturnValue"
            | "objc_retainAutoreleaseReturnValue"
            | "objc_autorelease"
            | "objc_autoreleaseReturnValue"
            | "swift_retain"
            | "swift_unknownObjectRetain"
            | "swift_getObjCClassMetadata" => Entry::Keep,
            "objc_retainBlock" | "_Block_copy" => Entry::CopyBlock,
            "objc_copyWeak" | "objc_moveWeak" => Entry::CopyWeak,
            "objc_storeStrong"
            | "objc_storeWeak"
            | "objc_initWeak"
            | "swift_unknownObjectWeakInit"
            | "swift_unknownObjectWeakAssign" => Entry::Store,
            "objc_loadWeak" | "objc_loadWeakRetained" | "swift_unknownObjectWeakLoadStrong" => Entry::LoadWeak,
            "objc_release"
            | "objc_destroyWeak"
            | "objc_autoreleasePoolPush"
            | "objc_autoreleasePoolPop"
            | "objc_opt_isKindOfClass"
            | "objc_opt_respondsToSelector"
            | "swift_release"
            | "swift_unknownObjectRelease"
            | "swift_unknownObjectWeakDestroy" => Entry::Release,
            "objc_allocWithZone" => Entry::AllocWithZone,
            _ => return None,
        })
    }

    fn via(self) -> &'static str {
        match self {
            Entry::Send => "objc_msgSend",
            Entry::SendStret => "objc_msgSend_stret",
            Entry::Super => "objc_msgSendSuper2",
            Entry::SuperStret => "objc_msgSendSuper2_stret",
            Entry::Stub(_) => "objc_msgSend$",
            Entry::Alloc => "objc_alloc",
            Entry::AllocInit => "objc_alloc_init",
            Entry::New => "objc_opt_new",
            Entry::ClassOf => "objc_opt_class",
            Entry::AllocWithZone => "objc_allocWithZone",
            Entry::Keep | Entry::CopyBlock | Entry::CopyWeak | Entry::Store | Entry::LoadWeak | Entry::Release => "",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Origin {
    SelfValue,
    ClassRef,
    Alloc,
    ClassOf,
    Ivar,
    Property,
    Constant,
    Declared,
    Returned,
    Capture,
}

impl Origin {
    fn as_str(self) -> &'static str {
        match self {
            Origin::SelfValue => "self",
            Origin::ClassRef => "class_ref",
            Origin::Alloc => "alloc",
            Origin::ClassOf => "class_of",
            Origin::Ivar => "ivar",
            Origin::Property => "property",
            Origin::Constant => "constant",
            Origin::Declared => "declared",
            Origin::Returned => "returned",
            Origin::Capture => "capture",
        }
    }
}

/// A register's statically evident value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Value {
    Unknown,
    Selector(u32),
    /// A class object.
    Class {
        class: u32,
        exact: bool,
        origin: Origin,
    },
    /// An instance.
    Object {
        class: u32,
        exact: bool,
        origin: Origin,
    },
    Entry(Entry),
    /// An address in the function's own frame, from the stack pointer on entry.
    Stack(i32),
    /// The offset of an instance variable holding an object of a class.
    IvarOffset(u32),
    /// The address of a variable holding an object of a class.
    Variable(u32, Origin),
    Nil,
    /// The address of code.
    Code(u64),
    /// The class of a block literal on the stack.
    StackBlock,
    /// The block literal the code at this address runs for.
    Block(u64),
}

impl Value {
    /// What a register holds that has this value on one path and `other` on another. A send to nil does nothing, so
    /// an object that may be nil keeps its class.
    fn join(self, other: Value) -> Value {
        match (self, other) {
            _ if self == other => self,
            (Value::Nil, value) | (value, Value::Nil) if value.is_typed() => value,
            (Value::Object { class, exact, origin }, Value::Object { class: same, exact: both, origin: from })
                if class == same =>
            {
                Value::Object { class, exact: exact && both, origin: origin.min(from) }
            }
            (Value::Class { class, exact, origin }, Value::Class { class: same, exact: both, origin: from })
                if class == same =>
            {
                Value::Class { class, exact: exact && both, origin: origin.min(from) }
            }
            _ => Value::Unknown,
        }
    }

    /// Whether this is an object or class object of a known class.
    fn is_typed(self) -> bool {
        matches!(self, Value::Object { .. } | Value::Class { .. })
    }

    fn from(self, origin: Origin) -> Value {
        match self {
            Value::Object { class, exact, .. } => Value::Object { class, exact, origin },
            Value::Class { class, exact, .. } => Value::Class { class, exact, origin },
            _ => Value::Unknown,
        }
    }
}

/// What functions return and blocks capture, as found so far.
#[derive(Debug, Default, PartialEq)]
struct Summaries {
    returns: HashMap<u64, Value>,
    /// By a block's code and the variable's offset in its literal; [`Value::Unknown`] where two literals differ.
    captures: HashMap<u64, HashMap<i32, Value>>,
}

/// What one function yields.
#[derive(Debug, Default)]
struct Outcome {
    sends: Vec<Send>,
    returned: Option<Value>,
    blocks: Vec<(u64, Vec<(i32, Value)>)>,
    /// The functions and blocks whose summaries were asked for.
    asked: Vec<u64>,
}

impl Outcome {
    fn returns(&mut self, value: Value) {
        self.returned = Some(self.returned.map_or(value, |returned| returned.join(value)));
    }
}

const REGISTERS: usize = 32;

/// Where an architecture passes a send's operands.
struct Abi {
    arch: Arch,
    receiver: usize,
    selector: usize,
    stret_receiver: usize,
    stret_selector: usize,
    result: usize,
    /// Registers a call clobbers.
    clobbered: u64,
    /// The general-purpose registers' bits in a [`rampage_arch::registers::RegisterAccess`].
    general: u64,
    stack_pointer: usize,
    /// Registers that pass arguments, and AArch64's X8, which passes where to put a large result.
    arguments: &'static [usize],
}

impl Abi {
    fn of(arch: Arch) -> Option<Abi> {
        match arch {
            Arch::Aarch64 => Some(Abi {
                arch,
                receiver: 0,
                selector: 1,
                stret_receiver: 0,
                stret_selector: 1,
                result: 0,
                clobbered: 0x7_ffff | 1 << 30,
                general: 0xffff_ffff,
                stack_pointer: 31,
                arguments: &[0, 1, 2, 3, 4, 5, 6, 7, 8],
            }),
            // RAX 0, RCX 1, RDX 2, RSI 6, RDI 7, R8 to R11.
            Arch::X86_64 => Some(Abi {
                arch,
                receiver: 7,
                selector: 6,
                stret_receiver: 6,
                stret_selector: 2,
                result: 0,
                clobbered: 0b0000_1111_1100_0111,
                general: 0xffff,
                stack_pointer: 4,
                arguments: &[7, 6, 2, 1, 8, 9],
            }),
            _ => None,
        }
    }
}

/// Symbols for selector and class names.
#[derive(Default)]
struct Interner {
    ids: HashMap<String, u32>,
    names: Vec<String>,
}

impl Interner {
    fn id(&mut self, name: &str) -> u32 {
        if let Some(&id) = self.ids.get(name) {
            return id;
        }
        let id = self.names.len() as u32;
        self.names.push(name.to_owned());
        self.ids.insert(name.to_owned(), id);
        id
    }

    fn get(&self, name: &str) -> Option<u32> {
        self.ids.get(name).copied()
    }
}

/// One class's own methods and its categories', instance methods at index 0 and class methods at 1.
#[derive(Default)]
struct ClassInfo {
    local: bool,
    superclass: Option<u32>,
    methods: [HashMap<u32, Vec<u64>>; 2],
    categories: [HashMap<u32, Vec<u64>>; 2],
    subclasses: Vec<u32>,
    /// The classes of the objects its properties' getters return.
    getters: HashMap<u32, u32>,
    /// The classes of the objects its ivars hold, by offset.
    ivars: HashMap<u32, u32>,
}

impl ClassInfo {
    /// What this class itself (categories first, as the runtime attaches them in front) answers `selector` with.
    fn own(&self, selector: u32, meta: bool) -> Option<&[u64]> {
        let level = usize::from(meta);
        self.categories[level].get(&selector).or_else(|| self.methods[level].get(&selector)).map(Vec::as_slice)
    }
}

struct Model<'a> {
    binary: &'a Binary,
    abi: Abi,
    symbols: Interner,
    classes: HashMap<u32, ClassInfo>,
    /// Every implementation of each selector, instance and class methods alike.
    implementations: HashMap<u32, Vec<u64>>,
    /// The class (and whether as class methods) each method implementation belongs to, when only one.
    owners: HashMap<u64, Option<(u32, bool)>>,
    selectors: HashMap<u64, u32>,
    class_refs: HashMap<u64, u32>,
    /// `__objc_superrefs` slots, which hold the class itself: the linker shares one with a class reference.
    super_refs: HashMap<u64, u32>,
    class_addresses: HashMap<u64, u32>,
    /// Entries reached by a direct call or jump.
    entries: HashMap<u64, Entry>,
    /// Entries whose address an import slot holds.
    slots: HashMap<u64, Entry>,
    /// Imported classes by slot (`_OBJC_CLASS_$_NSString` bound in the GOT).
    class_slots: HashMap<u64, u32>,
    /// Ivar offset variables, by the class of the object the ivar holds.
    ivar_offsets: HashMap<u64, u32>,
    /// Import slots of variables that hold an object of a known class (`NSApp`).
    variables: HashMap<u64, u32>,
    /// The sections of constant objects (`@"..."`, `@1`) and their classes.
    constants: Vec<(u64, u64, u32)>,
    /// Import slots of the class of block literals on the stack.
    block_classes: HashSet<u64>,
    known: types::Known,
    summaries: Summaries,
}

impl Summaries {
    fn of(program: &Program, outcomes: &[Outcome]) -> Summaries {
        let mut summaries = Summaries::default();
        for (function, outcome) in program.functions.iter().zip(outcomes) {
            if let Some(returned) = outcome.returned.filter(|value| value.is_typed()) {
                summaries.returns.insert(function.address, returned.from(Origin::Returned));
            }
            for (code, variables) in &outcome.blocks {
                let found: HashMap<i32, Value> =
                    variables.iter().map(|&(at, value)| (at, value.from(Origin::Capture))).collect();
                match summaries.captures.entry(*code) {
                    Entries::Vacant(entry) => _ = entry.insert(found),
                    Entries::Occupied(mut entry) => entry.get_mut().retain(|at, value| {
                        *value = found.get(at).map_or(Value::Unknown, |other| value.join(*other));
                        *value != Value::Unknown
                    }),
                }
            }
        }
        summaries
    }

    /// The functions and blocks whose summaries differ from `previous`.
    fn changed(&self, previous: &Summaries) -> HashSet<u64> {
        let returns = self.returns.iter().filter(|(function, value)| previous.returns.get(function) != Some(value));
        let captures = self.captures.iter().filter(|(code, found)| previous.captures.get(code) != Some(found));
        let gone = previous.returns.keys().filter(|function| !self.returns.contains_key(function));
        returns.map(|(function, _)| *function).chain(captures.map(|(code, _)| *code)).chain(gone.copied()).collect()
    }
}

/// Resolves the Objective-C sends of `program`'s functions. Images that are not Mach-O, or carry no Objective-C
/// selector references or send entry points, yield nothing, without decoding any code.
pub fn resolve<F>(binary: &Binary, program: &Program, report: &ObjcReport, new_decoder: F) -> Dispatch
where
    F: Fn() -> Option<Box<dyn Disassembler>> + Sync,
{
    let mut dispatch = Dispatch::default();
    if binary.format != Format::MachO {
        return dispatch;
    }
    let Some(abi) = Abi::of(binary.arch) else { return dispatch };
    let refs = rampage_loaders::objc::refs(binary);
    let Some(mut model) = Model::new(binary, abi, report, &refs, &new_decoder) else { return dispatch };
    dispatch.warnings = refs.warnings;
    dispatch.stubs = match new_decoder() {
        Some(mut decoder) => model.selector_stubs(decoder.as_mut()),
        None => Vec::new(),
    };
    let mut outcomes: Vec<Outcome> = Vec::new();
    outcomes.resize_with(program.functions.len(), Outcome::default);
    let mut due: Vec<bool> = vec![true; outcomes.len()];
    for _ in 0..MAX_ROUNDS {
        let model_ref = &model;
        outcomes.par_iter_mut().zip(&due).zip(&program.functions).filter(|((_, due), _)| **due).for_each_init(
            &new_decoder,
            |decoder, ((outcome, _), function)| {
                if let Some(decoder) = decoder {
                    *outcome = model_ref.function(program, function, decoder.as_mut());
                }
            },
        );
        let summaries = Summaries::of(program, &outcomes);
        let changed = summaries.changed(&model.summaries);
        if changed.is_empty() {
            break;
        }
        model.summaries = summaries;
        for (due, outcome) in due.iter_mut().zip(&outcomes) {
            *due = outcome.asked.iter().any(|asked| changed.contains(asked));
        }
    }
    let mut sends: Vec<Send> = outcomes.into_iter().flat_map(|outcome| outcome.sends).collect();
    sends.sort_by_key(|send| (send.site, send.function));
    sends.dedup_by_key(|send| send.site);
    dispatch.sends = sends;
    dispatch
}

/// Cheap evidence of where sends can be, without resolving any: the runtime entry points' stub and import-slot
/// addresses, the selector stub sections and the method implementations. A function none of whose references
/// reaches an entry makes no send, and only an implementation can be a send's target.
#[derive(Debug, Default)]
pub struct SendHints {
    entries: HashSet<u64>,
    stubs: Vec<(u64, u64)>,
    implementations: HashSet<u64>,
}

impl SendHints {
    /// The hints for `binary`, or `None` when sends are never resolved in it (not an arm64 or x86-64 Mach-O).
    pub fn new(binary: &Binary, report: &ObjcReport) -> Option<SendHints> {
        if binary.format != Format::MachO || Abi::of(binary.arch).is_none() {
            return None;
        }
        let mut hints = SendHints::default();
        let stubs = crate::functions::stub_names(binary);
        let named = stubs.iter().map(|(address, name)| (*address, name.as_str()));
        let slots = binary.import_slots.iter().map(|slot| (slot.address, slot.name.as_str()));
        let entries =
            named.chain(slots).filter(|(_, name)| Entry::named(name).is_some_and(|entry| !entry.via().is_empty()));
        hints.entries = entries.map(|(at, _)| at).collect();
        hints.stubs = binary
            .sections
            .iter()
            .filter(|section| section.name == "__objc_stubs")
            .map(|section| (section.address, section.address.saturating_add(section.size)))
            .collect();
        let methods = report.classes.iter().flat_map(|class| &class.methods);
        let methods = methods.chain(report.categories.iter().flat_map(|category| &category.methods));
        hints.implementations = methods.filter_map(|method| method.implementation).collect();
        Some(hints)
    }

    /// Whether a reference to `target` (a call, jump or slot load) may be part of a send.
    pub fn reaches_send(&self, target: u64) -> bool {
        self.entries.contains(&target) || self.stubs.iter().any(|&(start, end)| (start..end).contains(&target))
    }

    /// Whether `address` is a method implementation, the only thing a send can reach.
    pub fn is_implementation(&self, address: u64) -> bool {
        self.implementations.contains(&address)
    }
}

/// Names for the arm64 selector stubs in `__objc_stubs`, `_objc_msgSend$<selector>` as the linker's own symbols
/// name them, so a stripped image's stubs read as they do unstripped.
pub fn selector_stub_names(binary: &Binary) -> Vec<(u64, String)> {
    let has_stubs = binary.sections.iter().any(|section| section.name == "__objc_stubs" && section.size > 0);
    if binary.format != Format::MachO || !has_stubs {
        return Vec::new();
    }
    let Some(abi) = Abi::of(binary.arch) else { return Vec::new() };
    let refs = rampage_loaders::objc::refs(binary);
    let new_decoder = || binary.decoder().ok();
    let Some(mut model) = Model::new(binary, abi, &ObjcReport::default(), &refs, &new_decoder) else {
        return Vec::new();
    };
    let Some(mut decoder) = new_decoder() else { return Vec::new() };
    let stubs = model.selector_stubs(decoder.as_mut());
    stubs.into_iter().map(|(address, selector)| (address, format!("_objc_msgSend${selector}"))).collect()
}

impl<'a> Model<'a> {
    fn new<F>(binary: &'a Binary, abi: Abi, report: &ObjcReport, refs: &ObjcRefs, new_decoder: &F) -> Option<Model<'a>>
    where
        F: Fn() -> Option<Box<dyn Disassembler>>,
    {
        let mut symbols = Interner::default();
        let mut entries = HashMap::new();
        let stubs = match new_decoder() {
            Some(_) => crate::functions::stub_names(binary),
            None => return None,
        };
        for (address, name) in &stubs {
            if let Some(entry) = Entry::named(name) {
                entries.insert(*address, entry);
            }
        }
        let mut slots = HashMap::new();
        let mut class_slots = HashMap::new();
        let mut variables = HashMap::new();
        let mut block_classes = HashSet::new();
        let mut ivar_offsets = HashMap::new();
        for slot in &binary.import_slots {
            if let Some(entry) = Entry::named(&slot.name) {
                slots.insert(slot.address, entry);
            }
            let name = slot.name.strip_prefix('_').unwrap_or(&slot.name);
            if let Some(class) = name.strip_prefix("OBJC_CLASS_$_") {
                class_slots.insert(slot.address, symbols.id(class));
            }
            if name == "_NSConcreteStackBlock" {
                block_classes.insert(slot.address);
            }
            if let Some(class) = types::variable_class(name) {
                variables.insert(slot.address, symbols.id(class));
            }
        }
        let has_stubs = binary.sections.iter().any(|section| section.name == "__objc_stubs" && section.size > 0);
        if refs.selectors.is_empty() || (entries.is_empty() && slots.is_empty() && !has_stubs) {
            return None;
        }
        let selectors = refs.selectors.iter().map(|(&slot, name)| (slot, symbols.id(name))).collect();
        let class_refs = refs.classes.iter().map(|(&slot, name)| (slot, symbols.id(name))).collect();
        let super_refs = refs.supers.iter().map(|(&slot, name)| (slot, symbols.id(name))).collect();
        let class_addresses = refs.class_addresses.iter().map(|(&at, name)| (at, symbols.id(name))).collect();
        let mut classes: HashMap<u32, ClassInfo> = HashMap::new();
        let mut implementations: HashMap<u32, Vec<u64>> = HashMap::new();
        let mut owners: HashMap<u64, Option<(u32, bool)>> = HashMap::new();
        let mut add = |symbols: &mut Interner,
                       classes: &mut HashMap<u32, ClassInfo>,
                       class: u32,
                       method: &rampage_loaders::objc::ObjcMethod,
                       category: bool| {
            let Some(implementation) = method.implementation else { return };
            let selector = symbols.id(&method.selector);
            let info = classes.entry(class).or_default();
            let level = usize::from(method.class_method);
            let table = if category { &mut info.categories[level] } else { &mut info.methods[level] };
            table.entry(selector).or_default().push(implementation);
            let all = implementations.entry(selector).or_default();
            if !all.contains(&implementation) {
                all.push(implementation);
            }
            // One implementation shared by methods of different classes (identical code folded) has no one owner.
            let owner = (class, method.class_method);
            owners
                .entry(implementation)
                .and_modify(|existing| *existing = existing.filter(|existing| *existing == owner))
                .or_insert(Some(owner));
        };
        for class in &report.classes {
            let id = symbols.id(&class.name);
            let superclass = class.superclass.as_deref().map(|name| symbols.id(name));
            let info = classes.entry(id).or_default();
            info.local = true;
            info.superclass = superclass;
            for property in &class.properties {
                if let Some((getter, held)) = types::getter(property) {
                    info.getters.insert(symbols.id(getter), symbols.id(held));
                }
            }
            for ivar in &class.ivars {
                let Some(held) = ivar.type_encoding.as_deref().and_then(types::object_class) else { continue };
                let held = symbols.id(held);
                ivar_offsets.extend(ivar.offset_variable.map(|variable| (variable, held)));
                info.ivars.extend(ivar.offset.map(|offset| (offset, held)));
            }
            for method in &class.methods {
                add(&mut symbols, &mut classes, id, method, false);
            }
        }
        for category in &report.categories {
            let Some(class) = category.class.as_deref() else { continue };
            let id = symbols.id(class);
            for property in &category.properties {
                if let Some((getter, held)) = types::getter(property) {
                    let held = symbols.id(held);
                    classes.entry(id).or_default().getters.insert(symbols.id(getter), held);
                }
            }
            for method in &category.methods {
                add(&mut symbols, &mut classes, id, method, true);
            }
        }
        let constants = binary.sections.iter().filter_map(|section| {
            let class = types::constant_class(&section.name)?;
            Some((section.address, section.address.saturating_add(section.size), symbols.id(class)))
        });
        let constants = constants.collect();
        let known = types::Known::new(&mut symbols);
        let mut links: Vec<(u32, u32)> =
            classes.iter().filter_map(|(&class, info)| Some((info.superclass?, class))).collect();
        // A framework class between two others links them too.
        let mut linked: HashSet<u32> = classes.iter().filter(|(_, info)| info.local).map(|(&class, _)| class).collect();
        let mut next = 0;
        while let Some(&(superclass, _)) = links.get(next) {
            next += 1;
            if linked.insert(superclass)
                && let Some(above) = known.superclass(superclass)
            {
                links.push((above, superclass));
            }
        }
        for (superclass, class) in links {
            classes.entry(superclass).or_default().subclasses.push(class);
        }
        for info in classes.values_mut() {
            info.subclasses.sort_unstable();
        }
        for list in implementations.values_mut() {
            list.sort_unstable();
        }
        Some(Model {
            binary,
            abi,
            symbols,
            classes,
            implementations,
            owners,
            selectors,
            class_refs,
            super_refs,
            class_addresses,
            entries,
            slots,
            class_slots,
            ivar_offsets,
            variables,
            constants,
            block_classes,
            known,
            summaries: Summaries::default(),
        })
    }

    /// Finds the selector stubs in `__objc_stubs` (each loads its selector and jumps to `objc_msgSend`) and adds
    /// them as entries.
    fn selector_stubs(&mut self, decoder: &mut dyn Disassembler) -> Vec<(u64, String)> {
        let mut found = Vec::new();
        let sections: Vec<(u64, u64)> = self
            .binary
            .sections
            .iter()
            .filter(|section| section.name == "__objc_stubs")
            .map(|section| (section.address, section.address.saturating_add(section.size)))
            .collect();
        for (start, end) in sections {
            let mut state = State::unknown();
            let mut tools = Tools::default();
            let mut stub: Option<u64> = None;
            let mut address = start;
            decoder.reset();
            while address < end {
                let Some(code) = self.binary.code_from(address) else { break };
                let code = &code[..code.len().min((end - address) as usize)];
                let insn = decoder.decode(code, address);
                let bytes = &code[..usize::from(insn.len).min(code.len())];
                let next = address + u64::from(insn.len.max(1));
                if matches!(insn.flow, Flow::Halt | Flow::Invalid) {
                    stub = None;
                    address = next;
                    decoder.reset();
                    continue;
                }
                let first = *stub.get_or_insert(address);
                if matches!(insn.flow, Flow::Jump(_) | Flow::IndirectJump | Flow::Return) {
                    if let Some(Entry::Send) = self.callee(&insn, bytes, &state)
                        && let Value::Selector(selector) = state.registers[self.abi.selector]
                    {
                        found.push((first, selector));
                    }
                    state = State::unknown();
                    stub = None;
                    decoder.reset();
                } else {
                    self.step(&insn, bytes, &mut state, &mut tools);
                }
                address = next;
            }
        }
        for &(address, selector) in &found {
            self.entries.insert(address, Entry::Stub(selector));
        }
        found.into_iter().map(|(address, selector)| (address, self.symbols.names[selector as usize].clone())).collect()
    }

    /// The entry a call or jump instruction reaches, if it is one: a direct target, an import slot it branches
    /// through, or a register holding an entry's address.
    fn callee(&self, insn: &rampage_arch::Insn, bytes: &[u8], state: &State) -> Option<Entry> {
        match insn.flow {
            Flow::Call(target) | Flow::Jump(target) => self.entries.get(&target).copied(),
            Flow::IndirectCall | Flow::IndirectJump => {
                if let Some(slot) = insn.data_ref.filter(|_| insn.accesses) {
                    return self.slots.get(&slot).copied();
                }
                match state.registers[branch_register(self.abi.arch, bytes)?] {
                    Value::Entry(entry) => Some(entry),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// Applies one non-branching instruction's effect on the tracked registers and stack slots.
    fn step(&self, insn: &rampage_arch::Insn, bytes: &[u8], state: &mut State, tools: &mut Tools) {
        let (access, moves) = match self.abi.arch {
            Arch::Aarch64 => match bytes.first_chunk::<4>().map(|word| u32::from_le_bytes(*word)) {
                Some(word) => (a64_access(word), a64_moves(word)),
                None => (None, Moves::default()),
            },
            _ => (
                tools.registers.access(bytes, insn.address).map(|(_, access)| access),
                tools.moves.moves(bytes, insn.address),
            ),
        };
        let Some(access) = access else {
            *state = State::unknown();
            return;
        };
        let written = access.writes & self.abi.general;
        // Only a plain load or address formation gives its destination the referenced value; an x86 instruction
        // that also reads the destination (`add rax, [slot]`) computes something else. (An AArch64 load reads its
        // destination only as the base, `ldr x1, [x1, #off]`, which the decoder already folded into the address.)
        let value = match insn.data_ref {
            _ if self.abi.arch == Arch::X86_64 && access.reads & written != 0 => Value::Unknown,
            Some(at) if insn.accesses => self.loaded(at),
            Some(at) => self.address(at),
            None => Value::Unknown,
        };
        let value = if written.count_ones() == 1 { value } else { Value::Unknown };
        // Every move reads the registers as they were before the instruction.
        let before = state.registers;
        let known =
            |address: &Address| (address.base.map_or(Value::Unknown, |base| before[base]), address.displacement);
        let mut results = [None; 4];
        for (result, step) in results.iter_mut().zip(&moves.list) {
            *result = match step {
                Move::Load { register, address } => Some((*register, self.load(&before, state, address))),
                Move::Form { register, address } => Some((*register, self.formed(&before, address))),
                Move::Zero { register } => Some((*register, Value::Nil)),
                Move::Store { .. } => None,
            };
            // An address computed with an index is not followed.
            if let (Move::Form { address, .. }, Some((_, Value::Unknown))) = (step, *result)
                && let (Value::Stack(offset), displacement) = known(address)
            {
                state.escape(at_offset(offset, displacement).unwrap_or(i32::MIN));
            }
        }
        for step in &moves.list {
            let Move::Store { source, address, size } = step else { continue };
            let value = match source {
                Source::Register(register) => before[*register],
                Source::Zero => Value::Nil,
                Source::Other => Value::Unknown,
            };
            match (known(address), address.index) {
                ((Value::Stack(offset), displacement), None) => match at_offset(offset, displacement) {
                    Some(offset) => state.store(offset, *size, value),
                    None => state.escape(i32::MIN),
                },
                ((Value::Stack(offset), displacement), Some(_)) => {
                    state.escape(at_offset(offset, displacement).unwrap_or(i32::MIN));
                }
                _ => {
                    if let Value::Stack(offset) = value {
                        state.escape(offset);
                    }
                    state.stray_store();
                }
            }
        }
        for (register, &held) in before.iter().enumerate() {
            let Value::Stack(offset) = held else { continue };
            // Arithmetic on the address, or a write whose extent is not known.
            if (written != 0 && moves.operands & (1 << register) != 0)
                || (moves.writes_elsewhere && access.reads & (1 << register) != 0)
            {
                state.escape(offset);
            }
        }
        if moves.writes_elsewhere {
            state.stray_store();
        }
        for (register, slot) in state.registers.iter_mut().enumerate() {
            if written & (1 << register) != 0 {
                *slot = value;
            }
        }
        for (register, value) in results.into_iter().flatten() {
            if value != Value::Unknown {
                state.registers[register] = value;
            }
        }
    }

    /// What an address of the image is: a class, or a constant object.
    fn address(&self, at: u64) -> Value {
        if let Some(&class) = self.class_addresses.get(&at) {
            return Value::Class { class, exact: true, origin: Origin::ClassRef };
        }
        match self.constants.iter().find(|&&(start, end, _)| (start..end).contains(&at)) {
            Some(&(_, _, class)) => Value::Object { class, exact: false, origin: Origin::Constant },
            None if self.binary.is_code(at) => Value::Code(at),
            None => Value::Unknown,
        }
    }

    /// The value of an address computed from registers: a copy, a place in the frame, or an instance variable.
    fn formed(&self, registers: &[Value; REGISTERS], address: &Address) -> Value {
        let Some(base) = address.base.map(|base| registers[base]) else { return Value::Unknown };
        match (base, address.index.map(|index| registers[index]), address.displacement) {
            (_, Some(Value::IvarOffset(class)), 0) | (Value::IvarOffset(class), Some(_), 0) if !address.scaled => {
                Value::Variable(class, Origin::Ivar)
            }
            (_, Some(_), _) => Value::Unknown,
            (value, None, 0) => value,
            (Value::Stack(offset), None, displacement) => {
                at_offset(offset, displacement).map_or(Value::Unknown, Value::Stack)
            }
            (Value::Object { class, .. }, None, displacement) => {
                self.ivar(class, displacement).map_or(Value::Unknown, |held| Value::Variable(held, Origin::Ivar))
            }
            (Value::Block(code), None, displacement) => match self.captured(code, displacement) {
                Value::Object { class, .. } => Value::Variable(class, Origin::Capture),
                _ => Value::Unknown,
            },
            _ => Value::Unknown,
        }
    }

    /// What a load through registers yields: a stack slot's value, or the object in a variable of a known class.
    fn load(&self, registers: &[Value; REGISTERS], state: &State, address: &Address) -> Value {
        // An object's first word is its class, not the object the formed address would stand for.
        if let (Some(Value::Object { class, .. }), None) = (address.base.map(|base| registers[base]), address.index) {
            return self
                .ivar(class, address.displacement)
                .map_or(Value::Unknown, |held| held_object(held, Origin::Ivar));
        }
        if let (Some(Value::Block(code)), None) = (address.base.map(|base| registers[base]), address.index) {
            return self.captured(code, address.displacement);
        }
        self.variable(self.formed(registers, address), state)
    }

    /// The captured variable at `offset` in the literal of the block that `code` runs for.
    fn captured(&self, code: u64, offset: i64) -> Value {
        let variables = self.summaries.captures.get(&code);
        let value = i32::try_from(offset).ok().and_then(|offset| variables?.get(&offset).copied());
        value.unwrap_or(Value::Unknown)
    }

    /// What the variable at the address `pointer` holds.
    fn variable(&self, pointer: Value, state: &State) -> Value {
        match pointer {
            Value::Stack(offset) => state.slot(offset),
            Value::Variable(class, origin) => held_object(class, origin),
            _ => Value::Unknown,
        }
    }

    /// The class of the object in the instance variable at `offset` of an object of `class`.
    fn ivar(&self, class: u32, offset: i64) -> Option<u32> {
        let offset = u32::try_from(offset).ok()?;
        self.ancestry(class).find_map(|class| self.classes.get(&class)?.ivars.get(&offset).copied())
    }

    /// `class` and its superclasses, as far as the binary and the known framework classes tell.
    fn ancestry(&self, class: u32) -> impl Iterator<Item = u32> {
        let superclass = |class: &u32| {
            let local = self.classes.get(class).filter(|info| info.local).and_then(|info| info.superclass);
            local.or_else(|| self.known.superclass(*class))
        };
        std::iter::successors(Some(class), superclass).take(MAX_SUPERCLASS_DEPTH)
    }

    /// What a load from `at` yields.
    fn loaded(&self, at: u64) -> Value {
        if let Some(&selector) = self.selectors.get(&at) {
            return Value::Selector(selector);
        }
        if let Some(&class) =
            self.class_refs.get(&at).or_else(|| self.super_refs.get(&at)).or_else(|| self.class_slots.get(&at))
        {
            return Value::Class { class, exact: true, origin: Origin::ClassRef };
        }
        if let Some(&entry) = self.slots.get(&at) {
            return Value::Entry(entry);
        }
        if self.block_classes.contains(&at) {
            return Value::StackBlock;
        }
        if let Some(&class) = self.ivar_offsets.get(&at) {
            return Value::IvarOffset(class);
        }
        if let Some(&class) = self.variables.get(&at) {
            return Value::Variable(class, Origin::Declared);
        }
        // A GOT entry the linker made for a local class holds the class's address.
        let target = self.binary.rebase_target(at).or_else(|| {
            let size = self.binary.arch.default_pointer_size()?;
            (!self.binary.has_chained_fixups()).then(|| self.binary.read_pointer(at, size)).flatten()
        });
        match target.and_then(|target| self.class_addresses.get(&target)) {
            Some(&class) => Value::Class { class, exact: true, origin: Origin::ClassRef },
            None => Value::Unknown,
        }
    }

    /// The value `self` has on entry to the method at `function`, if it is one of exactly one class.
    fn entry_self(&self, function: u64) -> Value {
        match self.owners.get(&function) {
            Some(Some((class, true))) => Value::Class { class: *class, exact: false, origin: Origin::SelfValue },
            Some(Some((class, false))) => Value::Object { class: *class, exact: false, origin: Origin::SelfValue },
            _ if self.summaries.captures.contains_key(&function) => Value::Block(function),
            _ => Value::Unknown,
        }
    }

    fn function(&self, program: &Program, function: &DiscoveredFunction, decoder: &mut dyn Disassembler) -> Outcome {
        let mut outcome = Outcome::default();
        // A stub's jump to the runtime is not a send of its own; its callers' sends are.
        if self.entries.contains_key(&function.address) {
            return outcome;
        }
        let blocks = &function.blocks;
        let index: HashMap<u64, usize> = blocks.iter().enumerate().map(|(index, block)| (block.start, index)).collect();
        let Some(&entry) = index.get(&function.address) else { return outcome };
        let mut start = State::unknown();
        start.registers[self.abi.stack_pointer] = Value::Stack(0);
        start.registers[self.abi.receiver] = self.entry_self(function.address);
        let mut tools = Tools::default();
        let mut any = false;
        let settled = settle(blocks.len(), entry, start, |position, mut state| {
            let block = &blocks[position];
            let run = Run { program, function, start: block.start, end: block.end };
            let successors = self.block(&run, &mut state, decoder, &mut tools, None, &mut any)?;
            Some((state, successors.into_iter().filter_map(|at| index.get(&at).copied()).collect()))
        });
        // Inputs that never settled may still be more specific than every path allows: resolve nothing rather
        // than risk a send resolved from a value some path does not have.
        let Some(inputs) = settled.filter(|_| any) else { return outcome };
        // One more pass from the settled inputs records the sends.
        for (position, block) in blocks.iter().enumerate() {
            let Some(mut state) = inputs[position].clone() else { continue };
            let run = Run { program, function, start: block.start, end: block.end };
            self.block(&run, &mut state, decoder, &mut tools, Some(&mut outcome), &mut any);
        }
        // Only a block's code finds its first argument without a class; it may be one whose literal comes to light.
        outcome.asked.push(function.address);
        outcome.asked.sort_unstable();
        outcome.asked.dedup();
        outcome
    }

    /// Runs one block from `state`, recording its sends when asked, and returns the block's successors.
    fn block(
        &self,
        run: &Run,
        state: &mut State,
        decoder: &mut dyn Disassembler,
        tools: &mut Tools,
        mut record: Option<&mut Outcome>,
        any: &mut bool,
    ) -> Option<Vec<u64>> {
        let Run { program, function, start, end } = *run;
        let code = self.binary.code_from(start)?;
        let code = &code[..code.len().min(end.saturating_sub(start) as usize)];
        decoder.reset();
        let mut offset = 0;
        let mut last = None;
        while offset < code.len() {
            let address = start + offset as u64;
            let insn = decoder.decode(&code[offset..], address);
            let bytes = &code[offset..(offset + usize::from(insn.len)).min(code.len())];
            offset += usize::from(insn.len.max(1));
            last = Some((insn.address, insn.len, insn.flow, insn.conditional));
            match insn.flow {
                Flow::Call(_) | Flow::IndirectCall | Flow::Jump(_) | Flow::IndirectJump => {
                    let jump = matches!(insn.flow, Flow::Jump(_) | Flow::IndirectJump);
                    let entry = self.callee(&insn, bytes, state);
                    let inside =
                        |target: &u64| function.blocks.binary_search_by_key(target, |block| block.start).is_ok();
                    let result = match (entry, insn.flow) {
                        (Some(entry), _) => {
                            *any = true;
                            let (send, mut result) = self.send(function.address, address, entry, state);
                            if let Some(send) = send {
                                if !result.is_typed() {
                                    result = self.returned(&send, record.as_deref_mut());
                                }
                                if let Some(outcome) = record.as_deref_mut() {
                                    outcome.sends.push(send);
                                }
                            }
                            result
                        }
                        (None, Flow::Jump(target)) if inside(&target) => continue,
                        (None, Flow::Call(target) | Flow::Jump(target)) => {
                            *any |= program.functions.binary_search_by_key(&target, |f| f.address).is_ok();
                            if let Some(outcome) = record.as_deref_mut() {
                                outcome.asked.push(target);
                            }
                            self.summaries.returns.get(&target).copied().unwrap_or(Value::Unknown)
                        }
                        (None, Flow::IndirectJump) if function.switch_cases(address).is_some() => continue,
                        _ => Value::Unknown,
                    };
                    if let Some(outcome) = record.as_deref_mut() {
                        for &register in self.abi.arguments {
                            if let Value::Stack(offset) = state.registers[register] {
                                outcome.blocks.extend(state.block(offset));
                            }
                        }
                        if jump {
                            outcome.returns(result);
                        }
                    }
                    self.after_call(entry, state);
                    for (register, slot) in state.registers.iter_mut().enumerate() {
                        if self.abi.clobbered & (1 << register) != 0 {
                            *slot = Value::Unknown;
                        }
                    }
                    state.registers[self.abi.result] = result;
                }
                Flow::Return => {
                    let result = state.registers[self.abi.result];
                    *any |= result.is_typed();
                    if let Some(outcome) = record.as_deref_mut() {
                        outcome.returns(result);
                    }
                }
                Flow::Invalid => return None,
                _ => self.step(&insn, bytes, state, tools),
            }
        }
        let (address, len, flow, conditional) = last?;
        let next = address + u64::from(len.max(1));
        let mut successors = Vec::new();
        match flow {
            Flow::Jump(target) => successors.push(target),
            Flow::ConditionalJump(target) => successors.extend([target, next]),
            Flow::IndirectJump => successors.extend(function.switch_cases(address).unwrap_or_default()),
            Flow::Return | Flow::Halt | Flow::Invalid => {}
            Flow::Call(_) | Flow::IndirectCall if program.is_noreturn_call(address) => {}
            Flow::Next | Flow::Call(_) | Flow::IndirectCall => successors.push(next),
        }
        if conditional {
            successors.push(next);
        }
        Some(successors)
    }

    /// What a call of `entry` (or of code not known) may do to the stack slots.
    fn after_call(&self, entry: Option<Entry>, state: &mut State) {
        let abi = &self.abi;
        match entry {
            Some(Entry::Store) => match state.registers[abi.receiver] {
                Value::Stack(offset) => state.store(offset, 8, state.registers[abi.selector]),
                _ => state.stray_store(),
            },
            Some(Entry::CopyWeak) => match state.registers[abi.receiver] {
                Value::Stack(offset) => state.store(offset, 8, self.variable(state.registers[abi.selector], state)),
                _ => state.stray_store(),
            },
            Some(
                Entry::Keep
                | Entry::LoadWeak
                | Entry::Release
                | Entry::Alloc
                | Entry::AllocWithZone
                | Entry::AllocInit
                | Entry::New
                | Entry::ClassOf,
            ) => state.call(&[], abi.stack_pointer),
            // The structure with the receiver and class that a send to super is given is only read.
            Some(Entry::Super) => state.call(&abi.arguments[1..], abi.stack_pointer),
            Some(Entry::Send | Entry::Stub(_)) => {
                let selector = match (entry, state.registers[abi.selector]) {
                    (Some(Entry::Stub(selector)), _) | (_, Value::Selector(selector)) => Some(selector),
                    _ => None,
                };
                let written = selector.map(|selector| types::written(&self.symbols.names[selector as usize]));
                // A register whose argument has a known size gives the callee no more than that.
                let (mut others, mut bounded) = (Vec::new(), Vec::new());
                for (index, &register) in abi.arguments.iter().enumerate() {
                    let size = written.as_ref().and_then(|written| written.iter().find(|(at, _)| *at == index));
                    match (state.registers[register], size) {
                        (Value::Stack(offset), Some(&(_, size))) => bounded.push((offset, size)),
                        _ => others.push(register),
                    }
                }
                for (offset, size) in bounded {
                    state.store(offset, size, Value::Unknown);
                }
                state.call(&others, abi.stack_pointer);
            }
            _ => state.call(abi.arguments, abi.stack_pointer),
        }
    }

    /// The send `entry` makes from `site` with the registers in `state`, and the value it returns.
    fn send(&self, function: u64, site: u64, entry: Entry, state: &State) -> (Option<Send>, Value) {
        let abi = &self.abi;
        let receiver = state.registers[abi.receiver];
        let selector_value = |register: usize| match state.registers[register] {
            Value::Selector(selector) => Some(selector),
            _ => None,
        };
        let named = |name: &str| self.symbols.get(name);
        let (selector, receiver, result) = match entry {
            Entry::Keep => return (None, receiver),
            Entry::CopyBlock | Entry::CopyWeak => return (None, Value::Unknown),
            Entry::Store => return (None, state.registers[abi.selector]),
            Entry::LoadWeak => return (None, self.variable(receiver, state)),
            Entry::Release => return (None, Value::Unknown),
            Entry::ClassOf => {
                return (
                    None,
                    match receiver {
                        Value::Object { class, exact, .. } => Value::Class { class, exact, origin: Origin::ClassOf },
                        _ => Value::Unknown,
                    },
                );
            }
            Entry::Send | Entry::Stub(_) => {
                let selector = match entry {
                    Entry::Stub(selector) => Some(selector),
                    _ => selector_value(abi.selector),
                };
                (selector, receiver, self.result(selector, receiver))
            }
            Entry::SendStret => {
                (selector_value(abi.stret_selector), state.registers[abi.stret_receiver], Value::Unknown)
            }
            Entry::Super | Entry::SuperStret => {
                let register = if entry == Entry::Super { abi.selector } else { abi.stret_selector };
                let selector = selector_value(register);
                let receiver = match self.owners.get(&function) {
                    Some(Some((class, meta))) => match self.classes.get(class).and_then(|info| info.superclass) {
                        Some(superclass) => {
                            let origin = Origin::SelfValue;
                            if *meta {
                                Value::Class { class: superclass, exact: true, origin }
                            } else {
                                Value::Object { class: superclass, exact: true, origin }
                            }
                        }
                        None => Value::Unknown,
                    },
                    _ => Value::Unknown,
                };
                // `[super init…]` returns self, which is still of the method's own (static) class.
                let result =
                    match (selector.map(|s| self.symbols.names[s as usize].as_str()), self.entry_self(function)) {
                        (Some(name), own @ Value::Object { .. }) if init_family(name) => own,
                        _ => Value::Unknown,
                    };
                let mut send = self.resolved(function, site, entry, selector, receiver);
                if let Some(receiver) = send.receiver.as_mut() {
                    receiver.source = "super";
                }
                return (Some(send), result);
            }
            Entry::Alloc => (named("alloc"), receiver, as_object(receiver)),
            Entry::AllocWithZone => (named("allocWithZone:"), receiver, as_object(receiver)),
            Entry::New => (named("new"), receiver, initialised(as_object(receiver))),
            Entry::AllocInit => {
                let object = as_object(receiver);
                (named("init"), object, initialised(object))
            }
        };
        let mut send = self.resolved(function, site, entry, selector, receiver);
        if send.selector.is_none() {
            // A fast path's selector may not be one the binary names; it is still that selector.
            send.selector = match entry {
                Entry::Alloc => Some("alloc".to_owned()),
                Entry::AllocWithZone => Some("allocWithZone:".to_owned()),
                Entry::New => Some("new".to_owned()),
                Entry::AllocInit => Some("init".to_owned()),
                _ => None,
            };
            if send.selector.is_some() {
                send.confidence = match send.receiver {
                    Some(_) => Confidence::Framework,
                    None => Confidence::UnknownReceiver,
                };
            }
        }
        (Some(send), result)
    }

    /// What a send of `selector` to `receiver` returns, where that is evident: `+alloc`/`+new` make an instance of
    /// the class, `-init…` returns the receiver, `-class` its class and `-self`/`-retain`/`-autorelease` itself.
    fn result(&self, selector: Option<u32>, receiver: Value) -> Value {
        let Some(selector) = selector else { return Value::Unknown };
        let name = self.symbols.names[selector as usize].as_str();
        match (name, receiver) {
            ("alloc" | "allocWithZone:", Value::Class { .. }) => as_object(receiver),
            ("new", Value::Class { .. }) => initialised(as_object(receiver)),
            (_, Value::Object { .. }) if init_family(name) => initialised(receiver),
            ("class", Value::Object { class, exact, .. }) => Value::Class { class, exact, origin: Origin::ClassOf },
            ("self" | "retain" | "autorelease", Value::Object { .. } | Value::Class { .. }) => receiver,
            (_, Value::Object { class, .. }) => self.declared(class, selector, false),
            (_, Value::Class { class, .. }) => self.declared(class, selector, true),
            _ => Value::Unknown,
        }
    }

    /// The object `class` declares that `selector` returns: a property of a class in the binary, or a well-known
    /// method of a framework class.
    fn declared(&self, class: u32, selector: u32, meta: bool) -> Value {
        for ancestor in self.ancestry(class) {
            let getter = self.classes.get(&ancestor).filter(|_| !meta).and_then(|info| info.getters.get(&selector));
            if let Some(&held) = getter {
                return held_object(held, Origin::Property);
            }
            if let Some(result) = self.known.result(ancestor, selector, meta) {
                return held_object(result.unwrap_or(class), Origin::Declared);
            }
        }
        Value::Unknown
    }

    /// What every implementation in the binary that `send` may reach returns, if that is one class.
    fn returned(&self, send: &Send, record: Option<&mut Outcome>) -> Value {
        if !send.confidence.has_edges() || send.framework {
            return Value::Unknown;
        }
        if let Some(outcome) = record {
            outcome.asked.extend(&send.targets);
        }
        let mut returned = send.targets.iter().map(|target| self.summaries.returns.get(target).copied());
        let first = returned.next().flatten().unwrap_or(Value::Unknown);
        returned.fold(first, |value, next| value.join(next.unwrap_or(Value::Unknown)))
    }

    fn resolved(&self, function: u64, site: u64, entry: Entry, selector: Option<u32>, receiver: Value) -> Send {
        let via = entry.via();
        let mut send = Send {
            site,
            function,
            via,
            selector: selector.map(|selector| self.symbols.names[selector as usize].clone()),
            receiver: None,
            confidence: Confidence::UnknownSelector,
            targets: Vec::new(),
            candidates: None,
            framework: true,
        };
        let known = match receiver {
            Value::Class { class, exact, origin } => Some((class, true, exact, origin)),
            Value::Object { class, exact, origin } => Some((class, false, exact, origin)),
            _ => None,
        };
        if let Some((class, class_object, exact, origin)) = known {
            send.receiver = Some(Receiver {
                class: self.symbols.names[class as usize].clone(),
                class_object,
                exact,
                source: origin.as_str(),
            });
        }
        let Some(selector) = selector else { return send };
        let Some((class, meta, exact, _)) = known else {
            self.list_candidates(&mut send, self.implementations.get(&selector).map_or(&[][..], Vec::as_slice));
            return send;
        };
        let found = self.lookup(class, selector, meta);
        let mut targets: Vec<u64> = found.targets.to_vec();
        if !exact {
            for implementation in self.overrides(class, selector, meta) {
                if !targets.contains(&implementation) {
                    targets.push(implementation);
                }
            }
        }
        if targets.is_empty() {
            let possible = self.possible(class, selector, meta, exact, found.complete);
            if possible.is_empty() {
                send.confidence = Confidence::Framework;
            } else {
                self.list_candidates(&mut send, &possible);
            }
            return send;
        }
        // A method a local category adds to a class outside the binary may be overridden by that class's
        // subclasses in the framework, which the binary does not show: for an instance of it, not one certain target.
        send.framework = found.targets.is_empty() || found.outside;
        send.confidence = match (found.targets.len(), targets.len()) {
            (1, 1) if !(found.outside && !meta) => Confidence::Resolved,
            _ => Confidence::Ambiguous,
        };
        send.targets = targets;
        send
    }

    fn list_candidates(&self, send: &mut Send, all: &[u64]) {
        send.candidates = Some(all.len());
        send.confidence = if all.is_empty() { Confidence::UnknownReceiver } else { Confidence::Candidates };
        if all.len() <= MAX_CANDIDATES {
            send.targets = all.to_vec();
        }
    }

    /// Implementations a send to `class` may reach through a framework class whose superclasses are not known: a
    /// local category's on one it may inherit from, or a local subclass's of one that may inherit from it.
    fn possible(&self, class: u32, selector: u32, meta: bool, exact: bool, complete: bool) -> Vec<u64> {
        let mut possible: Vec<u64> = Vec::new();
        if !self.implementations.contains_key(&selector)
            || self.classes.get(&class).is_some_and(|info| info.local && complete)
        {
            return possible;
        }
        let local = |class: u32| self.classes.get(&class).is_some_and(|info| info.local);
        for (&other, info) in &self.classes {
            let Some(own) = info.own(selector, meta) else { continue };
            let inherited = !complete && !info.local;
            let overriding = !exact && !local(class) && !self.lineage(other).1;
            if other != class && (inherited || overriding) {
                possible.extend(own);
            }
        }
        possible.sort_unstable();
        possible.dedup();
        possible
    }

    /// The implementations a class's lookup of `selector` finds in the binary, walking up its superclasses.
    fn lookup(&self, class: u32, selector: u32, meta: bool) -> Lookup<'_> {
        let (chain, complete) = self.lineage(class);
        let own = |class: u32, meta: bool| {
            let info = self.classes.get(&class)?;
            Some(Lookup { targets: info.own(selector, meta)?, outside: !info.local, complete })
        };
        let found = chain.iter().find_map(|&class| own(class, meta));
        // A root class's metaclass inherits from the root class itself.
        let root = || chain.last().filter(|_| meta && complete).and_then(|&root| own(root, false));
        found.or_else(root).unwrap_or(Lookup { targets: &[], outside: false, complete })
    }

    /// `class` and its superclasses, and whether they are known up to a root class.
    fn lineage(&self, class: u32) -> (Vec<u32>, bool) {
        let chain: Vec<u32> = self.ancestry(class).collect();
        let complete = chain.last().is_some_and(|&last| {
            self.known.is_root(last)
                || self.classes.get(&last).is_some_and(|info| info.local && info.superclass.is_none())
        });
        (chain, complete)
    }

    /// Implementations of `selector` in local subclasses of `class`, at any depth.
    fn overrides(&self, class: u32, selector: u32, meta: bool) -> BTreeSet<u64> {
        let mut found = BTreeSet::new();
        let mut visited = HashSet::from([class]);
        let mut queue = vec![class];
        while let Some(current) = queue.pop() {
            let Some(info) = self.classes.get(&current) else { continue };
            for &subclass in &info.subclasses {
                if !visited.insert(subclass) {
                    continue;
                }
                if let Some(own) = self.classes.get(&subclass).and_then(|info| info.own(selector, meta)) {
                    found.extend(own);
                }
                queue.push(subclass);
            }
        }
        found
    }
}

/// One block of a function to run.
#[derive(Clone, Copy)]
struct Run<'p> {
    program: &'p Program,
    function: &'p DiscoveredFunction,
    start: u64,
    end: u64,
}

/// What a class's lookup of a selector finds.
struct Lookup<'m> {
    targets: &'m [u64],
    /// They belong to a class outside the binary, in a local category on it.
    outside: bool,
    /// Every superclass is known.
    complete: bool,
}

/// Decoders whose working memory is kept between instructions.
#[derive(Default)]
struct Tools {
    registers: X86Registers,
    moves: X86Moves,
}

fn at_offset(offset: i32, displacement: i64) -> Option<i32> {
    i64::from(offset).checked_add(displacement).and_then(|sum| i32::try_from(sum).ok())
}

/// An object of the class a declaration gives, or of a subclass.
fn held_object(class: u32, origin: Origin) -> Value {
    Value::Object { class, exact: false, origin }
}

/// Whether `selector` is in the ARC `init` method family: `init` followed by the end or a non-lowercase character
/// (`init`, `initWithFrame:`, `init:`), not `initialize` or `initials`.
fn init_family(selector: &str) -> bool {
    let selector = selector.trim_start_matches('_');
    selector.strip_prefix("init").is_some_and(|rest| !rest.starts_with(|c: char| c.is_ascii_lowercase()))
}

/// What an initialiser returns for `value`: an object of the class, but possibly another one (a class cluster's
/// concrete subclass, a replaced `self`), so no longer exactly that class.
fn initialised(value: Value) -> Value {
    match value {
        Value::Object { class, .. } => Value::Object { class, exact: false, origin: Origin::Alloc },
        _ => Value::Unknown,
    }
}

/// An instance of the class `value` is, as `+alloc` makes it.
fn as_object(value: Value) -> Value {
    match value {
        Value::Class { class, exact, .. } => Value::Object { class, exact, origin: Origin::Alloc },
        _ => Value::Unknown,
    }
}

/// Runs a forward dataflow over `count` blocks from `start` at block `entry` to a fixed point: `transfer` maps a
/// block's input to its output and successors (`None` for a block that cannot be run). The settled input of every
/// reached block, or `None` when the inputs still changed after [`MAX_PASSES`] passes.
fn settle(
    count: usize,
    entry: usize,
    start: State,
    mut transfer: impl FnMut(usize, State) -> Option<(State, Vec<usize>)>,
) -> Option<Vec<Option<State>>> {
    let mut inputs: Vec<Option<State>> = vec![None; count];
    *inputs.get_mut(entry)? = Some(start);
    for _ in 0..MAX_PASSES {
        let mut changed = false;
        for position in 0..count {
            let Some(state) = inputs[position].clone() else { continue };
            let Some((output, successors)) = transfer(position, state) else { continue };
            for successor in successors.into_iter().filter(|&successor| successor < count) {
                let merged = match &inputs[successor] {
                    None => output.clone(),
                    Some(previous) => previous.join(&output),
                };
                if inputs[successor].as_ref() != Some(&merged) {
                    inputs[successor] = Some(merged);
                    changed = true;
                }
            }
        }
        if !changed {
            return Some(inputs);
        }
    }
    None
}

/// The register a register-indirect call or jump branches through (`blr x8`, `call r14`).
fn branch_register(arch: Arch, bytes: &[u8]) -> Option<usize> {
    match arch {
        Arch::Aarch64 => {
            let word = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?);
            Some(((word >> 5) & 31) as usize)
        }
        Arch::X86_64 => {
            let (rex, rest) = match bytes {
                [rex @ 0x40..=0x4f, rest @ ..] => (*rex, rest),
                rest => (0, rest),
            };
            let [0xff, modrm] = rest else { return None };
            (modrm >> 6 == 3 && matches!((modrm >> 3) & 7, 2 | 4))
                .then(|| usize::from(modrm & 7) | usize::from(rex & 1) << 3)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_family_follows_the_arc_naming_rule() {
        for selector in ["init", "initWithFrame:", "init:", "_initWithCoder:", "initX"] {
            assert!(init_family(selector), "{selector}");
        }
        for selector in ["initialize", "initials", "initialViewController", "inits", "reinit", "in"] {
            assert!(!init_family(selector), "{selector}");
        }
    }

    #[test]
    fn dataflow_that_never_settles_yields_nothing() {
        let start = State::unknown();
        // A chain laid out backwards (each block's successor at a lower address) reaches one block further per
        // pass, so 40 blocks do not settle within the passes allowed.
        let unsettled = settle(40, 39, start.clone(), |position, state| {
            Some((state, position.checked_sub(1).into_iter().collect()))
        });
        assert!(unsettled.is_none());
        // An ordinary loop settles, with the value both paths agree on kept.
        let mut entry = start;
        entry.registers[0] = Value::Selector(7);
        let settled = settle(2, 0, entry, |position, state| Some((state, vec![1 - position]))).unwrap();
        assert_eq!(settled[1].as_ref().unwrap().registers[0], Value::Selector(7));
    }

    #[test]
    fn branch_registers_decode() {
        // blr x8
        assert_eq!(branch_register(Arch::Aarch64, &0xd63f_0100u32.to_le_bytes()), Some(8));
        // call r14 (41 ff d6); call rbx (ff d3); call [rax] is memory
        assert_eq!(branch_register(Arch::X86_64, &[0x41, 0xff, 0xd6]), Some(14));
        assert_eq!(branch_register(Arch::X86_64, &[0xff, 0xd3]), Some(3));
        assert_eq!(branch_register(Arch::X86_64, &[0xff, 0x10]), None);
    }
}
