//! How often decompiled C shows the wrong arguments or results, scored against debug information.
//!
//! The corpus (`tests/fixtures/arguments`) is one program built for several processors and optimisation levels. Each
//! stripped build has an [`ArgumentTruth`] taken from the same build unstripped (see [`truth`]). [`score`] compares
//! it with what rampage's decompilations show ([`Shown`]):
//!
//! - each function's parameters, matched by the register or stack word they arrive in, so a dropped parameter and an
//!   invented one are told apart even when the counts agree, and `void` against a returned value;
//! - each direct call's argument count against the callee's prototype, and for a variadic callee against the call's
//!   own source;
//! - the value shown for each argument the source gives as a constant, in that argument's own register or stack word: a
//!   wrong value reads as a fact, so it is worse than a missing argument.
//!
//! What cannot be scored is counted by reason, never left out.

pub mod abi;
mod shown;
pub mod truth;
pub mod value;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
pub use shown::{CallText, Shown, ShownCall, ShownCalls, ShownParameter, read as read_shown};

use crate::types::TypeClass;
use abi::Slot;
use value::{Constant, Judgement, Memory};

/// A corpus processor and floating-point convention.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Processor {
    #[serde(rename = "x86_64")]
    X86_64,
    #[serde(rename = "aarch64")]
    Aarch64,
    /// A32 code, floats passed in VFP registers.
    #[serde(rename = "arm-hard")]
    ArmHard,
    /// Cortex-M4 Thumb code without floating-point instructions.
    #[serde(rename = "thumb-soft")]
    ThumbSoft,
    /// Cortex-M4F Thumb code, floats passed in VFP registers; doubles have no instructions.
    #[serde(rename = "thumb-hard")]
    ThumbHard,
    /// Big-endian MIPS32 r2, o32 with floating-point registers.
    #[serde(rename = "mips32")]
    Mips32,
}

impl Processor {
    pub const ALL: [Processor; 6] = [
        Processor::X86_64,
        Processor::Aarch64,
        Processor::ArmHard,
        Processor::ThumbSoft,
        Processor::ThumbHard,
        Processor::Mips32,
    ];

    pub fn tag(self) -> &'static str {
        match self {
            Processor::X86_64 => "x86_64",
            Processor::Aarch64 => "aarch64",
            Processor::ArmHard => "arm-hard",
            Processor::ThumbSoft => "thumb-soft",
            Processor::ThumbHard => "thumb-hard",
            Processor::Mips32 => "mips32",
        }
    }

    pub fn parse(tag: &str) -> Option<Processor> {
        Processor::ALL.into_iter().find(|processor| processor.tag() == tag)
    }

    /// The bytes of an integer register and a stack word.
    pub fn word(self) -> u64 {
        if matches!(self, Processor::X86_64 | Processor::Aarch64) { 8 } else { 4 }
    }

    pub fn thumb(self) -> bool {
        matches!(self, Processor::ThumbSoft | Processor::ThumbHard)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Build {
    pub processor: Processor,
    /// `O0`, `O2` or `Os`.
    pub level: String,
    pub compiler: String,
}

impl Build {
    pub fn name(&self) -> String {
        format!("{}-{}", self.processor.tag(), self.level)
    }
}

/// The truth for one stripped build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArgumentTruth {
    pub build: Build,
    pub functions: BTreeMap<u64, FunctionTruth>,
    /// Every direct call or tail call between the image's functions, by instruction address.
    pub calls: BTreeMap<u64, CallTruth>,
    /// Source calls no instruction comes from.
    pub uncoded: Vec<UncodedCall>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionTruth {
    pub name: String,
    pub size: u64,
    /// `file:line` of the declaration.
    pub site: String,
    pub returns: TypeClass,
    pub parameters: Vec<ParameterTruth>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub variadic: bool,
    /// The result is a structure the caller passes a pointer for, in this register.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hidden: Option<Slot>,
    /// An ARM constructor or destructor: the ABI returns `this` though the source returns nothing.
    #[serde(default, skip_serializing_if = "is_false")]
    pub returns_this: bool,
    /// The optimiser changed the parameters or result, so the source prototype is not the code's.
    #[serde(default, skip_serializing_if = "is_false")]
    pub signature_changed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParameterTruth {
    pub name: String,
    pub class: TypeClass,
    pub slots: Vec<Slot>,
    /// Neither the source nor the code uses it, or the code never reads it: a decompiler cannot know it exists.
    #[serde(default, skip_serializing_if = "is_false")]
    pub unread: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallTruth {
    #[serde(with = "hex_address")]
    pub caller: u64,
    #[serde(with = "hex_address")]
    pub to: u64,
    pub callee: String,
    /// `file:line:column`; empty when the optimiser merged calls and left no line.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub site: String,
    /// The source call, when its position names exactly one.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub text: String,
    /// A jump to the callee in place of a call and return.
    #[serde(default, skip_serializing_if = "is_false")]
    pub tail: bool,
    /// For a variadic callee, the promoted types of the arguments after the fixed ones, when the source is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra: Option<Vec<TypeClass>>,
    /// The arguments the source gives as a constant, by position (`this` included).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub constants: BTreeMap<usize, Constant>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UncodedCall {
    pub caller: String,
    pub callee: String,
    pub site: String,
    /// `inlined`, `merged_or_removed` or `virtual_call`.
    pub reason: String,
}

mod hex_address {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(address: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format!("{address:#x}"))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        crate::parse_address_key(&String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TruthFile {
    build: Build,
    functions: BTreeMap<String, FunctionTruth>,
    calls: BTreeMap<String, CallTruth>,
    uncoded: Vec<UncodedCall>,
}

impl ArgumentTruth {
    pub fn from_json(text: &str) -> Result<ArgumentTruth, serde_json::Error> {
        fn keyed<T>(entries: BTreeMap<String, T>) -> Result<BTreeMap<u64, T>, serde_json::Error> {
            entries.into_iter().map(|(key, value)| Ok((crate::parse_address_key(&key)?, value))).collect()
        }
        let file: TruthFile = serde_json::from_str(text)?;
        Ok(ArgumentTruth {
            build: file.build,
            functions: keyed(file.functions)?,
            calls: keyed(file.calls)?,
            uncoded: file.uncoded,
        })
    }

    /// One function or call per line, in address order, so a rebuilt corpus reads as a diff.
    pub fn to_json(&self) -> String {
        fn value(value: &impl Serialize) -> String {
            serde_json::to_string(value).expect("a truth serializes")
        }
        fn section(lines: Vec<String>) -> String {
            lines.join(",\n")
        }
        let functions = self.functions.iter().map(|(at, function)| format!("\"{at:#x}\": {}", value(function)));
        let calls = self.calls.iter().map(|(at, call)| format!("\"{at:#x}\": {}", value(call)));
        format!(
            "{{\"build\": {},\n\"functions\": {{\n{}\n}},\n\"calls\": {{\n{}\n}},\n\"uncoded\": [\n{}\n]}}\n",
            value(&self.build),
            section(functions.collect()),
            section(calls.collect()),
            section(self.uncoded.iter().map(value).collect()),
        )
    }
}

/// Counts for one build, or a sum of them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Counts {
    pub parameters: ParameterCounts,
    pub results: ResultCounts,
    pub calls: CallCounts,
    pub variadic: VariadicCounts,
    pub values: ValueCounts,
    /// Functions not scored at all, by reason.
    pub unscored_functions: BTreeMap<String, usize>,
    /// Calls not scored, by reason.
    pub unscored_calls: BTreeMap<String, usize>,
}

/// Functions by what their parameter list shows. `missing` and `invented` can hold the same function.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ParameterCounts {
    pub scored: usize,
    /// No parameter missing, invented or halved (unread ones may be absent, wide ones split).
    pub equal: usize,
    pub missing: usize,
    pub invented: usize,
    pub missing_parameters: usize,
    pub invented_parameters: usize,
    /// Declared parameters that nothing reads and the C leaves out: not an error.
    pub unread_absent: usize,
    /// Parameters shown in more than one piece (a 64-bit value as two halves): not counted as invented.
    pub split: usize,
    /// 32-bit processors only: wide parameters shown with one of their registers, or two parameters shown as one.
    pub halved: usize,
    /// AArch64 only: the pointer to a structure result, passed in `x8`, not shown as a parameter.
    pub hidden_absent: usize,
    /// Registers past the fixed parameters of a variadic function, shown as parameters: they do hold arguments.
    pub variadic_registers: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ResultCounts {
    pub scored: usize,
    pub equal: usize,
    /// The source returns a value; the C says `void`.
    pub value_as_void: usize,
    /// The source returns nothing; the C returns a value.
    pub void_as_value: usize,
    /// 32-bit processors only: 64-bit results shown as 32-bit ones. Of the equal ones, as the C does return a value.
    pub halved: usize,
    pub unscored: BTreeMap<String, usize>,
}

/// Calls to functions with a fixed prototype.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CallCounts {
    pub scored: usize,
    /// Of those, calls whose arguments' storage is not known, compared by count and size only.
    pub by_count: usize,
    /// No argument missing, invented or halved, and none known to have a wrong value.
    pub equal: usize,
    pub missing: usize,
    pub invented: usize,
    pub missing_arguments: usize,
    pub invented_arguments: usize,
    /// Calls leaving out arguments for parameters the callee never reads: not an error.
    pub unread_absent: usize,
    /// Calls showing a wide or structure argument in pieces: not an error.
    pub split: usize,
    /// 32-bit processors only: calls showing half of a wide argument, or two arguments joined as one.
    pub halved: usize,
    /// AArch64 only: calls not showing the structure result pointer in `x8`.
    pub hidden_absent: usize,
}

/// Calls to variadic functions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VariadicCounts {
    pub scored: usize,
    /// Calls showing fewer arguments than the callee's fixed parameters.
    pub fixed_missing: usize,
    /// Of the calls whose source arguments are known: none is missing, invented, halved or known to be wrong.
    pub extra_equal: usize,
    pub extra_missing: usize,
    pub extra_invented: usize,
    pub halved: usize,
    pub missing_arguments: usize,
    pub invented_arguments: usize,
    /// Calls whose source arguments are not known: only the fixed ones are scored.
    pub extra_unscored: usize,
}

/// The arguments of scored calls, variadic ones included, that the source gives as a constant, and leftover registers
/// in the place of any other.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ValueCounts {
    pub right: usize,
    /// The C shows another constant, a parameter or a register it never sets in the argument's place.
    pub wrong: usize,
    /// Arguments that are no constant in the source and that the C shows as a register it never sets, or as one it
    /// takes for a parameter of the caller's. Other values are not compared.
    pub leftover: usize,
    /// The C shows nothing in its place: a missing argument, counted as one.
    pub absent: usize,
    /// By reason.
    pub not_judged: BTreeMap<String, usize>,
}

impl ValueCounts {
    /// Every argument shown with a value it does not have.
    pub fn all_wrong(&self) -> usize {
        self.wrong + self.leftover
    }
}

impl Counts {
    /// Parameters, and calls with an argument, shown with one of their two registers or joined with another.
    pub fn halved(&self) -> usize {
        self.parameters.halved + self.calls.halved + self.variadic.halved
    }

    /// Functions, or calls, whose parameters or arguments were scored, results apart.
    pub fn scored(&self) -> usize {
        self.parameters.scored + self.results.scored + self.calls.scored + self.variadic.scored
    }

    /// Arguments and parameters the C shows and the source does not have.
    pub fn invented(&self) -> usize {
        self.parameters.invented_parameters + self.calls.invented_arguments + self.variadic.invented_arguments
    }

    pub fn missing(&self) -> usize {
        self.parameters.missing_parameters + self.calls.missing_arguments + self.variadic.missing_arguments
    }

    pub fn add(&mut self, other: &Counts) {
        fn merge(into: &mut BTreeMap<String, usize>, from: &BTreeMap<String, usize>) {
            for (reason, count) in from {
                *into.entry(reason.clone()).or_default() += count;
            }
        }
        macro_rules! sum {
            ($field:ident: $($name:ident),+) => { $(self.$field.$name += other.$field.$name;)+ };
        }
        sum!(parameters: scored, equal, missing, invented, missing_parameters, invented_parameters, unread_absent,
            split, halved, hidden_absent, variadic_registers);
        sum!(results: scored, equal, value_as_void, void_as_value, halved);
        sum!(calls: scored, by_count, equal, missing, invented, missing_arguments, invented_arguments, unread_absent, split,
            halved, hidden_absent);
        sum!(variadic: scored, fixed_missing, extra_equal, extra_missing, extra_invented, halved, missing_arguments,
            invented_arguments, extra_unscored);
        sum!(values: right, wrong, leftover, absent);
        merge(&mut self.values.not_judged, &other.values.not_judged);
        merge(&mut self.results.unscored, &other.results.unscored);
        merge(&mut self.unscored_functions, &other.unscored_functions);
        merge(&mut self.unscored_calls, &other.unscored_calls);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseKind {
    ParameterMissing,
    ParameterInvented,
    ValueAsVoid,
    VoidAsValue,
    ArgumentMissing,
    ArgumentInvented,
    VariadicMissing,
    VariadicInvented,
    ValueWrong,
    ParameterHalved,
    ArgumentHalved,
}

impl CaseKind {
    pub fn tag(self) -> &'static str {
        match self {
            CaseKind::ParameterMissing => "parameter missing",
            CaseKind::ParameterInvented => "parameter invented",
            CaseKind::ValueAsVoid => "value shown as void",
            CaseKind::VoidAsValue => "void shown as value",
            CaseKind::ArgumentMissing => "argument missing",
            CaseKind::ArgumentInvented => "argument invented",
            CaseKind::VariadicMissing => "variadic argument missing",
            CaseKind::VariadicInvented => "variadic argument invented",
            CaseKind::ValueWrong => "argument value wrong",
            CaseKind::ParameterHalved => "parameter halved or joined",
            CaseKind::ArgumentHalved => "argument halved or joined",
        }
    }

    pub fn is_invented(self) -> bool {
        matches!(self, CaseKind::ParameterInvented | CaseKind::ArgumentInvented | CaseKind::VariadicInvented)
    }
}

impl fmt::Display for CaseKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.tag())
    }
}

/// One wrong answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Case {
    pub kind: CaseKind,
    /// How many parameters or arguments are wrong; 1 for a result.
    pub count: usize,
    /// The function whose C is wrong.
    pub function: String,
    /// The function's entry, or the call instruction.
    #[serde(with = "hex_address")]
    pub address: u64,
    /// The callee, for a call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callee: Option<String>,
    /// The registers and stack words of the wrong parameters or arguments, where they are known.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slots: Vec<Slot>,
    pub c: String,
    pub truth: String,
    pub site: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Score {
    pub counts: Counts,
    pub cases: Vec<Case>,
    /// Every judgement, right answers and unscored items included, one line each: for checking the scorer by hand.
    pub trace: Vec<String>,
}

fn count(reasons: &mut BTreeMap<String, usize>, reason: &str) {
    *reasons.entry(reason.to_owned()).or_default() += 1;
}

/// Scores the decompilations of a build's functions. `shown` holds one entry per function of the truth, or why it
/// has none; a function without an entry counts as `not_decompiled`. `memory` reads the image's read-only memory.
pub fn score(truth: &ArgumentTruth, shown: &BTreeMap<u64, Result<Shown, String>>, memory: Memory) -> Score {
    let mut score = Score::default();
    for (&address, function) in &truth.functions {
        let reason = match shown.get(&address) {
            None => Some("not_decompiled"),
            Some(Err(_)) => Some("decompiler_error"),
            Some(Ok(shown)) if shown.address != address => Some("not_a_function_start"),
            Some(Ok(_)) if function.signature_changed => Some("optimised_signature"),
            Some(Ok(_)) => None,
        };
        match (reason, shown.get(&address)) {
            (None, Some(Ok(shown))) => {
                let before = score.cases.len();
                score_parameters(&mut score, address, function, shown);
                let parameters = verdict(&score.cases[before..]);
                let before = score.cases.len();
                score_result(&mut score, address, function, shown);
                let result = verdict(&score.cases[before..]);
                let (c, truth) = (&shown.prototype, prototype(function));
                score.trace.push(format!("{address:#x} parameters: {parameters}; result: {result} | {c} | {truth}"));
            }
            (reason, _) => {
                let reason = reason.unwrap_or("not_decompiled");
                score.trace.push(format!("{address:#x} function unscored: {reason} | {}", prototype(function)));
                count(&mut score.counts.unscored_functions, reason);
            }
        }
    }
    for (&address, call) in &truth.calls {
        let before = score.cases.len();
        let source = if call.text.is_empty() { &call.callee } else { &call.text };
        match score_call(&mut score, memory, truth, address, call, shown) {
            Ok(line) => {
                let verdict = verdict(&score.cases[before..]);
                let variadic = if call.extra.is_some() { "variadic call" } else { "call" };
                let wanted = truth.functions.get(&call.to).map(prototype).unwrap_or_default();
                score.trace.push(format!("{address:#x} {variadic}: {verdict} | {line} | {source} | {wanted}"));
            }
            Err(reason) => {
                score.trace.push(format!("{address:#x} call unscored: {reason} | {source}"));
                count(&mut score.counts.unscored_calls, reason);
            }
        }
    }
    for call in &truth.uncoded {
        count(&mut score.counts.unscored_calls, &call.reason);
    }
    // Calls the C shows that the truth has no direct call for: through a pointer, or a wrong reading of the code.
    for (address, result) in shown {
        let Ok(result) = result else { continue };
        if result.address != *address {
            continue;
        }
        let ShownCalls::Located(calls) = &result.calls else { continue };
        for call in calls.iter().filter(|call| !truth.calls.contains_key(&call.address)) {
            let reason = if call.target.is_none() { "indirect_call" } else { "shown_call_without_truth" };
            count(&mut score.counts.unscored_calls, reason);
        }
    }
    score
}

fn verdict(cases: &[Case]) -> String {
    let cases: Vec<String> = cases.iter().map(|case| format!("{} ({})", case.kind, case.count)).collect();
    if cases.is_empty() { "ok".to_owned() } else { cases.join(", ") }
}

fn prototype(function: &FunctionTruth) -> String {
    let mut parts: Vec<String> = function.hidden.iter().map(|slot| format!("(result pointer) @{slot}")).collect();
    parts.extend(function.parameters.iter().map(|parameter| {
        let slots = parameter.slots.iter().map(Slot::to_string).collect::<Vec<_>>().join("+");
        let unread = if parameter.unread { " unread" } else { "" };
        format!("{} {} @{slots}{unread}", parameter.class.tag(), parameter.name)
    }));
    if function.variadic {
        parts.push("...".to_owned());
    }
    format!("{} {}({})", function.returns.tag(), function.name, parts.join(", "))
}

/// How the storage of a shown parameter or argument list compares with a declared prototype.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Match {
    missing: Wrong,
    invented: Wrong,
    /// Declared parameters of several registers shown with only some of them, or shown joined with another.
    halved: Wrong,
    unread_absent: usize,
    hidden_absent: usize,
    variadic_registers: usize,
    /// Declared parameters shown in several pieces.
    split: usize,
}

/// How many parameters or arguments are wrong in one way, and their registers and stack words where those are known.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Wrong {
    count: usize,
    slots: Vec<Slot>,
}

impl Wrong {
    fn add(&mut self, slots: &[Slot]) {
        self.count += 1;
        self.slots.extend(slots);
    }

    fn somewhere(count: usize) -> Wrong {
        Wrong { count, slots: Vec::new() }
    }
}

impl Match {
    fn right(&self) -> bool {
        self.missing.count + self.invented.count + self.halved.count == 0
    }
}

/// Matches shown storage with the declared parameters by the slots they share.
fn match_slots<'a>(function: &FunctionTruth, shown: impl Iterator<Item = Option<&'a [Slot]>>) -> Match {
    let mut matched = Match::default();
    // Which slots of each declared parameter are shown, and in how many pieces.
    let mut seen: Vec<(usize, BTreeSet<Slot>)> = vec![Default::default(); function.parameters.len()];
    let mut hidden_seen = false;
    for slots in shown {
        let slots = slots.unwrap_or(&[]);
        let mut holds = 0;
        for (declared, (pieces, covered)) in function.parameters.iter().zip(&mut seen) {
            let before = covered.len();
            covered.extend(declared.slots.iter().filter(|slot| slots.contains(slot)));
            if covered.len() > before {
                *pieces += 1;
                holds += 1;
            }
        }
        if holds > 1 {
            matched.halved.add(slots);
        }
        if function.hidden.is_some_and(|slot| slots.contains(&slot)) {
            hidden_seen = true;
        } else if holds == 0 && function.variadic && !slots.is_empty() {
            matched.variadic_registers += 1;
        } else if holds == 0 {
            matched.invented.add(slots);
        }
    }
    for (declared, (pieces, covered)) in function.parameters.iter().zip(&seen) {
        match pieces {
            0 if declared.unread => matched.unread_absent += 1,
            0 => matched.missing.add(&declared.slots),
            _ if covered.len() < declared.slots.len() => matched.halved.add(&declared.slots),
            1 => {}
            _ => matched.split += 1,
        }
    }
    match function.hidden {
        // x8 is outside the argument registers, so its absence is a gap of its own.
        Some(slot) if !hidden_seen && slot == Slot::integer(8) => matched.hidden_absent = 1,
        Some(slot) if !hidden_seen => matched.missing.add(&[slot]),
        _ => {}
    }
    matched
}

fn score_parameters(score: &mut Score, address: u64, function: &FunctionTruth, shown: &Shown) {
    let matched = match_slots(function, shown.parameters.iter().map(|parameter| parameter.slots.as_deref()));
    let counts = &mut score.counts.parameters;
    counts.scored += 1;
    counts.unread_absent += matched.unread_absent;
    counts.hidden_absent += matched.hidden_absent;
    counts.variadic_registers += matched.variadic_registers;
    counts.split += matched.split;
    counts.equal += usize::from(matched.right());
    let Match { missing, invented, halved, .. } = matched;
    counts.halved += halved.count;
    counts.missing += usize::from(missing.count > 0);
    counts.invented += usize::from(invented.count > 0);
    counts.missing_parameters += missing.count;
    counts.invented_parameters += invented.count;
    for (kind, wrong) in [
        (CaseKind::ParameterMissing, missing),
        (CaseKind::ParameterInvented, invented),
        (CaseKind::ParameterHalved, halved),
    ] {
        if wrong.count > 0 {
            score.cases.push(function_case(kind, wrong, address, function, shown));
        }
    }
}

fn function_case(kind: CaseKind, wrong: Wrong, address: u64, function: &FunctionTruth, shown: &Shown) -> Case {
    Case {
        kind,
        count: wrong.count,
        slots: wrong.slots,
        function: function.name.clone(),
        address,
        callee: None,
        c: shown.prototype.clone(),
        truth: prototype(function),
        site: function.site.clone(),
    }
}

fn score_result(score: &mut Score, address: u64, function: &FunctionTruth, shown: &Shown) {
    let counts = &mut score.counts.results;
    if function.hidden.is_some() {
        // The C may return the pointer (x86-64 does so in `rax`) or nothing; both are right.
        return count(&mut counts.unscored, "structure_through_pointer");
    }
    if function.returns_this {
        return count(&mut counts.unscored, "arm_structor_returns_this");
    }
    counts.scored += 1;
    let kind = match (function.returns != TypeClass::Void, shown.returns_value) {
        (true, false) => {
            counts.value_as_void += 1;
            CaseKind::ValueAsVoid
        }
        (false, true) => {
            counts.void_as_value += 1;
            CaseKind::VoidAsValue
        }
        _ => {
            counts.equal += 1;
            let wide = matches!(function.returns, TypeClass::Int64 | TypeClass::Float64);
            counts.halved += usize::from(wide && (1..8).contains(&shown.result_size));
            return;
        }
    };
    score.cases.push(function_case(kind, Wrong::somewhere(1), address, function, shown));
}

/// How a shown argument list differs from the expected one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Difference {
    missing: usize,
    invented: usize,
    /// Wide arguments shown in register-sized pieces.
    split: usize,
    /// Wide arguments shown with only one register's half, or two arguments shown joined as one wide value.
    resized: usize,
}

impl Difference {
    /// Wrong counts weigh most, so a list is read as resized or split before missing and invented.
    fn cost(self) -> (usize, usize, usize) {
        (self.missing + self.invented, self.resized, self.split)
    }

    fn matched(self) -> Match {
        Match {
            missing: Wrong::somewhere(self.missing),
            invented: Wrong::somewhere(self.invented),
            halved: Wrong::somewhere(self.resized),
            split: self.split,
            ..Match::default()
        }
    }

    fn with(mut self, change: impl FnOnce(&mut Difference)) -> Difference {
        change(&mut self);
        self
    }
}

/// The cheapest reading of the shown arguments (their `sizes`) as the expected ones (their size in registers or
/// stack words). Without sizes only the counts are compared, which cannot tell a wide argument in pieces from an
/// invented one, nor a whole one from half of it, so with a wide one only too few arguments are clear.
/// `floats_apart` says that a wide argument has float registers of its own: then its pieces cannot be told from one
/// half and another argument's register, and only their storage could.
fn compare(
    words: &[usize],
    word: u64,
    shown: usize,
    sizes: Option<&[u64]>,
    floats_apart: bool,
) -> Result<Difference, &'static str> {
    /// `rows[i][j]` compares the arguments from `i` with the sizes from `j`.
    fn best(words: &[usize], word: u64, sizes: &[u64]) -> Difference {
        let mut rows = vec![vec![Difference::default(); sizes.len() + 1]; words.len() + 1];
        for i in (0..=words.len()).rev() {
            for j in (0..=sizes.len()).rev() {
                let mut readings = Vec::new();
                if i < words.len() {
                    readings.push(rows[i + 1][j].with(|difference| difference.missing += 1));
                }
                if j < sizes.len() {
                    readings.push(rows[i][j + 1].with(|difference| difference.invented += 1));
                }
                if i < words.len() && j < sizes.len() {
                    let wide = words[i] > 1;
                    let narrowed = wide && sizes[j] <= word;
                    readings.push(rows[i + 1][j + 1].with(|difference| difference.resized += usize::from(narrowed)));
                    if wide && j + words[i] <= sizes.len() && sizes[j..j + words[i]].iter().all(|size| *size <= word) {
                        readings.push(rows[i + 1][j + words[i]].with(|difference| difference.split += 1));
                    }
                    if words.get(i..i + 2) == Some(&[1, 1]) && sizes[j] == word * 2 {
                        readings.push(rows[i + 2][j + 1].with(|difference| difference.resized += 1));
                    }
                }
                if let Some(cheapest) = readings.into_iter().min_by_key(|difference| difference.cost()) {
                    rows[i][j] = cheapest;
                }
            }
        }
        rows[0][0]
    }
    let expected = words.len();
    match sizes {
        // Every register of a 64-bit processor holds a whole argument, so sizes say nothing there.
        Some(sizes) if words.iter().any(|&words| words > 1) => {
            let difference = best(words, word, sizes);
            if floats_apart && difference.split > 0 { Err("pieces_unclear") } else { Ok(difference) }
        }
        None if shown >= expected && words.iter().any(|&words| words > 1) => Err("pieces_unclear"),
        _ => Ok(Difference {
            missing: expected.saturating_sub(shown),
            invented: shown.saturating_sub(expected),
            ..Difference::default()
        }),
    }
}

/// Where a hard-float Arm call passes its arguments, from those that are registers nothing set (`stray`, none for the
/// others): no code moved such a value, so it is passed where it is. The engine lists the core registers first, then
/// the float ones, then stack words, and leaves no gap in either bank, so how many are in core registers says it all.
fn places_by_registers(processor: Processor, sizes: &[u64], stray: &[Option<Vec<Slot>>]) -> Option<Vec<Vec<Slot>>> {
    if !matches!(processor, Processor::ArmHard | Processor::ThumbHard) || sizes.len() != stray.len() {
        return None;
    }
    let place = |core: usize| -> Option<Vec<Vec<Slot>>> {
        let (mut next, mut slots) = (0, Vec::new());
        for (index, size) in sizes.iter().enumerate() {
            let words = if *size > 4 { 2 } else { 1 };
            if index == core {
                next = 0;
            }
            let (limit, slot): (u32, fn(u32) -> Slot) =
                if index < core { (4, Slot::integer) } else { (16, Slot::float) };
            next = u32::next_multiple_of(next, words);
            // Past the registers come stack words, which this does not follow.
            if next + words > limit {
                return None;
            }
            slots.push((next..next + words).map(slot).collect());
            next += words;
        }
        Some(slots)
    };
    let agrees = |places: &Vec<Vec<Slot>>| {
        stray.iter().zip(places).all(|(stray, place)| stray.as_ref().is_none_or(|stray| stray == place))
    };
    let mut fitting = (0..=sizes.len()).filter_map(place).filter(agrees);
    fitting.next().filter(|_| fitting.next().is_none())
}

/// Scores one call and returns its line of C, or says why it cannot be scored.
fn score_call(
    score: &mut Score,
    memory: Memory,
    truth: &ArgumentTruth,
    address: u64,
    call: &CallTruth,
    prototypes: &BTreeMap<u64, Result<Shown, String>>,
) -> Result<String, &'static str> {
    let callee = truth.functions.get(&call.to).ok_or("compiler_support_routine")?;
    if callee.signature_changed {
        return Err("optimised_signature");
    }
    let shown = prototypes.get(&call.caller).and_then(|shown| shown.as_ref().ok());
    let shown = shown.filter(|shown| shown.address == call.caller).ok_or("caller_not_decompiled")?;
    let processor = truth.build.processor;
    let (text, sizes, slots, held, located) = match &shown.calls {
        ShownCalls::Located(calls) => {
            let Some(shown) = calls.iter().find(|shown| shown.address == address) else {
                // The decompiler follows a jump into the callee and shows its body, or found the call unreachable.
                return Err(if call.tail { "tail_call_not_shown" } else { "call_not_shown" });
            };
            if shown.target != Some(call.to) {
                return Err("shown_with_another_target");
            }
            (
                shown.text.as_ref().ok_or("printed_calls_unclear")?,
                shown.sizes.as_deref(),
                shown.slots.clone(),
                &shown.held[..],
                shown.located,
            )
        }
        ShownCalls::Printed(calls) => {
            // Which printed call is this one only matters when they differ.
            let expected = truth.calls.values().filter(|other| (other.caller, other.to) == (call.caller, call.to));
            let printed: Vec<&CallText> = calls.iter().filter(|(to, _)| *to == call.to).map(|(_, text)| text).collect();
            let (Some(first), true) = (printed.first(), printed.len() == expected.count()) else {
                return Err("caller_too_large");
            };
            if printed.iter().any(|text| text.arguments != first.arguments) {
                return Err("caller_too_large");
            }
            (*first, None, None, &[][..], printed.len() == 1)
        }
    };
    let caller = truth.functions.get(&call.caller).map_or("?", |function| function.name.as_str());
    let case = |kind: CaseKind, wrong: Wrong| Case {
        kind,
        count: wrong.count,
        slots: wrong.slots,
        function: caller.to_owned(),
        address,
        callee: Some(callee.name.clone()),
        c: text.line.clone(),
        truth: if call.text.is_empty() { prototype(callee) } else { call.text.clone() },
        site: call.site.clone(),
    };
    let word = processor.word();
    let shown_values = leftovers_marked(truth, call.caller, shown, &text.values);
    // Where each argument is passed: as the engine lists it, by the leftover registers among them, or as the callee's
    // shown prototype has it when that has as many parameters and the C does not say it left a register out.
    let listed = slots.is_some();
    let by_registers = || {
        let stray = |(value, held): (&value::Value, &Option<Vec<Slot>>)| match value {
            value::Value::Leftover(name) => {
                let home = parameter_index(name).map(|index| shown.parameters.get(index)?.slots.clone());
                held.clone().filter(|_| home.is_none_or(|home| home == *held))
            }
            _ => None,
        };
        let stray: Vec<_> = shown_values.iter().zip(held).map(stray).collect();
        let places = places_by_registers(processor, sizes?, &stray)?;
        Some(places.into_iter().map(Some).collect::<Vec<_>>())
    };
    let by_prototype = || {
        let prototype = prototypes.get(&call.to)?.as_ref().ok()?;
        let fits = prototype.address == call.to && prototype.parameters.len() == text.arguments;
        let place = |(parameter, size): (&ShownParameter, &Option<u8>)| {
            let slots = parameter.slots.clone()?;
            // A cast in the C to one register's size passes the low half only, whatever the callee takes.
            let half = slots.len() == 2 && size.is_some_and(|size| u64::from(size) == word);
            Some(if half { vec![slots[0]] } else { slots })
        };
        fits.then(|| prototype.parameters.iter().zip(&text.float_sizes).map(place).collect::<Vec<_>>())
    };
    let places = slots.or_else(|| (!text.left_out && !callee.variadic).then(by_registers).flatten());
    let places = places.or_else(|| (!text.left_out).then(by_prototype).flatten());
    // The C's own casts give the sizes where the engine does not.
    let cast: Option<Vec<u64>> = text.float_sizes.iter().map(|size| size.map(u64::from)).collect();
    let sizes = sizes.or(cast.as_deref().filter(|cast| !cast.is_empty()));
    let sizes_shown = sizes.unwrap_or_default().iter().copied().chain(std::iter::repeat(0));
    let placed: Option<Vec<ShownParameter>> = places.as_ref().map(|places| {
        places.iter().cloned().zip(sizes_shown).map(|(slots, size)| ShownParameter { size, slots }).collect()
    });
    // Judges the values and gives the line for the trace, and whether none is wrong.
    let values = |score: &mut Score, callee: &FunctionTruth| {
        let placed = if located { placed.as_deref().ok_or("place_unknown") } else { Err("which_call_unclear") };
        let counts = &mut score.counts.values;
        let (wrong, notes, judged) = score_values(counts, memory, truth, call, callee, &shown_values, placed);
        let right = wrong.count == 0;
        if !right {
            let mut case = case(CaseKind::ValueWrong, wrong);
            case.truth = format!("{}; {}", case.truth, notes.join(", "));
            score.cases.push(case);
        }
        let line = &text.line;
        (if judged.is_empty() { line.clone() } else { format!("{line} [{}]", judged.join(", ")) }, right)
    };
    let mut words: Vec<usize> = callee.hidden.iter().map(|_| 1).collect();
    words.extend(callee.parameters.iter().map(|parameter| parameter.slots.len()));
    if callee.variadic {
        let fixed = words.len();
        let counts = &mut score.counts.variadic;
        let Some(extra) = &call.extra else {
            counts.scored += 1;
            counts.fixed_missing += usize::from(text.arguments < fixed);
            counts.extra_unscored += 1;
            if text.arguments < fixed {
                counts.missing_arguments += fixed - text.arguments;
                score.cases.push(case(CaseKind::VariadicMissing, Wrong::somewhere(fixed - text.arguments)));
            }
            return Ok(values(score, callee).0);
        };
        let wide = |class: &TypeClass| matches!(class, TypeClass::Int64 | TypeClass::Float64) && word == 4;
        words.extend(extra.iter().map(|class| if wide(class) { 2 } else { 1 }));
        // With the extra arguments' own places, a padding register shown is not taken for one of them.
        let taken: Vec<Slot> = callee.parameters.iter().flat_map(|parameter| parameter.slots.clone()).collect();
        let taken: Vec<Slot> = callee.hidden.into_iter().chain(taken).collect();
        let kinds: Vec<(bool, bool)> =
            extra.iter().map(|class| (wide(class), matches!(class, TypeClass::Float64))).collect();
        let mut called = FunctionTruth { variadic: false, ..callee.clone() };
        let extra_slots = abi::assign_extra(processor, &taken, &kinds);
        called.parameters.extend(extra.iter().zip(extra_slots).map(|(class, slots)| ParameterTruth {
            name: String::new(),
            class: *class,
            slots,
            unread: false,
        }));
        let (matched, fixed_missing) = if let (true, Some(places)) = (listed, &places) {
            let fixed = match_slots(callee, places.iter().map(Option::as_deref));
            (match_slots(&called, places.iter().map(Option::as_deref)), fixed.missing.count > 0)
        } else {
            let difference = compare(&words, word, text.arguments, sizes, false)?;
            (difference.matched(), text.arguments < fixed)
        };
        let (line, values_right) = values(score, &called);
        let counts = &mut score.counts.variadic;
        counts.scored += 1;
        counts.fixed_missing += usize::from(fixed_missing);
        counts.extra_equal += usize::from(matched.right() && values_right);
        let Match { missing, invented, halved, .. } = matched;
        counts.extra_missing += usize::from(missing.count > 0);
        counts.extra_invented += usize::from(invented.count > 0);
        counts.halved += usize::from(halved.count > 0);
        counts.missing_arguments += missing.count;
        counts.invented_arguments += invented.count;
        for (kind, wrong) in [
            (CaseKind::VariadicMissing, missing),
            (CaseKind::VariadicInvented, invented),
            (CaseKind::ArgumentHalved, halved),
        ] {
            if wrong.count > 0 {
                score.cases.push(case(kind, wrong));
            }
        }
        return Ok(line);
    }
    let matched = if let Some(places) = &places {
        match_slots(callee, places.iter().map(Option::as_deref))
    } else {
        let floats_apart =
            callee.parameters.iter().any(|p| p.slots.len() > 1 && p.slots[0].bank == abi::Bank::Float && word == 4);
        let mut matched = compare(&words, word, text.arguments, sizes, floats_apart)?.matched();
        matched.hidden_absent = usize::from(matched.missing.count > 0 && callee.hidden == Some(Slot::integer(8)));
        matched.missing.count -= matched.hidden_absent;
        // Which argument is missing is not known, so an unread parameter explains one first.
        let unread = callee.parameters.iter().filter(|parameter| parameter.unread).count();
        matched.unread_absent = unread.min(matched.missing.count);
        matched.missing.count -= matched.unread_absent;
        matched
    };
    let (line, values_right) = values(score, callee);
    let counts = &mut score.counts.calls;
    counts.scored += 1;
    counts.by_count += usize::from(places.is_none());
    counts.split += usize::from(matched.split > 0);
    counts.hidden_absent += matched.hidden_absent;
    counts.unread_absent += usize::from(matched.unread_absent > 0);
    counts.equal += usize::from(matched.right() && values_right);
    let Match { missing, invented, halved, .. } = matched;
    counts.halved += usize::from(halved.count > 0);
    counts.missing += usize::from(missing.count > 0);
    counts.invented += usize::from(invented.count > 0);
    counts.missing_arguments += missing.count;
    counts.invented_arguments += invented.count;
    for (kind, wrong) in [
        (CaseKind::ArgumentMissing, missing),
        (CaseKind::ArgumentInvented, invented),
        (CaseKind::ArgumentHalved, halved),
    ] {
        if wrong.count > 0 {
            score.cases.push(case(kind, wrong));
        }
    }
    Ok(line)
}

/// Which parameter of its function `param_3` is, counted from zero.
fn parameter_index(name: &str) -> Option<usize> {
    name.strip_prefix("param_")?.parse::<usize>().ok()?.checked_sub(1)
}

/// The shown values, with a parameter of the caller's that its declaration does not have read as what it is: a
/// register nothing set, taken for a parameter.
fn leftovers_marked(truth: &ArgumentTruth, caller: u64, shown: &Shown, values: &[value::Value]) -> Vec<value::Value> {
    let declared = truth.functions.get(&caller).filter(|function| !function.signature_changed && !function.variadic);
    let stray = |name: &str| {
        let slots = parameter_index(name).and_then(|index| shown.parameters.get(index)?.slots.as_ref());
        let (Some(slots), Some(declared)) = (slots, declared) else { return false };
        let mut known = declared.parameters.iter().flat_map(|parameter| &parameter.slots).chain(&declared.hidden);
        !known.any(|slot| slots.contains(slot))
    };
    let marked = |value: &value::Value| match value {
        value::Value::Parameter(name) if stray(name) => value::Value::Leftover(name.clone()),
        value => value.clone(),
    };
    values.iter().map(marked).collect()
}

/// Judges the arguments the source gives as constants by what the C shows in their places (`placed`: each shown
/// argument's slots and size, or why they are not known), and finds leftover registers in the places of the others.
/// Gives the wrong ones, a note on each, and every judgement.
fn score_values(
    counts: &mut ValueCounts,
    memory: Memory,
    truth: &ArgumentTruth,
    call: &CallTruth,
    callee: &FunctionTruth,
    values: &[value::Value],
    placed: Result<&[ShownParameter], &'static str>,
) -> (Wrong, Vec<String>, Vec<String>) {
    let processor = truth.build.processor;
    let (mut wrong, mut notes, mut judged) = (Wrong::default(), Vec::new(), Vec::new());
    let joined = |slots: &[Slot]| slots.iter().map(Slot::to_string).collect::<Vec<_>>().join("+");
    for (&index, &constant) in &call.constants {
        let declared = callee.parameters.get(index);
        let name = declared.map(|declared| declared.name.as_str()).filter(|name| !name.is_empty());
        let name = name.map_or_else(|| format!("argument {}", index + 1), str::to_owned);
        let verdict = match (declared, placed) {
            (None, _) => Err("place_unknown"),
            // An optimised caller need not pass what the callee never reads.
            (Some(declared), _) if declared.unread && truth.build.level != "O0" => Err("unread_by_callee"),
            (_, Err(reason)) => Err(reason),
            (Some(declared), Ok(placed)) => judge_value(processor, declared, constant, values, placed, memory),
        };
        let verdict = match verdict {
            Ok(Some(true)) => {
                counts.right += 1;
                "right"
            }
            Ok(Some(false)) => {
                counts.wrong += 1;
                let slots = declared.map(|declared| &declared.slots[..]).unwrap_or_default();
                let float = declared.is_some_and(|declared| {
                    matches!(declared.class, TypeClass::Float32 | TypeClass::Float64) && constant.bytes >= 4
                });
                let shown = match (float, constant.bytes) {
                    (true, 4) => f32::from_bits(constant.bits as u32).to_string(),
                    (true, _) => f64::from_bits(constant.bits).to_string(),
                    (false, _) => format!("{:#x}", constant.bits),
                };
                wrong.add(slots);
                notes.push(format!("{name} @{} is {shown}", joined(slots)));
                "wrong"
            }
            Ok(None) => {
                counts.absent += 1;
                "absent"
            }
            Err(reason) => {
                count(&mut counts.not_judged, reason);
                reason
            }
        };
        judged.push(format!("{name} {verdict}"));
    }
    let leftover = |value: &value::Value| match value {
        value::Value::Leftover(name) => Some(name.clone()),
        _ => None,
    };
    let Ok(placed) = placed else {
        if let Some(name) = values.iter().find_map(leftover) {
            count(&mut counts.not_judged, "leftover_place_unknown");
            judged.push(format!("{name} leftover_place_unknown"));
        }
        return (wrong, notes, judged);
    };
    // One in no declared place is an invented argument, counted as that.
    let hidden = callee.hidden.iter().map(|slot| ("result pointer", std::slice::from_ref(slot)));
    let declared = callee.parameters.iter().enumerate();
    let read = declared.filter(|(index, declared)| !declared.unread && !call.constants.contains_key(index));
    let read = read.map(|(_, declared)| (declared.name.as_str(), &declared.slots[..]));
    for (name, slots) in hidden.chain(read) {
        let shown = values.iter().zip(placed).find_map(|(value, place)| {
            let here = place.slots.as_ref().is_some_and(|place| place.iter().any(|slot| slots.contains(slot)));
            leftover(value).filter(|_| here)
        });
        if let Some(shown) = shown {
            counts.leftover += 1;
            wrong.add(slots);
            let name = if name.is_empty() { "argument" } else { name };
            notes.push(format!("{name} @{} is not {shown}, which nothing sets", joined(slots)));
            judged.push(format!("{name} leftover"));
        }
    }
    (wrong, notes, judged)
}

/// Whether the C shows this constant in the parameter's registers or stack words; none when it shows nothing there.
fn judge_value(
    processor: Processor,
    declared: &ParameterTruth,
    constant: Constant,
    values: &[value::Value],
    placed: &[ShownParameter],
    memory: Memory,
) -> Result<Option<bool>, &'static str> {
    let word = processor.word() as u8;
    let big_endian = processor == Processor::Mips32;
    let mut covered: BTreeSet<usize> = BTreeSet::new();
    let mut unclear = false;
    for (value, place) in values.iter().zip(placed) {
        let slots = place.slots.as_deref().unwrap_or_default();
        let held: Vec<usize> =
            (0..declared.slots.len()).filter(|&index| slots.contains(&declared.slots[index])).collect();
        let Some(&first) = held.first() else { continue };
        if slots.len() > held.len() {
            // Joined with a neighbour.
            return Err("shown_joined");
        }
        covered.extend(&held);
        let expected = if held.len() == declared.slots.len() {
            constant
        } else {
            constant.piece(first, word, declared.slots[first].bank, big_endian)
        };
        match value.judge(expected, u8::try_from(place.size).ok(), memory) {
            Judgement::Right => {}
            Judgement::Wrong => return Ok(Some(false)),
            Judgement::Unclear => unclear = true,
        }
    }
    if covered.is_empty() {
        Ok(None)
    } else if unclear {
        Err("value_not_plain")
    } else if covered.len() < declared.slots.len() {
        Err("half_shown")
    } else {
        Ok(Some(true))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_memory(_: u64, _: u8) -> Option<u64> {
        None
    }

    fn parameter(name: &str, class: TypeClass, slots: &str) -> ParameterTruth {
        let slots = slots.split('+').map(|slot| slot.parse().unwrap()).collect();
        ParameterTruth { name: name.to_owned(), class, slots, unread: false }
    }

    fn function(name: &str, returns: TypeClass, parameters: Vec<ParameterTruth>) -> FunctionTruth {
        FunctionTruth {
            name: name.to_owned(),
            size: 16,
            site: "a.c:1".to_owned(),
            returns,
            parameters,
            variadic: false,
            hidden: None,
            returns_this: false,
            signature_changed: false,
        }
    }

    fn build(functions: Vec<FunctionTruth>, calls: Vec<CallTruth>) -> ArgumentTruth {
        ArgumentTruth {
            build: Build { processor: Processor::ArmHard, level: "O2".to_owned(), compiler: "test".to_owned() },
            functions: functions.into_iter().enumerate().map(|(i, f)| (0x100 * (i as u64 + 1), f)).collect(),
            calls: calls.into_iter().enumerate().map(|(i, call)| (0x104 + 4 * i as u64, call)).collect(),
            uncoded: Vec::new(),
        }
    }

    /// A shown function whose parameters are in `slots`.
    fn shown(address: u64, returns_value: bool, slots: &[&str]) -> Shown {
        let parameters = slots.iter().map(|slots| {
            let slots: Vec<Slot> = slots.split('+').map(|slot| slot.parse().unwrap()).collect();
            ShownParameter { size: slots.len() as u64 * 4, slots: Some(slots) }
        });
        Shown {
            address,
            prototype: "f".to_owned(),
            returns_value,
            result_size: 4,
            parameters: parameters.collect(),
            calls: ShownCalls::Located(Vec::new()),
        }
    }

    fn one(function: FunctionTruth, shown: Shown) -> Counts {
        score(&build(vec![function], Vec::new()), &BTreeMap::from([(0x100, Ok(shown))]), &no_memory).counts
    }

    #[test]
    fn parameters_are_matched_by_storage_not_by_count() {
        let declared = || {
            function(
                "f",
                TypeClass::Void,
                vec![parameter("a", TypeClass::Int32, "r0"), parameter("gain", TypeClass::Float32, "f0")],
            )
        };
        let equal = one(declared(), shown(0x100, false, &["r0", "f0"])).parameters;
        assert_eq!((equal.equal, equal.missing_parameters, equal.invented_parameters), (1, 0, 0));
        // As many parameters as declared, but r1 in place of s0: one missing and one invented.
        let swapped = one(declared(), shown(0x100, false, &["r0", "r1"])).parameters;
        assert_eq!((swapped.equal, swapped.missing_parameters, swapped.invented_parameters), (0, 1, 1));
        let dropped = one(declared(), shown(0x100, false, &["r0"])).parameters;
        assert_eq!((dropped.missing, dropped.invented), (1, 0));
    }

    #[test]
    fn unread_split_and_variadic_register_parameters_are_no_errors() {
        let mut unread = parameter("unused", TypeClass::Int32, "r1");
        unread.unread = true;
        let declared = function("f", TypeClass::Void, vec![parameter("a", TypeClass::Int32, "r0"), unread]);
        let counts = one(declared, shown(0x100, false, &["r0"])).parameters;
        assert_eq!((counts.equal, counts.unread_absent, counts.missing), (1, 1, 0));
        let wide = function("f", TypeClass::Void, vec![parameter("a", TypeClass::Int64, "r0+r1")]);
        let counts = one(wide, shown(0x100, false, &["r0", "r1"])).parameters;
        assert_eq!((counts.equal, counts.split, counts.invented), (1, 1, 0));
        let mut variadic = function("f", TypeClass::Void, vec![parameter("a", TypeClass::Pointer, "r0")]);
        variadic.variadic = true;
        let counts = one(variadic, shown(0x100, false, &["r0", "r1", "r2", "r3"])).parameters;
        assert_eq!((counts.equal, counts.variadic_registers, counts.invented), (1, 3, 0));
    }

    #[test]
    fn results_are_scored_in_both_directions_and_hidden_ones_apart() {
        let value = one(function("f", TypeClass::Float32, Vec::new()), shown(0x100, false, &[])).results;
        assert_eq!((value.value_as_void, value.void_as_value, value.equal), (1, 0, 0));
        let nothing = one(function("f", TypeClass::Void, Vec::new()), shown(0x100, true, &[])).results;
        assert_eq!((nothing.value_as_void, nothing.void_as_value, nothing.equal), (0, 1, 0));
        let mut hidden = function("f", TypeClass::Struct, Vec::new());
        hidden.hidden = Some(Slot::integer(0));
        let counts = one(hidden.clone(), shown(0x100, true, &["r0"]));
        assert_eq!((counts.results.scored, counts.parameters.equal), (0, 1));
        assert_eq!(counts.results.unscored, BTreeMap::from([("structure_through_pointer".to_owned(), 1)]));
        assert_eq!(one(hidden, shown(0x100, true, &[])).parameters.missing_parameters, 1);
    }

    #[test]
    fn functions_that_cannot_be_scored_are_counted_by_reason() {
        let mut changed = function("changed", TypeClass::Void, Vec::new());
        changed.signature_changed = true;
        let plain = || function("f", TypeClass::Void, Vec::new());
        let truth = build(vec![plain(), plain(), plain(), changed], Vec::new());
        let results = BTreeMap::from([
            (0x100, Err("failed".to_owned())),
            (0x200, Ok(shown(0x1f0, false, &[]))),
            (0x400, Ok(shown(0x400, false, &["r0"]))),
        ]);
        let counts = score(&truth, &results, &no_memory).counts;
        assert_eq!(counts.parameters.scored, 0);
        let reasons = ["decompiler_error", "not_a_function_start", "not_decompiled", "optimised_signature"];
        assert_eq!(counts.unscored_functions, reasons.map(|reason| (reason.to_owned(), 1)).into());
    }

    fn text(arguments: usize, values: Vec<value::Value>) -> CallText {
        CallText { arguments, line: "g();".to_owned(), values, float_sizes: vec![None; arguments], left_out: false }
    }

    /// Scores one call from a function without parameters to `callee`, shown with operands of `sizes`.
    fn call(callee: FunctionTruth, extra: Option<Vec<TypeClass>>, sizes: &[u64]) -> Score {
        let call = CallTruth {
            caller: 0x100,
            to: 0x200,
            callee: callee.name.clone(),
            site: "a.c:2:3".to_owned(),
            text: String::new(),
            tail: false,
            extra,
            constants: BTreeMap::new(),
        };
        let truth = build(vec![function("caller", TypeClass::Void, Vec::new()), callee], vec![call]);
        let mut caller = shown(0x100, false, &[]);
        caller.calls = ShownCalls::Located(vec![ShownCall {
            address: 0x104,
            target: Some(0x200),
            text: Some(text(sizes.len(), Vec::new())),
            sizes: Some(sizes.to_vec()),
            slots: None,
            held: Vec::new(),
            located: true,
        }]);
        score(&truth, &BTreeMap::from([(0x100, Ok(caller))]), &no_memory)
    }

    #[test]
    fn calls_are_compared_with_the_prototype() {
        let callee = || {
            function(
                "g",
                TypeClass::Void,
                vec![parameter("a", TypeClass::Int32, "r0"), parameter("b", TypeClass::Int64, "r2+r3")],
            )
        };
        let counts = |sizes: &[u64]| call(callee(), None, sizes).counts.calls;
        assert_eq!((counts(&[4, 8]).equal, counts(&[4, 8]).split), (1, 0));
        assert_eq!((counts(&[4, 4, 4]).equal, counts(&[4, 4, 4]).split), (1, 1));
        assert_eq!((counts(&[4]).missing, counts(&[4]).missing_arguments), (1, 1));
        // The padding register between them shown as an argument is invented, not a piece of the wide one.
        assert_eq!((counts(&[4, 4, 8]).invented, counts(&[4, 4, 8]).split), (1, 0));
        assert_eq!((counts(&[4, 4, 4, 4]).invented_arguments, counts(&[4, 4, 4, 4]).split), (1, 1));
        // The count is right, but half of the wide argument is lost.
        assert_eq!((counts(&[4, 4]).equal, counts(&[4, 4]).halved), (0, 1));
        let mut unread = callee();
        unread.parameters[1].unread = true;
        let counts = call(unread, None, &[4]).counts.calls;
        assert_eq!((counts.equal, counts.unread_absent, counts.missing), (1, 1, 0));
    }

    #[test]
    fn calls_are_matched_by_storage_where_it_is_known() {
        let callee = function(
            "g",
            TypeClass::Void,
            vec![parameter("a", TypeClass::Int32, "r0"), parameter("b", TypeClass::Float64, "f2+f3")],
        );
        let call = CallTruth {
            caller: 0x100,
            to: 0x200,
            callee: "g".to_owned(),
            site: String::new(),
            text: String::new(),
            tail: false,
            extra: None,
            constants: BTreeMap::new(),
        };
        let truth = build(vec![function("caller", TypeClass::Void, Vec::new()), callee], vec![call]);
        let counts = |slots: Option<&[&str]>, prototype: &[&str], arguments: usize| {
            let slots = slots.map(|slots| shown(0, false, slots).parameters.into_iter().map(|p| p.slots).collect());
            let mut caller = shown(0x100, false, &[]);
            caller.calls = ShownCalls::Located(vec![ShownCall {
                address: 0x104,
                target: Some(0x200),
                text: Some(text(arguments, Vec::new())),
                sizes: Some(vec![4; arguments]),
                slots,
                held: Vec::new(),
                located: true,
            }]);
            let shown = BTreeMap::from([(0x100, Ok(caller)), (0x200, Ok(shown(0x200, false, prototype)))]);
            score(&truth, &shown, &no_memory).counts
        };
        // Three words fit the declared int and double, but one of them is s1, which holds nothing.
        let own = counts(Some(&["r0", "f1", "f2"]), &[], 3).calls;
        assert_eq!((own.invented_arguments, own.missing_arguments, own.halved, own.by_count), (1, 0, 1, 0));
        assert_eq!(counts(None, &["r0", "f1", "f2"], 3).calls, own);
        // A callee shown with another count says nothing about this call, whose words could be the double's halves or
        // one half and a leftover.
        let sized = counts(None, &["r0"], 3);
        assert_eq!((sized.calls.scored, sized.unscored_calls["pieces_unclear"]), (0, 1));
    }

    #[test]
    fn variadic_calls_are_compared_with_their_source() {
        let callee = || {
            let mut callee = function("die", TypeClass::Void, vec![parameter("format", TypeClass::Pointer, "r0")]);
            callee.variadic = true;
            callee
        };
        let counts = |extra: Option<Vec<TypeClass>>, sizes: &[u64]| call(callee(), extra, sizes).counts.variadic;
        let known = || Some(vec![TypeClass::Int32, TypeClass::Float64]);
        assert_eq!(counts(known(), &[4, 4, 8]).extra_equal, 1);
        assert_eq!(counts(known(), &[4, 4, 4, 4]).extra_equal, 1);
        let dropped = counts(known(), &[]);
        assert_eq!((dropped.fixed_missing, dropped.extra_missing, dropped.missing_arguments), (1, 1, 3));
        assert_eq!(counts(Some(Vec::new()), &[4, 4]).invented_arguments, 1);
        // Without the source call only the fixed argument is known.
        let unknown = counts(None, &[4, 4, 4]);
        assert_eq!((unknown.extra_unscored, unknown.invented_arguments, unknown.missing_arguments), (1, 0, 0));
        assert_eq!(counts(None, &[]).missing_arguments, 1);
    }

    #[test]
    fn a_truth_reads_back_from_its_text() {
        let truth = build(
            vec![function("f", TypeClass::Void, vec![parameter("a", TypeClass::Int64, "r0+r1")])],
            vec![CallTruth {
                caller: 0x100,
                to: 0x100,
                callee: "f".to_owned(),
                site: String::new(),
                text: String::new(),
                tail: true,
                extra: Some(vec![TypeClass::Int32]),
                constants: BTreeMap::new(),
            }],
        );
        assert_eq!(ArgumentTruth::from_json(&truth.to_json()).unwrap(), truth);
    }

    #[test]
    fn constants_are_judged_in_their_own_places() {
        let callee = function(
            "g",
            TypeClass::Void,
            vec![
                parameter("a", TypeClass::Float32, "f0"),
                parameter("b", TypeClass::Int32, "r0"),
                parameter("c", TypeClass::Float64, "f2+f3"),
            ],
        );
        let quarter = Constant::new(0.25_f32.to_bits().into(), 4);
        let half = 2.5_f64.to_bits();
        let judge = |values: Vec<value::Value>, slots: &[&str], located: bool| {
            let call = CallTruth {
                caller: 0x100,
                to: 0x200,
                callee: "g".to_owned(),
                site: String::new(),
                text: "g(0.25f, n, 2.5)".to_owned(),
                tail: false,
                extra: None,
                constants: BTreeMap::from([(0, quarter), (2, Constant::new(half, 8))]),
            };
            let truth = build(vec![function("caller", TypeClass::Void, Vec::new()), callee.clone()], vec![call]);
            let mut caller = shown(0x100, false, &[]);
            let places = shown(0, false, slots).parameters;
            caller.calls = ShownCalls::Located(vec![ShownCall {
                address: 0x104,
                target: Some(0x200),
                text: Some(text(values.len(), values)),
                sizes: Some(places.iter().map(|place| place.size).collect()),
                slots: Some(places.into_iter().map(|place| place.slots).collect()),
                held: Vec::new(),
                located,
            }]);
            score(&truth, &BTreeMap::from([(0x100, Ok(caller))]), &no_memory)
        };
        use value::Value::{Bits, Float, Parameter, Unclear};
        let param = || Parameter("param_1".to_owned());
        let right = judge(vec![param(), Float(0.25, 2), Bits(half, None)], &["r0", "f0", "f2+f3"], true);
        assert_eq!((right.counts.values.right, right.cases.len()), (2, 0));
        // The count is right, but a parameter stands where 0.25 is passed, and half the double is another value.
        let halves = vec![param(), param(), Bits(0, None), Bits(0, None)];
        let wrong = judge(halves, &["r0", "f0", "f2", "f3"], true);
        assert_eq!((wrong.counts.values.wrong, wrong.counts.missing(), wrong.counts.invented()), (2, 0, 0));
        assert_eq!(wrong.cases[0].truth, "g(0.25f, n, 2.5); a @f0 is 0.25, c @f2+f3 is 2.5");
        let halves = vec![param(), Bits(0, None), Bits(half >> 32, None)];
        let halves = judge(halves, &["r0", "f2", "f3"], true).counts.values;
        assert_eq!((halves.right, halves.absent), (1, 1));
        let half_shown = judge(vec![Unclear, Bits(half >> 32, None)], &["f0", "f3"], true).counts.values;
        assert_eq!(half_shown.not_judged, BTreeMap::from([("half_shown".into(), 1), ("value_not_plain".into(), 1)]));
        let elsewhere = judge(vec![param(), param()], &["f0", "f2+f3"], false).counts.values;
        assert_eq!((elsewhere.wrong, elsewhere.not_judged["which_call_unclear"]), (0, 2));
    }

    fn plain_call(text: &str, constants: BTreeMap<usize, Constant>) -> CallTruth {
        CallTruth {
            caller: 0x100,
            to: 0x200,
            callee: "g".to_owned(),
            site: String::new(),
            text: text.to_owned(),
            tail: false,
            extra: None,
            constants,
        }
    }

    /// `as_mix_ifdi(n, 1.5f, 2.5, n + 1)` shown as `g(param_1,param_1 + 1,1.5,param_3,0.0)`: five words for the five
    /// declared, but one is the leftover s1 and the double has lost its high half.
    #[test]
    fn a_leftover_and_half_a_double_do_not_pass_as_a_double_in_pieces() {
        let callee = || {
            let parameters = vec![
                parameter("a", TypeClass::Int32, "r0"),
                parameter("b", TypeClass::Float32, "f0"),
                parameter("c", TypeClass::Float64, "f2+f3"),
                parameter("d", TypeClass::Int32, "r1"),
            ];
            function("g", TypeClass::Float64, parameters)
        };
        let constants =
            BTreeMap::from([(1, Constant::new(1.5_f32.to_bits().into(), 4)), (2, Constant::new(2.5_f64.to_bits(), 8))]);
        let score_with = |held: &[&str]| {
            use value::Value::{Bits, Parameter, Unclear};
            let caller = function("caller", TypeClass::Void, vec![parameter("n", TypeClass::Int32, "r0")]);
            let truth = build(vec![caller, callee()], vec![plain_call("g(n, 1.5f, 2.5, n + 1)", constants.clone())]);
            let mut shown = shown(0x100, false, &["r0", "f0", "f1"]);
            let param = |name: &str| Parameter(name.to_owned());
            let values =
                vec![param("param_1"), Unclear, Bits(0x3fc0_0000, Some(4)), param("param_3"), Bits(0, Some(4))];
            shown.calls = ShownCalls::Located(vec![ShownCall {
                address: 0x104,
                target: Some(0x200),
                text: Some(text(5, values)),
                sizes: Some(vec![4; 5]),
                slots: None,
                held: held.iter().map(|held| held.parse().ok().map(|slot| vec![slot])).collect(),
                located: true,
            }]);
            score(&truth, &BTreeMap::from([(0x100, Ok(shown))]), &no_memory).counts
        };
        let counts = score_with(&["r0", "r1", "-", "f1", "-"]);
        let calls = &counts.calls;
        assert_eq!((calls.scored, calls.equal, calls.invented_arguments, calls.halved), (1, 0, 1, 1));
        assert_eq!((counts.values.right, &counts.values.not_judged["half_shown"]), (1, &1));
        // Without a register that says where the core registers end, nothing is claimed.
        let counts = score_with(&["r0", "-", "-", "-", "-"]);
        assert_eq!((counts.calls.scored, counts.unscored_calls["pieces_unclear"]), (0, 1));
        // Nor by a register its value was moved to.
        let counts = score_with(&["r0", "r1", "-", "r2", "-"]);
        assert_eq!((counts.calls.scored, counts.unscored_calls["pieces_unclear"]), (0, 1));
    }

    /// Scores `g(value)` for a declared `g(double)` in `f0+f1`, called from a function without parameters.
    fn double_call(unread: bool, shown_as: value::Value, float_size: Option<u8>, large: bool) -> Counts {
        let mut declared = parameter("value", TypeClass::Float64, "f0+f1");
        declared.unread = unread;
        let caller = function("caller", TypeClass::Void, Vec::new());
        let callee = function("g", TypeClass::Void, vec![declared]);
        let truth = build(vec![caller, callee], vec![plain_call("g(x)", BTreeMap::new())]);
        let mut caller = shown(0x100, false, &["f0+f1"]);
        let text = CallText { float_sizes: vec![float_size], ..text(1, vec![shown_as]) };
        caller.calls = if large {
            ShownCalls::Printed(vec![(0x200, text)])
        } else {
            ShownCalls::Located(vec![ShownCall {
                address: 0x104,
                target: Some(0x200),
                text: Some(text),
                sizes: Some(vec![8]),
                slots: None,
                held: vec![None],
                located: true,
            }])
        };
        let shown = BTreeMap::from([(0x100, Ok(caller)), (0x200, Ok(shown(0x200, false, &["f0+f1"])))]);
        score(&truth, &shown, &no_memory).counts
    }

    #[test]
    fn half_a_double_is_not_right_where_only_the_c_is_known() {
        let whole = double_call(false, value::Value::Unclear, None, true).calls;
        assert_eq!((whole.equal, whole.halved), (1, 0));
        // `g(SUB84(x,0))`
        let half = double_call(false, value::Value::Unclear, Some(4), true).calls;
        assert_eq!((half.equal, half.halved, half.missing), (0, 1, 0));
        // The callee is shown without the parameter, but the cast is still half of it.
        let caller = function("caller", TypeClass::Void, Vec::new());
        let callee = function("g", TypeClass::Void, vec![parameter("value", TypeClass::Float64, "f0+f1")]);
        let truth = build(vec![caller, callee], vec![plain_call("g(x)", BTreeMap::new())]);
        let mut caller = shown(0x100, false, &[]);
        let half = CallText { float_sizes: vec![Some(4)], ..text(1, vec![value::Value::Unclear]) };
        caller.calls = ShownCalls::Printed(vec![(0x200, half)]);
        let counts = score(&truth, &BTreeMap::from([(0x100, Ok(caller))]), &no_memory).counts.calls;
        assert_eq!((counts.equal, counts.halved), (0, 1));
        let unsized_ = compare(&[2], 4, 1, None, false);
        assert_eq!(unsized_, Err("pieces_unclear"));
    }

    #[test]
    fn a_never_set_variable_is_a_wrong_value_where_the_callee_reads_it() {
        let leftover = || value::Value::Leftover("in_f0_1".to_owned());
        let counts = double_call(false, leftover(), None, false);
        assert_eq!((counts.values.leftover, counts.values.all_wrong(), counts.calls.equal), (1, 1, 0));
        let unread = double_call(true, leftover(), None, false);
        assert_eq!((unread.values.all_wrong(), unread.calls.equal), (0, 1));
        // The caller is declared without parameters, so its `param_1` is a register nothing set.
        let stray = double_call(false, value::Value::Parameter("param_1".to_owned()), None, false);
        assert_eq!((stray.values.leftover, stray.calls.equal), (1, 0));
        assert_eq!(double_call(false, value::Value::Unclear, None, false).calls.equal, 1);
    }

    #[test]
    fn a_wide_result_shown_in_one_register_is_counted() {
        let mut shown = shown(0x100, true, &[]);
        let halved = one(function("f", TypeClass::Float64, Vec::new()), shown.clone()).results;
        assert_eq!((halved.equal, halved.halved), (1, 1));
        assert_eq!(one(function("f", TypeClass::Int32, Vec::new()), shown.clone()).results.halved, 0);
        shown.result_size = 8;
        assert_eq!(one(function("f", TypeClass::Float64, Vec::new()), shown).results.halved, 0);
    }
}
