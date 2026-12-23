//! What a decompilation shows: a function's parameters with their storage, whether it returns a value, and each
//! call's arguments as the C prints them. Read from the JSON `rampage --json function decompile` prints, so any
//! build of rampage can be scored.

use std::collections::BTreeSet;
use std::ops::Range;

use serde_json::Value;

use super::Processor;
use super::abi::{Bank, Slot, storage_slots};
use super::value::{self, Constant, Judgement, Memory, Value as ArgumentValue};

/// One decompiled function.
#[derive(Debug, Clone, PartialEq)]
pub struct Shown {
    pub address: u64,
    /// The first line of the C: the function's own prototype.
    pub prototype: String,
    pub returns_value: bool,
    /// The size of the shown result.
    pub result_size: u64,
    pub parameters: Vec<ShownParameter>,
    pub calls: ShownCalls,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ShownCalls {
    /// Every call, by instruction address.
    Located(Vec<ShownCall>),
    /// The result was too large to print whole, so only the calls its C prints are known: callee and text, in order.
    Printed(Vec<(u64, CallText)>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShownParameter {
    pub size: u64,
    /// `None` for storage that is no argument register or stack word.
    pub slots: Option<Vec<Slot>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ShownCall {
    pub address: u64,
    pub target: Option<u64>,
    /// The call's text in the C; none when the C prints this callee's calls differently from the engine's list.
    pub text: Option<CallText>,
    /// The engine's own operand sizes, in order; none when it says its evidence for the call is unavailable.
    pub sizes: Option<Vec<u64>>,
    /// The register or stack word each argument is passed in, when the engine lists them all.
    pub slots: Option<Vec<Option<Vec<Slot>>>>,
    /// The argument registers each argument's value is held in, which are often, not always, the ones it is passed in.
    pub held: Vec<Option<Vec<Slot>>>,
    /// The text is this very call's, not only one with as many arguments to the same callee.
    pub located: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CallText {
    /// The arguments between the call's parentheses.
    pub arguments: usize,
    /// The whole C statement or condition line(s) holding the call.
    pub line: String,
    /// What each argument stands for, in order.
    pub values: Vec<ArgumentValue>,
    /// The size each argument's text gives a floating-point value, where it does.
    pub float_sizes: Vec<Option<u8>>,
    /// A comment says that an argument register was left out, so the arguments' order does not place them.
    pub left_out: bool,
}

fn address(value: &Value) -> Option<u64> {
    let text = value.as_str()?;
    u64::from_str_radix(text.strip_prefix("0x")?, 16).ok()
}

/// Reads a full decompilation, or a code view (which has no call list).
/// `memory` reads the image's read-only memory, where the C may leave a constant.
pub fn read(processor: Processor, result: &Value, memory: Memory) -> Result<Shown, String> {
    let code = result["code"].as_str().ok_or("the result has no C")?;
    let full = result.get("structure").is_some();
    let structure = if full { &result["structure"] } else { &result["structure_metadata"] };
    let signature = &structure["signature"];
    let returns = signature["return_type"]["name"].as_str().ok_or("the result has no return type")?;
    let listed = signature["parameters"].as_array().ok_or("the result has no parameters")?;
    let prototype = prototype(code).ok_or("the C has no prototype")?;
    let parameters: Vec<ShownParameter> = listed
        .iter()
        .map(|parameter| {
            let storage = &parameter["storage"];
            ShownParameter { size: storage["size"].as_u64().unwrap_or(0), slots: slots_of(processor, storage) }
        })
        .collect();
    let open = prototype.find('(').ok_or("the C prototype has no parameter list")?;
    let mut printed = split_arguments(&prototype[open..]).ok_or("the C prototype is unbalanced")?;
    printed.retain(|argument| argument != "void" && argument != "...");
    if printed.len() != parameters.len() || prototype.starts_with("void ") != (returns == "void") {
        return Err(format!("the C prototype and the structured signature disagree: {prototype}"));
    }
    let calls = if full {
        ShownCalls::Located(read_calls(processor, code, result, memory)?)
    } else {
        ShownCalls::Printed(read_text_calls(code, memory))
    };
    Ok(Shown {
        address: address(&result["address"]).ok_or("the result has no address")?,
        returns_value: returns != "void",
        result_size: signature["return_type"]["size"].as_u64().unwrap_or(0),
        prototype,
        parameters,
        calls,
    })
}

fn slots_of(processor: Processor, storage: &Value) -> Option<Vec<Slot>> {
    let one = |part: &Value| {
        storage_slots(processor, part["space"].as_str()?, address(&part["address"])?, part["size"].as_u64()?)
    };
    match storage["pieces"].as_array().filter(|pieces| !pieces.is_empty()) {
        Some(pieces) => Some(pieces.iter().map(one).collect::<Option<Vec<_>>>()?.into_iter().flatten().collect()),
        None => one(storage),
    }
}

/// The argument registers a value is held in; none for memory, a constant or another register.
fn registers_of(processor: Processor, storage: &Value) -> Option<Vec<Slot>> {
    slots_of(processor, storage).filter(|slots| slots.iter().all(|slot| slot.bank != Bank::Stack))
}

/// The declaration the C starts with, on one line, after any comments.
fn prototype(code: &str) -> Option<String> {
    let body = code.find("\n{")?;
    let mut head = &code[..body];
    while let Some(end) = head.find("*/") {
        head = &head[end + 2..];
    }
    Some(head.split_whitespace().collect::<Vec<_>>().join(" "))
}

/// Every place the C prints a direct call: the callee's address (its name token carries it) and the call's text.
fn printed_calls(code: &str, tokens: &[Value], memory: Memory) -> Vec<Printed> {
    let body = code.find("\n{").unwrap_or(0);
    let mut printed = Vec::new();
    for token in tokens.iter().filter(|token| token["kind"] == "function") {
        let (Some(target), Some(start), Some(end)) =
            (address(&token["address"]), token["span"][0].as_u64(), token["span"][1].as_u64())
        else {
            continue;
        };
        // The function's own name comes first; a function's address as a value has no argument list.
        if (start as usize) < body {
            continue;
        }
        let Some((text, range)) = call_text(code, end as usize, memory) else { continue };
        let open = end as usize + code[end as usize..].find('(').expect("the call has an argument list");
        printed.push(Printed { target, text, range, own: own_places(code, open) });
    }
    printed
}

struct Printed {
    target: u64,
    text: CallText,
    /// The statement's place in the C.
    range: Range<usize>,
    /// The parts of the C directly between the call's parentheses, outside any inner ones.
    own: Vec<Range<usize>>,
}

/// The engine's calls, each with its text. The C does not say which call instruction a printed call is, so calls to
/// one callee are paired by argument count: only when both sides have the same counts is each call's shown count known.
/// A token of the call instruction between the call's own parentheses, or else in its statement, says which one it is.
fn read_calls(processor: Processor, code: &str, result: &Value, memory: Memory) -> Result<Vec<ShownCall>, String> {
    let tokens = result["tokens"].as_array().ok_or("the result has no tokens")?;
    let calls = result["structure"]["calls"].as_array().ok_or("the result has no calls")?;
    let printed = printed_calls(code, tokens, memory);
    let mut shown = Vec::new();
    let mut constants = Vec::new();
    for call in calls {
        let Some(source) = address(&call["source"]) else { continue };
        let size = |argument: &Value| {
            let value = &argument["value"];
            value["raw_storage"]["size"].as_u64().or_else(|| value["data_type"]["size"].as_u64()).unwrap_or(0)
        };
        let sizes = call["arguments"].as_array().map(|arguments| arguments.iter().map(size).collect());
        let place = |argument: &Value| Some(slots_of(processor, argument.get("parameter_storage")?));
        let slots = call["arguments"].as_array().and_then(|arguments| arguments.iter().map(place).collect());
        shown.push(ShownCall {
            address: source,
            target: address(&call["target"]),
            text: None,
            sizes,
            slots,
            held: call["arguments"].as_array().map_or_else(Vec::new, |list| {
                list.iter().map(|argument| registers_of(processor, &argument["value"]["raw_storage"])).collect()
            }),
            located: false,
        });
        constants
            .push(call["arguments"].as_array().map(|arguments| arguments.iter().map(constant).collect::<Vec<_>>()));
    }
    let targets: BTreeSet<u64> = shown.iter().filter_map(|call| call.target).collect();
    for target in targets {
        // What the C prints for this callee, less the counts the engine lists, is left for the calls it lists
        // without arguments; those must then all look alike.
        let mut left: Vec<usize> =
            printed.iter().filter(|call| call.target == target).map(|call| call.text.arguments).collect();
        let engine = shown.iter().filter(|call| call.target == Some(target));
        let (known, unknown): (Vec<_>, Vec<_>) = engine.partition(|call| call.sizes.is_some());
        let taken = known.iter().filter_map(|call| {
            let count = call.sizes.as_ref()?.len();
            left.iter().position(|left| *left == count).map(|index| left.swap_remove(index))
        });
        if taken.count() != known.len() || left.len() != unknown.len() || left.iter().any(|count| *count != left[0]) {
            continue;
        }
        let rest = left.first().copied().unwrap_or(0);
        let total = printed.iter().filter(|call| call.target == target).count();
        let mut used = BTreeSet::new();
        let mut unmarked = Vec::new();
        for call in shown.iter_mut().filter(|call| call.target == Some(target)) {
            let count = call.sizes.as_ref().map_or(rest, Vec::len);
            let marked = |places: &[Range<usize>]| {
                tokens.iter().any(|token| {
                    address(&token["address"]) == Some(call.address)
                        && token["span"][0]
                            .as_u64()
                            .is_some_and(|at| places.iter().any(|place| place.contains(&(at as usize))))
                })
            };
            let fits = |printed: &Printed| printed.target == target && printed.text.arguments == count;
            let candidates: Vec<usize> = (0..printed.len()).filter(|&index| fits(&printed[index])).collect();
            let mut own: Vec<usize> = candidates.iter().copied().filter(|&index| marked(&printed[index].own)).collect();
            if own.is_empty() {
                let statement = |index: &usize| marked(std::slice::from_ref(&printed[*index].range));
                own = candidates.iter().copied().filter(statement).collect();
            }
            // The one marked as this call's, or the only one there is for this callee.
            match own[..] {
                [index] if used.insert(index) => (call.text, call.located) = (Some(printed[index].text.clone()), true),
                _ => unmarked.push((call, candidates, total == 1)),
            }
        }
        // The others take what is left, in order: as many arguments, but not known to be this very call's.
        for (call, candidates, only) in unmarked {
            let index = candidates.iter().copied().find(|index| !used.contains(index));
            let Some(index) = index else { continue };
            used.insert(index);
            (call.text, call.located) = (Some(printed[index].text.clone()), only);
        }
    }
    // The C rounds a float; the engine's constant has its exact bits, when it is the one printed.
    for (call, constants) in shown.iter_mut().zip(constants) {
        let (Some(text), Some(constants)) = (&mut call.text, constants) else { continue };
        for (value, constant) in text.values.iter_mut().zip(constants) {
            if let (ArgumentValue::Float(..), Some(constant)) = (&*value, constant)
                && value.judge(constant, None, memory) == Judgement::Right
            {
                *value = ArgumentValue::Bits(constant.bits, Some(constant.bytes));
            }
        }
    }
    Ok(shown)
}

/// An argument the engine lists as a constant.
fn constant(argument: &Value) -> Option<Constant> {
    let value = &argument["value"];
    let storage = &value["raw_storage"];
    if value["status"] != "constant" || storage["space"] != "const" {
        return None;
    }
    let size = storage["size"].as_u64().and_then(|size| u8::try_from(size).ok()).filter(|size| (1..=8).contains(size));
    Some(Constant::new(address(&storage["address"])?, size?))
}

/// The calls a code view prints, which has neither tokens nor engine calls: the names `sub_<address>` followed by an
/// argument list.
fn read_text_calls(code: &str, memory: Memory) -> Vec<(u64, CallText)> {
    let body = code.find("\n{").unwrap_or(0);
    let mut calls = Vec::new();
    for (at, _) in code[body..].match_indices("sub_") {
        let start = body + at + 4;
        let digits = code[start..].chars().take_while(char::is_ascii_hexdigit).count();
        let whole = !code[..body + at].ends_with(|c: char| c.is_alphanumeric() || c == '_');
        if let (true, Ok(target)) = (whole, u64::from_str_radix(&code[start..start + digits], 16))
            && let Some((text, _)) = call_text(code, start + digits, memory)
        {
            calls.push((target, text));
        }
    }
    calls
}

/// The argument list opening at or right after `at`, and the line around it.
fn call_text(code: &str, at: usize, memory: Memory) -> Option<(CallText, Range<usize>)> {
    let rest = code.get(at..)?;
    let open = at + rest.find(|c: char| !c.is_whitespace())?;
    let arguments = split_arguments(&code[open..])?;
    let start = code[..at].rfind([';', '{', '}']).map_or(0, |index| index + 1);
    let end = open + code[open..].find([';', '{']).map_or(code.len() - open, |index| index + 1);
    let line = code[start..end].split_whitespace().collect::<Vec<_>>().join(" ");
    let values = arguments.iter().map(|argument| value::read(code, at, argument, memory)).collect();
    let float_sizes = arguments.iter().map(|argument| value::printed_float_size(argument)).collect();
    let list = &code[open..end.max(open)];
    let left_out =
        list.split("/*").skip(1).any(|comment| comment.split("*/").next().unwrap_or("").contains("left out"));
    Some((CallText { arguments: arguments.len(), line, values, float_sizes, left_out }, start..end))
}

/// The code directly between the parentheses opening at `open`, without what inner ones hold.
fn own_places(code: &str, open: usize) -> Vec<Range<usize>> {
    let (mut places, mut depth, mut start, mut quote) = (Vec::new(), 0_usize, open, None);
    let mut escaped = false;
    for (at, c) in code[open..].char_indices().map(|(at, c)| (open + at, c)) {
        if let Some(open) = quote {
            quote = (escaped || c != open).then_some(open);
            escaped = c == '\\' && !escaped;
            continue;
        }
        match c {
            '"' | '\'' => quote = Some(c),
            '(' | '[' | '{' => {
                if depth == 1 {
                    places.push(start..at);
                }
                depth += 1;
                start = at + 1;
            }
            ')' | ']' | '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    places.push(start..at);
                    break;
                }
                if depth == 1 {
                    start = at + 1;
                }
            }
            _ => {}
        }
    }
    places
}

/// The top-level, comma-separated parts of a text starting with `(`, up to its closing parenthesis,
/// without its comments.
fn split_arguments(text: &str) -> Option<Vec<String>> {
    let mut parts = Vec::new();
    let mut depth = 0_usize;
    let mut quote = None;
    let mut escaped = false;
    let mut part = String::new();
    let mut characters = text.char_indices();
    while let Some((at, c)) = characters.next() {
        if depth == 0 && c != '(' {
            return None;
        }
        if let Some(open) = quote {
            part.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == open {
                quote = None;
            }
            continue;
        }
        if text[at..].starts_with("/*") {
            let length = text[at..].find("*/")? + 2;
            characters = text.char_indices();
            characters.by_ref().take_while(|(index, _)| *index < at + length - 1).for_each(drop);
            continue;
        }
        match c {
            '"' | '\'' => {
                quote = Some(c);
                part.push(c);
            }
            '(' | '[' | '{' => {
                depth += 1;
                if depth > 1 {
                    part.push(c);
                }
            }
            ')' | ']' | '}' => {
                depth -= 1;
                if depth == 0 {
                    if !part.trim().is_empty() || !parts.is_empty() {
                        parts.push(part.trim().to_owned());
                    }
                    return Some(parts);
                }
                part.push(c);
            }
            ',' if depth == 1 => parts.push(std::mem::take(&mut part).trim().to_owned()),
            _ => part.push(c),
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calls_in_a_code_view_are_read_by_name() {
        let code = "\nint sub_10(int a)\n\n{\n  x = sub_20(1,sub_30());\n  p = sub_20;\n  xsub_20(1);\n}\n";
        let calls: Vec<(u64, usize)> =
            read_text_calls(code, &|_, _| None).into_iter().map(|(target, text)| (target, text.arguments)).collect();
        assert_eq!(calls, [(0x20, 2), (0x30, 0)]);
    }

    #[test]
    fn printed_calls_pair_with_the_engine_calls_only_when_the_counts_agree() {
        let code = "\nvoid f(void)\n\n{\n  g(1);\n  x = g(1,2);\n}\n";
        let name = |at: usize| serde_json::json!({"kind": "function", "address": "0x20", "span": [at, at + 1]});
        let (first, second) = (code.find("g(1)").unwrap(), code.find("g(1,2)").unwrap());
        let call = |source: &str, count: usize| {
            let argument = serde_json::json!({"value": {"raw_storage": {"size": 4}}});
            serde_json::json!({"source": source, "target": "0x20", "arguments": vec![argument; count]})
        };
        let read = |calls: Vec<Value>| {
            let result = serde_json::json!({"tokens": [name(first), name(second)], "structure": {"calls": calls}});
            read_calls(Processor::ArmHard, code, &result, &|_, _| None).unwrap()
        };
        let paired = read(vec![call("0x14", 2), call("0x18", 1)]);
        let lines: Vec<&str> = paired.iter().map(|call| call.text.as_ref().unwrap().line.as_str()).collect();
        assert_eq!(lines, ["x = g(1,2);", "g(1);"]);
        assert!(read(vec![call("0x14", 2), call("0x18", 2)]).iter().all(|call| call.text.is_none()));
    }

    /// One statement `x = g(1) + g(2);`, the C listing the second call instruction's result first.
    #[test]
    fn two_calls_in_one_statement_are_told_apart_by_their_own_tokens() {
        let code = "\nvoid f(void)\n\n{\n  x = g(a,1) + g(b,g(c,3));\n}\n";
        let token = |text: &str, kind: &str, address: &str| {
            let at = code.find(text).unwrap();
            serde_json::json!({"kind": kind, "address": address, "span": [at, at + 1]})
        };
        let argument = serde_json::json!({"value": {"raw_storage": {"size": 4}}});
        let call =
            |source: &str| serde_json::json!({"source": source, "target": "0x20", "arguments": [argument, argument]});
        let read = |marks: &[(&str, &str)]| {
            let mut tokens: Vec<Value> =
                ["g(a", "g(b", "g(c"].iter().map(|text| token(text, "function", "0x20")).collect();
            tokens.extend(marks.iter().map(|(text, address)| token(text, "operator", address)));
            let calls = [call("0x18"), call("0x14"), call("0x1c")];
            let result = serde_json::json!({"tokens": tokens, "structure": {"calls": calls}});
            read_calls(Processor::ArmHard, code, &result, &|_, _| None).unwrap()
        };
        let paired = read(&[(",1)", "0x14"), (",g(c", "0x18"), (",3)", "0x1c")]);
        let lasts: Vec<_> = paired.iter().map(|call| call.text.as_ref().unwrap().values[1].clone()).collect();
        assert_eq!(lasts, [ArgumentValue::Unclear, ArgumentValue::Bits(1, None), ArgumentValue::Bits(3, None)]);
        assert!(paired.iter().all(|call| call.located));
        // Marked only by the statement they share, none is known.
        let unclear = read(&[("x =", "0x14"), ("+ g", "0x18"), ("= g", "0x1c")]);
        assert!(unclear.iter().all(|call| !call.located));
    }

    #[test]
    fn a_constant_is_read_from_the_c_and_the_engine_only_makes_a_float_exact() {
        let read = |printed: &str, bits: &str| {
            let code = format!("\nvoid f(void)\n\n{{\n  g({printed});\n}}\n");
            let at = code.find("g(").unwrap();
            let storage = serde_json::json!({"space": "const", "address": bits, "size": 4});
            let call = serde_json::json!({"source": "0x14", "target": "0x20",
                "arguments": [{"value": {"status": "constant", "raw_storage": storage}}]});
            let result = serde_json::json!({
                "tokens": [{"kind": "function", "address": "0x20", "span": [at, at + 1]}],
                "structure": {"calls": [call]},
            });
            let calls = read_calls(Processor::ArmHard, &code, &result, &|_, _| None).unwrap();
            calls[0].text.as_ref().unwrap().values[0].clone()
        };
        let third = format!("{:#x}", (1.0_f32 / 3.0).to_bits());
        assert_eq!(read("0.333333", &third), ArgumentValue::Bits(u64::from((1.0_f32 / 3.0).to_bits()), Some(4)));
        // What the C prints counts, whatever the engine lists.
        assert_eq!(read("q", "0x7"), ArgumentValue::Unclear);
        assert_eq!(read("param_1", "0x7"), ArgumentValue::Parameter("param_1".to_owned()));
        assert_eq!(read("2.5", &third), ArgumentValue::Float(2.5, 2));
        assert_eq!(read("8", "0x7"), ArgumentValue::Bits(8, None));
    }

    #[test]
    fn arguments_split_at_top_level_commas_only() {
        let count = |text: &str| split_arguments(text).map(|parts| parts.len());
        assert_eq!(count("()"), Some(0));
        assert_eq!(count("(  )"), Some(0));
        assert_eq!(count("(a)"), Some(1));
        assert_eq!(count("(a,b)"), Some(2));
        assert_eq!(count("(f(a,b),c[1,2],(int4)d) + (e,f)"), Some(3));
        assert_eq!(count(r#"("a,b)\",",',',x)"#), Some(3));
        assert_eq!(count("(/* r0 left out */ a /* x,y */,3.0 /* inferred */)"), Some(2));
        assert_eq!(split_arguments("(/* r0 left out */ a,3.0 /* inferred */)").unwrap(), ["a", "3.0"]);
        assert_eq!(count("(/* r0 left out */)"), Some(0));
        assert_eq!(count("(a"), None);
        assert_eq!(count("x(a)"), None);
    }

    #[test]
    fn a_call_is_read_with_the_statement_around_it() {
        let code = "\nvoid f(void)\n\n{\n  x = 1;\n  y = g(1,\n        h(2,3)) + 4;\n}\n";
        let at = code.find("g(").unwrap() + 1;
        let (text, _) = call_text(code, at, &|_, _| None).unwrap();
        assert_eq!((text.arguments, text.line.as_str()), (2, "y = g(1, h(2,3)) + 4;"));
        assert_eq!(text.values, [ArgumentValue::Bits(1, None), ArgumentValue::Unclear]);
        assert_eq!(prototype(code).unwrap(), "void f(void)");
        assert_eq!(
            prototype("\n/* WARNING: x(1) */\n\nint f(int a,\n      int b)\n\n{\n}").unwrap(),
            "int f(int a, int b)"
        );
    }
}
