//! What value a printed argument stands for: enough of the decompiler's C to follow a constant through its spellings,
//! and to tell a parameter or a leftover register from an expression this does not follow.

use super::abi::Bank;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A constant argument of the source, converted to its parameter's type. Written as its bytes in hex, so the number
/// of digits gives the size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Constant {
    pub bits: u64,
    pub bytes: u8,
}

impl Constant {
    pub fn new(bits: u64, bytes: u8) -> Constant {
        Constant { bits: bits & mask(bytes), bytes }
    }

    /// The word a piece of the constant travels in: `index` counts the registers or stack words in argument order.
    pub fn piece(self, index: usize, word: u8, bank: Bank, big_endian: bool) -> Constant {
        if self.bytes <= word {
            return self;
        }
        // The first word is the high half on a big-endian processor, except in a float register pair.
        let last = usize::from(self.bytes / word) - 1;
        let from_low = if big_endian && bank != Bank::Float { last - index } else { index };
        Constant::new(self.bits >> (from_low * usize::from(word) * 8), word)
    }
}

impl Serialize for Constant {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format!("{:#0width$x}", self.bits, width = usize::from(self.bytes) * 2 + 2))
    }
}

impl<'de> Deserialize<'de> for Constant {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Constant, D::Error> {
        let text = String::deserialize(deserializer)?;
        let digits = text.strip_prefix("0x").filter(|digits| matches!(digits.len(), 2 | 4 | 8 | 16));
        let bits = digits.and_then(|digits| u64::from_str_radix(digits, 16).ok());
        let error = || serde::de::Error::custom(format!("{text:?} is not a constant's bytes"));
        Ok(Constant { bits: bits.ok_or_else(error)?, bytes: (text.len() / 2 - 1) as u8 })
    }
}

fn mask(bytes: u8) -> u64 {
    if bytes >= 8 { u64::MAX } else { (1 << (u32::from(bytes) * 8)) - 1 }
}

/// What a printed argument is.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// An integer or a bit pattern; the size when a cast or the engine gives one.
    Bits(u64, Option<u8>),
    /// A float as printed, with its number of significant digits.
    Float(f64, usize),
    /// A variable in memory the program cannot write.
    Memory(u64),
    /// Computed from nothing but the function's own parameters and constants, one of them this parameter.
    Parameter(String),
    /// A register the C never sets (`in_`, `extraout_`, `unaff_`), or computed from one and nothing unclear.
    Leftover(String),
    /// Anything else: the C may be right or wrong.
    Unclear,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Judgement {
    Right,
    Wrong,
    Unclear,
}

/// Read-only memory: the bytes at an address as a number in the image's byte order.
pub type Memory<'a> = &'a dyn Fn(u64, u8) -> Option<u64>;

impl Value {
    /// Compares what is shown, in an argument of `shown_bytes` where that is known, with the expected constant.
    pub fn judge(&self, expected: Constant, shown_bytes: Option<u8>, memory: Memory) -> Judgement {
        let bytes = shown_bytes.filter(|&bytes| bytes > 0).unwrap_or(expected.bytes).min(expected.bytes);
        let same = |bits: u64, bytes: u8| {
            let low = bits & mask(bytes);
            let sign = low | if bytes < 8 && low >> (u32::from(bytes) * 8 - 1) != 0 { !mask(bytes) } else { 0 };
            if low != expected.bits & mask(bytes) {
                Judgement::Wrong
            } else if low == expected.bits || sign & mask(expected.bytes) == expected.bits {
                Judgement::Right
            } else {
                // Only the low part of the constant is shown: half of a double says nothing of the rest.
                Judgement::Unclear
            }
        };
        match self {
            Value::Bits(bits, size) => same(*bits, size.unwrap_or(bytes).min(bytes)),
            Value::Float(value, digits) => {
                // The C prints a rounded decimal, without the zeros it ends in: it is right when the constant, rounded to
                // as many digits, is the same.
                let expected = match expected.bytes {
                    4 => f64::from(f32::from_bits(expected.bits as u32)),
                    8 => f64::from_bits(expected.bits),
                    _ => return Judgement::Unclear,
                };
                let rounded: Result<f64, _> = format!("{expected:.*e}", digits.max(&FLOAT_DIGITS) - 1).parse();
                if rounded == Ok(*value) { Judgement::Right } else { Judgement::Wrong }
            }
            Value::Memory(address) => memory(*address, bytes).map_or(Judgement::Unclear, |bits| same(bits, bytes)),
            Value::Parameter(_) | Value::Leftover(_) => Judgement::Wrong,
            Value::Unclear => Judgement::Unclear,
        }
    }
}

/// Reads the text of an argument of the call at `at` in `code`, the function's C, which holds the assignments to its
/// locals.
pub fn read(code: &str, at: usize, text: &str, memory: Memory) -> Value {
    evaluate(code, at, text, memory, 0)
}

/// The size an argument's text gives a floating-point value: of a cast to `float4`, or the part `SUB84` takes.
pub fn printed_float_size(text: &str) -> Option<u8> {
    match text.trim_start() {
        text if text.starts_with("(float4)") || text.starts_with("SUB84(") => Some(4),
        text if text.starts_with("(float8)") => Some(8),
        _ => None,
    }
}

/// The significant digits every float has at least been rounded to.
const FLOAT_DIGITS: usize = 6;

const MAX_LOCALS: usize = 4;

fn evaluate(code: &str, place: usize, text: &str, memory: Memory, depth: usize) -> Value {
    let Some(tokens) = tokenize(text) else { return Value::Unclear };
    let mut parser = Parser { code, place, tokens: &tokens, at: 0, memory, depth };
    let value = parser.binary(0);
    if parser.at == tokens.len() { value } else { Value::Unclear }
}

fn tokenize(text: &str) -> Option<Vec<&str>> {
    let mut tokens = Vec::new();
    let mut rest = text.trim_start();
    while let Some(first) = rest.chars().next() {
        let bytes = rest.as_bytes();
        let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'.';
        let length = if word(first as u8) && first.is_ascii() {
            let mut end = 0;
            while end < bytes.len()
                && (word(bytes[end])
                    // The sign of a decimal exponent, but not after a hex digit `e`.
                    || matches!(bytes[end], b'+' | b'-')
                        && matches!(bytes[end - 1], b'e' | b'E')
                        && first.is_ascii_digit()
                        && !rest.starts_with("0x"))
            {
                end += 1;
            }
            end
        } else if rest.starts_with(">>") || rest.starts_with("<<") {
            2
        } else if "()+-*&|^~,".contains(first) {
            1
        } else {
            return None;
        };
        tokens.push(&rest[..length]);
        rest = rest[length..].trim_start();
    }
    Some(tokens)
}

struct Parser<'a> {
    code: &'a str,
    /// Where in the code the expression is evaluated.
    place: usize,
    tokens: &'a [&'a str],
    at: usize,
    memory: Memory<'a>,
    depth: usize,
}

impl Parser<'_> {
    fn next(&mut self) -> &str {
        let token = self.tokens.get(self.at).copied().unwrap_or("");
        self.at += 1;
        token
    }

    fn take(&mut self, token: &str) -> bool {
        let found = self.tokens.get(self.at) == Some(&token);
        self.at += usize::from(found);
        found
    }

    fn binary(&mut self, lowest: u8) -> Value {
        let mut left = self.unary();
        while let Some(&operator) = self.tokens.get(self.at) {
            let level = match operator {
                "|" => 1,
                "^" => 2,
                "&" => 3,
                "<<" | ">>" => 4,
                "+" | "-" => 5,
                "*" => 6,
                _ => break,
            };
            if level <= lowest {
                break;
            }
            self.at += 1;
            let right = self.binary(level);
            left = combine(left, right, |a, b, size| {
                let shift = u32::try_from(b).ok();
                let bits = match operator {
                    "|" => a | b,
                    "^" => a ^ b,
                    "&" => a & b,
                    "<<" => a.checked_shl(shift?)?,
                    // Arithmetic or logical depends on a type not read here; only a value without a sign is clear.
                    ">>" => {
                        let sign = 1 << (u32::from(size?) * 8 - 1);
                        if a & sign != 0 && size != Some(8) {
                            return None;
                        }
                        a.checked_shr(shift?)?
                    }
                    "+" => a.wrapping_add(b),
                    "-" => a.wrapping_sub(b),
                    _ => a.wrapping_mul(b),
                };
                Some((bits, size))
            });
        }
        left
    }

    fn unary(&mut self) -> Value {
        let first = self.next().to_owned();
        match first.as_str() {
            "-" => match self.unary() {
                Value::Bits(bits, size) => Value::Bits(bits.wrapping_neg(), size),
                Value::Float(value, digits) => Value::Float(-value, digits),
                Value::Memory(_) => Value::Unclear,
                other => other,
            },
            "~" => match self.unary() {
                Value::Bits(bits, size) => Value::Bits(!bits, size),
                Value::Float(..) | Value::Memory(_) => Value::Unclear,
                other => other,
            },
            "(" => {
                if let Some(kind) = self.cast() {
                    let value = self.unary();
                    return convert(value, &kind, self.memory);
                }
                let value = self.binary(0);
                if self.take(")") { value } else { Value::Unclear }
            }
            _ if first.starts_with(|c: char| c.is_ascii_digit()) => number(&first),
            _ if first.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') => {
                if self.take("(") {
                    self.function(&first)
                } else {
                    self.name(&first)
                }
            }
            _ => Value::Unclear,
        }
    }

    /// The type of a cast whose `(` was just read, or none for a parenthesised expression.
    fn cast(&mut self) -> Option<String> {
        let end = self.at + self.tokens[self.at..].iter().position(|token| *token == ")")?;
        let (name, stars) = self.tokens[self.at..end].split_first()?;
        let pointer = !stars.is_empty() && stars.iter().all(|star| *star == "*");
        // A cast is followed by its operand, a parenthesised name by an operator or nothing.
        let operand = self.tokens.get(end + 1).is_some_and(|next| {
            *next == "(" || next.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') || *next == "~"
        });
        if !(pointer || stars.is_empty() && (operand || type_size(name).is_some())) {
            return None;
        }
        let kind = if pointer { "*".to_owned() } else { (*name).to_owned() };
        self.at = end + 1;
        Some(kind)
    }

    /// `CONCAT44(high,low)`, `SUB84(value,offset)` and the extensions; no other call has a value here.
    fn function(&mut self, name: &str) -> Value {
        let mut arguments = Vec::new();
        while !self.take(")") {
            if self.at >= self.tokens.len() {
                return Value::Unclear;
            }
            arguments.push(self.binary(0));
            if !self.take(",") && self.tokens.get(self.at) != Some(&")") {
                return Value::Unclear;
            }
        }
        let split = name.len() - name.chars().rev().take_while(char::is_ascii_digit).count();
        let sizes: Vec<u8> = name[split..].bytes().map(|digit| digit - b'0').collect();
        let ([first, second], 2) = (&sizes[..], sizes.len()) else { return Value::Unclear };
        if !matches!((first, second), (1..=8, 1..=8)) {
            return Value::Unclear;
        }
        match (&name[..split], &mut arguments[..]) {
            // The upper part may be the unused rest of a register whose lower part is the argument.
            ("CONCAT", [Value::Leftover(_), low]) if !matches!(low, Value::Leftover(_)) => Value::Unclear,
            ("CONCAT", [high, low]) if first + second <= 8 => combine(high.clone(), low.clone(), |high, low, _| {
                let high = (high & mask(*first)) << (u32::from(*second) * 8);
                Some((high | low & mask(*second), Some(first + second)))
            }),
            ("SUB", [value, Value::Bits(offset @ 0..=7, _)]) => match value {
                Value::Bits(bits, _) => Value::Bits((*bits & mask(*first)) >> (*offset * 8), Some(*second)),
                Value::Parameter(_) | Value::Leftover(_) => value.clone(),
                _ => Value::Unclear,
            },
            ("ZEXT", [value]) => match value {
                Value::Bits(bits, _) => Value::Bits(*bits & mask(*first), Some(*second)),
                Value::Parameter(_) | Value::Leftover(_) => value.clone(),
                _ => Value::Unclear,
            },
            _ => Value::Unclear,
        }
    }

    fn name(&mut self, name: &str) -> Value {
        if let Some(digits) = name.split_once("Ram").filter(|(kind, _)| kind.len() <= 2).map(|(_, digits)| digits)
            && let Ok(address) = u64::from_str_radix(digits, 16)
        {
            // Only memory nothing can write is a constant.
            return if (self.memory)(address, 1).is_some() { Value::Memory(address) } else { Value::Unclear };
        }
        match name {
            "true" => return Value::Bits(1, Some(1)),
            "false" => return Value::Bits(0, Some(1)),
            _ => {}
        }
        let base = name.split('.').next().unwrap_or(name);
        let leftover = ["extraout_", "in_", "unaff_"].iter().any(|prefix| base.starts_with(prefix));
        match assignments(self.code, base) {
            Assigned::Never if leftover => Value::Leftover(base.to_owned()),
            Assigned::Never if base.starts_with("param_") => Value::Parameter(base.to_owned()),
            Assigned::Once(text, place)
                if base == name && self.depth < MAX_LOCALS && always_before(self.code, place, self.place) =>
            {
                match evaluate(self.code, place, text, self.memory, self.depth + 1) {
                    // A copy of a parameter may be taken before anything the C does not make plain.
                    Value::Parameter(_) => Value::Unclear,
                    value => value,
                }
            }
            _ => Value::Unclear,
        }
    }
}

/// One operation on two values: what is computed from a parameter is as wrong as the parameter.
fn combine(left: Value, right: Value, apply: impl Fn(u64, u64, Option<u8>) -> Option<(u64, Option<u8>)>) -> Value {
    match (left, right) {
        (Value::Bits(a, size), Value::Bits(b, other)) => {
            apply(a, b, size.or(other)).map_or(Value::Unclear, |(bits, size)| Value::Bits(bits, size))
        }
        (Value::Leftover(name), Value::Leftover(_) | Value::Parameter(_) | Value::Bits(..) | Value::Float(..))
        | (Value::Parameter(_) | Value::Bits(..) | Value::Float(..), Value::Leftover(name)) => Value::Leftover(name),
        (Value::Parameter(name), Value::Parameter(_) | Value::Bits(..) | Value::Float(..))
        | (Value::Bits(..) | Value::Float(..), Value::Parameter(name)) => Value::Parameter(name),
        _ => Value::Unclear,
    }
}

/// The size of a type by the decompiler's names, and whether it is a float.
fn type_size(name: &str) -> Option<(u8, bool)> {
    let digits = name.trim_start_matches(|c: char| !c.is_ascii_digit());
    match &name[..name.len() - digits.len()] {
        "int" | "uint" | "xunknown" => {
            digits.parse().ok().filter(|size| (1..=8).contains(size)).map(|size| (size, false))
        }
        "float" => digits.parse().ok().filter(|size| matches!(size, 4 | 8)).map(|size| (size, true)),
        "char" | "bool" | "uchar" if digits.is_empty() => Some((1, false)),
        _ => None,
    }
}

fn convert(value: Value, kind: &str, memory: Memory) -> Value {
    if kind == "*" || matches!(value, Value::Parameter(_) | Value::Leftover(_) | Value::Unclear) {
        return value;
    }
    match (value, type_size(kind)) {
        (Value::Bits(bits, _), Some((size, false))) => Value::Bits(bits & mask(size), Some(size)),
        (Value::Float(value, digits), Some((_, true))) => Value::Float(value, digits),
        // `(uint8)x` reads all of an 8-byte variable; a narrower cast's place in it depends on its size.
        (Value::Memory(address), Some((8, false))) => {
            memory(address, 8).map_or(Value::Unclear, |bits| Value::Bits(bits, Some(8)))
        }
        // Between integers and floats a cast converts the number, and for memory it may.
        _ => Value::Unclear,
    }
}

fn number(text: &str) -> Value {
    if let Some(digits) = text.strip_prefix("0x") {
        return u64::from_str_radix(digits, 16).map_or(Value::Unclear, |bits| Value::Bits(bits, None));
    }
    if text.contains(['.', 'e', 'E']) {
        let mantissa = text.split(['e', 'E']).next().unwrap_or(text);
        let digits = mantissa.chars().filter(char::is_ascii_digit).collect::<String>();
        let significant = digits.trim_start_matches('0').len().max(1);
        return text.parse().map_or(Value::Unclear, |value| Value::Float(value, significant));
    }
    text.parse().map_or(Value::Unclear, |bits| Value::Bits(bits, None))
}

enum Assigned<'a> {
    Never,
    /// One plain assignment: the assigned text and where it starts.
    Once(&'a str, usize),
    /// Several, or its address or a piece of it is used in a way that may write it.
    Unclear,
}

fn assignments<'a>(code: &'a str, name: &str) -> Assigned<'a> {
    let body = code.find("\n{").map_or(0, |at| at + 2);
    let code = &code[body..];
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut found = Assigned::Never;
    for (at, _) in code.match_indices(name) {
        let (before, after) = (&code[..at], &code[at + name.len()..]);
        if before.ends_with(word) || after.starts_with(word) {
            continue;
        }
        let before = before.trim_end();
        let whole = after.trim_start();
        // A piece or element of it: `x._0_4_ = ...`, `x[1] = ...`.
        let piece = whole.starts_with(['.', '[']);
        let assigned = if piece {
            whole
                .find(['=', ';', ','])
                .is_some_and(|end| whole[end..].starts_with('=') && !whole[end..].starts_with("=="))
        } else {
            whole.starts_with('=') && !whole.starts_with("==")
        };
        let address = before.ends_with('&') && !before.ends_with("&&") && {
            // `&x` and not `a & x`.
            let operand = before[..before.len() - 1].trim_end();
            !operand.ends_with(|c: char| word(c) || c == ')') || operand.ends_with("return")
        };
        let changed = ["++", "--", "+=", "-=", "*=", "|=", "&=", "^="].iter().any(|change| whole.starts_with(change))
            || before.ends_with("++")
            || before.ends_with("--");
        if address || changed || assigned && piece {
            return Assigned::Unclear;
        }
        if assigned {
            if !matches!(found, Assigned::Never) {
                return Assigned::Unclear;
            }
            let value = &whole[1..];
            let place = body + code.len() - value.len();
            found = Assigned::Once(value[..value.find(';').unwrap_or(value.len())].trim(), place);
        }
    }
    found
}

/// Whether the statement assigning at `place` has always run when `user` does: it is an earlier statement of a block
/// that is still open there, under no condition of its own, and no label in between lets a jump pass it by.
fn always_before(code: &str, place: usize, user: usize) -> bool {
    let start = code[..place].rfind([';', '{', '}']).map_or(0, |at| at + 1);
    let target = code[start..place].split('=').next().unwrap_or("").trim();
    let plain = !target.is_empty() && target.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    let Some(between) = code.get(place..user) else { return false };
    let Some(end) = between.find(';') else { return false };
    let mut depth = 0_i32;
    for c in between[end..].chars() {
        depth += i32::from(c == '{') - i32::from(c == '}');
        if depth < 0 {
            return false;
        }
    }
    // The C has no other use for a colon but labels, cases and `?:`.
    plain && !between[end..].contains(':')
}

#[cfg(test)]
mod tests {
    use super::*;

    const CODE: &str = "\nvoid f(int4 param_1,int4 param_2)\n\n{\n  int4 iVar1;\n  iVar1 = 7;\n  iVar2 = 1;\n  iVar2 = 2;\n  \
                        iVar3 = g();\n  param_2 = param_2 + 1;\n  fVar4 = 2.5;\n  iVar5 = param_1;\n  h(&iVar6);\n}\n";

    fn memory(address: u64, bytes: u8) -> Option<u64> {
        (address == 0x200158).then_some(0x4004_0000_0000_0000 & mask(bytes))
    }

    fn judge(text: &str, bits: u64, bytes: u8) -> Judgement {
        read(CODE, CODE.len() - 2, text, &memory).judge(Constant::new(bits, bytes), None, &memory)
    }

    #[test]
    fn every_spelling_of_a_constant_is_right() {
        for text in ["2.5", "0x40200000", "(float4)2.5", "fVar4", "(uint4)0x40200000", "0x40200000 >> 0"] {
            let judged = judge(text, u64::from(2.5_f32.to_bits()), 4);
            // An unsized shift is not followed.
            let expected = if text.contains(">>") { Judgement::Unclear } else { Judgement::Right };
            assert_eq!(judged, expected, "{text}");
        }
        assert_eq!(judge("0.3", u64::from(0.3_f32.to_bits()), 4), Judgement::Right);
        assert_eq!(judge("0.0159", u64::from(0.0159_f32.to_bits()), 4), Judgement::Right);
        assert_eq!(judge("-1", u64::MAX, 4), Judgement::Right);
        assert_eq!(judge("0xffffffff", u64::MAX, 4), Judgement::Right);
        assert_eq!(judge("(int2)5", 5, 4), Judgement::Right);
        assert_eq!(judge("iVar1", 7, 4), Judgement::Right);
        assert_eq!(judge("(uint1 *)0x0", 0, 8), Judgement::Right);
        assert_eq!(judge("CONCAT44(0x40040000,0)", 2.5_f64.to_bits(), 8), Judgement::Right);
        assert_eq!(judge("xRam0000000000200158", 2.5_f64.to_bits(), 8), Judgement::Right);
        assert_eq!(judge("(int4)((uint8)xRam00200158 >> 0x20)", 0x4004_0000, 4), Judgement::Right);
        // A half of a double printed as the float with those bits.
        assert_eq!(judge("2.0625", 0x4004_0000, 4), Judgement::Right);
        assert_eq!(judge("1e-05", u64::from(1e-5_f32.to_bits()), 4), Judgement::Right);
    }

    #[test]
    fn parameters_leftovers_and_other_constants_are_wrong() {
        for text in ["param_1", "(int4)param_1", "extraout_r2", "in_d0", "param_1 + 1", "CONCAT44(param_1,0)", "8"] {
            assert_eq!(judge(text, 7, 4), Judgement::Wrong, "{text}");
        }
        assert_eq!(judge("2.0", u64::from(2.01_f32.to_bits()), 4), Judgement::Wrong);
        assert_eq!(judge("0.25", u64::from(3.0_f32.to_bits()), 4), Judgement::Wrong);
        assert_eq!(judge("(int4)((uint8)in_d0 >> 0x20)", 7, 4), Judgement::Wrong);
        assert_eq!(judge("iVar1", 8, 4), Judgement::Wrong);
    }

    #[test]
    fn what_is_not_plain_is_not_judged() {
        let unclear = [
            "iVar2",
            "iVar3",
            "param_2",
            "iVar5",
            "iVar6",
            "g(1)",
            "xRam00300000",
            "*param_1",
            "\"text\"",
            "a ? 1 : 2",
            "(float4)3",
            "param_1 + iVar3",
            "(float4)xRam00200158",
        ];
        for text in unclear {
            assert_eq!(judge(text, 7, 4), Judgement::Unclear, "{text}");
        }
        // The low half of 2.0 is zero, and so is that of 4.0.
        let half = Value::Bits(0, Some(4));
        assert_eq!(half.judge(Constant::new(2.0_f64.to_bits(), 8), None, &memory), Judgement::Unclear);
        assert_eq!(half.judge(Constant::new(0, 8), None, &memory), Judgement::Right);
    }

    #[test]
    fn a_local_counts_only_when_it_was_assigned_before_the_call_on_every_path() {
        let value = |body: &str| {
            let code = format!("\nvoid f(void)\n\n{{\n  int4 q;\n{body}\n}}\n");
            read(&code, code.find("g(q)").unwrap(), "q", &memory)
        };
        assert_eq!(value("  q = 3;\n  g(q);"), Value::Bits(3, None));
        assert_eq!(value("  q = 3;\n  if (a) {\n    g(q);\n  }"), Value::Bits(3, None));
        for body in [
            "  g(q);\n  q = 3;",
            "  q = g(q);",
            "  if (a) {\n    q = 3;\n  }\n  g(q);",
            "  if (a) q = 3;\n  g(q);",
            "  if (a) goto LAB_1;\n  q = 3;\nLAB_1:\n  g(q);",
            "  do {\n    g(q);\n    q = 3;\n  } while (a);",
        ] {
            assert_eq!(value(body), Value::Unclear, "{body}");
        }
    }

    #[test]
    fn a_never_set_register_is_told_from_a_parameter() {
        let value = |text: &str| read(CODE, CODE.len() - 2, text, &memory);
        for text in ["in_f0_1", "(int4)extraout_r1", "unaff_r4 + 1", "extraout_r1 + param_1", "CONCAT44(in_d0,in_d1)"] {
            assert!(matches!(value(text), Value::Leftover(_)), "{text}");
        }
        assert_eq!(value("param_1"), Value::Parameter("param_1".to_owned()));
        // The unused upper half of a register, and a value with a part this does not follow.
        for text in ["CONCAT44(extraout_var,param_1)", "extraout_r1 + iVar3"] {
            assert_eq!(value(text), Value::Unclear, "{text}");
        }
        assert_eq!(printed_float_size("SUB84(fRam00033550,0)"), Some(4));
        assert_eq!(printed_float_size("(float4)xRam1"), Some(4));
        assert_eq!(printed_float_size("(int4)xRam1"), None);
    }

    #[test]
    fn constants_are_written_with_their_size_and_come_in_words() {
        let double = Constant::new(2.5_f64.to_bits(), 8);
        assert_eq!(serde_json::to_string(&double).unwrap(), "\"0x4004000000000000\"");
        assert_eq!(serde_json::from_str::<Constant>("\"0x0005\"").unwrap(), Constant::new(5, 2));
        assert!(serde_json::from_str::<Constant>("\"0x5\"").is_err());
        let high = |big_endian, bank| double.piece(0, 4, bank, big_endian).bits != 0;
        assert!(!high(false, Bank::Integer) && high(true, Bank::Integer) && !high(true, Bank::Float));
        assert_eq!(Constant::new(5, 2).piece(0, 4, Bank::Integer, true), Constant::new(5, 2));
    }
}
