//! Short strings a compiler builds from immediates: a `std::string`'s inline buffer, or a small `char[]`, filled
//! by a few word stores (`local_18 = 0x6c6c6568; local_14 = 0x2e2e6f;`) read as integers in decompiled C. A run
//! of consecutive constant stores into adjacent stack variables (or adjacent fields `*(T *)(base + off)` of one
//! base) whose bytes, in the image's byte order, spell printable text gets the text as a comment after the run:
//! `/* "hello.." */`. The text ends at a zero byte the stores (or a constant store to the next variable elsewhere
//! in the function) put there, or at the run's end. Token spans move with the text.

use std::collections::BTreeMap;

use serde_json::{Value, json};

/// Fewest stores in a run, and fewest characters in its text: one printable word is too often just a number.
const MIN_STORES: usize = 2;
const MIN_CHARACTERS: usize = 5;

/// Where a constant store writes: a stack variable (by its frame offset, negated so adjacent ones ascend) or a
/// field of a base expression.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Place {
    Stack(i64),
    Field(String, i64),
}

impl Place {
    fn group(&self) -> Option<&str> {
        match self {
            Place::Stack(_) => None,
            Place::Field(base, _) => Some(base),
        }
    }

    fn offset(&self) -> i64 {
        match self {
            Place::Stack(offset) | Place::Field(_, offset) => *offset,
        }
    }
}

/// Bytes of a C type name Ghidra prints: `undefined4`, `xunknown2`, `uint`, `char`.
fn type_width(name: &str) -> Option<u8> {
    let name = name.trim();
    match name {
        "char" | "uchar" | "byte" | "bool" => return Some(1),
        "short" | "ushort" => return Some(2),
        "int" | "uint" => return Some(4),
        "longlong" | "ulonglong" => return Some(8),
        _ => {}
    }
    let digit = name.chars().last()?.to_digit(10)?;
    let stem = name.trim_end_matches(|character: char| character.is_ascii_digit());
    matches!(stem, "undefined" | "xunknown" | "uint" | "int" | "byte" | "word")
        .then_some(digit as u8)
        .filter(|width| matches!(width, 1 | 2 | 4 | 8))
}

/// The frame offset a Ghidra stack variable's name gives: `local_18`, `uStack_14`, `xStack_10` are 0x18, 0x14 and
/// 0x10 below the frame base.
fn stack_offset(name: &str) -> Option<i64> {
    let digits = name.strip_prefix("local_").or_else(|| name.split_once("Stack_").map(|(_, digits)| digits))?;
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    i64::from_str_radix(digits, 16).ok().map(|offset| -offset)
}

fn parse_constant(text: &str) -> Option<u64> {
    let text = text.trim();
    if let Some(hex) = text.strip_prefix("0x") {
        return u64::from_str_radix(hex, 16).ok();
    }
    if let Some(quoted) = text.strip_prefix('\'').and_then(|rest| rest.strip_suffix('\'')) {
        let mut characters = quoted.chars();
        let character = characters.next()?;
        return (characters.next().is_none() && character.is_ascii()).then_some(u64::from(character as u8));
    }
    text.parse::<u64>().ok()
}

/// A constant store on one line: where it writes, its width (`None` when only the declaration knows) and value.
fn store(line: &str) -> Option<(Place, Option<u8>, u64)> {
    let statement = line.trim().strip_suffix(';')?;
    let (left, right) = statement.split_once(" = ")?;
    let value = parse_constant(right)?;
    let left = left.trim();
    if let Some(offset) = stack_offset(left) {
        return Some((Place::Stack(offset), None, value));
    }
    // `*(undefined4 *)(param_1 + 0x10)` or `*(undefined4 *)param_1`.
    let rest = left.strip_prefix("*(")?;
    let (cast, target) = rest.split_once(" *)")?;
    let width = type_width(cast)?;
    let target = target.trim();
    let (base, offset) = match target.strip_prefix('(').and_then(|inner| inner.strip_suffix(')')) {
        Some(inner) => {
            let (base, offset) = inner.rsplit_once(" + ")?;
            (base.trim(), i64::try_from(parse_constant(offset)?).ok()?)
        }
        None => (target, 0),
    };
    if base.is_empty() || base.contains(['(', ')', ' ']) {
        return None;
    }
    Some((Place::Field(base.to_owned(), offset), Some(width), value))
}

fn width_of(value: u64) -> u8 {
    match value {
        0..=0xFF => 1,
        0x100..=0xFFFF => 2,
        0x1_0000..=0xFFFF_FFFF => 4,
        _ => 8,
    }
}

/// The text a run's bytes spell from its lowest address, when it is long and printable enough.
fn text_of(bytes: &BTreeMap<i64, u8>, start: i64, end: i64, zeros: &BTreeMap<i64, u8>) -> Option<String> {
    let mut text = String::new();
    let mut at = start;
    loop {
        let byte = if at < end { bytes.get(&at).copied() } else { zeros.get(&at).copied() };
        match byte {
            Some(0) => break,
            Some(byte @ 0x20..=0x7E) if at < end => text.push(char::from(byte)),
            // Past the run's end: the text is the run's bytes (a length-known string).
            None if at >= end => break,
            _ => return None,
        }
        at += 1;
    }
    (text.len() >= MIN_CHARACTERS).then_some(text)
}

/// `text` as a C string literal inside a block comment: quotes, backslashes and control characters escaped, and
/// `*/` written `*\/` so the comment does not end early.
pub(crate) fn quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    let mut previous = None;
    for character in text.chars() {
        match character {
            '"' | '\\' => {
                out.push('\\');
                out.push(character);
            }
            '/' if previous == Some('*') => out.push_str("\\/"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            character if character.is_control() || !character.is_ascii() => {
                for byte in character.to_string().bytes() {
                    out.push_str(&format!("\\x{byte:02x}"));
                }
            }
            character => out.push(character),
        }
        previous = Some(character);
    }
    out.push('"');
    out
}

/// Byte offsets in `code` (each a line's end, before its newline) with the comment to insert there.
fn insertions(code: &str, big_endian: bool) -> Vec<(usize, String)> {
    // Declared widths of stack variables: `xunknown4 xStack_18;`.
    let mut widths: BTreeMap<String, u8> = BTreeMap::new();
    for line in code.lines() {
        let Some(declaration) = line.trim().strip_suffix(';') else { continue };
        let mut words = declaration.split_whitespace();
        if let (Some(kind), Some(name), None) = (words.next(), words.next(), words.next())
            && let Some(width) = type_width(kind)
        {
            widths.insert(name.to_owned(), width);
        }
    }
    let width = |line: &str, known: Option<u8>, value: u64| {
        known
            .or_else(|| {
                let name = line.trim().split(" = ").next()?.trim();
                widths.get(name).copied()
            })
            .unwrap_or_else(|| width_of(value))
    };
    let mut lines: Vec<(usize, &str)> = Vec::new();
    let mut offset = 0;
    for line in code.split_inclusive('\n') {
        lines.push((offset, line));
        offset += line.len();
    }
    // Every constant store's bytes, for a terminating zero stored outside the run.
    let mut all: BTreeMap<(Option<String>, i64), u8> = BTreeMap::new();
    let parsed: Vec<Option<(Place, u8, u64)>> = lines
        .iter()
        .map(|(_, line)| {
            store(line).map(|(place, known, value)| {
                let width = width(line, known, value);
                (place, width, value)
            })
        })
        .collect();
    let spread = |value: u64, width: u8| -> Vec<u8> {
        let bytes = value.to_le_bytes();
        let mut out = bytes[..usize::from(width)].to_vec();
        if big_endian {
            out.reverse();
        }
        out
    };
    for (place, width, value) in parsed.iter().flatten() {
        if *width < 8 && value >> (u32::from(*width) * 8) != 0 {
            continue;
        }
        for (index, byte) in spread(*value, *width).into_iter().enumerate() {
            all.insert((place.group().map(str::to_owned), place.offset() + index as i64), byte);
        }
    }
    let mut found = Vec::new();
    let mut index = 0;
    while index < parsed.len() {
        if parsed[index].is_none() {
            index += 1;
            continue;
        }
        // A run: consecutive constant-store lines. Within it, each base's stores that touch end to end form one
        // buffer (other stores may sit between them: a length, a second buffer).
        let mut end = index;
        while end < parsed.len() && parsed[end].is_some() {
            end += 1;
        }
        let mut stores: Vec<(&Place, u8, u64, usize)> = (index..end)
            .filter_map(|line| parsed[line].as_ref().map(|(place, width, value)| (place, *width, *value, line)))
            .filter(|(_, width, value, _)| *width == 8 || value >> (u32::from(*width) * 8) == 0)
            .collect();
        stores.sort_by(|a, b| (a.0.group(), a.0.offset()).cmp(&(b.0.group(), b.0.offset())));
        let mut cluster: Vec<(&Place, u8, u64, usize)> = Vec::new();
        let mut flush = |cluster: &mut Vec<(&Place, u8, u64, usize)>| {
            if cluster.len() >= MIN_STORES {
                let group = cluster[0].0.group().map(str::to_owned);
                let mut bytes: BTreeMap<i64, u8> = BTreeMap::new();
                for (place, width, value, _) in cluster.iter() {
                    for (byte_index, byte) in spread(*value, *width).into_iter().enumerate() {
                        bytes.insert(place.offset() + byte_index as i64, byte);
                    }
                }
                let stop = bytes.keys().last().copied().unwrap_or(0) + 1;
                let zeros: BTreeMap<i64, u8> =
                    all.iter().filter(|((other, _), _)| *other == group).map(|((_, at), byte)| (*at, *byte)).collect();
                // The text may start at any store whose bytes lead to it (an SSO length stored just below).
                let text = cluster.iter().find_map(|(place, ..)| {
                    let text = text_of(&bytes, place.offset(), stop, &zeros)?;
                    // At least two of the stores hold its characters.
                    let last = place.offset() + text.len() as i64;
                    let holding = cluster
                        .iter()
                        .filter(|(other, width, ..)| {
                            other.offset() < last && other.offset() + i64::from(*width) > place.offset()
                        })
                        .count();
                    (holding >= MIN_STORES).then_some(text)
                });
                if let Some(text) = text {
                    let line = cluster.iter().map(|(.., line)| *line).max().unwrap_or(0);
                    let (line_start, content) = lines[line];
                    let content = content.trim_end_matches(['\n', '\r']);
                    found.push((line_start + content.len(), format!(" /* {} */", quoted(&text))));
                }
            }
            cluster.clear();
        };
        for store in stores {
            let adjacent = cluster.last().is_some_and(|(place, width, ..)| {
                place.group() == store.0.group() && place.offset() + i64::from(*width) == store.0.offset()
            });
            if !adjacent {
                flush(&mut cluster);
            }
            cluster.push(store);
        }
        flush(&mut cluster);
        index = end;
    }
    found.sort();
    found.dedup_by_key(|(at, _)| *at);
    found
}

/// Adds a string comment after each run of constant stores in `value["code"]` that spells text.
pub(crate) fn annotate(value: &mut Value, big_endian: bool) {
    let Some(code) = value.get("code").and_then(Value::as_str) else { return };
    let inserted = insertions(code, big_endian);
    insert_comments(value, &inserted);
}

/// Puts each comment (with the space before it) at its place in `value["code"]`, in order, moving `value["tokens"]`
/// spans with the text and adding a comment token for each.
pub(crate) fn insert_comments(value: &mut Value, inserted: &[(usize, String)]) {
    if inserted.is_empty() {
        return;
    }
    let Some(code) = value.get("code").and_then(Value::as_str) else { return };
    let mut annotated = String::with_capacity(code.len() + inserted.iter().map(|(_, text)| text.len()).sum::<usize>());
    let mut last = 0;
    let mut comments = Vec::with_capacity(inserted.len());
    for (at, text) in inserted {
        annotated.push_str(&code[last..*at]);
        let start = annotated.len() + 1;
        annotated.push_str(text);
        comments.push((start, annotated.len()));
        last = *at;
    }
    annotated.push_str(&code[last..]);
    let shift = |position: usize| -> usize {
        position + inserted.iter().filter(|(at, _)| *at <= position).map(|(_, text)| text.len()).sum::<usize>()
    };
    if let Some(tokens) = value.get_mut("tokens").and_then(Value::as_array_mut) {
        for token in tokens.iter_mut() {
            let span = token.get("span").and_then(Value::as_array).and_then(|span| {
                Some((usize::try_from(span.first()?.as_u64()?).ok()?, usize::try_from(span.get(1)?.as_u64()?).ok()?))
            });
            if let Some((start, end)) = span {
                // A token ending where a comment goes keeps its end before the comment.
                let end = if inserted.iter().any(|(at, _)| *at == end) { shift(end - 1) + 1 } else { shift(end) };
                token["span"] = json!([shift(start), end]);
            }
        }
        for (start, end) in comments {
            tokens.push(json!({"text": &annotated[start..end], "kind": "comment", "span": [start, end]}));
        }
        tokens.sort_by_key(|token| token["span"].get(0).and_then(Value::as_u64).unwrap_or(u64::MAX));
    }
    value["code"] = Value::String(annotated);
}

#[cfg(test)]
mod tests {
    use super::*;

    const SSO: &str = "void f(void)\n\n{\n  xunknown4 *pxStack_20;\n  xunknown4 xStack_1c;\n  xunknown4 xStack_18;\n  \
                       xunknown4 xStack_14;\n  xunknown4 xStack_10;\n  xunknown1 xStack_c;\n  \n  xStack_c = 0;\n  \
                       xStack_1c = 0xc;\n  xStack_18 = 0x7261762f;\n  xStack_14 = 0x676f6c2f;\n  \
                       xStack_10 = 0x7070612f;\n  pxStack_20 = &xStack_18;\n  return;\n}\n";

    #[test]
    fn quoted_text_cannot_end_its_comment() {
        assert_eq!(quoted("a*/b"), r#""a*\/b""#);
        assert_eq!(quoted("say \"hi\"\\"), r#""say \"hi\"\\""#);
        assert_eq!(quoted("tab\there\u{1}"), r#""tab\there\x01""#);
        assert_eq!(quoted("/*/"), r#""/*\/""#);
    }

    #[test]
    fn word_stores_into_adjacent_stack_variables_get_their_text() {
        let mut value = json!({"code": SSO, "tokens": [{"text": "return", "kind": "keyword", "span": [SSO.find("return").unwrap(), SSO.find("return").unwrap() + 6]}]});
        annotate(&mut value, false);
        let code = value["code"].as_str().unwrap();
        assert!(code.contains("xStack_10 = 0x7070612f; /* \"/var/log/app\" */\n"), "{code}");
        let tokens = value["tokens"].as_array().unwrap();
        for token in tokens {
            let span = token["span"].as_array().unwrap();
            let (start, end) = (span[0].as_u64().unwrap() as usize, span[1].as_u64().unwrap() as usize);
            assert_eq!(&code[start..end], token["text"].as_str().unwrap());
        }
        assert_eq!(tokens.len(), 2);
    }

    #[test]
    fn big_endian_images_read_bytes_from_the_top_and_numbers_stay_numbers() {
        let code = "  local_10 = 0x2f746d70;\n  local_c = 0x2f657861;\n  local_8 = 0;\n";
        let found = insertions(code, true);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].1, " /* \"/tmp/exa\" */");
        assert!(code[..found[0].0].ends_with("local_8 = 0;"));
        // Counters and flags are no text.
        let numbers = "  local_10 = 0x10;\n  local_c = 0x20;\n  local_8 = 1;\n";
        assert!(insertions(numbers, false).is_empty());
        // One printable word alone is not enough.
        assert!(insertions("  local_10 = 0x64636261;\n", false).is_empty());
    }

    #[test]
    fn interleaved_buffers_and_their_lengths_are_told_apart() {
        // A six-character buffer ("abc:12"), a second buffer's first word, its length and terminators between.
        let code = "  xunknown4 xStack_4c;\n  xunknown4 xStack_48;\n  xunknown2 xStack_44;\n  xunknown1 xStack_42;\n\
                    \n  xStack_48 = 0x3a636261;\n  xStack_44 = 0x3231;\n  xStack_30 = 0x3a636261;\n  xStack_4c = 6;\n  \
                    xStack_42 = 0;\n  other = xStack_44;\n";
        let found = insertions(code, false);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].1, " /* \"abc:12\" */");
        assert!(code[..found[0].0].ends_with("xStack_42 = 0;"));
    }

    #[test]
    fn field_stores_of_one_base_spell_text() {
        let code = "  *(undefined4 *)(param_1 + 8) = 0x65646973;\n  *(undefined4 *)(param_1 + 0xc) = 0x73726162;\n  \
                    *(undefined1 *)(param_1 + 0x10) = 0;\n";
        let found = insertions(code, false);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].1, " /* \"sidebars\" */");
    }
}
