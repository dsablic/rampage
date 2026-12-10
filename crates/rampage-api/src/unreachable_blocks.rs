//! The decompile tool's C with each run of Ghidra's `/* WARNING: Removing unreachable block (ram,0x...) */`
//! comments collapsed into one line that counts them and lists the first few addresses: a function with dead
//! branches can open with dozens of them before any code. Token spans are shifted to the new text.

use serde_json::{Value, json};

const PREFIX: &str = "/* WARNING: Removing unreachable block (";
/// Consecutive warning lines from which a run is collapsed.
const MIN_RUN: usize = 4;
/// Addresses the summary line lists.
const LISTED: usize = 3;

/// One replaced run: its byte range in the original C and the replacement text.
struct Edit {
    start: usize,
    end: usize,
    text: String,
}

/// The address space and address of one warning line.
fn warning(line: &str) -> Option<(&str, &str)> {
    line.trim().strip_prefix(PREFIX)?.strip_suffix(") */")?.split_once(',')
}

fn edits(code: &str) -> Vec<Edit> {
    let mut edits = Vec::new();
    let mut run: Vec<(usize, &str)> = Vec::new();
    let mut offset = 0;
    let mut close = |run: &mut Vec<(usize, &str)>, end: usize| {
        if run.len() >= MIN_RUN {
            let (start, first) = run[0];
            let indent = &first[..first.len() - first.trim_start().len()];
            let space = warning(first).map_or("ram", |(space, _)| space);
            let listed: Vec<&str> =
                run.iter().filter_map(|(_, line)| warning(line).map(|(_, address)| address)).take(LISTED).collect();
            let newline = if code[..end].ends_with('\n') { "\n" } else { "" };
            edits.push(Edit {
                start,
                end,
                text: format!(
                    "{indent}/* WARNING: Removing {} unreachable blocks ({space},{} and {} more) */{newline}",
                    run.len(),
                    listed.join(", "),
                    run.len() - listed.len()
                ),
            });
        }
        run.clear();
    };
    for line in code.split_inclusive('\n') {
        match warning(line) {
            Some((space, _)) => {
                // One summary line names one address space.
                if run.first().and_then(|(_, first)| warning(first)).is_some_and(|(first, _)| first != space) {
                    close(&mut run, offset);
                }
                run.push((offset, line));
            }
            None => close(&mut run, offset),
        }
        offset += line.len();
    }
    close(&mut run, offset);
    edits
}

/// `code` with `edits` applied, and (original start, original end, comment start, comment end) of each run, the
/// comment's place in the new text.
fn apply(code: &str, edits: &[Edit]) -> (String, Vec<(usize, usize, usize, usize)>) {
    let mut collapsed = String::with_capacity(code.len());
    let mut last = 0;
    let mut moved = Vec::with_capacity(edits.len());
    for edit in edits {
        collapsed.push_str(&code[last..edit.start]);
        let comment = edit.text.trim();
        let start = collapsed.len() + (edit.text.len() - edit.text.trim_start().len());
        collapsed.push_str(&edit.text);
        moved.push((edit.start, edit.end, start, start + comment.len()));
        last = edit.end;
    }
    collapsed.push_str(&code[last..]);
    (collapsed, moved)
}

/// Decompiled C with its runs collapsed, for excerpts (find_main's preview) that carry no tokens.
pub(crate) fn collapse_code(code: &str) -> std::borrow::Cow<'_, str> {
    let edits = edits(code);
    if edits.is_empty() { std::borrow::Cow::Borrowed(code) } else { std::borrow::Cow::Owned(apply(code, &edits).0) }
}

/// Collapses the runs in `value["code"]` (a decompile result), moving `value["tokens"]` spans with the text and
/// replacing the tokens inside a run by one comment token.
pub(crate) fn collapse(value: &mut Value) {
    let Some(code) = value.get("code").and_then(Value::as_str) else { return };
    let edits = edits(code);
    if edits.is_empty() {
        return;
    }
    let (collapsed, moved) = apply(code, &edits);
    let shift = |position: usize| -> usize {
        let delta: isize = edits
            .iter()
            .filter(|edit| position >= edit.end)
            .map(|edit| edit.text.len() as isize - (edit.end - edit.start) as isize)
            .sum();
        position.saturating_add_signed(delta)
    };
    if let Some(tokens) = value.get_mut("tokens").and_then(Value::as_array_mut) {
        let mut kept = Vec::with_capacity(tokens.len());
        let mut replaced = vec![false; moved.len()];
        for mut token in tokens.drain(..) {
            let span = token.get("span").and_then(Value::as_array).and_then(|span| {
                Some((usize::try_from(span.first()?.as_u64()?).ok()?, usize::try_from(span.get(1)?.as_u64()?).ok()?))
            });
            let Some((start, end)) = span else {
                kept.push(token);
                continue;
            };
            if let Some(index) =
                moved.iter().position(|&(run_start, run_end, _, _)| start >= run_start && start < run_end)
            {
                if !replaced[index] {
                    replaced[index] = true;
                    let (_, _, comment_start, comment_end) = moved[index];
                    kept.push(json!({
                        "text": &collapsed[comment_start..comment_end],
                        "kind": "comment",
                        "span": [comment_start, comment_end],
                    }));
                }
                continue;
            }
            token["span"] = json!([shift(start), shift(end)]);
            kept.push(token);
        }
        *tokens = kept;
    }
    value["code"] = Value::String(collapsed);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_run_of_unreachable_block_warnings_becomes_one_line_and_spans_follow() {
        let warnings: String =
            (0..6).map(|index| format!("/* WARNING: Removing unreachable block (ram,0x10{index}0) */\n")).collect();
        let code = format!("{warnings}\nint f(void)\n{{\n  return 1;\n}}\n");
        let body = code.find("int").unwrap();
        let line = code.find('\n').unwrap();
        let mut value = json!({
            "code": code,
            "tokens": [
                {"text": &code[..line], "kind": "comment", "span": [0, line]},
                {"text": &code[line + 1..2 * line + 1], "kind": "comment", "span": [line + 1, 2 * line + 1]},
                {"text": "int", "kind": "type", "span": [body, body + 3]},
                {"text": "f", "kind": "function"},
            ],
        });
        collapse(&mut value);
        let collapsed = value["code"].as_str().unwrap();
        assert!(
            collapsed.starts_with(
                "/* WARNING: Removing 6 unreachable blocks (ram,0x1000, 0x1010, 0x1020 and 3 more) */\n\nint f(void)"
            ),
            "{collapsed}"
        );
        let tokens = value["tokens"].as_array().unwrap();
        assert_eq!(tokens.len(), 3);
        let span = |index: usize| {
            let span = tokens[index]["span"].as_array().unwrap();
            (span[0].as_u64().unwrap() as usize, span[1].as_u64().unwrap() as usize)
        };
        let (start, end) = span(0);
        assert_eq!(&collapsed[start..end], tokens[0]["text"].as_str().unwrap());
        let (start, end) = span(1);
        assert_eq!(&collapsed[start..end], "int");
        assert!(tokens[2].get("span").is_none());
    }

    #[test]
    fn short_runs_and_other_comments_stay() {
        let code = "/* WARNING: Removing unreachable block (ram,0x1000) */\n\
                    /* WARNING: Removing unreachable block (ram,0x1010) */\n\
                    /* WARNING: Removing unreachable block (ram,0x1020) */\n\
                    /* WARNING: Something else */\nvoid f(void)\n{\n}\n";
        let mut value = json!({"code": code, "tokens": []});
        collapse(&mut value);
        assert_eq!(value["code"], code);
    }

    #[test]
    fn a_change_of_address_space_ends_a_run() {
        let line =
            |space: &str, index: usize| format!("/* WARNING: Removing unreachable block ({space},0x10{index}0) */\n");
        let code: String =
            (0..4).map(|index| line("ram", index)).chain((0..4).map(|index| line("rom", index))).collect();
        let collapsed = collapse_code(&code);
        assert_eq!(
            collapsed,
            "/* WARNING: Removing 4 unreachable blocks (ram,0x1000, 0x1010, 0x1020 and 1 more) */\n\
             /* WARNING: Removing 4 unreachable blocks (rom,0x1000, 0x1010, 0x1020 and 1 more) */\n"
        );
        assert!(matches!(collapse_code("int f(void);\n"), std::borrow::Cow::Borrowed(_)));
    }

    #[test]
    fn indented_runs_inside_the_body_keep_their_indent() {
        let warnings: String =
            (0..4).map(|index| format!("  /* WARNING: Removing unreachable block (ram,0x20{index}0) */\n")).collect();
        let code = format!("void f(void)\n{{\n{warnings}  return;\n}}");
        let mut value = json!({"code": code});
        collapse(&mut value);
        assert_eq!(
            value["code"],
            "void f(void)\n{\n  /* WARNING: Removing 4 unreachable blocks (ram,0x2000, 0x2010, 0x2020 and 1 more) */\n  \
             return;\n}"
        );
    }
}
