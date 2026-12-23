//! Why a search for an import's users found no such import: the name is not imported (a complete import table says
//! so), or the import table cannot tell.

use rampage_loaders::{Details, Format};

use crate::Project;

/// Names listed as the imports or definitions a caller may have meant.
const MAX_LISTED: usize = 4;

/// Imports that look a function up by name at run time.
const RUNTIME_LOOKUPS: [&str; 6] =
    ["dlsym", "dlvsym", "dlopen", "GetProcAddress", "LdrGetProcedureAddress", "NSLookupSymbolInImage"];

pub(crate) struct Absence {
    /// The import table is complete, so nothing in the image references the name as an import.
    pub(crate) settled: bool,
    pub(crate) text: String,
}

/// Why this image's import table may lack names it uses; `None` when it is complete.
fn incomplete(project: &Project) -> Option<String> {
    let binary = &project.binary;
    if binary.format == Format::Snapshot {
        return Some("a snapshot keeps no complete import table".into());
    }
    if binary.raw_code_image().is_some() {
        return Some("a Raw image has no import table (library code is linked in: identify_functions names it)".into());
    }
    if let Some(region) = project.encrypted_regions().next() {
        return Some(format!("{} is packed or encrypted, so imports may be resolved at run time", region.name));
    }
    if let Some(section) =
        binary.sections.iter().find(|section| section.name.trim_start_matches('.').starts_with("UPX"))
    {
        return Some(format!("section {} marks a packed image, whose imports are resolved at run time", section.name));
    }
    if matches!(&binary.details, Details::MachO(details) if details.encrypted) {
        return Some("the image is encrypted".into());
    }
    if binary.format == Format::Elf && binary.relocated().is_none() && !binary.has_dynamic_section() {
        return Some(
            "the ELF file has no dynamic section, so it is statically linked or its loader is its own (library code is \
             linked in: identify_functions names it)"
                .into(),
        );
    }
    if binary.imports.is_empty() && binary.relocated().is_none() {
        return Some(match &binary.details {
            Details::Elf(details) if details.needed.is_empty() => {
                "the image imports nothing and names no library, so what it uses is statically linked (identify_functions \
                 names library code)"
                    .into()
            }
            _ => "the import table is empty, so imports may be resolved at run time or library code statically linked \
                  (identify_functions names it)"
                .into(),
        });
    }
    let numbered = binary.imports.iter().filter(|import| import.name.starts_with('#')).count();
    if numbered > 0 {
        return Some(format!(
            "{numbered} of the imports are by ordinal, which gives no name (list_imports shows them)"
        ));
    }
    let unread = |warning: &&String| {
        let warning = warning.to_lowercase();
        warning.contains("import") || warning.contains("dynamic symbol") || warning.contains("dynamic relocation")
    };
    binary.warnings.iter().find(unread).map(|warning| format!("the loader warned: {warning}"))
}

/// `name` without what formats and compilers add around it: leading underscores, `@VERSION`, letter case and the
/// Windows `A`/`W` suffix.
fn bare(name: &str) -> String {
    let name = name.trim_start_matches('_');
    let name = name.split('@').next().unwrap_or(name);
    name.strip_suffix(['A', 'W'])
        .filter(|stem| stem.ends_with(|c: char| c.is_lowercase()))
        .unwrap_or(name)
        .to_lowercase()
}

/// The parts of a demangled name, or of one a caller typed.
#[derive(Debug, PartialEq, Eq)]
struct Signature {
    /// What a special symbol is for the name (`vtable for`, `non-virtual thunk to`); empty for the name's own symbol.
    kind: String,
    /// The qualified name without its return type and template arguments: `ns::convert`.
    name: String,
    /// The name with its template arguments: `ns::convert<int>`.
    templated: String,
    /// What stands in the parentheses.
    parameters: Option<String>,
}

/// `text` with a special symbol spelled as `c++filt` does, where our demangler has its own form: `{vtable(X)}`,
/// `{vtt(X)}` and `{virtual override thunk({offset(-8)}, X)}`.
fn usual_spelling(text: &str) -> String {
    let inside = |prefix: &str| text.strip_prefix(prefix)?.strip_suffix(")}");
    if let Some(class) = inside("{vtable(") {
        return format!("vtable for {class}");
    }
    if let Some(class) = inside("{vtt(") {
        return format!("VTT for {class}");
    }
    let Some(mut function) = inside("{virtual override thunk(") else { return text.to_owned() };
    let mut offsets = Vec::new();
    while let Some((offset, rest)) = function
        .split_once(")}, ")
        .filter(|_| function.starts_with("{offset(") || function.starts_with("{virtual offset("))
    {
        offsets.push(offset);
        function = rest;
    }
    let kind = match offsets[..] {
        [offset] if offset.starts_with("{virtual") => "virtual thunk to",
        [_] => "non-virtual thunk to",
        _ => "covariant return thunk to",
    };
    format!("{kind} {function}")
}

/// The end of the bracket that opens at `at`, or of `text`.
fn bracket_end(text: &str, at: usize) -> usize {
    let mut depth = 0usize;
    for (offset, byte) in text.bytes().enumerate().skip(at) {
        match byte {
            b'(' | b'{' => depth += 1,
            b')' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
        if depth == 0 {
            return offset + 1;
        }
    }
    text.len()
}

/// Whether `rest` begins with a qualifier, which stands behind a function's parameters or a type.
fn after_function(rest: &str) -> bool {
    let rest = rest.strip_prefix("const").or_else(|| rest.strip_prefix("volatile"));
    rest.is_some_and(|rest| !rest.starts_with(|next: char| next.is_alphanumeric() || next == '_'))
}

/// Splits `text`, such as `int ns::convert<int>(int) const` or `vtable for ns::S`, which reads the same however much of
/// it is given. `spaced` keeps what stands before a space, which is no return type in a Swift name.
fn signature(text: &str, spaced: bool) -> Signature {
    let mut text = usual_spelling(text);
    // An ABI tag is part of the symbol, not of the name people write.
    while let Some((start, length)) = text.find("[abi:").and_then(|at| Some((at, text[at..].find(']')? + 1))) {
        text.replace_range(start..start + length, "");
    }
    let bytes = text.as_bytes();
    // An operator's own characters are part of its name, not brackets.
    let operator = text.match_indices("operator").map(|(at, word)| (at, at + word.len())).find(|&(at, end)| {
        let word = |byte: Option<&u8>| byte.is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_');
        !word(at.checked_sub(1).and_then(|before| bytes.get(before))) && !word(bytes.get(end))
    });
    let symbols = operator.map_or(0..0, |(_, end)| {
        let rest = &text[end..];
        let own = ["()", "[]", "<=>", "<<=", ">>=", "->*", "<<", ">>", "->", "<=", ">=", "<", ">"];
        end..end + own.iter().find(|own| rest.starts_with(**own)).map_or(0, |own| own.len())
    });
    let (mut depth, mut kind_end, mut name_start, mut spaced) = (0usize, 0, 0, spaced);
    let mut parameters = None;
    let mut at = 0;
    while at < bytes.len() {
        if symbols.contains(&at) {
            at = symbols.end;
            continue;
        }
        match bytes[at] {
            // Microsoft's special names: `vftable'.
            b'`' => {
                at = text[at..].find('\'').map_or(bytes.len(), |end| at + end + 1);
                continue;
            }
            // `{lambda(int)#1}`, `{unnamed type#1}`.
            b'{' => {
                at = bracket_end(&text, at);
                continue;
            }
            b'(' if depth == 0 => {
                let end = bracket_end(&text, at);
                let qualifiers = text[end..].trim_start_matches([' ', '&']).trim_start_matches("const");
                // `(anonymous namespace)::f`, `f(int)::local` and `decltype (x) f` go on.
                if text[at..].starts_with("(anonymous namespace)")
                    || qualifiers.starts_with("::")
                    || text[..at].trim_end().ends_with("decltype")
                {
                    at = end;
                    continue;
                }
                parameters = Some(at..end);
                break;
            }
            b'<' | b'(' => depth += 1,
            b'>' | b')' => depth = depth.saturating_sub(1),
            b' ' if depth == 0 => {
                let word = text[..at].rsplit(' ').next().unwrap_or_default();
                if matches!(word, "for" | "to") && at > word.len() {
                    // The kind of a special symbol. A type may hold spaces of its own; the function a thunk or guard
                    // is for has a return type.
                    (kind_end, name_start) = (at + 1, at + 1);
                    let kind = &text[..at];
                    spaced |= ["vtable", "VTT", "typeinfo"].iter().any(|data| kind.contains(data));
                } else if !spaced
                    && operator.is_none_or(|(start, _)| at < start)
                    && !text[at + 1..].starts_with(['`', '('])
                    && !after_function(&text[at + 1..])
                {
                    name_start = at + 1;
                }
            }
            _ => {}
        }
        at += 1;
    }
    let end = parameters.as_ref().map_or(text.len(), |parameters| parameters.start);
    let templated = text[name_start.min(end)..end].trim().to_owned();
    let mut name = String::new();
    let mut depth = 0usize;
    for (offset, character) in templated.char_indices() {
        if symbols.contains(&(name_start + offset)) {
            name.push(character);
            continue;
        }
        match character {
            '<' => depth += 1,
            '>' => depth = depth.saturating_sub(1),
            _ if depth == 0 => name.push(character),
            _ => {}
        }
    }
    // `<A as Trait>::method`: without the brackets nothing names it.
    if name.is_empty() || name.starts_with("::") {
        name.clone_from(&templated);
    }
    let parameters = parameters.map(|inside| {
        let inside = &text[inside.start + 1..inside.end];
        inside.strip_suffix(')').unwrap_or(inside).trim().to_owned()
    });
    Signature { kind: text[..kind_end].trim().to_owned(), name, templated, parameters }
}

/// The imports a name means, and those that only share its qualified name.
#[derive(Debug, Default)]
pub(crate) struct Meant<'a> {
    pub(crate) imports: Vec<&'a str>,
    /// Other overloads and instances: (import, demangled).
    pub(crate) alike: Vec<(&'a str, String)>,
    /// The version in `foo@V1`, which was not compared.
    pub(crate) version: Option<&'a str>,
    /// The import's demangled name is the name given, to the letter.
    exact: bool,
}

/// The imports `name` means: the one spelled so, else the one a stub or slot name (`foo@plt`, `__imp_foo`) or a
/// versioned name (`foo@GLIBC_2.2`) is for, else those whose demangled name it is; its return type, template
/// arguments, parameters and qualifiers may be left out, but the kind of a special symbol (`vtable for`) not.
pub(crate) fn meant<'a>(project: &'a Project, name: &'a str) -> Meant<'a> {
    let binary = &project.binary;
    let names = || {
        let slots = binary.import_slots.iter().map(|slot| slot.name.as_str());
        binary.imports.iter().map(|import| import.name.as_str()).chain(slots)
    };
    if names().any(|import| import == name) {
        return Meant { imports: vec![name], exact: true, ..Meant::default() };
    }
    let wanted = name.strip_prefix("__imp_").unwrap_or(name);
    let (plain, version) = wanted.split_once('@').map_or((wanted, None), |(plain, version)| {
        (plain, Some(version.trim_start_matches('@')).filter(|&version| version != "plt"))
    });
    if let Some(import) = names().find(|&import| !plain.is_empty() && import == plain) {
        return Meant { imports: vec![import], exact: version.is_none(), version, ..Meant::default() };
    }
    let wanted = wanted.strip_suffix("@plt").unwrap_or(wanted);
    let mut demangled: Vec<(&str, String)> =
        names().filter_map(|import| Some((import, rampage_analysis::language::demangle(import)?))).collect();
    demangled.sort_unstable();
    demangled.dedup();
    let is_swift = |import: &str| rampage_analysis::language::demangle_swift_full(import).is_some();
    let asked = [signature(wanted, false), signature(wanted, true)];
    let spelled = usual_spelling(wanted);
    let exact = demangled.iter().any(|(_, printed)| usual_spelling(printed) == spelled);
    let (mut found, mut alike) = (Vec::new(), Vec::new());
    for (import, printed) in demangled {
        let asked = &asked[usize::from(is_swift(import))];
        let this = signature(&printed, is_swift(import));
        if asked.name.is_empty() || (&this.kind, &this.name) != (&asked.kind, &asked.name) {
            continue;
        }
        let same = (asked.templated == asked.name || asked.templated == this.templated)
            && (asked.parameters.is_none() || asked.parameters == this.parameters);
        if if exact { usual_spelling(&printed) == spelled } else { same } {
            found.push(import);
        } else {
            alike.push((import, printed));
        }
    }
    Meant { imports: found, alike, version: None, exact }
}

fn listed(names: impl ExactSizeIterator<Item = String>) -> String {
    let more = names.len().saturating_sub(MAX_LISTED);
    let text = names.take(MAX_LISTED).collect::<Vec<_>>().join(", ");
    if more > 0 { format!("{text} and {more} more") } else { text }
}

/// Says which imports `name` was taken for, when it is spelled another way, and which share its name but were not.
pub(crate) fn taken_for(project: &Project, name: &str) -> Option<String> {
    let meant = meant(project, name);
    if meant.imports == [name] {
        return None;
    }
    let mut text = Vec::new();
    if !meant.imports.is_empty() {
        let printed = |import: &&str| match rampage_analysis::language::demangle(import) {
            Some(printed) if printed != name => format!("{import} ({printed})"),
            _ => (*import).to_owned(),
        };
        let noun = if meant.imports.len() == 1 { "import" } else { "imports" };
        text.push(format!("{name} was taken for the {noun} {}.", listed(meant.imports.iter().map(printed))));
    }
    if let Some(version) = meant.version {
        text.push(format!("The version {version} was not compared: the import may have another."));
    }
    if !meant.alike.is_empty() {
        let alike = meant.alike.iter().map(|(import, printed)| format!("{import} ({printed})"));
        text.push(format!("Also imported under that name, but not counted: {}.", listed(alike)));
    }
    (!text.is_empty()).then(|| text.join(" "))
}

/// Whether imports share `name` without being what was asked for, so that a total for it is not exact.
pub(crate) fn leaves_doubt(project: &Project, name: &str) -> bool {
    let meant = meant(project, name);
    !meant.exact && !meant.alike.is_empty() || meant.version.is_some()
}

/// Whether the code or data at `address` only stands for an import: its slot, or a stub that jumps through one.
fn stands_for_import(project: &Project, address: u64) -> bool {
    project.binary.import_slot(address).is_some()
        || project.analysis().is_ok_and(|analysis| project.reached_import(analysis, address).is_some())
}

/// Why no import named `name` (from `library`, when given) was found.
pub(crate) fn explain(project: &Project, name: &str, library: Option<&str>) -> Absence {
    let binary = &project.binary;
    let meant = meant(project, name);
    let same_name: Vec<&rampage_loaders::Import> =
        binary.imports.iter().filter(|import| meant.imports.contains(&import.name.as_str())).collect();
    let name = if let [only] = meant.imports[..] { only } else { name };
    if !same_name.is_empty() {
        let matching =
            library.is_none_or(|wanted| same_name.iter().any(|import| import.library.as_deref() == Some(wanted)));
        if matching {
            // Known by name only: no slot ties code to it.
            return Absence {
                settled: false,
                text: format!(
                    "The image imports {name}, but no import slot for it is known, so its users cannot be told: the \
                     total is a lower bound."
                ),
            };
        }
        let mut libraries: Vec<&str> =
            same_name.iter().map(|import| import.library.as_deref().unwrap_or("no recorded library")).collect();
        libraries.sort_unstable();
        libraries.dedup();
        libraries.truncate(MAX_LISTED);
        return Absence {
            settled: same_name.iter().all(|import| import.library.is_some()) && incomplete(project).is_none(),
            text: format!(
                "{name} is imported, but not from {}: the import table gives {}. Leave library out, or pass that one.",
                library.unwrap_or_default(),
                libraries.join(", ")
            ),
        };
    }
    let mut text = String::new();
    let incomplete = incomplete(project);
    match &incomplete {
        None if !meant.alike.is_empty() => text.push_str(&format!(
            "No import is {name} as given, but others share its name, so the total is a lower bound."
        )),
        None => text.push_str(&format!(
            "Not imported: the image's import table ({} names) is complete and does not hold {name}, so no function \
             references it as an import.",
            binary.imports.len()
        )),
        Some(why) => text.push_str(&format!(
            "{name} is not in the image's import table, which may be incomplete: {why}. The total is a lower bound."
        )),
    }
    // The user's names count: a function named after what it was recognised as.
    let defined = project.symbol_address(name).or_else(|| project.address_named(&project.annotations(), name));
    if let Some(address) = defined.filter(|&address| !stands_for_import(project, address)) {
        text.push_str(&format!(
            " {name} is defined in the image at {address:#x}: reference {{\"kind\": \"address\", \"target\": \
             \"{address:#x}\"}} finds its users."
        ));
    }
    let wanted = bare(name);
    let mut alike: Vec<&str> = binary
        .imports
        .iter()
        .map(|import| import.name.as_str())
        .filter(|import| !wanted.is_empty() && bare(import) == wanted)
        .collect();
    alike.sort_unstable();
    alike.dedup();
    if !alike.is_empty() {
        alike.truncate(MAX_LISTED);
        text.push_str(&format!(" The image imports {}: pass the name as spelled there.", alike.join(", ")));
    }
    let mut lookups: Vec<&str> = binary
        .imports
        .iter()
        .map(|import| import.name.trim_start_matches('_'))
        .filter(|import| RUNTIME_LOOKUPS.contains(import))
        .collect();
    lookups.sort_unstable();
    lookups.dedup();
    if !lookups.is_empty() {
        text.push_str(&format!(
            " It imports {}, so code can still look a name up at run time: search mode text finds the name as a string.",
            lookups.join(", ")
        ));
    }
    Absence { settled: incomplete.is_none() && meant.alike.is_empty(), text }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_split_the_same_in_every_spelling() {
        let split = |text: &str| {
            let Signature { kind, name, templated, parameters } = signature(text, false);
            (kind, name, templated, parameters.unwrap_or_else(|| "-".into()))
        };
        for (text, kind, name, templated, parameters) in [
            ("int ns::f<int>(int)", "", "ns::f", "ns::f<int>", "int"),
            ("decltype (a+b) ns::f(int (*)())", "", "ns::f", "ns::f", "int (*)()"),
            ("(anonymous namespace)::f(int)", "", "(anonymous namespace)::f", "(anonymous namespace)::f", "int"),
            ("ns::f(int) const::kept", "", "ns::f(int) const::kept", "ns::f(int) const::kept", "-"),
            (
                "f()::{lambda(int)#1}::operator()(int) const",
                "",
                "f()::{lambda(int)#1}::operator()",
                "f()::{lambda(int)#1}::operator()",
                "int",
            ),
            (
                "ns::S::operator std::vector<int>()",
                "",
                "ns::S::operator std::vector",
                "ns::S::operator std::vector<int>",
                "",
            ),
            ("bool ns::S::operator< <int>(int)", "", "ns::S::operator< ", "ns::S::operator< <int>", "int"),
            ("operator delete(void*)", "", "operator delete", "operator delete", "void*"),
            ("<A as Drop>::drop", "", "<A as Drop>::drop", "<A as Drop>::drop", "-"),
            ("{vtable(ns::Q)}", "vtable for", "ns::Q", "ns::Q", "-"),
            ("vtable for ns::Q", "vtable for", "ns::Q", "ns::Q", "-"),
            ("{vtt(ns::Q)}", "VTT for", "ns::Q", "ns::Q", "-"),
            ("typeinfo for unsigned int", "typeinfo for", "unsigned int", "unsigned int", "-"),
            ("construction vtable for A-in-B", "construction vtable for", "A-in-B", "A-in-B", "-"),
            ("{virtual override thunk({offset(-16)}, D::g(int))}", "non-virtual thunk to", "D::g", "D::g", "int"),
            ("{virtual override thunk({virtual offset(0, -24)}, D::g())}", "virtual thunk to", "D::g", "D::g", ""),
            (
                "{virtual override thunk({offset(-8)}, {offset(0)}, D::g())}",
                "covariant return thunk to",
                "D::g",
                "D::g",
                "",
            ),
            ("TLS wrapper function for ns::x", "TLS wrapper function for", "ns::x", "ns::x", "-"),
            ("reference temporary #0 for ns::x", "reference temporary #0 for", "ns::x", "ns::x", "-"),
            ("const ns::Q::`vftable'", "", "ns::Q::`vftable'", "ns::Q::`vftable'", "-"),
            ("ns::Q `RTTI Type Descriptor'", "", "ns::Q `RTTI Type Descriptor'", "ns::Q `RTTI Type Descriptor'", "-"),
        ] {
            let expected = (kind.to_owned(), name.to_owned(), templated.to_owned(), parameters.to_owned());
            assert_eq!(split(text), expected, "{text}");
        }
        for text in ["", "(", "`", "{", "f(", "operator", "f)>", "a for ", "[abi:", "\u{e9}(\u{e9})", "{vtable("] {
            signature(text, false);
            signature(text, true);
        }
    }
}
