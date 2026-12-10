//! The startup half of `find_main`: the static initializers the loader runs before main, in run order, and the
//! strings a function and its callees reference, so "what does the program set up at start" is one call.

use rampage_analysis::discover::XrefKind;
use rampage_arch::Arch;
use rampage_capabilities::text_kinds::TextKind;

use super::quote;
use rampage_analysis::strings::{Encoding, FoundString};

use crate::Project;
use crate::project::Analysis;

/// Functions whose strings one root's walk reads (the root included).
const MAX_WALKED_FUNCTIONS: usize = 64;
/// Strings kept per root; the walk counts the rest.
const MAX_REACHED_STRINGS: usize = 64;

/// A function the loader runs before main, from one of the image's initializer tables.
pub(super) struct Initializer {
    /// Its code address (a Thumb function's without bit 0).
    pub(super) address: u64,
    /// The table it came from (`init_array`, `.ctors`, `__mod_init_func`, ...).
    pub(super) table: &'static str,
    /// Its position in that table, from 0 in run order.
    pub(super) index: usize,
}

/// A string a function, or one of its callees, references.
pub(super) struct ReachedString {
    pub(super) text: String,
    /// The function whose code references it.
    pub(super) function: u64,
}

/// Strings a walk found, the notable ones (device nodes, paths, URLs) first, each list in code order.
pub(super) struct Reached {
    pub(super) strings: Vec<ReachedString>,
    /// Distinct strings found, including any past the kept ones.
    pub(super) total: usize,
    /// Of the kept strings, the device nodes, paths and URLs (listed first).
    pub(super) notable: usize,
}

/// Whether `text` names a device, a path or a URL: what a startup reader looks for first. Paths every program
/// names (`/dev/null`, `/proc/self/...`) are not.
fn notable(text: &str) -> bool {
    use rampage_capabilities::text_kinds::{ordinary_path, path_tokens};
    let device = TextKind::Device.matches(text)
        && path_tokens(text).any(|token| token.starts_with("/dev/") && !ordinary_path(token));
    device || (TextKind::Path.matches(text) && !ordinary_path(text)) || TextKind::Url.matches(text)
}

impl Project {
    /// The static initializers in the order the loader runs them (see [`rampage_loaders::Initializers`]), and how
    /// many table entries past the loader's cap were not read. On 32-bit ARM the Thumb bit is cleared.
    pub(super) fn static_initializers(&self) -> (Vec<Initializer>, usize) {
        let binary = &self.binary;
        let found = binary
            .initializers
            .entries
            .iter()
            .map(|entry| Initializer {
                address: if binary.arch == Arch::Arm { entry.address & !1 } else { entry.address },
                table: entry.table,
                index: entry.index,
            })
            .collect();
        (found, binary.initializers.cut)
    }

    /// The strings the function `root` references and, `depth` calls deep, those its callees inside the image
    /// reference (imports are not entered; tail jumps count as calls), at most [`MAX_WALKED_FUNCTIONS`] functions in
    /// call order.
    pub(super) fn reached_strings(&self, analysis: &Analysis, root: u64, depth: usize) -> Reached {
        let strings = self.scanned_strings();
        let program = &analysis.program;
        let xrefs = &program.xrefs;
        let by_source = &analysis.xrefs_by_source;
        let mut queue = std::collections::VecDeque::from([(root, 0usize)]);
        let mut walked = std::collections::HashSet::from([root]);
        let mut seen = std::collections::HashSet::new();
        let (mut notable_strings, mut other) = (Vec::new(), Vec::new());
        let mut total = 0;
        while let Some((function, level)) = queue.pop_front() {
            let Some(discovered) = program.function_at(function) else { continue };
            for block in &discovered.blocks {
                let first = by_source.partition_point(|&index| xrefs[index].from < block.start);
                let last = by_source.partition_point(|&index| xrefs[index].from < block.end);
                for xref in by_source[first..last].iter().map(|&index| xrefs[index]) {
                    // A tail jump to another function's start is a call too.
                    let tail =
                        xref.kind == XrefKind::Jump && xref.to != function && program.function_at(xref.to).is_some();
                    if xref.kind == XrefKind::Call || tail {
                        if level < depth
                            && walked.len() < MAX_WALKED_FUNCTIONS
                            && program.function_at(xref.to).is_some()
                            && self.reached_import(analysis, xref.to).is_none()
                            && walked.insert(xref.to)
                        {
                            queue.push_back((xref.to, level + 1));
                        }
                        continue;
                    }
                    let Some(text) = string_at(strings, xref.to) else { continue };
                    if !seen.insert(text.clone()) {
                        continue;
                    }
                    total += 1;
                    if notable_strings.len() + other.len() >= MAX_REACHED_STRINGS {
                        continue;
                    }
                    let reached = ReachedString { text, function };
                    if notable(&reached.text) { notable_strings.push(reached) } else { other.push(reached) }
                }
            }
        }
        let notable = notable_strings.len();
        notable_strings.extend(other);
        Reached { strings: notable_strings, total, notable }
    }

    /// `reached` as finding evidence: each string quoted, with the callee referencing it when that is not `root`.
    pub(super) fn reached_evidence(&self, root: u64, reached: &Reached) -> Vec<String> {
        reached
            .strings
            .iter()
            .map(|string| {
                if string.function == root {
                    quote(&string.text)
                } else {
                    format!("{} (in `{}`)", quote(&string.text), self.function_name(string.function))
                }
            })
            .collect()
    }
}

/// The text a reference to `address` reads: the string starting there, or the rest of a one-byte string it
/// points into (a compiler shares the tails of string literals).
fn string_at(strings: &[FoundString], address: u64) -> Option<String> {
    let index = strings.partition_point(|string| string.address <= address).checked_sub(1)?;
    let string = &strings[index];
    let offset = usize::try_from(address - string.address).ok()?;
    if offset == 0 {
        return Some(string.text.clone());
    }
    let one_byte = string.encoding != Encoding::Utf16Le;
    (one_byte && offset < string.text.len() && string.text.is_char_boundary(offset))
        .then(|| string.text[offset..].to_owned())
        .filter(|rest| rest.len() >= 4)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(address: u64, text: &str) -> FoundString {
        FoundString { address, encoding: Encoding::Ascii, text: text.to_owned() }
    }

    #[test]
    fn a_reference_into_a_string_reads_its_tail() {
        let strings = [found(0x100, "open /dev/ttyS1"), found(0x200, "other")];
        assert_eq!(string_at(&strings, 0x100).as_deref(), Some("open /dev/ttyS1"));
        assert_eq!(string_at(&strings, 0x105).as_deref(), Some("/dev/ttyS1"));
        assert_eq!(string_at(&strings, 0x10d), None, "a tail under four characters");
        assert_eq!(string_at(&strings, 0x150), None);
        assert_eq!(string_at(&strings, 0x80), None);
    }

    #[test]
    fn devices_paths_and_urls_are_notable() {
        assert!(notable("/dev/ttyS1") && notable("/etc/app.conf") && notable("https://example.com"));
        assert!(!notable("version %s") && !notable("ready"));
    }
}
