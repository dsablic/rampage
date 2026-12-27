// Rampage's Rust port of the Swift project's demangler (lib/Demangling at swift-6.4.2-RELEASE).
// Copyright (c) 2014-2025 Apple Inc. and the Swift project authors.
// Licensed under the Apache License v2.0 with Runtime Library Exception (see LICENSE-swift.txt).
// Ported to Rust and modified by the Rampage Authors.

//! Demangles Swift symbol names: the current mangling (`$s`, `_$s`, `$e`, `_$e`) and the Swift 4.0/4.1 (`_T0`,
//! on Mach-O `__T0`) and 4.2 (`$S`, `_$S`) forms. Of the old Swift 1-3 mangling it reads types (`_Tt`), which is how
//! every Swift version names its classes and protocols to the Objective-C runtime ([`demangle_runtime_name`]); the
//! symbols of those compilers (`_T` without `0`) are not supported.
//!
//! The parser and printer are a port of the Swift project's `Demangler.cpp` and `NodePrinter.cpp`. Every entry
//! point returns `None` for a name that does not fully demangle, and none of them panics: recursion depth, node
//! count, text and child-link memory, and output length (4096 bytes) are bounded.
//!
//! ```
//! assert_eq!(rampage_swift_demangle::demangle("$sSi1aSivp").as_deref(), Some("Int.a"));
//! assert_eq!(rampage_swift_demangle::demangle_full("$sSi1aSivp").as_deref(), Some("Swift.Int.a : Swift.Int"));
//! ```

mod demangler;
mod node;
mod node_kinds;
mod old_demangler;
mod printer;
mod punycode;

pub use demangler::{Directness, SymbolicReference, SymbolicReferenceKind, SymbolicReferenceResolver};
pub use node::{Kind, NodeFactory, NodeId};
pub use printer::DemangleOptions;

/// The longest mangled name the crate accepts.
pub const MAX_INPUT: usize = 16 * 1024;

/// Whether `name` starts with a Swift mangling prefix this crate demangles (`$s`, `_$s`, `$S`, `_$S`, `_T0`,
/// `$e`, `_$e`, `@__swiftmacro_`, and those with one more Mach-O underscore, such as `__T0`). Says nothing about
/// whether the rest parses.
pub fn is_swift_symbol(name: &[u8]) -> bool {
    has_swift_prefix(strip_macho_underscore(name))
}

fn has_swift_prefix(name: &[u8]) -> bool {
    !name.starts_with(b"_Tt") && demangler::get_mangling_prefix_length(name) != 0
}

/// Mach-O adds an underscore to every symbol, so Swift 4.0/4.1 names read `__T0...` and current ones `__$s...` where
/// the toolchain did not already spell them `_$s`. Like `swift-demangle`, one extra leading underscore is dropped
/// when the rest is a Swift name.
fn strip_macho_underscore(name: &[u8]) -> &[u8] {
    match name.strip_prefix(b"_") {
        Some(rest) if rest.starts_with(b"_") && has_swift_prefix(rest) => rest,
        _ => name,
    }
}

/// Demangles a Swift symbol to the short form `swift-demangle --simplified` prints, such as
/// `closure #1 in Foo.bar(x:)`. `None` if `name` is not a Swift symbol or does not fully demangle.
pub fn demangle(name: &str) -> Option<String> {
    demangle_symbol(name.as_bytes(), &DemangleOptions::simplified(), None)
}

/// Demangles a Swift symbol to the full form `swift-demangle` prints, with modules, types and generic
/// specializations.
pub fn demangle_full(name: &str) -> Option<String> {
    demangle_symbol(name.as_bytes(), &DemangleOptions::full(), None)
}

/// Demangles a Swift symbol with `options`. Symbolic references (a byte `\x01`-`\x0C` followed by a 32-bit offset,
/// as in reflection metadata) are only accepted with a `resolver`.
pub fn demangle_symbol(
    name: &[u8],
    options: &DemangleOptions,
    resolver: Option<&mut dyn SymbolicReferenceResolver>,
) -> Option<String> {
    let bytes = demangle_symbol_bytes(name, options, resolver, 0)?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Demangles the name a Swift class or protocol has in the Objective-C runtime, such as `_TtC4main3Foo`
/// (`main.Foo` in full). `None` for a name in any other form, or one that is not a whole type mangling.
pub fn demangle_runtime_name(name: &str, options: &DemangleOptions) -> Option<String> {
    if name.len() > MAX_INPUT {
        return None;
    }
    let mut demangler = old_demangler::OldDemangler::new(name.as_bytes());
    let root = demangler.demangle_top_level()?;
    print_node(&demangler.f, root, options)
}

/// Demangles a bare type mangling (no prefix), such as `Si` or the type strings of Swift reflection metadata.
pub fn demangle_type(
    mangled: &[u8],
    options: &DemangleOptions,
    resolver: Option<&mut dyn SymbolicReferenceResolver>,
) -> Option<String> {
    if mangled.is_empty() || mangled.len() > MAX_INPUT {
        return None;
    }
    let mut demangler = demangler::Demangler::new(resolver);
    let root = demangler.demangle_type(mangled)?;
    let bytes = printer::node_to_string(&demangler.f, root, options, 0)?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// How deeply the `*_into` entry points may nest: a resolver that demangles a referenced name into the factory it was
/// handed (an extension's extended type, a superclass) may reach itself again through hostile metadata.
const MAX_INTO_NESTING: u8 = 8;

thread_local! {
    static INTO_NESTING: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

/// Runs `demangle` with a [`demangler::Demangler`] whose arena is `nodes`, so the nodes it builds stay in `nodes`.
/// Calls nested past [`MAX_INTO_NESTING`] (a resolver demangling into its own factory, recursively) fail.
fn demangle_into<'t, 'r>(
    nodes: &mut NodeFactory,
    resolver: Option<&'r mut dyn SymbolicReferenceResolver>,
    demangle: impl FnOnce(&mut demangler::Demangler<'t, 'r>) -> Option<NodeId>,
) -> Option<NodeId> {
    let nesting = INTO_NESTING.with(|depth| depth.get());
    if nesting >= MAX_INTO_NESTING {
        return None;
    }
    INTO_NESTING.with(|depth| depth.set(nesting + 1));
    let mut demangler = demangler::Demangler::new(resolver);
    demangler.f = std::mem::take(nodes);
    let root = demangle(&mut demangler);
    *nodes = std::mem::take(&mut demangler.f);
    INTO_NESTING.with(|depth| depth.set(nesting));
    root.filter(|_| !nodes.over_budget())
}

/// Demangles a Swift symbol into `nodes` and returns its `Global` root, for callers that read or rebuild the tree
/// (a symbolic-reference resolver, a name assembled from parts of several symbols). The tree's [`NodeId`]s belong
/// to `nodes` only: an id read in another factory is not detected, and reads unrelated nodes.
pub fn demangle_symbol_into(
    nodes: &mut NodeFactory,
    name: &[u8],
    resolver: Option<&mut dyn SymbolicReferenceResolver>,
) -> Option<NodeId> {
    let name = strip_macho_underscore(name);
    if name.len() > MAX_INPUT || !has_swift_prefix(name) {
        return None;
    }
    demangle_into(nodes, resolver, |demangler| demangler.demangle_symbol(name))
}

/// Demangles a bare type mangling into `nodes` (see [`demangle_symbol_into`]) and returns its root, usually a
/// `Type` node. A resolver may call this from [`SymbolicReferenceResolver::resolve`] with the factory it was handed;
/// nesting is bounded, so self-referencing metadata fails rather than recursing.
pub fn demangle_type_into(
    nodes: &mut NodeFactory,
    mangled: &[u8],
    resolver: Option<&mut dyn SymbolicReferenceResolver>,
) -> Option<NodeId> {
    if mangled.is_empty() || mangled.len() > MAX_INPUT {
        return None;
    }
    demangle_into(nodes, resolver, |demangler| demangler.demangle_type(mangled))
}

/// Prints the tree at `root` of `nodes`, as [`demangle_symbol`] prints a whole symbol. `None` for a tree the
/// printer finds invalid, or output longer than 4096 bytes.
pub fn print_node(nodes: &NodeFactory, root: NodeId, options: &DemangleOptions) -> Option<String> {
    if !nodes.contains(root) {
        return None;
    }
    let bytes = printer::node_to_string(nodes, root, options, 0)?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// The tree at `root` as indented text, one node per line (`kind`, then its text or index), like
/// `swift-demangle --tree-only`; at most 4,096 nodes are listed.
pub fn dump_tree(nodes: &NodeFactory, root: NodeId) -> String {
    let mut out = String::new();
    let mut stack = vec![(root, 0usize)];
    let mut listed = 0;
    while let Some((id, depth)) = stack.pop() {
        listed += 1;
        if listed > 4096 || depth > 256 {
            out.push_str("...\n");
            break;
        }
        out.push_str(&"  ".repeat(depth));
        out.push_str(&format!("{:?}", nodes.kind(id)));
        if nodes.has_text(id) {
            out.push_str(&format!(" {:?}", String::from_utf8_lossy(nodes.text(id))));
        } else if nodes.has_index(id) {
            out.push_str(&format!(" {}", nodes.index(id)));
        }
        out.push('\n');
        stack.extend(nodes.children(id).iter().rev().map(|&child| (child, depth + 1)));
    }
    out
}

pub(crate) fn demangle_symbol_bytes(
    name: &[u8],
    options: &DemangleOptions,
    resolver: Option<&mut dyn SymbolicReferenceResolver>,
    nesting: u8,
) -> Option<Vec<u8>> {
    let name = strip_macho_underscore(name);
    if name.len() > MAX_INPUT || !has_swift_prefix(name) {
        return None;
    }
    let mut demangler = demangler::Demangler::new(resolver);
    let root = demangler.demangle_symbol(name)?;
    printer::node_to_string(&demangler.f, root, options, nesting)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Expands `{N*text}` to `text` repeated N times.
    fn expand(pattern: &str) -> String {
        let mut out = String::new();
        let mut rest = pattern;
        while let Some(open) = rest.find('{') {
            out.push_str(&rest[..open]);
            let close = open + rest[open..].find('}').unwrap();
            let (count, text) = rest[open + 1..close].split_once('*').unwrap();
            out.push_str(&text.repeat(count.parse().unwrap()));
            rest = &rest[close + 1..];
        }
        out.push_str(rest);
        out
    }

    /// Demangles like [`demangle_symbol`] and also returns the arena's text bytes and child links.
    fn demangle_with_cost(name: &[u8]) -> (Option<NodeId>, usize, usize) {
        let mut demangler = demangler::Demangler::new(None);
        let root = demangler.demangle_symbol(name);
        (root, demangler.f.text_bytes(), demangler.f.child_links())
    }

    #[test]
    fn word_substitutions_cannot_multiply_text() {
        // One input byte per copy of an 8,000-byte word; the C++ (and the port before the budgets) grew to a gigabyte.
        for pattern in ["$s8000A{7999*b}0{6000*a}A0{20*ABABV}", "$s1350A{1349*b}0{1350*a}A0{270*ABABV}"] {
            let name = expand(pattern);
            let started = std::time::Instant::now();
            let (root, text_bytes, child_links) = demangle_with_cost(name.as_bytes());
            assert_eq!(root, None, "{pattern}");
            assert!(text_bytes <= node::MAX_TEXT_BYTES && child_links <= node::MAX_CHILD_LINKS, "{pattern}");
            assert_eq!(demangle_full(&name), None);
            assert!(started.elapsed() < std::time::Duration::from_secs(2), "{pattern}");
        }
    }

    #[test]
    fn text_budget_fails_the_demangling() {
        let mut factory = NodeFactory::new();
        let big = vec![b'a'; node::MAX_TEXT_BYTES];
        factory.create_text_node(Kind::Identifier, &big);
        assert!(!factory.over_budget());
        let node = factory.create_text_node(Kind::Identifier, b"a");
        assert!(factory.over_budget());
        assert_eq!(factory.text(node), b"");
        assert_eq!(factory.text_bytes(), node::MAX_TEXT_BYTES);
    }

    #[test]
    fn trailing_constant_propagation_parameter_fails_fast() {
        let (root, _, _) = demangle_with_cost(b"$s4main3fooyyFTf0p");
        assert_eq!(root, None);
    }

    #[test]
    fn macho_double_underscore() {
        // As `xcrun swift-demangle` prints them (Swift 6.4.2).
        assert_eq!(demangle("__T0SS").as_deref(), Some("String"));
        assert_eq!(demangle_full("__T04main3fooyyF").as_deref(), Some("main.foo() -> ()"));
        assert_eq!(demangle_full("__$sSS").as_deref(), Some("Swift.String"));
        assert!(is_swift_symbol(b"__T0SS"));
        // A C name with the prefix that does not parse, and a third underscore, are not demangled.
        assert_eq!(demangle("__T0foo"), None);
        assert_eq!(demangle("___T0SS"), None);
        assert!(!is_swift_symbol(b"___T0SS"));
    }
}
