// This file is a Rust port of the Swift project's lib/Demangling/Demangler.cpp (the `Demangler` class of
// include/swift/Demangling/Demangler.h), with the helpers it uses from include/swift/Demangling/ManglingUtils.h,
// StandardTypesMangling.def, ValueWitnessMangling.def and ManglingMacros.h, at swift-6.4.2-RELEASE.
// Copyright (c) 2014-2025 Apple Inc. and the Swift project authors.
// Licensed under the Apache License v2.0 with Runtime Library Exception (see LICENSE-swift.txt).
// Ported to Rust and modified by the Rampage Authors.
//
// Modifications: functions keep their C++ names in snake_case so this file can be read side by side with
// Demangler.cpp. The old (`_T`, `_Tt`) mangling is not read here (see old_demangler.rs). Hostile input is bounded: the node count, the
// node stack, the number of operators and the recursion of `demangle_bound_generic_args` are capped, numbers
// that overflow fail instead of wrapping, and a null node where the C++ would dereference it fails the
// demangling. The parent recorded for opaque return types (`OpaqueReturnTypeParent`) is left empty instead of
// remangled: the printer never shows it. The `Md` and `MR` metadata manglings of Apple's Swift 6.4.2 toolchain,
// which the release sources lack, are demangled as its `swift-demangle` prints them.

use crate::node::{Kind, NodeFactory, NodeId, is_context};
use crate::punycode;

type NodePointer = Option<NodeId>;

/// The most nodes one demangling may create.
pub(crate) const MAX_NODES: usize = 1 << 18;
/// The deepest the node stack may grow (substitution repeat counts push up to 2048 nodes per operator).
const MAX_NODE_STACK: usize = 1 << 16;
/// The deepest chain of contexts `demangle_bound_generic_args` walks.
const MAX_BOUND_GENERIC_DEPTH: usize = 512;
/// `SubstitutionMerging::MaxRepeatCount`.
const MAX_REPEAT_COUNT: i32 = 2048;
/// `MAX_SPECIALIZATION_PASS`.
const MAX_SPECIALIZATION_PASS: i32 = 10;
const MAX_NUM_WORDS: usize = 26;
/// The longest identifier (`crate::printer::MAX_OUTPUT`): a longer one could never be printed.
const MAX_IDENTIFIER: usize = crate::printer::MAX_OUTPUT;

pub(crate) const STDLIB_NAME: &[u8] = b"Swift";
pub(crate) const MANGLING_MODULE_OBJC: &[u8] = b"__C";
pub(crate) const MANGLING_MODULE_CLANG_IMPORTER: &[u8] = b"__C_Synthesized";
const BUILTIN_TYPE_NAME_PREFIX: &[u8] = b"Builtin.";

/// What a symbolic reference refers to (`SymbolicReferenceKind`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolicReferenceKind {
    /// A context descriptor (a nominal type, protocol, extension, ...).
    Context,
    /// An accessor function that returns the referenced value.
    AccessorFunctionReference,
    UniqueExtendedExistentialTypeShape,
    NonUniqueExtendedExistentialTypeShape,
    ObjectiveCProtocol,
}

/// Whether a symbolic reference points at its target or at a pointer to it (`Directness`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Directness {
    Direct,
    Indirect,
}

/// A symbolic reference in a mangled name: a control byte (`\x01`-`\x0c`) followed by a 4-byte little-endian
/// relative offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SymbolicReference {
    pub kind: SymbolicReferenceKind,
    pub directness: Directness,
    /// The relative offset, from the position of the 4-byte value.
    pub offset: i32,
    /// Where the 4-byte value starts in the mangled bytes, so the target is at `base + position + offset`.
    pub position: usize,
}

/// Turns a symbolic reference into a demangling node (the C++ `SymbolicReferenceResolver_t`). Without a
/// resolver, or when it returns `None`, a mangled name with a symbolic reference does not demangle.
///
/// A resolver builds its result in `nodes`: for a context, typically a `Type` node over the descriptor's
/// nominal node (`Structure`, `Class`, `Enum`, `Protocol`, ...) whose first child is its parent context (a
/// `Module` with the module name as text, or another nominal node) and whose second child is an `Identifier`.
pub trait SymbolicReferenceResolver {
    fn resolve(&mut self, reference: SymbolicReference, nodes: &mut NodeFactory) -> Option<NodeId>;
}

// ManglingUtils.h

fn is_lower_letter(ch: u8) -> bool {
    ch.is_ascii_lowercase()
}

fn is_upper_letter(ch: u8) -> bool {
    ch.is_ascii_uppercase()
}

fn is_digit(ch: u8) -> bool {
    ch.is_ascii_digit()
}

fn is_letter(ch: u8) -> bool {
    is_lower_letter(ch) || is_upper_letter(ch)
}

fn is_word_start(ch: u8) -> bool {
    !is_digit(ch) && ch != b'_' && ch != 0
}

fn is_word_end(ch: u8, prev_ch: u8) -> bool {
    if ch == b'_' || ch == 0 {
        return true;
    }
    !is_upper_letter(prev_ch) && is_upper_letter(ch)
}

// Private utility functions of Demangler.cpp

fn is_decl_name(kind: Kind) -> bool {
    matches!(
        kind,
        Kind::Identifier
            | Kind::LocalDeclName
            | Kind::PrivateDeclName
            | Kind::RelatedEntityDeclName
            | Kind::PrefixOperator
            | Kind::PostfixOperator
            | Kind::InfixOperator
            | Kind::TypeSymbolicReference
            | Kind::ProtocolSymbolicReference
            | Kind::ObjectiveCProtocolSymbolicReference
    )
}

fn is_any_generic(kind: Kind) -> bool {
    matches!(
        kind,
        Kind::Structure
            | Kind::Class
            | Kind::Enum
            | Kind::Protocol
            | Kind::ProtocolSymbolicReference
            | Kind::ObjectiveCProtocolSymbolicReference
            | Kind::OtherNominalType
            | Kind::TypeAlias
            | Kind::TypeSymbolicReference
            | Kind::BuiltinTupleType
    )
}

fn is_entity(kind: Kind) -> bool {
    // Also accepts some kind which are not entities.
    kind == Kind::Type || is_context(kind)
}

fn is_requirement(kind: Kind) -> bool {
    matches!(
        kind,
        Kind::DependentGenericParamPackMarker
            | Kind::DependentGenericParamValueMarker
            | Kind::DependentGenericSameTypeRequirement
            | Kind::DependentGenericSameShapeRequirement
            | Kind::DependentGenericLayoutRequirement
            | Kind::DependentGenericConformanceRequirement
            | Kind::DependentGenericInverseConformanceRequirement
    )
}

/// `isFunctionAttr`.
pub fn is_function_attr(kind: Kind) -> bool {
    matches!(
        kind,
        Kind::FunctionSignatureSpecialization
            | Kind::GenericSpecialization
            | Kind::GenericSpecializationPrespecialized
            | Kind::InlinedGenericFunction
            | Kind::GenericSpecializationNotReAbstracted
            | Kind::GenericPartialSpecialization
            | Kind::GenericPartialSpecializationNotReAbstracted
            | Kind::GenericSpecializationInResilienceDomain
            | Kind::ObjCAttribute
            | Kind::NonObjCAttribute
            | Kind::DynamicAttribute
            | Kind::DirectMethodReferenceAttribute
            | Kind::VTableAttribute
            | Kind::PartialApplyForwarder
            | Kind::PartialApplyObjCForwarder
            | Kind::OutlinedVariable
            | Kind::OutlinedReadOnlyObject
            | Kind::OutlinedBridgedMethod
            | Kind::MergedFunction
            | Kind::DistributedThunk
            | Kind::DistributedAccessor
            | Kind::DynamicallyReplaceableFunctionImpl
            | Kind::DynamicallyReplaceableFunctionKey
            | Kind::DynamicallyReplaceableFunctionVar
            | Kind::AsyncFunctionPointer
            | Kind::AsyncAwaitResumePartialFunction
            | Kind::AsyncSuspendResumePartialFunction
            | Kind::AccessibleFunctionRecord
            | Kind::BackDeploymentThunk
            | Kind::BackDeploymentFallback
            | Kind::HasSymbolQuery
            | Kind::CoroFunctionPointer
            | Kind::DefaultOverride
    )
}

/// `getManglingPrefixLength`: the length of a new-mangling prefix, or 0.
pub fn get_mangling_prefix_length(mangled_name: &[u8]) -> usize {
    const PREFIXES: [&[u8]; 8] = [
        b"_T0",            // Swift 4
        b"$S",             // Swift 4.x
        b"_$S",            //
        b"$s",             // Swift 5+
        b"_$s",            //
        b"$e",             // Swift 5+ Embedded Swift
        b"_$e",            //
        b"@__swiftmacro_", // Swift 5+ for filenames
    ];
    PREFIXES.iter().find(|prefix| mangled_name.starts_with(prefix)).map_or(0, |prefix| prefix.len())
}

/// `isOldFunctionTypeMangling`: `_T0` names keep argument labels in the old way.
fn is_old_function_type_mangling(mangled_name: &[u8]) -> bool {
    mangled_name.starts_with(b"_T")
}

fn is_protocol_node_in(f: &NodeFactory, node: NodePointer) -> bool {
    let Some(node) = node else { return false };
    match f.kind(node) {
        Kind::Type => is_protocol_node_in(f, f.child(node, 0)),
        Kind::Protocol | Kind::ProtocolSymbolicReference | Kind::ObjectiveCProtocolSymbolicReference => true,
        _ => false,
    }
}

fn is_generic_param_type_in(f: &NodeFactory, node: NodePointer) -> bool {
    let Some(node) = node else { return false };
    match f.kind(node) {
        Kind::Type => is_generic_param_type_in(f, f.child(node, 0)),
        Kind::DependentGenericParamType => true,
        _ => false,
    }
}

/// `nodeConsumesGenericArgs`.
fn node_consumes_generic_args(kind: Kind) -> bool {
    !matches!(
        kind,
        Kind::Variable
            | Kind::Subscript
            | Kind::ImplicitClosure
            | Kind::ExplicitClosure
            | Kind::DefaultArgumentInitializer
            | Kind::Initializer
            | Kind::PropertyWrapperBackingInitializer
            | Kind::PropertyWrappedFieldInitAccessor
            | Kind::PropertyWrapperInitFromProjectedValue
            | Kind::Static
    )
}

fn is_macro_expansion_node_kind(kind: Kind) -> bool {
    matches!(
        kind,
        Kind::AccessorAttachedMacroExpansion
            | Kind::MemberAttributeAttachedMacroExpansion
            | Kind::FreestandingMacroExpansion
            | Kind::MemberAttachedMacroExpansion
            | Kind::PeerAttachedMacroExpansion
            | Kind::ConformanceAttachedMacroExpansion
            | Kind::ExtensionAttachedMacroExpansion
            | Kind::MacroExpansionLoc
    )
}

/// `decodeValueWitnessKind` over ValueWitnessMangling.def; the index is the `ValueWitnessKind`.
fn decode_value_witness_kind(code: [u8; 2]) -> Option<u64> {
    const CODES: [&[u8; 2]; 24] = [
        b"al", b"ca", b"ta", b"de", b"xx", b"XX", b"Xx", b"CP", b"Cp", b"cp", b"Tk", b"tk", b"pr", b"TK", b"Cc", b"Tt",
        b"tT", b"xs", b"xg", b"ug", b"up", b"ui", b"et", b"st",
    ];
    CODES.iter().position(|candidate| **candidate == code).map(|index| index as u64)
}

/// StandardTypesMangling.def: `(kind, mangling, type name)`.
const STANDARD_TYPES: [(Kind, u8, &str); 48] = [
    (Kind::Structure, b'A', "AutoreleasingUnsafeMutablePointer"),
    (Kind::Structure, b'a', "Array"),
    (Kind::Structure, b'b', "Bool"),
    (Kind::Structure, b'D', "Dictionary"),
    (Kind::Structure, b'd', "Double"),
    (Kind::Structure, b'f', "Float"),
    (Kind::Structure, b'h', "Set"),
    (Kind::Structure, b'I', "DefaultIndices"),
    (Kind::Structure, b'i', "Int"),
    (Kind::Structure, b'J', "Character"),
    (Kind::Structure, b'N', "ClosedRange"),
    (Kind::Structure, b'n', "Range"),
    (Kind::Structure, b'O', "ObjectIdentifier"),
    (Kind::Structure, b'P', "UnsafePointer"),
    (Kind::Structure, b'p', "UnsafeMutablePointer"),
    (Kind::Structure, b'R', "UnsafeBufferPointer"),
    (Kind::Structure, b'r', "UnsafeMutableBufferPointer"),
    (Kind::Structure, b'S', "String"),
    (Kind::Structure, b's', "Substring"),
    (Kind::Structure, b'u', "UInt"),
    (Kind::Structure, b'V', "UnsafeRawPointer"),
    (Kind::Structure, b'v', "UnsafeMutableRawPointer"),
    (Kind::Structure, b'W', "UnsafeRawBufferPointer"),
    (Kind::Structure, b'w', "UnsafeMutableRawBufferPointer"),
    (Kind::Enum, b'q', "Optional"),
    (Kind::Protocol, b'B', "BinaryFloatingPoint"),
    (Kind::Protocol, b'E', "Encodable"),
    (Kind::Protocol, b'e', "Decodable"),
    (Kind::Protocol, b'F', "FloatingPoint"),
    (Kind::Protocol, b'G', "RandomNumberGenerator"),
    (Kind::Protocol, b'H', "Hashable"),
    (Kind::Protocol, b'j', "Numeric"),
    (Kind::Protocol, b'K', "BidirectionalCollection"),
    (Kind::Protocol, b'k', "RandomAccessCollection"),
    (Kind::Protocol, b'L', "Comparable"),
    (Kind::Protocol, b'l', "Collection"),
    (Kind::Protocol, b'M', "MutableCollection"),
    (Kind::Protocol, b'm', "RangeReplaceableCollection"),
    (Kind::Protocol, b'Q', "Equatable"),
    (Kind::Protocol, b'T', "Sequence"),
    (Kind::Protocol, b't', "IteratorProtocol"),
    (Kind::Protocol, b'U', "UnsignedInteger"),
    (Kind::Protocol, b'X', "RangeExpression"),
    (Kind::Protocol, b'x', "Strideable"),
    (Kind::Protocol, b'Y', "RawRepresentable"),
    (Kind::Protocol, b'y', "StringProtocol"),
    (Kind::Protocol, b'Z', "SignedInteger"),
    (Kind::Protocol, b'z', "BinaryInteger"),
];

/// StandardTypesMangling.def's `STANDARD_TYPE_CONCURRENCY` entries (second-level `Sc` substitutions).
const STANDARD_TYPES_CONCURRENCY: [(Kind, u8, &str); 19] = [
    (Kind::Protocol, b'A', "Actor"),
    (Kind::Structure, b'C', "CheckedContinuation"),
    (Kind::Structure, b'c', "UnsafeContinuation"),
    (Kind::Structure, b'E', "CancellationError"),
    (Kind::Structure, b'e', "UnownedSerialExecutor"),
    (Kind::Protocol, b'F', "Executor"),
    (Kind::Protocol, b'f', "SerialExecutor"),
    (Kind::Structure, b'G', "TaskGroup"),
    (Kind::Structure, b'g', "ThrowingTaskGroup"),
    (Kind::Protocol, b'h', "TaskExecutor"),
    (Kind::Protocol, b'I', "AsyncIteratorProtocol"),
    (Kind::Protocol, b'i', "AsyncSequence"),
    (Kind::Structure, b'J', "UnownedJob"),
    (Kind::Class, b'M', "MainActor"),
    (Kind::Structure, b'P', "TaskPriority"),
    (Kind::Structure, b'S', "AsyncStream"),
    (Kind::Structure, b's', "AsyncThrowingStream"),
    (Kind::Structure, b'T', "Task"),
    (Kind::Structure, b't', "UnsafeCurrentTask"),
];

/// `FunctionSigSpecializationParamKind`.
pub(crate) mod spec_param {
    pub const CONSTANT_PROP_FUNCTION: u64 = 0;
    pub const CONSTANT_PROP_GLOBAL: u64 = 1;
    pub const CONSTANT_PROP_INTEGER: u64 = 2;
    pub const CONSTANT_PROP_FLOAT: u64 = 3;
    pub const CONSTANT_PROP_STRING: u64 = 4;
    pub const CLOSURE_PROP: u64 = 5;
    pub const BOX_TO_VALUE: u64 = 6;
    pub const BOX_TO_STACK: u64 = 7;
    pub const IN_OUT_TO_OUT: u64 = 8;
    pub const CONSTANT_PROP_KEY_PATH: u64 = 9;
    pub const CONSTANT_PROP_STRUCT: u64 = 10;
    pub const CLOSURE_PROP_PREVIOUS_ARG: u64 = 11;
    pub const ESCAPING_CLOSURE_PROP: u64 = 12;
    pub const DEAD: u64 = 1 << 6;
    pub const OWNED_TO_GUARANTEED: u64 = 1 << 7;
    pub const SROA: u64 = 1 << 8;
    pub const GUARANTEED_TO_OWNED: u64 = 1 << 9;
    pub const EXISTENTIAL_TO_GENERIC: u64 = 1 << 10;
}

/// A C++ `int` stored in a node index (`createNode(Kind, int)` converts it to `uint64_t`, sign-extending).
fn index_from_int(value: i32) -> u64 {
    i64::from(value) as u64
}

/// The Swift demangler: parses a mangled name into a tree of nodes in its [`NodeFactory`].
pub(crate) struct Demangler<'t, 'r> {
    pub(crate) f: NodeFactory,
    text: &'t [u8],
    pos: usize,
    is_old_function_type_mangling: bool,
    node_stack: Vec<NodeId>,
    substitutions: Vec<NodeId>,
    words: Vec<&'t [u8]>,
    resolver: Option<&'r mut dyn SymbolicReferenceResolver>,
    /// Set when a resource bound is hit; the demangling then fails.
    exhausted: bool,
    operators: usize,
}

/// `DemangleOptions`-independent entry points.
impl<'t, 'r> Demangler<'t, 'r> {
    pub(crate) fn new(resolver: Option<&'r mut dyn SymbolicReferenceResolver>) -> Self {
        Self {
            f: NodeFactory::new(),
            text: &[],
            pos: 0,
            is_old_function_type_mangling: false,
            node_stack: Vec::with_capacity(16),
            substitutions: Vec::with_capacity(16),
            words: Vec::with_capacity(MAX_NUM_WORDS),
            resolver,
            exhausted: false,
            operators: 0,
        }
    }

    fn init(&mut self, mangled_name: &'t [u8]) {
        self.text = mangled_name;
        self.pos = 0;
        self.node_stack.clear();
        self.substitutions.clear();
        self.words.clear();
        self.exhausted = false;
        self.operators = 0;
        self.is_old_function_type_mangling = false;
    }

    /// `Demangler::demangleSymbol`.
    pub(crate) fn demangle_symbol(&mut self, mangled_name: &'t [u8]) -> NodePointer {
        self.init(mangled_name);
        // Old-style class and protocol names (`_Tt`) are `OldDemangler`'s.
        if mangled_name.starts_with(b"_Tt") {
            return None;
        }
        let prefix_length = get_mangling_prefix_length(mangled_name);
        if prefix_length == 0 {
            return None;
        }
        self.is_old_function_type_mangling = is_old_function_type_mangling(mangled_name);
        self.pos += prefix_length;

        if !self.parse_and_push_nodes() {
            return None;
        }

        let top_level = self.create_node(Kind::Global);
        let suffix = self.pop_node_kind(Kind::Suffix);

        let mut parent = top_level;
        while let Some(func_attr) = self.pop_node_if(is_function_attr) {
            self.f.add_child(parent, func_attr);
            if matches!(self.f.kind(func_attr), Kind::PartialApplyForwarder | Kind::PartialApplyObjCForwarder) {
                parent = func_attr;
            }
        }
        for nd in std::mem::take(&mut self.node_stack) {
            match self.f.kind(nd) {
                Kind::Type => {
                    let child = self.f.first_child(nd)?;
                    self.f.add_child(parent, child);
                }
                _ => self.f.add_child(parent, nd),
            }
        }
        if let Some(suffix) = suffix {
            self.f.add_child(top_level, suffix);
        }

        if self.f.num_children(top_level) == 0 || self.f.len() > MAX_NODES || self.f.over_budget() {
            return None;
        }
        Some(top_level)
    }

    /// `Demangler::demangleType`.
    pub(crate) fn demangle_type(&mut self, mangled_name: &'t [u8]) -> NodePointer {
        self.init(mangled_name);
        if !self.parse_and_push_nodes() {
            return None;
        }
        let result = self.pop_node();
        // The result is only valid if it was the only node on the stack.
        if self.pop_node().is_some() || self.f.over_budget() {
            return None;
        }
        result
    }

    fn parse_and_push_nodes(&mut self) -> bool {
        let text_size = self.text.len();
        while self.pos < text_size {
            // Programs may look up a type by NUL-terminated name with an excessive length. Keep them working by
            // returning success if we encounter a NUL in the middle of the string where an operator is expected.
            if self.peek_char() == 0 {
                return true;
            }
            // Each operator consumes input; the cap only guards against a cycle the port did not foresee.
            self.operators += 1;
            if self.operators > text_size.saturating_mul(4).saturating_add(64) {
                return false;
            }
            let Some(node) = self.demangle_operator() else { return false };
            self.push_node(node);
            if self.exhausted || self.f.len() > MAX_NODES || self.f.over_budget() {
                return false;
            }
        }
        true
    }
}

// Text and stack primitives (Demangler.h).
impl<'t> Demangler<'t, '_> {
    fn next_if_str(&mut self, s: &[u8]) -> bool {
        if !self.text.get(self.pos..).is_some_and(|rest| rest.starts_with(s)) {
            return false;
        }
        self.pos += s.len();
        true
    }

    fn peek_char(&self) -> u8 {
        self.text.get(self.pos).copied().unwrap_or(0)
    }

    fn next_char(&mut self) -> u8 {
        match self.text.get(self.pos) {
            Some(&c) => {
                self.pos += 1;
                c
            }
            None => 0,
        }
    }

    fn next_if(&mut self, c: u8) -> bool {
        if self.peek_char() != c || self.pos >= self.text.len() {
            return false;
        }
        self.pos += 1;
        true
    }

    /// `pushBack`. Like the C++, this steps back even after `next_char` hit the end and did not advance.
    fn push_back(&mut self) {
        self.pos = self.pos.saturating_sub(1);
    }

    fn consume_all(&mut self) -> &'t [u8] {
        let rest = self.text.get(self.pos..).unwrap_or(&[]);
        self.pos = self.text.len();
        rest
    }

    fn push_node(&mut self, nd: NodeId) {
        if self.node_stack.len() >= MAX_NODE_STACK {
            self.exhausted = true;
            return;
        }
        self.node_stack.push(nd);
    }

    fn pop_node(&mut self) -> NodePointer {
        self.node_stack.pop()
    }

    fn pop_node_kind(&mut self, kind: Kind) -> NodePointer {
        let &last = self.node_stack.last()?;
        if self.f.kind(last) != kind {
            return None;
        }
        self.pop_node()
    }

    fn pop_node_if(&mut self, pred: impl Fn(Kind) -> bool) -> NodePointer {
        let &last = self.node_stack.last()?;
        if !pred(self.f.kind(last)) {
            return None;
        }
        self.pop_node()
    }

    fn add_substitution(&mut self, nd: NodePointer) {
        if let Some(nd) = nd {
            self.substitutions.push(nd);
        }
    }

    fn kind(&self, nd: NodeId) -> Kind {
        self.f.kind(nd)
    }

    fn kind_of(&self, nd: NodePointer) -> Option<Kind> {
        self.f.kind_of(nd)
    }
}

// Node construction helpers (Demangler.cpp).
impl Demangler<'_, '_> {
    fn note_node_count(&mut self) {
        if self.f.len() > MAX_NODES || self.f.over_budget() {
            self.exhausted = true;
        }
    }

    fn create_node(&mut self, kind: Kind) -> NodeId {
        self.note_node_count();
        self.f.create_node(kind)
    }

    fn create_text_node(&mut self, kind: Kind, text: &[u8]) -> NodeId {
        self.note_node_count();
        self.f.create_text_node(kind, text)
    }

    fn create_index_node(&mut self, kind: Kind, index: u64) -> NodeId {
        self.note_node_count();
        self.f.create_index_node(kind, index)
    }

    /// `Demangler::addChild`: `None` if either is null.
    fn add_child(&mut self, parent: NodePointer, child: NodePointer) -> NodePointer {
        let (parent, child) = (parent?, child?);
        self.f.add_child(parent, child);
        Some(parent)
    }

    fn create_with_child(&mut self, kind: Kind, child: NodePointer) -> NodePointer {
        let child = child?;
        let nd = self.create_node(kind);
        self.f.add_child(nd, child);
        Some(nd)
    }

    fn create_type(&mut self, child: NodePointer) -> NodePointer {
        self.create_with_child(Kind::Type, child)
    }

    fn create_with_children(&mut self, kind: Kind, children: &[NodePointer]) -> NodePointer {
        if children.iter().any(Option::is_none) {
            return None;
        }
        let nd = self.create_node(kind);
        for child in children.iter().flatten() {
            self.f.add_child(nd, *child);
        }
        Some(nd)
    }

    fn create_with_popped_type(&mut self, kind: Kind) -> NodePointer {
        let ty = self.pop_node_kind(Kind::Type);
        self.create_with_child(kind, ty)
    }

    fn change_kind(&mut self, node: NodePointer, new_kind: Kind) -> NodePointer {
        let node = node?;
        let new_node = if self.f.has_text(node) {
            let text = self.f.text(node).to_vec();
            self.create_text_node(new_kind, &text)
        } else if self.f.has_index(node) {
            let index = self.f.index(node);
            self.create_index_node(new_kind, index)
        } else {
            self.create_node(new_kind)
        };
        for child in self.f.children(node).to_vec() {
            self.f.add_child(new_node, child);
        }
        Some(new_node)
    }
}

impl Demangler<'_, '_> {
    fn demangle_type_mangling(&mut self) -> NodePointer {
        let ty = self.pop_node_kind(Kind::Type);
        let label_list = self.pop_function_param_labels(ty);
        let type_mangling = self.create_node(Kind::TypeMangling);
        self.add_child(Some(type_mangling), label_list);
        self.add_child(Some(type_mangling), ty)
    }

    fn demangle_symbolic_reference(&mut self, raw_kind: u8) -> NodePointer {
        // The symbolic reference is a 4-byte machine integer encoded in the following four bytes.
        let position = self.pos;
        let bytes: [u8; 4] = self.text.get(position..position.checked_add(4)?)?.try_into().ok()?;
        let value = i32::from_le_bytes(bytes);
        self.pos += 4;

        // Map the encoded kind to a specific kind and directness.
        let (kind, directness) = match raw_kind {
            0x01 => (SymbolicReferenceKind::Context, Directness::Direct),
            0x02 => (SymbolicReferenceKind::Context, Directness::Indirect),
            0x09 => (SymbolicReferenceKind::AccessorFunctionReference, Directness::Direct),
            0x0a => (SymbolicReferenceKind::UniqueExtendedExistentialTypeShape, Directness::Direct),
            0x0b => (SymbolicReferenceKind::NonUniqueExtendedExistentialTypeShape, Directness::Direct),
            0x0c => (SymbolicReferenceKind::ObjectiveCProtocol, Directness::Direct),
            // 0x03-0x08 are reserved but unused.
            _ => return None,
        };

        // Use the resolver, if any, to produce the demangling tree the symbolic reference represents. With no
        // resolver, or a resolver that failed, refuse to demangle further.
        let reference = SymbolicReference { kind, directness, offset: value, position };
        let resolver = self.resolver.as_deref_mut()?;
        let resolved = resolver.resolve(reference, &mut self.f)?;
        if !self.f.contains(resolved) {
            return None;
        }

        // Types register as substitutions even when symbolically referenced, except for opaque type references.
        if matches!(kind, SymbolicReferenceKind::Context | SymbolicReferenceKind::ObjectiveCProtocol)
            && !matches!(self.kind(resolved), Kind::OpaqueTypeDescriptorSymbolicReference | Kind::OpaqueReturnTypeOf)
        {
            self.add_substitution(Some(resolved));
        }
        Some(resolved)
    }

    fn demangle_type_annotation(&mut self) -> NodePointer {
        match self.next_char() {
            b'a' => Some(self.create_node(Kind::AsyncAnnotation)),
            b'A' => Some(self.create_node(Kind::IsolatedAnyFunctionType)),
            b'b' => Some(self.create_node(Kind::ConcurrentFunctionType)),
            b'c' => {
                let child = self.pop_type_and_get_child();
                self.create_with_child(Kind::GlobalActorFunctionType, child)
            }
            b'C' => Some(self.create_node(Kind::NonIsolatedCallerFunctionType)),
            b'i' => self.create_type_with_popped_child(Kind::Isolated),
            b'j' => self.demangle_differentiable_function_type(),
            b'k' => self.create_type_with_popped_child(Kind::NoDerivative),
            b'K' => {
                let child = self.pop_type_and_get_child();
                self.create_with_child(Kind::TypedThrowsAnnotation, child)
            }
            b't' => self.create_type_with_popped_child(Kind::CompileTimeLiteral),
            b'g' => self.create_type_with_popped_child(Kind::ConstValue),
            b'T' => Some(self.create_node(Kind::SendingResultFunctionType)),
            b'u' => self.create_type_with_popped_child(Kind::Sending),
            _ => None,
        }
    }

    /// `createType(createWithChild(kind, popTypeAndGetChild()))`.
    fn create_type_with_popped_child(&mut self, kind: Kind) -> NodePointer {
        let child = self.pop_type_and_get_child();
        let node = self.create_with_child(kind, child);
        self.create_type(node)
    }

    /// `createType(createWithChild(kind, popNode(Node::Kind::Type)))`.
    fn create_type_with_popped_type(&mut self, kind: Kind) -> NodePointer {
        let ty = self.pop_node_kind(Kind::Type);
        let node = self.create_with_child(kind, ty);
        self.create_type(node)
    }

    fn demangle_operator(&mut self) -> NodePointer {
        loop {
            let c = self.next_char();
            return match c {
                // A 0xFF byte is used as alignment padding for symbolic references when the platform toolchain
                // has alignment restrictions for the relocations that form the reference value. It can be skipped.
                0xFF => continue,
                1..=0xC => self.demangle_symbolic_reference(c),
                b'A' => self.demangle_multi_substitutions(),
                b'B' => self.demangle_builtin_type(),
                b'C' => self.demangle_any_generic_type(Kind::Class),
                b'D' => self.demangle_type_mangling(),
                b'E' => self.demangle_extension_context(),
                b'F' => self.demangle_plain_function(),
                b'G' => self.demangle_bound_generic_type(),
                b'H' => match self.next_char() {
                    b'A' => self.demangle_dependent_protocol_conformance_associated(),
                    b'C' => self.demangle_concrete_protocol_conformance(),
                    b'D' => self.demangle_dependent_protocol_conformance_root(),
                    b'I' => self.demangle_dependent_protocol_conformance_inherited(),
                    b'O' => self.demangle_dependent_protocol_conformance_opaque(),
                    b'P' => {
                        let proto = self.pop_protocol();
                        self.create_with_child(Kind::ProtocolConformanceRefInTypeModule, proto)
                    }
                    b'p' => {
                        let proto = self.pop_protocol();
                        self.create_with_child(Kind::ProtocolConformanceRefInProtocolModule, proto)
                    }
                    b'X' => self.demangle_pack_protocol_conformance(),
                    // Runtime records (type/protocol/conformance/function)
                    b'c' => {
                        let conformance = self.pop_protocol_conformance();
                        self.create_with_child(Kind::ProtocolConformanceDescriptorRecord, conformance)
                    }
                    b'n' => self.create_with_popped_type(Kind::NominalTypeDescriptorRecord),
                    b'o' => {
                        let node = self.pop_node();
                        self.create_with_child(Kind::OpaqueTypeDescriptorRecord, node)
                    }
                    b'r' => {
                        let proto = self.pop_protocol();
                        self.create_with_child(Kind::ProtocolDescriptorRecord, proto)
                    }
                    b'F' => Some(self.create_node(Kind::AccessibleFunctionRecord)),
                    _ => {
                        self.push_back();
                        self.push_back();
                        self.demangle_identifier()
                    }
                },
                b'I' => self.demangle_impl_function_type(),
                b'K' => Some(self.create_node(Kind::ThrowsAnnotation)),
                b'L' => self.demangle_local_identifier(),
                b'M' => self.demangle_metatype(),
                b'N' => {
                    let ty = self.pop_node_kind(Kind::Type);
                    self.create_with_child(Kind::TypeMetadata, ty)
                }
                b'O' => self.demangle_any_generic_type(Kind::Enum),
                b'P' => self.demangle_any_generic_type(Kind::Protocol),
                b'Q' => self.demangle_archetype(),
                b'R' => self.demangle_generic_requirement(),
                b'S' => self.demangle_standard_substitution(),
                b'T' => self.demangle_thunk_or_specialization(),
                b'V' => self.demangle_any_generic_type(Kind::Structure),
                b'W' => self.demangle_witness(),
                b'X' => self.demangle_special_type(),
                b'Y' => self.demangle_type_annotation(),
                b'Z' => {
                    let entity = self.pop_node_if(is_entity);
                    self.create_with_child(Kind::Static, entity)
                }
                b'a' => self.demangle_any_generic_type(Kind::TypeAlias),
                b'c' => self.pop_function_type(Kind::FunctionType, false),
                b'd' => Some(self.create_node(Kind::VariadicMarker)),
                b'f' => self.demangle_function_entity(),
                b'g' => self.demangle_retroactive_conformance(),
                b'h' => self.create_type_with_popped_child(Kind::Shared),
                b'i' => self.demangle_subscript(),
                b'l' => self.demangle_generic_signature(false),
                b'm' => self.create_type_with_popped_type(Kind::Metatype),
                b'n' => self.create_type_with_popped_child(Kind::Owned),
                b'o' => self.demangle_operator_identifier(),
                b'p' => self.demangle_protocol_list_type(),
                b'q' => {
                    let param = self.demangle_generic_param_index();
                    self.create_type(param)
                }
                b'r' => self.demangle_generic_signature(true),
                b's' => Some(self.create_text_node(Kind::Module, STDLIB_NAME)),
                b't' => self.pop_tuple(),
                b'u' => self.demangle_generic_type(),
                b'v' => self.demangle_variable(),
                b'w' => self.demangle_value_witness(),
                b'x' => {
                    let param = self.get_dependent_generic_param_type(0, 0);
                    self.create_type(param)
                }
                b'y' => Some(self.create_node(Kind::EmptyList)),
                b'z' => self.create_type_with_popped_child(Kind::InOut),
                b'_' => Some(self.create_node(Kind::FirstElementMarker)),
                b'.' => {
                    // IRGen still uses '.<n>' to disambiguate partial apply thunks and outlined copy functions.
                    // We treat such a suffix as "unmangled suffix".
                    self.push_back();
                    let suffix = self.consume_all();
                    Some(self.f.create_text_node(Kind::Suffix, suffix))
                }
                b'$' => self.demangle_integer_type(),
                _ => {
                    self.push_back();
                    self.demangle_identifier()
                }
            };
        }
    }

    fn demangle_natural(&mut self) -> i32 {
        if !is_digit(self.peek_char()) {
            return -1000;
        }
        let mut num: i32 = 0;
        loop {
            let c = self.peek_char();
            if !is_digit(c) {
                return num;
            }
            let Some(new_num) = num.checked_mul(10).and_then(|n| n.checked_add(i32::from(c - b'0'))) else {
                return -1000;
            };
            num = new_num;
            self.next_char();
        }
    }

    fn demangle_index(&mut self) -> i32 {
        if self.next_if(b'_') {
            return 0;
        }
        let num = self.demangle_natural();
        if num >= 0 && self.next_if(b'_') {
            return num.checked_add(1).unwrap_or(-1000);
        }
        -1000
    }

    fn demangle_index_as_node(&mut self) -> NodePointer {
        let idx = self.demangle_index();
        if idx >= 0 {
            return Some(self.create_index_node(Kind::Number, index_from_int(idx)));
        }
        None
    }

    fn demangle_multi_substitutions(&mut self) -> NodePointer {
        let mut repeat_count: i32 = -1;
        loop {
            let c = self.next_char();
            if c == 0 {
                // End of text.
                return None;
            }
            if is_lower_letter(c) {
                // It's a substitution with an index < 26.
                let nd = self.push_multi_substitutions(repeat_count, usize::from(c - b'a'))?;
                self.push_node(nd);
                repeat_count = -1;
                // A lowercase letter indicates that there are more substitutions to follow.
                continue;
            }
            if is_upper_letter(c) {
                // The last substitution.
                return self.push_multi_substitutions(repeat_count, usize::from(c - b'A'));
            }
            if c == b'_' {
                // The previously demangled number is actually not a repeat count but the large (> 26) index of a
                // substitution. Because it's an index we have to add 27 and not 26.
                let idx = usize::try_from(i64::from(repeat_count) + 27).ok()?;
                return self.substitutions.get(idx).copied();
            }
            self.push_back();
            // Not a letter? Then it can only be a natural number which might be the repeat count or a large
            // (> 26) substitution index.
            repeat_count = self.demangle_natural();
            if repeat_count < 0 {
                return None;
            }
        }
    }

    fn push_multi_substitutions(&mut self, repeat_count: i32, subst_idx: usize) -> NodePointer {
        let &nd = self.substitutions.get(subst_idx)?;
        if repeat_count > MAX_REPEAT_COUNT {
            return None;
        }
        for _ in 1..repeat_count {
            self.push_node(nd);
        }
        Some(nd)
    }

    fn create_swift_type(&mut self, type_kind: Kind, name: &str) -> NodePointer {
        let module = self.create_text_node(Kind::Module, STDLIB_NAME);
        let ident = self.create_text_node(Kind::Identifier, name.as_bytes());
        let ty = self.create_with_children(type_kind, &[Some(module), Some(ident)]);
        self.create_type(ty)
    }

    fn demangle_standard_substitution(&mut self) -> NodePointer {
        match self.next_char() {
            b'o' => Some(self.create_text_node(Kind::Module, MANGLING_MODULE_OBJC)),
            b'C' => Some(self.create_text_node(Kind::Module, MANGLING_MODULE_CLANG_IMPORTER)),
            b'g' => {
                let optional = self.create_swift_type(Kind::Enum, "Optional");
                let ty = self.pop_node_kind(Kind::Type);
                let type_list = self.create_with_child(Kind::TypeList, ty);
                let bound = self.create_with_children(Kind::BoundGenericEnum, &[optional, type_list]);
                let optional_ty = self.create_type(bound);
                self.add_substitution(optional_ty);
                optional_ty
            }
            _ => {
                self.push_back();
                let repeat_count = self.demangle_natural();
                if repeat_count > MAX_REPEAT_COUNT {
                    return None;
                }
                let second_level_substitution = self.next_if(b'c');
                let subst = self.next_char();
                let nd = self.create_standard_substitution(subst, second_level_substitution)?;
                for _ in 1..repeat_count {
                    self.push_node(nd);
                }
                Some(nd)
            }
        }
    }

    fn create_standard_substitution(&mut self, subst: u8, second_level: bool) -> NodePointer {
        let table: &[(Kind, u8, &str)] = if second_level { &STANDARD_TYPES_CONCURRENCY } else { &STANDARD_TYPES };
        let &(kind, _, name) = table.iter().find(|(_, mangling, _)| *mangling == subst)?;
        self.create_swift_type(kind, name)
    }

    fn demangle_identifier(&mut self) -> NodePointer {
        let mut has_word_substs = false;
        let mut is_punycoded = false;
        let c = self.peek_char();
        if !is_digit(c) {
            return None;
        }
        if c == b'0' {
            self.next_char();
            if self.peek_char() == b'0' {
                self.next_char();
                is_punycoded = true;
            } else {
                has_word_substs = true;
            }
        }
        let mut identifier: Vec<u8> = Vec::new();
        loop {
            while has_word_substs && is_letter(self.peek_char()) {
                let c = self.next_char();
                let word_idx = if is_lower_letter(c) {
                    usize::from(c - b'a')
                } else {
                    has_word_substs = false;
                    usize::from(c - b'A')
                };
                let word = self.words.get(word_idx)?;
                identifier.extend_from_slice(word);
                // Each word letter copies a whole word: an identifier longer than any printable output fails.
                if identifier.len() > MAX_IDENTIFIER {
                    return None;
                }
            }
            if self.next_if(b'0') {
                break;
            }
            let num_chars = self.demangle_natural();
            if num_chars <= 0 {
                return None;
            }
            if is_punycoded {
                self.next_if(b'_');
            }
            let num_chars = usize::try_from(num_chars).ok()?;
            let end = self.pos.checked_add(num_chars)?;
            let text = self.text;
            let slice = text.get(self.pos..end)?;
            if is_punycoded {
                let decoded = punycode::decode_punycode_utf8(slice)?;
                identifier.extend_from_slice(&decoded);
            } else {
                identifier.extend_from_slice(slice);
                let mut word_start_pos: Option<usize> = None;
                for idx in 0..=slice.len() {
                    let c = slice.get(idx).copied().unwrap_or(0);
                    if let Some(start) = word_start_pos
                        && is_word_end(c, idx.checked_sub(1).and_then(|prev| slice.get(prev)).copied().unwrap_or(0))
                    {
                        if idx - start >= 2
                            && self.words.len() < MAX_NUM_WORDS
                            && let Some(word) = slice.get(start..idx)
                        {
                            self.words.push(word);
                        }
                        word_start_pos = None;
                    }
                    if word_start_pos.is_none() && is_word_start(c) {
                        word_start_pos = Some(idx);
                    }
                }
            }
            self.pos = end;
            if identifier.len() > MAX_IDENTIFIER {
                return None;
            }
            if !has_word_substs {
                break;
            }
        }

        if identifier.is_empty() {
            return None;
        }
        let ident = self.create_text_node(Kind::Identifier, &identifier);
        self.add_substitution(Some(ident));
        Some(ident)
    }

    fn demangle_operator_identifier(&mut self) -> NodePointer {
        let ident = self.pop_node_kind(Kind::Identifier)?;

        const OP_CHAR_TABLE: &[u8; 26] = b"& @/= >    <*!|+?%-~   ^ .";

        let mut op_str = Vec::new();
        for &c in self.f.text(ident) {
            if c >= 0x80 {
                // Pass through Unicode characters.
                op_str.push(c);
                continue;
            }
            if !is_lower_letter(c) {
                return None;
            }
            let o = OP_CHAR_TABLE[usize::from(c - b'a')];
            if o == b' ' {
                return None;
            }
            op_str.push(o);
        }
        match self.next_char() {
            b'i' => Some(self.create_text_node(Kind::InfixOperator, &op_str)),
            b'p' => Some(self.create_text_node(Kind::PrefixOperator, &op_str)),
            b'P' => Some(self.create_text_node(Kind::PostfixOperator, &op_str)),
            _ => None,
        }
    }

    fn demangle_local_identifier(&mut self) -> NodePointer {
        if self.next_if(b'L') {
            let discriminator = self.pop_node_kind(Kind::Identifier);
            let name = self.pop_node_if(is_decl_name);
            return self.create_with_children(Kind::PrivateDeclName, &[discriminator, name]);
        }
        if self.next_if(b'l') {
            let discriminator = self.pop_node_kind(Kind::Identifier);
            return self.create_with_child(Kind::PrivateDeclName, discriminator);
        }
        let peek = self.peek_char();
        if (b'a'..=b'j').contains(&peek) || (b'A'..=b'J').contains(&peek) {
            let related_entity_kind = self.next_char();
            let kind_nd = self.create_text_node(Kind::Identifier, &[related_entity_kind]);
            let name = self.pop_node();
            let result = self.create_node(Kind::RelatedEntityDeclName);
            self.add_child(Some(result), Some(kind_nd));
            return self.add_child(Some(result), name);
        }
        let discriminator = self.demangle_index_as_node();
        let name = self.pop_node_if(is_decl_name);
        self.create_with_children(Kind::LocalDeclName, &[discriminator, name])
    }

    fn pop_module(&mut self) -> NodePointer {
        if let Some(ident) = self.pop_node_kind(Kind::Identifier) {
            return self.change_kind(Some(ident), Kind::Module);
        }
        self.pop_node_kind(Kind::Module)
    }

    fn pop_context(&mut self) -> NodePointer {
        if let Some(module) = self.pop_module() {
            return Some(module);
        }
        if let Some(ty) = self.pop_node_kind(Kind::Type) {
            if self.f.num_children(ty) != 1 {
                return None;
            }
            let child = self.f.first_child(ty)?;
            if !is_context(self.kind(child)) {
                return None;
            }
            return Some(child);
        }
        self.pop_node_if(is_context)
    }

    fn pop_type_and_get_child(&mut self) -> NodePointer {
        let ty = self.pop_node_kind(Kind::Type)?;
        if self.f.num_children(ty) != 1 {
            return None;
        }
        self.f.first_child(ty)
    }

    fn pop_type_and_get_any_generic(&mut self) -> NodePointer {
        let child = self.pop_type_and_get_child()?;
        is_any_generic(self.kind(child)).then_some(child)
    }

    fn demangle_builtin_type(&mut self) -> NodePointer {
        // A very conservative upper bound.
        const MAX_TYPE_SIZE: i32 = 4096;
        let named = |name: &str| (Kind::BuiltinTypeName, name.as_bytes().to_vec());
        let (kind, name): (Kind, Vec<u8>) = match self.next_char() {
            b'A' => named("Builtin.ImplicitActor"),
            b'b' => named("Builtin.BridgeObject"),
            b'B' => named("Builtin.UnsafeValueBuffer"),
            b'e' => named("Builtin.Executor"),
            b'f' => {
                let size = self.demangle_index() - 1;
                if size <= 0 || size > MAX_TYPE_SIZE {
                    return None;
                }
                (Kind::BuiltinTypeName, format!("Builtin.FPIEEE{size}").into_bytes())
            }
            b'i' => {
                let size = self.demangle_index() - 1;
                if size <= 0 || size > MAX_TYPE_SIZE {
                    return None;
                }
                (Kind::BuiltinTypeName, format!("Builtin.Int{size}").into_bytes())
            }
            b'I' => named("Builtin.IntLiteral"),
            b'v' => {
                let elts = self.demangle_index() - 1;
                if elts <= 0 || elts > MAX_TYPE_SIZE {
                    return None;
                }
                let elt_type = self.pop_type_and_get_child()?;
                if self.kind(elt_type) != Kind::BuiltinTypeName
                    || !self.f.text(elt_type).starts_with(BUILTIN_TYPE_NAME_PREFIX)
                {
                    return None;
                }
                let mut name = format!("Builtin.Vec{elts}x").into_bytes();
                name.extend_from_slice(self.f.text(elt_type).get(BUILTIN_TYPE_NAME_PREFIX.len()..).unwrap_or(&[]));
                (Kind::BuiltinTypeName, name)
            }
            b'V' => {
                let element = self.pop_node_kind(Kind::Type)?;
                let size = self.pop_node_kind(Kind::Type)?;
                let ty = self.create_node(Kind::BuiltinFixedArray);
                self.f.add_child(ty, size);
                self.f.add_child(ty, element);
                return self.create_type(Some(ty));
            }
            b'W' => {
                let referent = self.pop_node_kind(Kind::Type)?;
                let ty = self.create_node(Kind::BuiltinBorrow);
                self.f.add_child(ty, referent);
                return self.create_type(Some(ty));
            }
            b'O' => named("Builtin.UnknownObject"),
            b'o' => named("Builtin.NativeObject"),
            b'p' => named("Builtin.RawPointer"),
            b'j' => named("Builtin.Job"),
            b'D' => named("Builtin.DefaultActorStorage"),
            b'd' => named("Builtin.NonDefaultDistributedActorStorage"),
            b'c' => named("Builtin.RawUnsafeContinuation"),
            b't' => named("Builtin.SILToken"),
            b'w' => named("Builtin.Word"),
            b'P' => named("Builtin.PackIndex"),
            b'T' => {
                let ty = self.create_node(Kind::BuiltinTupleType);
                return self.create_type(Some(ty));
            }
            _ => return None,
        };
        let ty = self.create_text_node(kind, &name);
        self.create_type(Some(ty))
    }

    fn demangle_any_generic_type(&mut self, kind: Kind) -> NodePointer {
        let name = self.pop_node_if(is_decl_name);
        let ctx = self.pop_context();
        let nominal = self.create_with_children(kind, &[ctx, name]);
        let nty = self.create_type(nominal);
        self.add_substitution(nty);
        nty
    }

    fn demangle_extension_context(&mut self) -> NodePointer {
        let gen_sig = self.pop_node_kind(Kind::DependentGenericSignature);
        let module = self.pop_module();
        let ty = self.pop_type_and_get_any_generic();
        let ext = self.create_with_children(Kind::Extension, &[module, ty]);
        if gen_sig.is_some() {
            return self.add_child(ext, gen_sig);
        }
        ext
    }

    /// `setParentForOpaqueReturnTypeNodes`: associate any `OpaqueReturnType` nodes with the declaration whose
    /// opaque return type they refer back to. The C++ records the parent's remangling; the printer never shows
    /// it, so the parent node is left empty here. Iterative, and visits each shared node once.
    fn set_parent_for_opaque_return_type_nodes(
        &mut self,
        parent: NodePointer,
        visited_node: NodePointer,
    ) -> NodePointer {
        let (parent, visited_node) = (parent?, visited_node?);
        let mut seen = std::collections::HashSet::new();
        let mut work = vec![visited_node];
        while let Some(node) = work.pop() {
            if !seen.insert(node) {
                continue;
            }
            match self.kind(node) {
                Kind::OpaqueReturnType => {
                    // If this node is not already parented, parent it.
                    if self.kind_of(self.f.last_child(node)) == Some(Kind::OpaqueReturnTypeParent) {
                        continue;
                    }
                    let parent_id = self.create_text_node(Kind::OpaqueReturnTypeParent, b"");
                    self.f.add_child(node, parent_id);
                }
                // A node that may in turn define its own opaque return type stops the walk: opaque return type
                // nodes underneath refer to the nested declaration.
                Kind::Function | Kind::Variable | Kind::Subscript => {}
                _ => work.extend(self.f.children(node).iter().rev()),
            }
        }
        Some(parent)
    }

    fn demangle_plain_function(&mut self) -> NodePointer {
        let gen_sig = self.pop_node_kind(Kind::DependentGenericSignature);
        let mut ty = self.pop_function_type(Kind::FunctionType, false);
        let label_list = self.pop_function_param_labels(ty);

        if gen_sig.is_some() {
            let generic = self.create_with_children(Kind::DependentGenericType, &[gen_sig, ty]);
            ty = self.create_type(generic);
        }

        let name = self.pop_node_if(is_decl_name);
        let ctx = self.pop_context();

        let result = if label_list.is_some() {
            self.create_with_children(Kind::Function, &[ctx, name, label_list, ty])
        } else {
            self.create_with_children(Kind::Function, &[ctx, name, ty])
        };
        self.set_parent_for_opaque_return_type_nodes(result, ty)
    }

    fn pop_function_type(&mut self, kind: Kind, has_clang_type: bool) -> NodePointer {
        let func_type = self.create_node(kind);

        // Demangle a C function type if the function node kind says that one follows.
        let clang_type = if has_clang_type { self.demangle_clang_type() } else { None };
        self.add_child(Some(func_type), clang_type);

        // The components of function-signature, popped in the reverse of the order they're mangled.

        // sending-result?
        let sending = self.pop_node_kind(Kind::SendingResultFunctionType);
        self.add_child(Some(func_type), sending);

        // function-isolation?
        let isolation = self.pop_node_if(|kind| {
            matches!(
                kind,
                Kind::GlobalActorFunctionType | Kind::IsolatedAnyFunctionType | Kind::NonIsolatedCallerFunctionType
            )
        });
        self.add_child(Some(func_type), isolation);

        // differentiable?
        let differentiable = self.pop_node_kind(Kind::DifferentiableFunctionType);
        self.add_child(Some(func_type), differentiable);

        // throws?
        let throws = self.pop_node_if(|kind| matches!(kind, Kind::ThrowsAnnotation | Kind::TypedThrowsAnnotation));
        self.add_child(Some(func_type), throws);

        // sendable?
        let sendable = self.pop_node_kind(Kind::ConcurrentFunctionType);
        self.add_child(Some(func_type), sendable);

        // async?
        let async_annotation = self.pop_node_kind(Kind::AsyncAnnotation);
        self.add_child(Some(func_type), async_annotation);

        // params-type
        let params = self.pop_function_params(Kind::ArgumentTuple);
        let func_type = self.add_child(Some(func_type), params);

        // result-type
        let result = self.pop_function_params(Kind::ReturnType);
        let func_type = self.add_child(func_type, result);

        self.create_type(func_type)
    }

    fn pop_function_params(&mut self, kind: Kind) -> NodePointer {
        let params_type = if self.pop_node_kind(Kind::EmptyList).is_some() {
            let tuple = self.create_node(Kind::Tuple);
            self.create_type(Some(tuple))
        } else {
            self.pop_node_kind(Kind::Type)
        };
        self.create_with_child(kind, params_type)
    }

    fn pop_function_param_labels(&mut self, ty: NodePointer) -> NodePointer {
        if !self.is_old_function_type_mangling && self.pop_node_kind(Kind::EmptyList).is_some() {
            return Some(self.create_node(Kind::LabelList));
        }

        let ty = ty?;
        if self.kind(ty) != Kind::Type {
            return None;
        }

        let mut func_type = self.f.first_child(ty)?;
        if self.kind(func_type) == Kind::DependentGenericType {
            func_type = self.f.child(func_type, 1).and_then(|ty| self.f.first_child(ty))?;
        }

        if !matches!(self.kind(func_type), Kind::FunctionType | Kind::NoEscapeFunctionType) {
            return None;
        }

        let mut first_child_idx = 0;
        for expected in [
            &[Kind::SendingResultFunctionType][..],
            &[Kind::GlobalActorFunctionType],
            &[Kind::IsolatedAnyFunctionType],
            &[Kind::NonIsolatedCallerFunctionType],
            &[Kind::DifferentiableFunctionType],
            &[Kind::ThrowsAnnotation, Kind::TypedThrowsAnnotation],
            &[Kind::ConcurrentFunctionType],
            &[Kind::AsyncAnnotation],
        ] {
            let kind = self.kind_of(self.f.child(func_type, first_child_idx))?;
            if expected.contains(&kind) {
                first_child_idx += 1;
            }
        }
        let parameter_type = self.f.child(func_type, first_child_idx)?;
        if self.kind(parameter_type) != Kind::ArgumentTuple {
            return None;
        }

        let params_type = self.f.first_child(parameter_type)?;
        if self.kind(params_type) != Kind::Type {
            return None;
        }
        let params = self.f.first_child(params_type)?;
        let num_params = if self.kind(params) == Kind::Tuple { self.f.num_children(params) } else { 1 };

        if num_params == 0 {
            return None;
        }

        let label_list = self.create_node(Kind::LabelList);
        let tuple = params;

        if self.is_old_function_type_mangling && self.kind(tuple) != Kind::Tuple {
            return Some(label_list);
        }

        let mut has_labels = false;
        for i in 0..num_params {
            let label = if self.is_old_function_type_mangling {
                // Old-style function type mangling has labels as part of the argument.
                let param = self.f.child(tuple, i)?;
                let found = self
                    .f
                    .children(param)
                    .iter()
                    .position(|&child| self.kind(child) == Kind::TupleElementName)
                    .and_then(|position| Some((position, self.f.child(param, position)?)));
                if let Some((position, label)) = found {
                    self.f.remove_child_at(param, position);
                    let text = self.f.text(label).to_vec();
                    Some(self.create_text_node(Kind::Identifier, &text))
                } else {
                    Some(self.create_node(Kind::FirstElementMarker))
                }
            } else {
                self.pop_node()
            };

            let label = label?;
            let label_kind = self.kind(label);
            if label_kind != Kind::Identifier && label_kind != Kind::FirstElementMarker {
                return None;
            }

            self.f.add_child(label_list, label);
            has_labels |= label_kind != Kind::FirstElementMarker;
        }

        // Old style label mangling can produce label list without actual labels, we need to support that case
        // specifically.
        if !has_labels {
            return Some(self.create_node(Kind::LabelList));
        }

        if !self.is_old_function_type_mangling {
            self.f.reverse_children(label_list, 0);
        }

        Some(label_list)
    }

    /// The shared loop of `popTuple`, `popPack`, `popSILPack` and `popTypeList`: pops `Type` nodes until a
    /// `FirstElementMarker`, unless an `EmptyList` comes first, and adds them to `root` in mangling order.
    fn pop_type_elements(&mut self, root: NodeId) -> Option<()> {
        if self.pop_node_kind(Kind::EmptyList).is_none() {
            loop {
                let first_elem = self.pop_node_kind(Kind::FirstElementMarker).is_some();
                let ty = self.pop_node_kind(Kind::Type)?;
                self.f.add_child(root, ty);
                if first_elem {
                    break;
                }
            }
            self.f.reverse_children(root, 0);
        }
        Some(())
    }

    fn pop_tuple(&mut self) -> NodePointer {
        let root = self.create_node(Kind::Tuple);

        if self.pop_node_kind(Kind::EmptyList).is_none() {
            loop {
                let first_elem = self.pop_node_kind(Kind::FirstElementMarker).is_some();
                let tuple_elmt = self.create_node(Kind::TupleElement);
                let variadic = self.pop_node_kind(Kind::VariadicMarker);
                self.add_child(Some(tuple_elmt), variadic);
                if let Some(ident) = self.pop_node_kind(Kind::Identifier) {
                    let text = self.f.text(ident).to_vec();
                    let name = self.create_text_node(Kind::TupleElementName, &text);
                    self.f.add_child(tuple_elmt, name);
                }
                let ty = self.pop_node_kind(Kind::Type)?;
                self.f.add_child(tuple_elmt, ty);
                self.f.add_child(root, tuple_elmt);
                if first_elem {
                    break;
                }
            }
            self.f.reverse_children(root, 0);
        }
        self.create_type(Some(root))
    }

    fn pop_pack(&mut self) -> NodePointer {
        let root = self.create_node(Kind::Pack);
        self.pop_type_elements(root)?;
        self.create_type(Some(root))
    }

    fn pop_sil_pack(&mut self) -> NodePointer {
        let root = match self.next_char() {
            b'd' => self.create_node(Kind::SILPackDirect),
            b'i' => self.create_node(Kind::SILPackIndirect),
            _ => return None,
        };
        self.pop_type_elements(root)?;
        self.create_type(Some(root))
    }

    fn pop_type_list(&mut self) -> NodePointer {
        let root = self.create_node(Kind::TypeList);
        self.pop_type_elements(root)?;
        Some(root)
    }

    fn pop_protocol(&mut self) -> NodePointer {
        if let Some(ty) = self.pop_node_kind(Kind::Type) {
            if self.f.num_children(ty) < 1 {
                return None;
            }
            if !is_protocol_node_in(&self.f, Some(ty)) {
                return None;
            }
            return Some(ty);
        }

        if let Some(symbolic_ref) = self.pop_node_kind(Kind::ProtocolSymbolicReference) {
            return Some(symbolic_ref);
        } else if let Some(symbolic_ref) = self.pop_node_kind(Kind::ObjectiveCProtocolSymbolicReference) {
            return Some(symbolic_ref);
        }

        let name = self.pop_node_if(is_decl_name);
        let ctx = self.pop_context();
        let proto = self.create_with_children(Kind::Protocol, &[ctx, name]);
        self.create_type(proto)
    }

    fn pop_any_protocol_conformance_list(&mut self) -> NodePointer {
        let conformance_list = self.create_node(Kind::AnyProtocolConformanceList);
        if self.pop_node_kind(Kind::EmptyList).is_none() {
            loop {
                let first_elem = self.pop_node_kind(Kind::FirstElementMarker).is_some();
                let any_conformance = self.pop_any_protocol_conformance()?;
                self.f.add_child(conformance_list, any_conformance);
                if first_elem {
                    break;
                }
            }
            self.f.reverse_children(conformance_list, 0);
        }
        Some(conformance_list)
    }

    fn pop_any_protocol_conformance(&mut self) -> NodePointer {
        self.pop_node_if(|kind| {
            matches!(
                kind,
                Kind::ConcreteProtocolConformance
                    | Kind::PackProtocolConformance
                    | Kind::DependentProtocolConformanceRoot
                    | Kind::DependentProtocolConformanceInherited
                    | Kind::DependentProtocolConformanceAssociated
                    | Kind::DependentProtocolConformanceOpaque
            )
        })
    }

    fn demangle_retroactive_protocol_conformance_ref(&mut self) -> NodePointer {
        let module = self.pop_module();
        let proto = self.pop_protocol();
        self.create_with_children(Kind::ProtocolConformanceRefInOtherModule, &[proto, module])
    }

    fn demangle_concrete_protocol_conformance(&mut self) -> NodePointer {
        let conditional_conformance_list = self.pop_any_protocol_conformance_list();

        let mut conformance_ref = self.pop_node_kind(Kind::ProtocolConformanceRefInTypeModule);
        if conformance_ref.is_none() {
            conformance_ref = self.pop_node_kind(Kind::ProtocolConformanceRefInProtocolModule);
        }
        if conformance_ref.is_none() {
            conformance_ref = self.demangle_retroactive_protocol_conformance_ref();
        }

        let ty = self.pop_node_kind(Kind::Type);
        self.create_with_children(
            Kind::ConcreteProtocolConformance,
            &[ty, conformance_ref, conditional_conformance_list],
        )
    }

    fn demangle_pack_protocol_conformance(&mut self) -> NodePointer {
        let pattern_conformance_list = self.pop_any_protocol_conformance_list();
        self.create_with_child(Kind::PackProtocolConformance, pattern_conformance_list)
    }

    fn pop_dependent_protocol_conformance(&mut self) -> NodePointer {
        self.pop_node_if(|kind| {
            matches!(
                kind,
                Kind::DependentProtocolConformanceRoot
                    | Kind::DependentProtocolConformanceInherited
                    | Kind::DependentProtocolConformanceAssociated
            )
        })
    }

    fn demangle_dependent_protocol_conformance_root(&mut self) -> NodePointer {
        let index = self.demangle_dependent_conformance_index();
        let protocol = self.pop_protocol();
        let dependent_type = self.pop_node_kind(Kind::Type);
        self.create_with_children(Kind::DependentProtocolConformanceRoot, &[dependent_type, protocol, index])
    }

    fn demangle_dependent_protocol_conformance_inherited(&mut self) -> NodePointer {
        let index = self.demangle_dependent_conformance_index();
        let protocol = self.pop_protocol();
        let nested = self.pop_dependent_protocol_conformance();
        self.create_with_children(Kind::DependentProtocolConformanceInherited, &[nested, protocol, index])
    }

    fn pop_dependent_associated_conformance(&mut self) -> NodePointer {
        let protocol = self.pop_protocol();
        let dependent_type = self.pop_node_kind(Kind::Type);
        self.create_with_children(Kind::DependentAssociatedConformance, &[dependent_type, protocol])
    }

    fn demangle_dependent_protocol_conformance_associated(&mut self) -> NodePointer {
        let index = self.demangle_dependent_conformance_index();
        let associated_conformance = self.pop_dependent_associated_conformance();
        let nested = self.pop_dependent_protocol_conformance();
        self.create_with_children(
            Kind::DependentProtocolConformanceAssociated,
            &[nested, associated_conformance, index],
        )
    }

    fn demangle_dependent_conformance_index(&mut self) -> NodePointer {
        let index = self.demangle_index();
        // index < 0 indicates a demangling error.
        // index == 0 is ill-formed by the (originally buggy) use of this production.
        if index <= 0 {
            return None;
        }
        // index == 1 indicates an unknown index.
        if index == 1 {
            return Some(self.create_node(Kind::UnknownIndex));
        }
        // Remove the index adjustment.
        Some(self.create_index_node(Kind::Index, index_from_int(index - 2)))
    }

    fn demangle_dependent_protocol_conformance_opaque(&mut self) -> NodePointer {
        let ty = self.pop_node_kind(Kind::Type);
        let conformance = self.pop_dependent_protocol_conformance();
        self.create_with_children(Kind::DependentProtocolConformanceOpaque, &[conformance, ty])
    }

    fn demangle_retroactive_conformance(&mut self) -> NodePointer {
        let index = self.demangle_index_as_node();
        let conformance = self.pop_any_protocol_conformance();
        self.create_with_children(Kind::RetroactiveConformance, &[index, conformance])
    }

    fn pop_retroactive_conformances(&mut self) -> NodePointer {
        let mut conformances_node: NodePointer = None;
        while let Some(conformance) = self.pop_node_kind(Kind::RetroactiveConformance) {
            let node = *conformances_node.get_or_insert_with(|| self.f.create_node(Kind::TypeList));
            self.f.add_child(node, conformance);
        }
        if let Some(node) = conformances_node {
            self.f.reverse_children(node, 0);
        }
        conformances_node
    }

    /// `demangleBoundGenerics`: `None` where the C++ returns false.
    fn demangle_bound_generics(&mut self) -> Option<(Vec<NodeId>, NodePointer)> {
        let retroactive_conformances = self.pop_retroactive_conformances();
        let mut type_list_list = Vec::with_capacity(4);
        loop {
            let t_list = self.create_node(Kind::TypeList);
            type_list_list.push(t_list);
            while let Some(ty) = self.pop_node_kind(Kind::Type) {
                self.f.add_child(t_list, ty);
            }
            self.f.reverse_children(t_list, 0);

            if self.pop_node_kind(Kind::EmptyList).is_some() {
                break;
            }
            self.pop_node_kind(Kind::FirstElementMarker)?;
        }
        Some((type_list_list, retroactive_conformances))
    }

    fn demangle_bound_generic_type(&mut self) -> NodePointer {
        let (type_list_list, retroactive_conformances) = self.demangle_bound_generics()?;

        let nominal = self.pop_type_and_get_any_generic()?;
        let bound_node = self.demangle_bound_generic_args(Some(nominal), &type_list_list, 0, 0)?;
        self.add_child(Some(bound_node), retroactive_conformances);
        let nty = self.create_type(Some(bound_node));
        self.add_substitution(nty);
        nty
    }

    fn demangle_bound_generic_args(
        &mut self,
        nominal: NodePointer,
        type_lists: &[NodeId],
        mut type_list_idx: usize,
        depth: usize,
    ) -> NodePointer {
        let mut nominal = nominal?;
        if depth > MAX_BOUND_GENERIC_DEPTH {
            return None;
        }

        if type_list_idx >= type_lists.len() {
            return None;
        }

        // Associate a context symbolic reference with all remaining generic arguments.
        if matches!(self.kind(nominal), Kind::TypeSymbolicReference | Kind::ProtocolSymbolicReference) {
            let remaining_type_list = self.create_node(Kind::TypeList);
            for &list in type_lists.get(type_list_idx..).unwrap_or(&[]).iter().rev() {
                for child in self.f.children(list).to_vec() {
                    self.f.add_child(remaining_type_list, child);
                }
            }
            let ty = self.create_type(Some(nominal));
            return self.create_with_children(Kind::BoundGenericOtherNominalType, &[ty, Some(remaining_type_list)]);
        }

        // Generic arguments for the outermost type come first.
        let context = self.f.first_child(nominal)?;

        let consumes_generic_args = node_consumes_generic_args(self.kind(nominal));

        let args = *type_lists.get(type_list_idx)?;

        if consumes_generic_args {
            type_list_idx += 1;
        }

        if type_list_idx < type_lists.len() {
            let bound_parent = if self.kind(context) == Kind::Extension {
                let extended = self.f.child(context, 1);
                let bound_parent = self.demangle_bound_generic_args(extended, type_lists, type_list_idx, depth + 1);
                let module = self.f.first_child(context);
                let mut bound_parent = self.create_with_children(Kind::Extension, &[module, bound_parent]);
                if self.f.num_children(context) == 3 {
                    // Add the generic signature of the extension context.
                    let signature = self.f.child(context, 2);
                    bound_parent = self.add_child(bound_parent, signature);
                }
                bound_parent
            } else {
                self.demangle_bound_generic_args(Some(context), type_lists, type_list_idx, depth + 1)
            };
            // Rebuild this type with the new parent type, which may have had its generic arguments applied.
            let nominal_kind = self.kind(nominal);
            let new_nominal = self.create_with_child(nominal_kind, bound_parent)?;

            // Append remaining children of the origin nominal.
            for child in self.f.children(nominal).iter().skip(1).copied().collect::<Vec<_>>() {
                self.f.add_child(new_nominal, child);
            }
            nominal = new_nominal;
        }
        if !consumes_generic_args {
            return Some(nominal);
        }

        // If there were no arguments at this level there is nothing left to do.
        if self.f.num_children(args) == 0 {
            return Some(nominal);
        }

        let kind = match self.kind(nominal) {
            Kind::Class => Kind::BoundGenericClass,
            Kind::Structure => Kind::BoundGenericStructure,
            Kind::Enum => Kind::BoundGenericEnum,
            Kind::Protocol => Kind::BoundGenericProtocol,
            Kind::OtherNominalType => Kind::BoundGenericOtherNominalType,
            Kind::TypeAlias => Kind::BoundGenericTypeAlias,
            Kind::Function | Kind::Constructor => {
                // Well, not really a nominal type.
                return self.create_with_children(Kind::BoundGenericFunction, &[Some(nominal), Some(args)]);
            }
            _ => return None,
        };
        let ty = self.create_type(Some(nominal));
        self.create_with_children(kind, &[ty, Some(args)])
    }

    fn demangle_impl_param_convention(&mut self, conv_kind: Kind) -> NodePointer {
        let attr: &[u8] = match self.next_char() {
            b'i' => b"@in",
            b'c' => b"@in_constant",
            b'l' => b"@inout",
            b'b' => b"@inout_aliasable",
            b'n' => b"@in_guaranteed",
            b'X' => b"@in_cxx",
            b'x' => b"@owned",
            b'g' => b"@guaranteed",
            b'e' => b"@deallocating",
            b'y' => b"@unowned",
            b'v' => b"@pack_owned",
            b'p' => b"@pack_guaranteed",
            b'm' => b"@pack_inout",
            _ => {
                self.push_back();
                return None;
            }
        };
        let convention = self.create_text_node(Kind::ImplConvention, attr);
        self.create_with_child(conv_kind, Some(convention))
    }

    fn demangle_impl_result_convention(&mut self, conv_kind: Kind) -> NodePointer {
        let attr: &[u8] = match self.next_char() {
            b'r' => b"@out",
            b'o' => b"@owned",
            b'd' => b"@unowned",
            b'u' => b"@unowned_inner_pointer",
            b'a' => b"@autoreleased",
            b'k' => b"@pack_out",
            b'l' => b"@guaranteed_address",
            b'g' => b"@guaranteed",
            b'm' => b"@inout",
            _ => {
                self.push_back();
                return None;
            }
        };
        let convention = self.create_text_node(Kind::ImplConvention, attr);
        self.create_with_child(conv_kind, Some(convention))
    }

    fn demangle_impl_parameter_sending(&mut self) -> NodePointer {
        if !self.next_if(b'T') {
            return None;
        }
        Some(self.create_text_node(Kind::ImplParameterSending, b"sending"))
    }

    fn demangle_impl_parameter_isolated(&mut self) -> NodePointer {
        if !self.next_if(b'I') {
            return None;
        }
        Some(self.create_text_node(Kind::ImplParameterIsolated, b"isolated"))
    }

    fn demangle_impl_parameter_implicit_leading(&mut self) -> NodePointer {
        if !self.next_if(b'L') {
            return None;
        }
        Some(self.create_text_node(Kind::ImplParameterImplicitLeading, b"sil_implicit_leading_param"))
    }

    fn demangle_impl_parameter_result_differentiability(&mut self) -> NodePointer {
        // Empty string represents default differentiability.
        let attr: &[u8] = if self.next_if(b'w') { b"@noDerivative" } else { b"" };
        Some(self.create_text_node(Kind::ImplParameterResultDifferentiability, attr))
    }

    fn demangle_clang_type(&mut self) -> NodePointer {
        let num_chars = usize::try_from(self.demangle_natural()).ok().filter(|&n| n > 0)?;
        let end = self.pos.checked_add(num_chars)?;
        let text = self.text;
        let mangled_clang_type = text.get(self.pos..end)?;
        self.pos = end;
        Some(self.create_text_node(Kind::ClangType, mangled_clang_type))
    }

    fn demangle_impl_function_type(&mut self) -> NodePointer {
        let ty = self.create_node(Kind::ImplFunctionType);

        if self.next_if(b's') {
            let (substitutions, substitution_retro_conformances) = self.demangle_bound_generics()?;
            let sig = self.pop_node_kind(Kind::DependentGenericSignature)?;
            let subs_node = self.create_node(Kind::ImplPatternSubstitutions);
            self.f.add_child(subs_node, sig);
            self.f.add_child(subs_node, *substitutions.first()?);
            if let Some(conformances) = substitution_retro_conformances {
                self.f.add_child(subs_node, conformances);
            }
            self.f.add_child(ty, subs_node);
        }

        if self.next_if(b'I') {
            let (substitutions, substitution_retro_conformances) = self.demangle_bound_generics()?;
            let subs_node = self.create_node(Kind::ImplInvocationSubstitutions);
            if substitutions.len() != 1 {
                return None;
            }
            self.f.add_child(subs_node, *substitutions.first()?);
            if let Some(conformances) = substitution_retro_conformances {
                self.f.add_child(subs_node, conformances);
            }
            self.f.add_child(ty, subs_node);
        }

        let mut gen_sig = self.pop_node_kind(Kind::DependentGenericSignature);
        if gen_sig.is_some() && self.next_if(b'P') {
            gen_sig = self.change_kind(gen_sig, Kind::DependentPseudogenericSignature);
        }

        if self.next_if(b'e') {
            let node = self.create_node(Kind::ImplEscaping);
            self.f.add_child(ty, node);
        }

        if self.next_if(b'A') {
            let node = self.create_node(Kind::ImplErasedIsolation);
            self.f.add_child(ty, node);
        }

        if self.next_if(b'N') {
            let node = self.create_node(Kind::ImplNonisolatedNonsendingIsolation);
            self.f.add_child(ty, node);
        }

        if matches!(self.peek_char(), b'd' | b'l' | b'f' | b'r') {
            let kind = self.next_char();
            let node = self.create_index_node(Kind::ImplDifferentiabilityKind, u64::from(kind));
            self.f.add_child(ty, node);
        }

        let c_attr: &[u8] = match self.next_char() {
            b'y' => b"@callee_unowned",
            b'g' => b"@callee_guaranteed",
            b'x' => b"@callee_owned",
            b't' => b"@convention(thin)",
            _ => return None,
        };
        let node = self.create_text_node(Kind::ImplConvention, c_attr);
        self.f.add_child(ty, node);

        let mut f_conv: Option<&[u8]> = None;
        let mut has_clang_type = false;
        match self.next_char() {
            b'B' => f_conv = Some(b"block"),
            b'C' => f_conv = Some(b"c"),
            b'z' => match self.next_char() {
                b'B' => {
                    has_clang_type = true;
                    f_conv = Some(b"block");
                }
                b'C' => {
                    has_clang_type = true;
                    f_conv = Some(b"c");
                }
                _ => {
                    self.push_back();
                    self.push_back();
                }
            },
            b'M' => f_conv = Some(b"method"),
            b'O' => f_conv = Some(b"objc_method"),
            b'K' => f_conv = Some(b"closure"),
            b'W' => f_conv = Some(b"witness_method"),
            _ => self.push_back(),
        }
        if let Some(f_conv) = f_conv {
            let f_attr_node = self.create_node(Kind::ImplFunctionConvention);
            let name = self.create_text_node(Kind::ImplFunctionConventionName, f_conv);
            self.f.add_child(f_attr_node, name);
            if has_clang_type {
                let clang_type = self.demangle_clang_type();
                self.add_child(Some(f_attr_node), clang_type);
            }
            self.f.add_child(ty, f_attr_node);
        }

        let coro_attr: Option<&[u8]> = if self.next_if(b'A') {
            Some(b"yield_once")
        } else if self.next_if(b'I') {
            Some(b"yield_once_2")
        } else if self.next_if(b'G') {
            Some(b"yield_many")
        } else {
            None
        };
        if let Some(coro_attr) = coro_attr {
            let node = self.create_text_node(Kind::ImplCoroutineKind, coro_attr);
            self.f.add_child(ty, node);
        }

        if self.next_if(b'h') {
            let node = self.create_text_node(Kind::ImplFunctionAttribute, b"@Sendable");
            self.f.add_child(ty, node);
        }

        if self.next_if(b'H') {
            let node = self.create_text_node(Kind::ImplFunctionAttribute, b"@async");
            self.f.add_child(ty, node);
        }

        if self.next_if(b'T') {
            let node = self.create_node(Kind::ImplSendingResult);
            self.f.add_child(ty, node);
        }

        self.add_child(Some(ty), gen_sig);

        let mut num_types_to_add = 0usize;
        while let Some(param) = self.demangle_impl_param_convention(Kind::ImplParameter) {
            self.f.add_child(ty, param);
            if let Some(diff) = self.demangle_impl_parameter_result_differentiability() {
                self.f.add_child(param, diff);
            }
            if let Some(sending) = self.demangle_impl_parameter_sending() {
                self.f.add_child(param, sending);
            }
            if let Some(isolated) = self.demangle_impl_parameter_isolated() {
                self.f.add_child(param, isolated);
            }
            if let Some(implicit_leading) = self.demangle_impl_parameter_implicit_leading() {
                self.f.add_child(param, implicit_leading);
            }
            num_types_to_add += 1;
        }

        while let Some(result) = self.demangle_impl_result_convention(Kind::ImplResult) {
            self.f.add_child(ty, result);
            if let Some(diff) = self.demangle_impl_parameter_result_differentiability() {
                self.f.add_child(result, diff);
            }
            num_types_to_add += 1;
        }
        while self.next_if(b'Y') {
            let yield_result = self.demangle_impl_param_convention(Kind::ImplYield)?;
            self.f.add_child(ty, yield_result);
            num_types_to_add += 1;
        }
        if self.next_if(b'z') {
            let error_result = self.demangle_impl_result_convention(Kind::ImplErrorResult)?;
            self.f.add_child(ty, error_result);
            num_types_to_add += 1;
        }
        if !self.next_if(b'_') {
            return None;
        }

        for idx in 0..num_types_to_add {
            let conv_ty = self.pop_node_kind(Kind::Type)?;
            let position = self.f.num_children(ty).checked_sub(idx + 1)?;
            let target = self.f.child(ty, position)?;
            self.f.add_child(target, conv_ty);
        }

        self.create_type(Some(ty))
    }

    fn demangle_metatype(&mut self) -> NodePointer {
        match self.next_char() {
            b'a' => self.create_with_popped_type(Kind::TypeMetadataAccessFunction),
            b'A' => {
                let conformance = self.pop_protocol_conformance();
                self.create_with_child(Kind::ReflectionMetadataAssocTypeDescriptor, conformance)
            }
            b'b' => self.create_with_popped_type(Kind::CanonicalSpecializedGenericTypeMetadataAccessFunction),
            b'B' => self.create_with_popped_type(Kind::ReflectionMetadataBuiltinDescriptor),
            b'c' => {
                let conformance = self.pop_protocol_conformance();
                self.create_with_child(Kind::ProtocolConformanceDescriptor, conformance)
            }
            b'C' => {
                let ty = self.pop_node_kind(Kind::Type)?;
                let child = self.f.child(ty, 0)?;
                if !is_any_generic(self.kind(child)) {
                    return None;
                }
                self.create_with_child(Kind::ReflectionMetadataSuperclassDescriptor, Some(child))
            }
            b'D' => self.create_with_popped_type(Kind::TypeMetadataDemanglingCache),
            // `Md` and `MR` are not in swift-6.4.2-RELEASE's Demangler.cpp, but Apple's Swift 6.4.2 toolchain emits
            // them (demangling cache variables and mangled-name references) and its `swift-demangle` prints them so.
            b'd' => self.create_with_popped_type(Kind::TypeMetadataDemanglingCache),
            b'R' => self.create_with_popped_type(Kind::TypeMetadataMangledNameRef),
            b'f' => self.create_with_popped_type(Kind::FullTypeMetadata),
            b'F' => self.create_with_popped_type(Kind::ReflectionMetadataFieldDescriptor),
            b'g' => self.create_with_popped_node(Kind::OpaqueTypeDescriptorAccessor),
            b'h' => self.create_with_popped_node(Kind::OpaqueTypeDescriptorAccessorImpl),
            b'i' => self.create_with_popped_type(Kind::TypeMetadataInstantiationFunction),
            b'I' => self.create_with_popped_type(Kind::TypeMetadataInstantiationCache),
            b'j' => self.create_with_popped_node(Kind::OpaqueTypeDescriptorAccessorKey),
            b'J' => self.create_with_popped_node(Kind::NoncanonicalSpecializedGenericTypeMetadataCache),
            b'k' => self.create_with_popped_node(Kind::OpaqueTypeDescriptorAccessorVar),
            b'K' => self.create_with_popped_node(Kind::MetadataInstantiationCache),
            b'l' => self.create_with_popped_type(Kind::TypeMetadataSingletonInitializationCache),
            b'L' => self.create_with_popped_type(Kind::TypeMetadataLazyCache),
            b'm' => self.create_with_popped_type(Kind::Metaclass),
            b'M' => self.create_with_popped_type(Kind::CanonicalSpecializedGenericMetaclass),
            b'n' => self.create_with_popped_type(Kind::NominalTypeDescriptor),
            b'N' => self.create_with_popped_type(Kind::NoncanonicalSpecializedGenericTypeMetadata),
            b'o' => self.create_with_popped_type(Kind::ClassMetadataBaseOffset),
            b'p' => {
                let proto = self.pop_protocol();
                self.create_with_child(Kind::ProtocolDescriptor, proto)
            }
            b'P' => self.create_with_popped_type(Kind::GenericTypeMetadataPattern),
            b'q' => self.create_with_popped_node(Kind::Uniquable),
            b'Q' => self.create_with_popped_node(Kind::OpaqueTypeDescriptor),
            b'r' => self.create_with_popped_type(Kind::TypeMetadataCompletionFunction),
            b's' => self.create_with_popped_type(Kind::ObjCResilientClassStub),
            b'S' => {
                let proto = self.pop_protocol();
                self.create_with_child(Kind::ProtocolSelfConformanceDescriptor, proto)
            }
            b't' => self.create_with_popped_type(Kind::FullObjCResilientClassStub),
            b'u' => self.create_with_popped_type(Kind::MethodLookupFunction),
            b'U' => self.create_with_popped_type(Kind::ObjCMetadataUpdateFunction),
            b'V' => {
                let entity = self.pop_node_if(is_entity);
                self.create_with_child(Kind::PropertyDescriptor, entity)
            }
            b'X' => self.demangle_private_context_descriptor(),
            b'z' => self.create_with_popped_type(Kind::CanonicalPrespecializedGenericTypeCachingOnceToken),
            _ => None,
        }
    }

    /// `createWithChild(kind, popNode())`.
    fn create_with_popped_node(&mut self, kind: Kind) -> NodePointer {
        let node = self.pop_node();
        self.create_with_child(kind, node)
    }

    fn demangle_private_context_descriptor(&mut self) -> NodePointer {
        match self.next_char() {
            b'E' => {
                let extension = self.pop_context()?;
                self.create_with_child(Kind::ExtensionDescriptor, Some(extension))
            }
            b'M' => {
                let module = self.pop_module()?;
                self.create_with_child(Kind::ModuleDescriptor, Some(module))
            }
            b'Y' => {
                let discriminator = self.pop_node()?;
                let context = self.pop_context()?;
                let node = self.create_node(Kind::AnonymousDescriptor);
                self.f.add_child(node, context);
                self.f.add_child(node, discriminator);
                Some(node)
            }
            b'X' => {
                let context = self.pop_context()?;
                self.create_with_child(Kind::AnonymousDescriptor, Some(context))
            }
            b'A' => {
                let path = self.pop_assoc_type_path()?;
                let base = self.pop_node_kind(Kind::Type)?;
                self.create_with_children(Kind::AssociatedTypeGenericParamRef, &[Some(base), Some(path)])
            }
            _ => None,
        }
    }

    fn demangle_archetype(&mut self) -> NodePointer {
        match self.next_char() {
            b'a' => {
                let ident = self.pop_node_kind(Kind::Identifier);
                let arche_ty = self.pop_type_and_get_child();
                let assoc = self.create_with_children(Kind::AssociatedTypeRef, &[arche_ty, ident]);
                let assoc_ty = self.create_type(assoc);
                self.add_substitution(assoc_ty);
                assoc_ty
            }
            b'O' => {
                let defining_context = self.pop_context();
                self.create_with_child(Kind::OpaqueReturnTypeOf, defining_context)
            }
            b'o' => {
                let index = self.demangle_index();
                let (bound_generic_args, retroactive_conformances) = self.demangle_bound_generics()?;
                let name = self.pop_node()?;
                let index_node = self.create_index_node(Kind::Index, index_from_int(index));
                let opaque = self.create_with_children(Kind::OpaqueType, &[Some(name), Some(index_node)])?;
                let bound_generics = self.create_node(Kind::TypeList);
                for &arg in bound_generic_args.iter().rev() {
                    self.f.add_child(bound_generics, arg);
                }
                self.f.add_child(opaque, bound_generics);
                if let Some(conformances) = retroactive_conformances {
                    self.f.add_child(opaque, conformances);
                }
                let opaque_ty = self.create_type(Some(opaque));
                self.add_substitution(opaque_ty);
                opaque_ty
            }
            b'r' => {
                let node = self.create_node(Kind::OpaqueReturnType);
                self.create_type(Some(node))
            }
            b'R' => {
                let ordinal = self.demangle_index();
                if ordinal < 0 {
                    return None;
                }
                let index = self.create_index_node(Kind::OpaqueReturnTypeIndex, index_from_int(ordinal));
                let node = self.create_with_child(Kind::OpaqueReturnType, Some(index));
                self.create_type(node)
            }
            b'x' => {
                let t = self.demangle_associated_type_simple(None);
                self.add_substitution(t);
                t
            }
            b'X' => {
                let t = self.demangle_associated_type_compound(None);
                self.add_substitution(t);
                t
            }
            b'y' => {
                let base = self.demangle_generic_param_index();
                let t = self.demangle_associated_type_simple(base);
                self.add_substitution(t);
                t
            }
            b'Y' => {
                let base = self.demangle_generic_param_index();
                let t = self.demangle_associated_type_compound(base);
                self.add_substitution(t);
                t
            }
            b'z' => {
                let base = self.get_dependent_generic_param_type(0, 0);
                let t = self.demangle_associated_type_simple(base);
                self.add_substitution(t);
                t
            }
            b'Z' => {
                let base = self.get_dependent_generic_param_type(0, 0);
                let t = self.demangle_associated_type_compound(base);
                self.add_substitution(t);
                t
            }
            b'p' => {
                let count_ty = self.pop_type_and_get_child();
                let pattern_ty = self.pop_type_and_get_child();
                let expansion = self.create_with_children(Kind::PackExpansion, &[pattern_ty, count_ty]);
                self.create_type(expansion)
            }
            b'e' => {
                let pack_ty = self.pop_type_and_get_child();
                let level = self.demangle_index();
                if level < 0 {
                    return None;
                }
                let level_node = self.create_index_node(Kind::PackElementLevel, index_from_int(level));
                let element = self.create_with_children(Kind::PackElement, &[pack_ty, Some(level_node)]);
                self.create_type(element)
            }
            b'P' => self.pop_pack(),
            b'S' => self.pop_sil_pack(),
            _ => None,
        }
    }

    fn demangle_associated_type_simple(&mut self, base: NodePointer) -> NodePointer {
        let at_name = self.pop_assoc_type_name();
        let base_ty = if base.is_some() { self.create_type(base) } else { self.pop_node_kind(Kind::Type) };
        let member = self.create_with_children(Kind::DependentMemberType, &[base_ty, at_name]);
        self.create_type(member)
    }

    fn demangle_associated_type_compound(&mut self, base: NodePointer) -> NodePointer {
        let mut assoc_ty_names = Vec::with_capacity(4);
        loop {
            let first_elem = self.pop_node_kind(Kind::FirstElementMarker).is_some();
            let assoc_ty_name = self.pop_assoc_type_name()?;
            assoc_ty_names.push(assoc_ty_name);
            if first_elem {
                break;
            }
        }

        let mut base_ty = if base.is_some() { self.create_type(base) } else { self.pop_node_kind(Kind::Type) };

        while let Some(assoc_ty) = assoc_ty_names.pop() {
            let dep_ty = self.create_node(Kind::DependentMemberType);
            let dep_ty = self.add_child(Some(dep_ty), base_ty);
            let member = self.add_child(dep_ty, Some(assoc_ty));
            base_ty = self.create_type(member);
        }
        base_ty
    }

    fn pop_assoc_type_name(&mut self) -> NodePointer {
        let mut proto = self.pop_node_kind(Kind::Type);
        if proto.is_some() && !is_protocol_node_in(&self.f, proto) {
            return None;
        }

        // If we haven't seen a protocol, check for a symbolic reference.
        if proto.is_none() {
            proto = self.pop_node_kind(Kind::ProtocolSymbolicReference);
        }
        if proto.is_none() {
            proto = self.pop_node_kind(Kind::ObjectiveCProtocolSymbolicReference);
        }

        let id = self.pop_node_kind(Kind::Identifier);
        let assoc_ty = self.create_with_child(Kind::DependentAssociatedTypeRef, id);
        self.add_child(assoc_ty, proto);
        assoc_ty
    }

    fn pop_assoc_type_path(&mut self) -> NodePointer {
        let assoc_type_path = self.create_node(Kind::AssocTypePath);
        loop {
            let first_elem = self.pop_node_kind(Kind::FirstElementMarker).is_some();
            let assoc_ty = self.pop_assoc_type_name()?;
            self.f.add_child(assoc_type_path, assoc_ty);
            if first_elem {
                break;
            }
        }
        self.f.reverse_children(assoc_type_path, 0);
        Some(assoc_type_path)
    }

    fn get_dependent_generic_param_type(&mut self, depth: i32, index: i32) -> NodePointer {
        if depth < 0 || index < 0 {
            return None;
        }
        let param_ty = self.create_node(Kind::DependentGenericParamType);
        let depth = self.create_index_node(Kind::Index, index_from_int(depth));
        let index = self.create_index_node(Kind::Index, index_from_int(index));
        self.f.add_child(param_ty, depth);
        self.f.add_child(param_ty, index);
        Some(param_ty)
    }

    fn demangle_generic_param_index(&mut self) -> NodePointer {
        if self.next_if(b'd') {
            let depth = self.demangle_index().saturating_add(1);
            let index = self.demangle_index();
            return self.get_dependent_generic_param_type(depth, index);
        }
        if self.next_if(b'z') {
            return self.get_dependent_generic_param_type(0, 0);
        }
        if self.next_if(b's') {
            return Some(self.create_node(Kind::ConstrainedExistentialSelf));
        }
        let index = self.demangle_index().saturating_add(1);
        self.get_dependent_generic_param_type(0, index)
    }

    fn pop_protocol_conformance(&mut self) -> NodePointer {
        let gen_sig = self.pop_node_kind(Kind::DependentGenericSignature);
        let module = self.pop_module();
        let proto = self.pop_protocol();
        let mut ty = self.pop_node_kind(Kind::Type);
        let mut ident = None;
        if ty.is_none() {
            // Property behavior conformance
            ident = self.pop_node_kind(Kind::Identifier);
            ty = self.pop_node_kind(Kind::Type);
        }
        if gen_sig.is_some() {
            let generic = self.create_with_children(Kind::DependentGenericType, &[gen_sig, ty]);
            ty = self.create_type(generic);
        }
        let conf = self.create_with_children(Kind::ProtocolConformance, &[ty, proto, module]);
        self.add_child(conf, ident);
        conf
    }

    fn pop_associated_conformance_witness_accessor_subject(&mut self) -> NodePointer {
        if let Some(ty) = self.pop_node_kind(Kind::Type) {
            if is_generic_param_type_in(&self.f, Some(ty)) {
                return Some(ty);
            }
            self.push_node(ty);
        }
        self.pop_assoc_type_path()
    }

    fn demangle_thunk_or_specialization(&mut self) -> NodePointer {
        let c = self.next_char();
        match c {
            // Thunks that are from a thunk inst. We take the TT namespace.
            b'T' => match self.next_char() {
                b'I' => self.create_with_popped_entity(Kind::SILThunkIdentity),
                _ => None,
            },
            b'c' => self.create_with_popped_entity(Kind::CurryThunk),
            b'j' => self.create_with_popped_entity(Kind::DispatchThunk),
            b'q' => self.create_with_popped_entity(Kind::MethodDescriptor),
            b'o' => Some(self.create_node(Kind::ObjCAttribute)),
            b'O' => Some(self.create_node(Kind::NonObjCAttribute)),
            b'D' => Some(self.create_node(Kind::DynamicAttribute)),
            b'd' => Some(self.create_node(Kind::DirectMethodReferenceAttribute)),
            b'E' => Some(self.create_node(Kind::DistributedThunk)),
            b'F' => Some(self.create_node(Kind::DistributedAccessor)),
            b'a' => Some(self.create_node(Kind::PartialApplyObjCForwarder)),
            b'A' => Some(self.create_node(Kind::PartialApplyForwarder)),
            b'm' => Some(self.create_node(Kind::MergedFunction)),
            b'X' => Some(self.create_node(Kind::DynamicallyReplaceableFunctionVar)),
            b'x' => Some(self.create_node(Kind::DynamicallyReplaceableFunctionKey)),
            b'I' => Some(self.create_node(Kind::DynamicallyReplaceableFunctionImpl)),
            b'Y' | b'Q' => {
                let discriminator = self.demangle_index_as_node();
                let kind = if c == b'Q' {
                    Kind::AsyncAwaitResumePartialFunction
                } else {
                    Kind::AsyncSuspendResumePartialFunction
                };
                self.create_with_child(kind, discriminator)
            }
            b'C' => {
                let ty = self.pop_node_kind(Kind::Type);
                self.create_with_child(Kind::CoroutineContinuationPrototype, ty)
            }
            b'z' | b'Z' => {
                let flag_mode = self.demangle_index_as_node();
                let sig = self.pop_node_kind(Kind::DependentGenericSignature);
                let result_type = self.pop_node_kind(Kind::Type);
                let impl_type = self.pop_node_kind(Kind::Type);
                let kind = if c == b'z' {
                    Kind::ObjCAsyncCompletionHandlerImpl
                } else {
                    Kind::CheckedObjCAsyncCompletionHandlerImpl
                };
                let node = self.create_with_children(kind, &[impl_type, result_type, flag_mode]);
                if sig.is_some() {
                    self.add_child(node, sig);
                }
                node
            }
            b'V' => {
                let base = self.pop_node_if(is_entity);
                let derived = self.pop_node_if(is_entity);
                self.create_with_children(Kind::VTableThunk, &[derived, base])
            }
            b'W' => {
                let entity = self.pop_node_if(is_entity);
                let conf = self.pop_protocol_conformance();
                self.create_with_children(Kind::ProtocolWitness, &[conf, entity])
            }
            b'S' => self.create_with_popped_entity(Kind::ProtocolSelfConformanceWitness),
            b'R' | b'r' | b'y' => {
                let kind = match c {
                    b'R' => Kind::ReabstractionThunkHelper,
                    b'y' => Kind::ReabstractionThunkHelperWithSelf,
                    _ => Kind::ReabstractionThunk,
                };
                let thunk = self.create_node(kind);
                if let Some(gen_sig) = self.pop_node_kind(Kind::DependentGenericSignature) {
                    self.f.add_child(thunk, gen_sig);
                }
                if kind == Kind::ReabstractionThunkHelperWithSelf {
                    let ty = self.pop_node_kind(Kind::Type);
                    self.add_child(Some(thunk), ty);
                }
                let ty = self.pop_node_kind(Kind::Type);
                self.add_child(Some(thunk), ty);
                let ty = self.pop_node_kind(Kind::Type);
                self.add_child(Some(thunk), ty);
                Some(thunk)
            }
            b'g' => self.demangle_generic_specialization(Kind::GenericSpecialization, None),
            b'G' => self.demangle_generic_specialization(Kind::GenericSpecializationNotReAbstracted, None),
            b'B' => self.demangle_generic_specialization(Kind::GenericSpecializationInResilienceDomain, None),
            b't' => self.demangle_generic_specialization_with_dropped_arguments(),
            b's' => self.demangle_generic_specialization(Kind::GenericSpecializationPrespecialized, None),
            b'i' => self.demangle_generic_specialization(Kind::InlinedGenericFunction, None),
            b'p' | b'P' => {
                let kind = if c == b'p' {
                    Kind::GenericPartialSpecialization
                } else {
                    Kind::GenericPartialSpecializationNotReAbstracted
                };
                let spec = self.demangle_spec_attributes(kind);
                let ty = self.pop_node_kind(Kind::Type);
                let param = self.create_with_child(Kind::GenericSpecializationParam, ty);
                self.add_child(spec, param)
            }
            b'f' => self.demangle_function_specialization(),
            b'K' | b'k' => {
                let node_kind = if self.next_if_str(b"mu") {
                    Kind::KeyPathUnappliedMethodThunkHelper
                } else if self.next_if_str(b"MA") {
                    Kind::KeyPathAppliedMethodThunkHelper
                } else if c == b'K' {
                    Kind::KeyPathGetterThunkHelper
                } else {
                    Kind::KeyPathSetterThunkHelper
                };

                let is_serialized = self.next_if(b'q');

                let mut types = Vec::new();
                let mut node = self.pop_node();
                if self.kind_of(node) != Some(Kind::Type) {
                    return None;
                }
                while let Some(ty) = node.filter(|&nd| self.kind(nd) == Kind::Type) {
                    types.push(ty);
                    node = self.pop_node();
                }

                let node = node?;
                let result = if self.kind(node) == Kind::DependentGenericSignature {
                    let decl = self.pop_node()?;
                    self.create_with_children(node_kind, &[Some(decl), Some(node)])?
                } else {
                    self.create_with_child(node_kind, Some(node))?
                };
                for &ty in types.iter().rev() {
                    self.f.add_child(result, ty);
                }

                if is_serialized {
                    let serialized = self.create_node(Kind::IsSerialized);
                    self.f.add_child(result, serialized);
                }

                Some(result)
            }
            b'l' => {
                let assoc_type_name = self.pop_assoc_type_name()?;
                self.create_with_child(Kind::AssociatedTypeDescriptor, Some(assoc_type_name))
            }
            b'L' => {
                let proto = self.pop_protocol();
                self.create_with_child(Kind::ProtocolRequirementsBaseDescriptor, proto)
            }
            b'M' => {
                let name = self.pop_assoc_type_name();
                self.create_with_child(Kind::DefaultAssociatedTypeMetadataAccessor, name)
            }
            b'n' | b'N' => {
                let requirement_ty = self.pop_protocol();
                let subject = self.pop_associated_conformance_witness_accessor_subject();
                let proto_ty = self.pop_node_kind(Kind::Type);
                let kind = if c == b'n' {
                    Kind::AssociatedConformanceDescriptor
                } else {
                    Kind::DefaultAssociatedConformanceAccessor
                };
                self.create_with_children(kind, &[proto_ty, subject, requirement_ty])
            }
            b'b' => {
                let requirement_ty = self.pop_protocol();
                let proto_ty = self.pop_node_kind(Kind::Type);
                self.create_with_children(Kind::BaseConformanceDescriptor, &[proto_ty, requirement_ty])
            }
            b'H' | b'h' => {
                let node_kind = if c == b'H' { Kind::KeyPathEqualsThunkHelper } else { Kind::KeyPathHashThunkHelper };

                let is_serialized = self.next_if(b'q');

                let mut generic_sig = None;
                let mut types = Vec::new();

                let node = self.pop_node()?;
                match self.kind(node) {
                    Kind::DependentGenericSignature => generic_sig = Some(node),
                    Kind::Type => types.push(node),
                    _ => return None,
                }

                while let Some(node) = self.pop_node() {
                    if self.kind(node) != Kind::Type {
                        return None;
                    }
                    types.push(node);
                }

                let result = self.create_node(node_kind);
                for &ty in types.iter().rev() {
                    self.f.add_child(result, ty);
                }
                if let Some(sig) = generic_sig {
                    self.f.add_child(result, sig);
                }

                if is_serialized {
                    let serialized = self.create_node(Kind::IsSerialized);
                    self.f.add_child(result, serialized);
                }

                Some(result)
            }
            b'v' => {
                let idx = self.demangle_index();
                if idx < 0 {
                    return None;
                }
                if self.next_char() == b'r' {
                    return Some(self.create_index_node(Kind::OutlinedReadOnlyObject, index_from_int(idx)));
                }
                Some(self.create_index_node(Kind::OutlinedVariable, index_from_int(idx)))
            }
            b'e' => {
                let params = self.demangle_bridged_method_params();
                if params.is_empty() {
                    return None;
                }
                Some(self.create_text_node(Kind::OutlinedBridgedMethod, &params))
            }
            b'u' => Some(self.create_node(Kind::AsyncFunctionPointer)),
            b'U' => {
                let global_actor = self.pop_node_kind(Kind::Type)?;
                let reabstraction = self.pop_node()?;
                let node = self.create_node(Kind::ReabstractionThunkHelperWithGlobalActor);
                self.f.add_child(node, reabstraction);
                self.f.add_child(node, global_actor);
                Some(node)
            }
            b'J' => match self.peek_char() {
                b'S' => {
                    self.next_char();
                    self.demangle_auto_diff_subset_parameters_thunk()
                }
                b'O' => {
                    self.next_char();
                    self.demangle_auto_diff_self_reordering_reabstraction_thunk()
                }
                b'V' => {
                    self.next_char();
                    self.demangle_auto_diff_function_or_simple_thunk(Kind::AutoDiffDerivativeVTableThunk)
                }
                _ => self.demangle_auto_diff_function_or_simple_thunk(Kind::AutoDiffFunction),
            },
            b'w' => match self.next_char() {
                b'b' => Some(self.create_node(Kind::BackDeploymentThunk)),
                b'B' => Some(self.create_node(Kind::BackDeploymentFallback)),
                b'c' => Some(self.create_node(Kind::CoroFunctionPointer)),
                b'd' => Some(self.create_node(Kind::DefaultOverride)),
                b'S' => Some(self.create_node(Kind::HasSymbolQuery)),
                _ => None,
            },
            _ => None,
        }
    }

    /// `createWithChild(kind, popNode(isEntity))`.
    fn create_with_popped_entity(&mut self, kind: Kind) -> NodePointer {
        let entity = self.pop_node_if(is_entity);
        self.create_with_child(kind, entity)
    }

    /// Pops every node off the stack into `result`, in stack order.
    fn add_all_popped_reversed(&mut self, result: NodeId) -> NodePointer {
        while let Some(node) = self.pop_node() {
            self.f.add_child(result, node);
        }
        self.f.reverse_children(result, 0);
        Some(result)
    }

    fn demangle_auto_diff_function_or_simple_thunk(&mut self, node_kind: Kind) -> NodePointer {
        let result = self.create_node(node_kind);
        let result = self.add_all_popped_reversed(result);
        let kind = self.demangle_auto_diff_function_kind();
        let result = self.add_child(result, kind);
        let subset = self.demangle_index_subset();
        let result = self.add_child(result, subset);
        if !self.next_if(b'p') {
            return None;
        }
        let subset = self.demangle_index_subset();
        let result = self.add_child(result, subset);
        if !self.next_if(b'r') {
            return None;
        }
        result
    }

    fn demangle_auto_diff_function_kind(&mut self) -> NodePointer {
        let kind = self.next_char();
        if !matches!(kind, b'f' | b'r' | b'd' | b'p') {
            return None;
        }
        Some(self.create_index_node(Kind::AutoDiffFunctionKind, u64::from(kind)))
    }

    fn demangle_auto_diff_subset_parameters_thunk(&mut self) -> NodePointer {
        let result = self.create_node(Kind::AutoDiffSubsetParametersThunk);
        let result = self.add_all_popped_reversed(result);
        let kind = self.demangle_auto_diff_function_kind();
        let result = self.add_child(result, kind);
        let subset = self.demangle_index_subset();
        let result = self.add_child(result, subset);
        if !self.next_if(b'p') {
            return None;
        }
        let subset = self.demangle_index_subset();
        let result = self.add_child(result, subset);
        if !self.next_if(b'r') {
            return None;
        }
        let subset = self.demangle_index_subset();
        let result = self.add_child(result, subset);
        if !self.next_if(b'P') {
            return None;
        }
        result
    }

    fn demangle_auto_diff_self_reordering_reabstraction_thunk(&mut self) -> NodePointer {
        let result = self.create_node(Kind::AutoDiffSelfReorderingReabstractionThunk);
        let sig = self.pop_node_kind(Kind::DependentGenericSignature);
        self.add_child(Some(result), sig);
        let ty = self.pop_node_kind(Kind::Type);
        let result = self.add_child(Some(result), ty);
        let ty = self.pop_node_kind(Kind::Type);
        let result = self.add_child(result, ty);
        if let Some(result) = result {
            self.f.reverse_children(result, 0);
        }
        let kind = self.demangle_auto_diff_function_kind();
        self.add_child(result, kind)
    }

    fn demangle_differentiability_witness(&mut self) -> NodePointer {
        let result = self.create_node(Kind::DifferentiabilityWitness);
        let optional_gen_sig = self.pop_node_kind(Kind::DependentGenericSignature);
        let result = self.add_all_popped_reversed(result);
        let kind = match self.next_char() {
            c @ (b'f' | b'r' | b'd' | b'l') => c,
            _ => return None,
        };
        let index = self.create_index_node(Kind::Index, u64::from(kind));
        let result = self.add_child(result, Some(index));
        let subset = self.demangle_index_subset();
        let result = self.add_child(result, subset);
        if !self.next_if(b'p') {
            return None;
        }
        let subset = self.demangle_index_subset();
        let result = self.add_child(result, subset);
        if !self.next_if(b'r') {
            return None;
        }
        self.add_child(result, optional_gen_sig);
        result
    }

    fn demangle_index_subset(&mut self) -> NodePointer {
        let mut text = Vec::new();
        let mut c = self.peek_char();
        while c == b'S' || c == b'U' {
            text.push(c);
            self.next_char();
            c = self.peek_char();
        }
        if text.is_empty() {
            return None;
        }
        Some(self.create_text_node(Kind::IndexSubset, &text))
    }

    fn demangle_differentiable_function_type(&mut self) -> NodePointer {
        let kind = match self.next_char() {
            c @ (b'f' | b'r' | b'd' | b'l') => c,
            _ => return None,
        };
        Some(self.create_index_node(Kind::DifferentiableFunctionType, u64::from(kind)))
    }

    fn demangle_bridged_method_params(&mut self) -> Vec<u8> {
        if self.next_if(b'_') {
            return Vec::new();
        }

        let mut text = Vec::new();

        let kind = self.next_char();
        match kind {
            b'o' | b'p' | b'a' | b'm' => text.push(kind),
            _ => return Vec::new(),
        }

        while !self.next_if(b'_') {
            let c = self.next_char();
            if c != b'n' && c != b'b' && c != b'g' {
                return Vec::new();
            }
            text.push(c);
        }
        text
    }

    fn demangle_generic_specialization(&mut self, spec_kind: Kind, dropped_arguments: NodePointer) -> NodePointer {
        let spec = self.demangle_spec_attributes(spec_kind)?;

        if let Some(dropped) = dropped_arguments {
            for child in self.f.children(dropped).to_vec() {
                self.f.add_child(spec, child);
            }
        }

        let ty_list = self.pop_type_list()?;
        for ty in self.f.children(ty_list).to_vec() {
            let param = self.create_with_child(Kind::GenericSpecializationParam, Some(ty));
            self.add_child(Some(spec), param);
        }
        Some(spec)
    }

    fn demangle_generic_specialization_with_dropped_arguments(&mut self) -> NodePointer {
        self.push_back();
        let tmp = self.create_node(Kind::GenericSpecialization);
        while self.next_if(b't') {
            let n = self.demangle_natural();
            let index = if n < 0 { 0 } else { index_from_int(n) + 1 };
            let dropped = self.create_index_node(Kind::DroppedArgument, index);
            self.f.add_child(tmp, dropped);
        }
        let spec_kind = match self.next_char() {
            b'g' => Kind::GenericSpecialization,
            b'G' => Kind::GenericSpecializationNotReAbstracted,
            b'B' => Kind::GenericSpecializationInResilienceDomain,
            _ => return None,
        };
        self.demangle_generic_specialization(spec_kind, Some(tmp))
    }

    fn demangle_function_specialization(&mut self) -> NodePointer {
        let mut spec = self.demangle_spec_attributes(Kind::FunctionSignatureSpecialization);
        if let Some(spec) = spec
            && self.kind_of(self.f.first_child(spec)) == Some(Kind::RepresentationChanged)
        {
            return Some(spec);
        }
        // The loop also stops when a resource budget runs out.
        while spec.is_some() && !self.exhausted && !self.next_if(b'_') {
            let param = self.demangle_func_spec_param(Kind::FunctionSignatureSpecializationParam);
            spec = self.add_child(spec, param);
        }
        if !self.next_if(b'n') {
            let param = self.demangle_func_spec_param(Kind::FunctionSignatureSpecializationReturn);
            spec = self.add_child(spec, param);
        }

        let spec = spec.filter(|_| !self.exhausted)?;

        // Add the required parameters in reverse order.
        let num = self.f.num_children(spec);
        for idx in 0..num {
            let param = self.f.child(spec, num - idx - 1)?;
            if self.kind(param) != Kind::FunctionSignatureSpecializationParam {
                continue;
            }

            let fixed_children = self.f.num_children(param);
            let mut param_to_add = Some(param);
            for child_idx in 0..fixed_children {
                let kind_nd = self.f.child(param, fixed_children - child_idx - 1)?;
                if self.kind(kind_nd) != Kind::FunctionSignatureSpecializationParamKind {
                    continue;
                }

                use spec_param::*;
                match self.f.index(kind_nd) {
                    CLOSURE_PROP | ESCAPING_CLOSURE_PROP => {
                        while let Some(ty) = self.pop_node_kind(Kind::Type) {
                            param_to_add = self.add_child(param_to_add, Some(ty));
                        }
                    }
                    CONSTANT_PROP_KEY_PATH => {
                        let ty = self.pop_node_kind(Kind::Type);
                        param_to_add = self.add_child(param_to_add, ty);
                        let ty = self.pop_node_kind(Kind::Type);
                        param_to_add = self.add_child(param_to_add, ty);
                    }
                    CONSTANT_PROP_STRUCT => {
                        let ty = self.pop_node_kind(Kind::Type);
                        param_to_add = self.add_child(param_to_add, ty);
                        continue;
                    }
                    CONSTANT_PROP_FUNCTION | CONSTANT_PROP_GLOBAL | CONSTANT_PROP_STRING => {}
                    _ => continue,
                }
                let ident = self.pop_node_kind(Kind::Identifier);
                param_to_add = self.add_child(param_to_add, ident);
            }
            param_to_add?;
            self.f.reverse_children(param, fixed_children);
        }
        Some(spec)
    }

    fn demangle_func_spec_param(&mut self, kind: Kind) -> NodePointer {
        use spec_param::*;
        let param = self.create_node(kind);
        let param_kind = |this: &mut Self, value: u64| {
            let node = this.create_index_node(Kind::FunctionSignatureSpecializationParamKind, value);
            this.f.add_child(param, node);
        };
        match self.next_char() {
            b'n' => Some(param),
            b'c' => {
                // Consumes an identifier and multiple type parameters. The parameters will be added later.
                param_kind(self, CLOSURE_PROP);
                Some(param)
            }
            b'E' => {
                // Like 'c', but for escaping closures.
                param_kind(self, ESCAPING_CLOSURE_PROP);
                Some(param)
            }
            b'C' => {
                // Consumes an identifier and multiple type parameters. The parameters will be added later.
                param_kind(self, CLOSURE_PROP_PREVIOUS_ARG);
                let prev_arg_idx = self.demangle_natural();
                if prev_arg_idx < 0 {
                    return None;
                }
                let payload = self
                    .create_index_node(Kind::FunctionSignatureSpecializationParamPayload, index_from_int(prev_arg_idx));
                self.f.add_child(param, payload);
                Some(param)
            }
            b'p' => loop {
                let before = self.pos;
                match self.next_char() {
                    // Consumes an identifier parameter, which will be added later.
                    b'S' => param_kind(self, CONSTANT_PROP_STRUCT),
                    b'f' => param_kind(self, CONSTANT_PROP_FUNCTION),
                    b'g' => param_kind(self, CONSTANT_PROP_GLOBAL),
                    b'i' => self.add_func_spec_param_number(param, CONSTANT_PROP_INTEGER)?,
                    b'd' => self.add_func_spec_param_number(param, CONSTANT_PROP_FLOAT)?,
                    b's' => {
                        // Consumes an identifier parameter (the string constant), which will be added later.
                        let encoding: &[u8] = match self.next_char() {
                            b'b' => b"u8",
                            b'w' => b"u16",
                            b'c' => b"objc",
                            _ => return None,
                        };
                        param_kind(self, CONSTANT_PROP_STRING);
                        let payload =
                            self.create_text_node(Kind::FunctionSignatureSpecializationParamPayload, encoding);
                        self.f.add_child(param, payload);
                    }
                    // Consumes two types and a SHA1 identifier.
                    b'k' => param_kind(self, CONSTANT_PROP_KEY_PATH),
                    _ => {
                        // At the end of the text the C++ steps back onto the `p` and parses it again until memory
                        // runs out; a parameter cut off there fails instead.
                        if self.pos == before {
                            return None;
                        }
                        self.push_back();
                        return Some(param);
                    }
                }
            },
            b'e' => {
                let mut value = EXISTENTIAL_TO_GENERIC;
                if self.next_if(b'D') {
                    value |= DEAD;
                }
                if self.next_if(b'G') {
                    value |= OWNED_TO_GUARANTEED;
                }
                if self.next_if(b'O') {
                    value |= GUARANTEED_TO_OWNED;
                }
                if self.next_if(b'X') {
                    value |= SROA;
                }
                param_kind(self, value);
                Some(param)
            }
            b'd' => {
                let mut value = DEAD;
                if self.next_if(b'G') {
                    value |= OWNED_TO_GUARANTEED;
                }
                if self.next_if(b'O') {
                    value |= GUARANTEED_TO_OWNED;
                }
                if self.next_if(b'X') {
                    value |= SROA;
                }
                param_kind(self, value);
                Some(param)
            }
            b'g' => {
                let mut value = OWNED_TO_GUARANTEED;
                if self.next_if(b'X') {
                    value |= SROA;
                }
                param_kind(self, value);
                Some(param)
            }
            b'o' => {
                let mut value = GUARANTEED_TO_OWNED;
                if self.next_if(b'X') {
                    value |= SROA;
                }
                param_kind(self, value);
                Some(param)
            }
            b'x' => {
                param_kind(self, SROA);
                Some(param)
            }
            b'i' => {
                param_kind(self, BOX_TO_VALUE);
                Some(param)
            }
            b's' => {
                param_kind(self, BOX_TO_STACK);
                Some(param)
            }
            b'r' => {
                param_kind(self, IN_OUT_TO_OUT);
                Some(param)
            }
            _ => None,
        }
    }

    fn add_func_spec_param_number(&mut self, param: NodeId, kind: u64) -> Option<()> {
        let kind_node = self.create_index_node(Kind::FunctionSignatureSpecializationParamKind, kind);
        self.f.add_child(param, kind_node);
        let mut text = Vec::new();
        while is_digit(self.peek_char()) {
            text.push(self.next_char());
        }
        if text.is_empty() {
            return None;
        }
        let payload = self.create_text_node(Kind::FunctionSignatureSpecializationParamPayload, &text);
        self.f.add_child(param, payload);
        Some(())
    }

    fn demangle_spec_attributes(&mut self, spec_kind: Kind) -> NodePointer {
        let is_serialized = self.next_if(b'q');
        let async_removed = self.next_if(b'a');
        let representation_changed = self.next_if(b'r');

        let pass_id = i32::from(self.next_char()) - i32::from(b'0');
        if !(0..MAX_SPECIALIZATION_PASS).contains(&pass_id) {
            return None;
        }

        let spec_nd = self.create_node(spec_kind);

        if is_serialized {
            let node = self.create_node(Kind::IsSerialized);
            self.f.add_child(spec_nd, node);
        }
        if async_removed {
            let node = self.create_node(Kind::AsyncRemoved);
            self.f.add_child(spec_nd, node);
        }
        if representation_changed {
            let node = self.create_node(Kind::RepresentationChanged);
            self.f.add_child(spec_nd, node);
        }

        let pass = self.create_index_node(Kind::SpecializationPassID, index_from_int(pass_id));
        self.f.add_child(spec_nd, pass);
        Some(spec_nd)
    }

    fn demangle_witness(&mut self) -> NodePointer {
        let c = self.next_char();
        match c {
            b'C' => self.create_with_popped_entity(Kind::EnumCase),
            b'V' => self.create_with_popped_type(Kind::ValueWitnessTable),
            b'v' => {
                let directness = match self.next_char() {
                    b'd' => 0,
                    b'i' => 1,
                    _ => return None,
                };
                let directness = self.create_index_node(Kind::Directness, directness);
                let entity = self.pop_node_if(is_entity);
                self.create_with_children(Kind::FieldOffset, &[Some(directness), entity])
            }
            b'S' => {
                let proto = self.pop_protocol();
                self.create_with_child(Kind::ProtocolSelfConformanceWitnessTable, proto)
            }
            b'P' => self.create_with_popped_conformance(Kind::ProtocolWitnessTable),
            b'p' => self.create_with_popped_conformance(Kind::ProtocolWitnessTablePattern),
            b'G' => self.create_with_popped_conformance(Kind::GenericProtocolWitnessTable),
            b'I' => self.create_with_popped_conformance(Kind::GenericProtocolWitnessTableInstantiationFunction),
            b'r' => self.create_with_popped_conformance(Kind::ResilientProtocolWitnessTable),
            b'l' | b'L' => {
                let conf = self.pop_protocol_conformance();
                let ty = self.pop_node_kind(Kind::Type);
                let kind = if c == b'l' {
                    Kind::LazyProtocolWitnessTableAccessor
                } else {
                    Kind::LazyProtocolWitnessTableCacheVariable
                };
                self.create_with_children(kind, &[ty, conf])
            }
            b'a' => self.create_with_popped_conformance(Kind::ProtocolWitnessTableAccessor),
            b't' => {
                let name = self.pop_node_if(is_decl_name);
                let conf = self.pop_protocol_conformance();
                self.create_with_children(Kind::AssociatedTypeMetadataAccessor, &[conf, name])
            }
            b'T' => {
                let proto_ty = self.pop_node_kind(Kind::Type);
                let conforming_type = self.pop_assoc_type_path();
                let conf = self.pop_protocol_conformance();
                self.create_with_children(Kind::AssociatedTypeWitnessTableAccessor, &[conf, conforming_type, proto_ty])
            }
            b'b' => {
                let proto_ty = self.pop_node_kind(Kind::Type);
                let conf = self.pop_protocol_conformance();
                self.create_with_children(Kind::BaseWitnessTableAccessor, &[conf, proto_ty])
            }
            b'O' => {
                let kind = match self.next_char() {
                    b'B' => Kind::OutlinedInitializeWithTakeNoValueWitness,
                    b'C' => Kind::OutlinedInitializeWithCopyNoValueWitness,
                    b'D' => Kind::OutlinedAssignWithTakeNoValueWitness,
                    b'F' => Kind::OutlinedAssignWithCopyNoValueWitness,
                    b'H' => Kind::OutlinedDestroyNoValueWitness,
                    b'y' => Kind::OutlinedCopy,
                    b'e' => Kind::OutlinedConsume,
                    b'r' => Kind::OutlinedRetain,
                    b's' => Kind::OutlinedRelease,
                    b'b' => Kind::OutlinedInitializeWithTake,
                    b'c' => Kind::OutlinedInitializeWithCopy,
                    b'd' => Kind::OutlinedAssignWithTake,
                    b'f' => Kind::OutlinedAssignWithCopy,
                    b'h' => Kind::OutlinedDestroy,
                    b'g' => Kind::OutlinedEnumGetTag,
                    b'i' => Kind::OutlinedEnumTagStore,
                    b'j' => Kind::OutlinedEnumProjectDataForLoad,
                    _ => return None,
                };
                let enum_case_idx = if matches!(kind, Kind::OutlinedEnumTagStore | Kind::OutlinedEnumProjectDataForLoad)
                {
                    Some(self.demangle_index_as_node())
                } else {
                    None
                };
                if let Some(sig) = self.pop_node_kind(Kind::DependentGenericSignature) {
                    let ty = self.pop_node_kind(Kind::Type);
                    return match enum_case_idx {
                        Some(idx) => self.create_with_children(kind, &[ty, Some(sig), idx]),
                        None => self.create_with_children(kind, &[ty, Some(sig)]),
                    };
                }
                let ty = self.pop_node_kind(Kind::Type);
                match enum_case_idx {
                    Some(idx) => self.create_with_children(kind, &[ty, idx]),
                    None => self.create_with_child(kind, ty),
                }
            }
            b'Z' | b'z' => {
                let decl_list = self.create_node(Kind::GlobalVariableOnceDeclList);
                let mut vars = Vec::new();
                while self.pop_node_kind(Kind::FirstElementMarker).is_some() {
                    let identifier = self.pop_node_if(is_decl_name)?;
                    vars.push(identifier);
                }
                for &var in vars.iter().rev() {
                    self.f.add_child(decl_list, var);
                }

                let context = self.pop_context()?;
                let kind = if c == b'Z' { Kind::GlobalVariableOnceFunction } else { Kind::GlobalVariableOnceToken };
                self.create_with_children(kind, &[Some(context), Some(decl_list)])
            }
            b'J' => self.demangle_differentiability_witness(),
            _ => None,
        }
    }

    /// `createWithChild(kind, popProtocolConformance())`.
    fn create_with_popped_conformance(&mut self, kind: Kind) -> NodePointer {
        let conformance = self.pop_protocol_conformance();
        self.create_with_child(kind, conformance)
    }

    fn demangle_special_type(&mut self) -> NodePointer {
        let special_char = self.next_char();
        match special_char {
            b'E' => self.pop_function_type(Kind::NoEscapeFunctionType, false),
            b'A' => self.pop_function_type(Kind::EscapingAutoClosureType, false),
            b'f' => self.pop_function_type(Kind::ThinFunctionType, false),
            b'K' => self.pop_function_type(Kind::AutoClosureType, false),
            b'U' => self.pop_function_type(Kind::UncurriedFunctionType, false),
            b'L' => self.pop_function_type(Kind::EscapingObjCBlock, false),
            b'B' => self.pop_function_type(Kind::ObjCBlock, false),
            b'C' => self.pop_function_type(Kind::CFunctionPointer, false),
            b'g' | b'G' => self.demangle_extended_existential_shape(special_char),
            b'j' => self.demangle_symbolic_extended_existential_type(),
            b'z' => match self.next_char() {
                b'B' => self.pop_function_type(Kind::ObjCBlock, true),
                b'C' => self.pop_function_type(Kind::CFunctionPointer, true),
                _ => None,
            },
            b'o' => self.create_type_with_popped_type(Kind::Unowned),
            b'u' => self.create_type_with_popped_type(Kind::Unmanaged),
            b'w' => self.create_type_with_popped_type(Kind::Weak),
            b'b' => self.create_type_with_popped_type(Kind::SILBoxType),
            b'D' => self.create_type_with_popped_type(Kind::DynamicSelf),
            b'M' | b'm' => {
                let mtr = self.demangle_metatype_representation();
                let ty = self.pop_node_kind(Kind::Type);
                let kind = if special_char == b'M' { Kind::Metatype } else { Kind::ExistentialMetatype };
                let node = self.create_with_children(kind, &[mtr, ty]);
                self.create_type(node)
            }
            b'P' => {
                let reqs = self.demangle_constrained_existential_requirement_list();
                let base = self.pop_node_kind(Kind::Type);
                let node = self.create_with_children(Kind::ConstrainedExistential, &[base, reqs]);
                self.create_type(node)
            }
            b'p' => self.create_type_with_popped_type(Kind::ExistentialMetatype),
            b'c' => {
                let superclass = self.pop_node_kind(Kind::Type);
                let protocols = self.demangle_protocol_list();
                let node = self.create_with_children(Kind::ProtocolListWithClass, &[protocols, superclass]);
                self.create_type(node)
            }
            b'l' => {
                let protocols = self.demangle_protocol_list();
                let node = self.create_with_child(Kind::ProtocolListWithAnyObject, protocols);
                self.create_type(node)
            }
            b'X' | b'x' => {
                // SIL box types.
                let mut signature = None;
                let mut generic_args = None;
                if special_char == b'X' {
                    signature = Some(self.pop_node_kind(Kind::DependentGenericSignature)?);
                    generic_args = Some(self.pop_type_list()?);
                }

                let field_types = self.pop_type_list()?;
                // Build layout.
                let layout = self.create_node(Kind::SILBoxLayout);
                for mut field_type in self.f.children(field_types).to_vec() {
                    let mut is_mutable = false;
                    // 'inout' typelist mangling is used to represent mutable fields.
                    let inner = self.f.child(field_type, 0)?;
                    if self.kind(inner) == Kind::InOut {
                        is_mutable = true;
                        let inner_ty = self.f.child(inner, 0);
                        field_type = self.create_type(inner_ty)?;
                    }
                    let field = self.create_node(if is_mutable {
                        Kind::SILBoxMutableField
                    } else {
                        Kind::SILBoxImmutableField
                    });
                    self.f.add_child(field, field_type);
                    self.f.add_child(layout, field);
                }
                let box_ty = self.create_node(Kind::SILBoxTypeWithLayout);
                self.f.add_child(box_ty, layout);
                if let (Some(signature), Some(generic_args)) = (signature, generic_args) {
                    self.f.add_child(box_ty, signature);
                    self.f.add_child(box_ty, generic_args);
                }
                self.create_type(Some(box_ty))
            }
            b'Y' => self.demangle_any_generic_type(Kind::OtherNominalType),
            b'Z' => {
                let types = self.pop_type_list();
                let name = self.pop_node_kind(Kind::Identifier);
                let parent = self.pop_context();
                let anon = self.create_node(Kind::AnonymousContext);
                let anon = self.add_child(Some(anon), name);
                let anon = self.add_child(anon, parent);
                self.add_child(anon, types)
            }
            b'e' => {
                let node = self.create_node(Kind::ErrorType);
                self.create_type(Some(node))
            }
            // Sugared type for debugger.
            b'S' => match self.next_char() {
                b'q' => self.create_type_with_popped_type(Kind::SugaredOptional),
                b'a' => self.create_type_with_popped_type(Kind::SugaredArray),
                b'A' => {
                    let element = self.pop_node_kind(Kind::Type);
                    let count = self.pop_node_kind(Kind::Type);
                    let node = self.create_with_children(Kind::SugaredInlineArray, &[count, element]);
                    self.create_type(node)
                }
                b'D' => {
                    let value = self.pop_node_kind(Kind::Type);
                    let key = self.pop_node_kind(Kind::Type);
                    let node = self.create_with_children(Kind::SugaredDictionary, &[key, value]);
                    self.create_type(node)
                }
                b'p' => self.create_type_with_popped_type(Kind::SugaredParen),
                _ => None,
            },
            _ => None,
        }
    }

    fn demangle_symbolic_extended_existential_type(&mut self) -> NodePointer {
        let retroactive_conformances = self.pop_retroactive_conformances();

        let args = self.create_node(Kind::TypeList);
        while let Some(ty) = self.pop_node_kind(Kind::Type) {
            self.f.add_child(args, ty);
        }
        self.f.reverse_children(args, 0);

        let shape = self.pop_node()?;
        if !matches!(
            self.kind(shape),
            Kind::UniqueExtendedExistentialTypeShapeSymbolicReference
                | Kind::NonUniqueExtendedExistentialTypeShapeSymbolicReference
        ) {
            return None;
        }

        let existential_type = if retroactive_conformances.is_none() {
            self.create_with_children(Kind::SymbolicExtendedExistentialType, &[Some(shape), Some(args)])
        } else {
            self.create_with_children(
                Kind::SymbolicExtendedExistentialType,
                &[Some(shape), Some(args), retroactive_conformances],
            )
        };
        self.create_type(existential_type)
    }

    fn demangle_extended_existential_shape(&mut self, node_kind: u8) -> NodePointer {
        let ty = self.pop_node_kind(Kind::Type);
        let gen_sig = if node_kind == b'G' { self.pop_node_kind(Kind::DependentGenericSignature) } else { None };
        if gen_sig.is_some() {
            self.create_with_children(Kind::ExtendedExistentialTypeShape, &[gen_sig, ty])
        } else {
            self.create_with_child(Kind::ExtendedExistentialTypeShape, ty)
        }
    }

    fn demangle_metatype_representation(&mut self) -> NodePointer {
        let text: &[u8] = match self.next_char() {
            b't' => b"@thin",
            b'T' => b"@thick",
            b'o' => b"@objc_metatype",
            _ => return None,
        };
        Some(self.create_text_node(Kind::MetatypeRepresentation, text))
    }

    fn demangle_accessor(&mut self, child_node: NodePointer) -> NodePointer {
        let kind = match self.next_char() {
            b'm' => Kind::MaterializeForSet,
            b's' => Kind::Setter,
            b'g' => Kind::Getter,
            b'G' => Kind::GlobalGetter,
            b'w' => Kind::WillSet,
            b'W' => Kind::DidSet,
            b'r' => Kind::ReadAccessor,
            b'y' => Kind::YieldingBorrowAccessor,
            b'M' => Kind::ModifyAccessor,
            b'x' => Kind::YieldingMutateAccessor,
            b'i' => Kind::InitAccessor,
            b'b' => Kind::BorrowAccessor,
            b'z' => Kind::MutateAccessor,
            b'a' => match self.next_char() {
                b'O' => Kind::OwningMutableAddressor,
                b'o' => Kind::NativeOwningMutableAddressor,
                b'P' => Kind::NativePinningMutableAddressor,
                b'u' => Kind::UnsafeMutableAddressor,
                _ => return None,
            },
            b'l' => match self.next_char() {
                b'O' => Kind::OwningAddressor,
                b'o' => Kind::NativeOwningAddressor,
                b'p' => Kind::NativePinningAddressor,
                b'u' => Kind::UnsafeAddressor,
                _ => return None,
            },
            // Pseudo-accessor referring to the variable/subscript itself
            b'p' => return child_node,
            _ => return None,
        };
        self.create_with_child(kind, child_node)
    }

    fn demangle_function_entity(&mut self) -> NodePointer {
        enum Args {
            None,
            TypeAndMaybePrivateName,
            TypeAndIndex,
            Index,
        }

        let (args, kind) = match self.next_char() {
            b'D' => (Args::None, Kind::Deallocator),
            b'd' => (Args::None, Kind::Destructor),
            b'Z' => (Args::None, Kind::IsolatedDeallocator),
            b'E' => (Args::None, Kind::IVarDestroyer),
            b'e' => (Args::None, Kind::IVarInitializer),
            b'i' => (Args::None, Kind::Initializer),
            b'C' => (Args::TypeAndMaybePrivateName, Kind::Allocator),
            b'c' => (Args::TypeAndMaybePrivateName, Kind::Constructor),
            b'U' => (Args::TypeAndIndex, Kind::ExplicitClosure),
            b'u' => (Args::TypeAndIndex, Kind::ImplicitClosure),
            b'A' => (Args::Index, Kind::DefaultArgumentInitializer),
            b'm' => return self.demangle_entity(Kind::Macro),
            b'M' => return self.demangle_macro_expansion(),
            b'p' => return self.demangle_entity(Kind::GenericTypeParamDecl),
            b'P' => (Args::None, Kind::PropertyWrapperBackingInitializer),
            b'F' => (Args::None, Kind::PropertyWrappedFieldInitAccessor),
            b'W' => (Args::None, Kind::PropertyWrapperInitFromProjectedValue),
            _ => return None,
        };

        let (mut name_or_index, mut param_type, mut label_list) = (None, None, None);
        match args {
            Args::None => {}
            Args::TypeAndMaybePrivateName => {
                name_or_index = self.pop_node_kind(Kind::PrivateDeclName);
                param_type = self.pop_node_kind(Kind::Type);
                label_list = self.pop_function_param_labels(param_type);
            }
            Args::TypeAndIndex => {
                name_or_index = self.demangle_index_as_node();
                param_type = self.pop_node_kind(Kind::Type);
            }
            Args::Index => name_or_index = self.demangle_index_as_node(),
        }
        let context = self.pop_context();
        let mut entity = self.create_with_child(kind, context);
        match args {
            Args::None => {}
            Args::Index => entity = self.add_child(entity, name_or_index),
            Args::TypeAndMaybePrivateName => {
                self.add_child(entity, label_list);
                entity = self.add_child(entity, param_type);
                self.add_child(entity, name_or_index);
            }
            Args::TypeAndIndex => {
                entity = self.add_child(entity, name_or_index);
                entity = self.add_child(entity, param_type);
            }
        }
        entity
    }

    fn demangle_entity(&mut self, kind: Kind) -> NodePointer {
        let ty = self.pop_node_kind(Kind::Type);
        let label_list = self.pop_function_param_labels(ty);
        let name = self.pop_node_if(is_decl_name);
        let context = self.pop_context();
        let result = if label_list.is_some() {
            self.create_with_children(kind, &[context, name, label_list, ty])
        } else {
            self.create_with_children(kind, &[context, name, ty])
        };
        self.set_parent_for_opaque_return_type_nodes(result, ty)
    }

    fn demangle_variable(&mut self) -> NodePointer {
        let variable = self.demangle_entity(Kind::Variable);
        self.demangle_accessor(variable)
    }

    fn demangle_subscript(&mut self) -> NodePointer {
        let private_name = self.pop_node_kind(Kind::PrivateDeclName);
        let ty = self.pop_node_kind(Kind::Type);
        let label_list = self.pop_function_param_labels(ty);
        let context = self.pop_context();

        ty?;

        let subscript = self.create_node(Kind::Subscript);
        let subscript = self.add_child(Some(subscript), context);
        self.add_child(subscript, label_list);
        let subscript = self.add_child(subscript, ty);
        self.add_child(subscript, private_name);

        let subscript = self.set_parent_for_opaque_return_type_nodes(subscript, ty);

        self.demangle_accessor(subscript)
    }

    fn demangle_protocol_list(&mut self) -> NodePointer {
        let type_list = self.create_node(Kind::TypeList);
        let proto_list = self.create_with_child(Kind::ProtocolList, Some(type_list));
        if self.pop_node_kind(Kind::EmptyList).is_none() {
            loop {
                let first_elem = self.pop_node_kind(Kind::FirstElementMarker).is_some();
                let proto = self.pop_protocol()?;
                self.f.add_child(type_list, proto);
                if first_elem {
                    break;
                }
            }
            self.f.reverse_children(type_list, 0);
        }
        proto_list
    }

    fn demangle_protocol_list_type(&mut self) -> NodePointer {
        let proto_list = self.demangle_protocol_list();
        self.create_type(proto_list)
    }

    fn demangle_constrained_existential_requirement_list(&mut self) -> NodePointer {
        let req_list = self.create_node(Kind::ConstrainedExistentialRequirementList);
        loop {
            let first_elem = self.pop_node_kind(Kind::FirstElementMarker).is_some();
            let req = self.pop_node_if(is_requirement)?;
            self.f.add_child(req_list, req);
            if first_elem {
                break;
            }
        }
        self.f.reverse_children(req_list, 0);
        Some(req_list)
    }

    fn demangle_generic_signature(&mut self, has_param_counts: bool) -> NodePointer {
        let sig = self.create_node(Kind::DependentGenericSignature);
        if has_param_counts {
            while !self.next_if(b'l') {
                let mut count = 0;
                if !self.next_if(b'z') {
                    count = self.demangle_index().saturating_add(1);
                }
                if count < 0 {
                    return None;
                }
                let node = self.create_index_node(Kind::DependentGenericParamCount, index_from_int(count));
                self.f.add_child(sig, node);
            }
        } else {
            let node = self.create_index_node(Kind::DependentGenericParamCount, 1);
            self.f.add_child(sig, node);
        }
        let num_counts = self.f.num_children(sig);
        while let Some(req) = self.pop_node_if(is_requirement) {
            self.f.add_child(sig, req);
        }
        self.f.reverse_children(sig, num_counts);
        Some(sig)
    }

    fn demangle_generic_requirement(&mut self) -> NodePointer {
        #[derive(PartialEq)]
        enum TypeKind {
            Generic,
            Assoc,
            CompoundAssoc,
            Substitution,
        }
        #[derive(PartialEq)]
        enum ConstraintKind {
            Protocol,
            BaseClass,
            SameType,
            SameShape,
            Layout,
            PackMarker,
            Inverse,
            ValueMarker,
        }

        let mut inverse_kind = None;
        let (constraint_kind, type_kind) = match self.next_char() {
            b'V' => (ConstraintKind::ValueMarker, TypeKind::Generic),
            b'v' => (ConstraintKind::PackMarker, TypeKind::Generic),
            b'c' => (ConstraintKind::BaseClass, TypeKind::Assoc),
            b'C' => (ConstraintKind::BaseClass, TypeKind::CompoundAssoc),
            b'b' => (ConstraintKind::BaseClass, TypeKind::Generic),
            b'B' => (ConstraintKind::BaseClass, TypeKind::Substitution),
            b't' => (ConstraintKind::SameType, TypeKind::Assoc),
            b'T' => (ConstraintKind::SameType, TypeKind::CompoundAssoc),
            b's' => (ConstraintKind::SameType, TypeKind::Generic),
            b'S' => (ConstraintKind::SameType, TypeKind::Substitution),
            b'm' => (ConstraintKind::Layout, TypeKind::Assoc),
            b'M' => (ConstraintKind::Layout, TypeKind::CompoundAssoc),
            b'l' => (ConstraintKind::Layout, TypeKind::Generic),
            b'L' => (ConstraintKind::Layout, TypeKind::Substitution),
            b'p' => (ConstraintKind::Protocol, TypeKind::Assoc),
            b'P' => (ConstraintKind::Protocol, TypeKind::CompoundAssoc),
            b'Q' => (ConstraintKind::Protocol, TypeKind::Substitution),
            b'h' => (ConstraintKind::SameShape, TypeKind::Generic),
            c @ (b'i' | b'I' | b'j' | b'J') => {
                inverse_kind = Some(self.demangle_index_as_node()?);
                let type_kind = match c {
                    b'i' => TypeKind::Generic,
                    b'I' => TypeKind::Substitution,
                    b'j' => TypeKind::Assoc,
                    _ => TypeKind::CompoundAssoc,
                };
                (ConstraintKind::Inverse, type_kind)
            }
            _ => {
                self.push_back();
                (ConstraintKind::Protocol, TypeKind::Generic)
            }
        };

        let constr_ty = match type_kind {
            TypeKind::Generic => {
                let param = self.demangle_generic_param_index();
                self.create_type(param)
            }
            TypeKind::Assoc => {
                let param = self.demangle_generic_param_index();
                let ty = self.demangle_associated_type_simple(param);
                self.add_substitution(ty);
                ty
            }
            TypeKind::CompoundAssoc => {
                let param = self.demangle_generic_param_index();
                let ty = self.demangle_associated_type_compound(param);
                self.add_substitution(ty);
                ty
            }
            TypeKind::Substitution => self.pop_node_kind(Kind::Type),
        };

        match constraint_kind {
            ConstraintKind::ValueMarker => {
                let ty = self.pop_node_kind(Kind::Type);
                self.create_with_children(Kind::DependentGenericParamValueMarker, &[constr_ty, ty])
            }
            ConstraintKind::PackMarker => self.create_with_child(Kind::DependentGenericParamPackMarker, constr_ty),
            ConstraintKind::Protocol => {
                let proto = self.pop_protocol();
                self.create_with_children(Kind::DependentGenericConformanceRequirement, &[constr_ty, proto])
            }
            ConstraintKind::Inverse => self
                .create_with_children(Kind::DependentGenericInverseConformanceRequirement, &[constr_ty, inverse_kind]),
            ConstraintKind::BaseClass => {
                let ty = self.pop_node_kind(Kind::Type);
                self.create_with_children(Kind::DependentGenericConformanceRequirement, &[constr_ty, ty])
            }
            ConstraintKind::SameType => {
                let ty = self.pop_node_kind(Kind::Type);
                self.create_with_children(Kind::DependentGenericSameTypeRequirement, &[constr_ty, ty])
            }
            ConstraintKind::SameShape => {
                let ty = self.pop_node_kind(Kind::Type);
                self.create_with_children(Kind::DependentGenericSameShapeRequirement, &[constr_ty, ty])
            }
            ConstraintKind::Layout => {
                let c = self.next_char();
                let mut size = None;
                let mut alignment = None;
                let name: &[u8] = match c {
                    b'U' => b"U",
                    b'R' => b"R",
                    b'N' => b"N",
                    b'C' => b"C",
                    b'D' => b"D",
                    b'T' => b"T",
                    b'B' => b"B",
                    b'E' | b'M' => {
                        size = Some(self.demangle_index_as_node()?);
                        alignment = self.demangle_index_as_node();
                        if c == b'E' { b"E" } else { b"M" }
                    }
                    b'e' | b'm' | b'S' => {
                        size = Some(self.demangle_index_as_node()?);
                        match c {
                            b'e' => b"e",
                            b'm' => b"m",
                            _ => b"S",
                        }
                    }
                    // Unknown layout constraint.
                    _ => return None,
                };

                let name_node = self.create_text_node(Kind::Identifier, name);
                let layout_requirement =
                    self.create_with_children(Kind::DependentGenericLayoutRequirement, &[constr_ty, Some(name_node)]);
                if let Some(size) = size {
                    self.add_child(layout_requirement, Some(size));
                }
                if let Some(alignment) = alignment {
                    self.add_child(layout_requirement, Some(alignment));
                }
                layout_requirement
            }
        }
    }

    fn demangle_generic_type(&mut self) -> NodePointer {
        let gen_sig = self.pop_node_kind(Kind::DependentGenericSignature);
        let ty = self.pop_node_kind(Kind::Type);
        let generic = self.create_with_children(Kind::DependentGenericType, &[gen_sig, ty]);
        self.create_type(generic)
    }

    fn demangle_value_witness(&mut self) -> NodePointer {
        let code = [self.next_char(), self.next_char()];
        let kind = decode_value_witness_kind(code)?;
        let vw = self.create_node(Kind::ValueWitness);
        let index = self.create_index_node(Kind::Index, kind);
        self.add_child(Some(vw), Some(index));
        let ty = self.pop_node_kind(Kind::Type);
        self.add_child(Some(vw), ty)
    }

    fn demangle_macro_expansion(&mut self) -> NodePointer {
        // MacroRoles.def: the attached roles and their manglings.
        let (kind, is_attached, is_freestanding) = match self.next_char() {
            b'a' => (Kind::AccessorAttachedMacroExpansion, true, false),
            b'r' => (Kind::MemberAttributeAttachedMacroExpansion, true, false),
            b'm' => (Kind::MemberAttachedMacroExpansion, true, false),
            b'p' => (Kind::PeerAttachedMacroExpansion, true, false),
            b'c' => (Kind::ConformanceAttachedMacroExpansion, true, false),
            b'e' => (Kind::ExtensionAttachedMacroExpansion, true, false),
            b'q' => (Kind::PreambleAttachedMacroExpansion, true, false),
            b'b' => (Kind::BodyAttachedMacroExpansion, true, false),
            b'f' => (Kind::FreestandingMacroExpansion, false, true),
            b'u' => (Kind::MacroExpansionUniqueName, false, false),
            b'X' => {
                let line = self.demangle_index();
                let col = self.demangle_index();
                let line_node = self.create_index_node(Kind::Index, index_from_int(line));
                let col_node = self.create_index_node(Kind::Index, index_from_int(col));
                let buffer = self.pop_node_kind(Kind::Identifier);
                let module = self.pop_node_kind(Kind::Identifier);
                return self
                    .create_with_children(Kind::MacroExpansionLoc, &[module, buffer, Some(line_node), Some(col_node)]);
            }
            _ => return None,
        };

        let macro_name = self.pop_node_kind(Kind::Identifier);
        let private_discriminator = if is_freestanding { self.pop_node_kind(Kind::PrivateDeclName) } else { None };
        let attached_name = if is_attached { self.pop_node_if(is_decl_name) } else { None };

        let mut context = self.pop_node_if(is_macro_expansion_node_kind);
        if context.is_none() {
            context = self.pop_context();
        }
        let discriminator = self.demangle_index_as_node();
        let result = if is_attached && attached_name.is_some() {
            self.create_with_children(kind, &[context, attached_name, macro_name, discriminator])
        } else {
            self.create_with_children(kind, &[context, macro_name, discriminator])
        };
        if let Some(private_discriminator) = private_discriminator {
            // The C++ dereferences a null result here; failing is the safe reading.
            self.add_child(Some(result?), Some(private_discriminator));
        }
        result
    }

    fn demangle_integer_type(&mut self) -> NodePointer {
        let integer = if self.peek_char() == b'n' {
            self.next_char();
            let value = self.demangle_index();
            self.create_index_node(Kind::NegativeInteger, index_from_int(value).wrapping_neg())
        } else {
            let value = self.demangle_index();
            self.create_index_node(Kind::Integer, index_from_int(value))
        };
        self.create_type(Some(integer))
    }
}
