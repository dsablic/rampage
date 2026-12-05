// This file is a Rust port of the Swift project's lib/Demangling/NodePrinter.cpp (the `NodePrinter` class and
// `DemangleOptions` of include/swift/Demangling/Demangle.h, with the keywords of include/swift/AST/Ownership.h,
// MacroRoles.def and InvertibleProtocols.def it prints), at swift-6.4.2-RELEASE.
// Copyright (c) 2014-2025 Apple Inc. and the Swift project authors.
// Licensed under the Apache License v2.0 with Runtime Library Exception (see LICENSE-swift.txt).
// Ported to Rust and modified by the Rampage Authors.
//
// Modifications: functions keep their C++ names in snake_case. Output is capped (`MAX_OUTPUT`) and so is the
// number of `print` calls, since a tree with shared substitutions can print exponentially long; a capped or
// malformed tree (a node missing where the C++ would dereference it, or `printer_unreachable`) makes the whole
// output invalid, which the callers report as "not demangled".

use crate::demangler::spec_param;
use crate::node::{Kind, NodeFactory, NodeId};

type NodePointer = Option<NodeId>;

/// The longest output the printer produces; longer output is invalid.
pub(crate) const MAX_OUTPUT: usize = 4096;
/// The most `print` calls one printing makes.
const MAX_PRINT_CALLS: usize = 200_000;
/// `NodePrinter::MaxDepth`. Measured on the deepest manglings (nested arrays, tuples, function types), parsing and
/// printing to this depth need about 256 KiB of stack with this crate built at opt-level 2 (the workspace sets it
/// for dev builds; release builds are optimized anyway), but about 4 MiB unoptimized: an opt-level 0 build of this
/// crate is not safe on a 2 MiB thread stack with hostile input.
const MAX_DEPTH: u32 = 768;
/// How deeply a specialization's constant may itself be a demangled symbol.
const MAX_NESTED_DEMANGLING: u8 = 2;

const STDLIB_NAME: &[u8] = b"Swift";
const MANGLING_MODULE_OBJC: &[u8] = b"__C";
const LLDB_EXPRESSIONS_MODULE_NAME_PREFIX: &[u8] = b"__lldb_expr_";

/// How a demangled name is printed (`DemangleOptions`). [`DemangleOptions::default`] is the C++ default (no
/// sugar), [`DemangleOptions::full`] is what `swift-demangle` prints and [`DemangleOptions::simplified`] is
/// `swift-demangle --simplified`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DemangleOptions {
    pub synthesize_sugar_on_types: bool,
    pub qualify_entities: bool,
    pub display_extension_contexts: bool,
    pub display_unmangled_suffix: bool,
    pub display_module_names: bool,
    pub display_generic_specializations: bool,
    pub display_protocol_conformances: bool,
    pub display_where_clauses: bool,
    pub display_entity_types: bool,
    pub display_local_name_contexts: bool,
    pub shorten_partial_apply: bool,
    pub shorten_thunk: bool,
    pub shorten_value_witness: bool,
    pub shorten_archetype: bool,
    pub show_private_discriminators: bool,
    pub show_function_argument_types: bool,
    pub display_debugger_generated_module: bool,
    pub display_stdlib_module: bool,
    pub display_objc_module: bool,
    pub print_for_type_name: bool,
    pub show_async_resume_partial: bool,
    pub show_closure_signature: bool,
    /// A module whose name is not printed as a context.
    pub hiding_current_module: Vec<u8>,
}

impl Default for DemangleOptions {
    fn default() -> Self {
        Self {
            synthesize_sugar_on_types: false,
            qualify_entities: true,
            display_extension_contexts: true,
            display_unmangled_suffix: true,
            display_module_names: true,
            display_generic_specializations: true,
            display_protocol_conformances: true,
            display_where_clauses: true,
            display_entity_types: true,
            display_local_name_contexts: true,
            shorten_partial_apply: false,
            shorten_thunk: false,
            shorten_value_witness: false,
            shorten_archetype: false,
            show_private_discriminators: true,
            show_function_argument_types: true,
            display_debugger_generated_module: true,
            display_stdlib_module: true,
            display_objc_module: true,
            print_for_type_name: false,
            show_async_resume_partial: true,
            show_closure_signature: true,
            hiding_current_module: Vec::new(),
        }
    }
}

impl DemangleOptions {
    /// What `swift-demangle` prints: the C++ defaults with sugar (`[Int]`, `Int?`) on.
    pub fn full() -> Self {
        Self { synthesize_sugar_on_types: true, ..Self::default() }
    }

    /// `DemangleOptions::SimplifiedUIDemangleOptions`, what `swift-demangle --simplified` prints.
    pub fn simplified() -> Self {
        Self {
            synthesize_sugar_on_types: true,
            qualify_entities: true,
            display_extension_contexts: false,
            display_unmangled_suffix: false,
            display_module_names: false,
            display_generic_specializations: false,
            display_protocol_conformances: false,
            display_where_clauses: false,
            display_entity_types: false,
            shorten_partial_apply: true,
            shorten_thunk: true,
            shorten_value_witness: true,
            shorten_archetype: true,
            show_private_discriminators: false,
            show_function_argument_types: false,
            show_async_resume_partial: false,
            ..Self::default()
        }
    }
}

/// `genericParameterName`: `A`, `B`, ..., `Z`, `BA`, ... with the depth appended when it is not 0.
fn generic_parameter_name(depth: u64, mut index: u64) -> String {
    let mut name = String::new();
    loop {
        name.push(char::from(b'A' + (index % 26) as u8));
        index /= 26;
        if index == 0 {
            break;
        }
    }
    if depth != 0 {
        name.push_str(&depth.to_string());
    }
    name
}

/// `ValueWitnessKind` names, in ValueWitnessMangling.def order.
const VALUE_WITNESS_NAMES: [&str; 24] = [
    "allocateBuffer",
    "assignWithCopy",
    "assignWithTake",
    "deallocateBuffer",
    "destroy",
    "destroyBuffer",
    "destroyArray",
    "initializeBufferWithCopyOfBuffer",
    "initializeBufferWithCopy",
    "initializeWithCopy",
    "initializeBufferWithTake",
    "initializeWithTake",
    "projectBuffer",
    "initializeBufferWithTakeOfBuffer",
    "initializeArrayWithCopy",
    "initializeArrayWithTakeFrontToBack",
    "initializeArrayWithTakeBackToFront",
    "storeExtraInhabitant",
    "getExtraInhabitantIndex",
    "getEnumTag",
    "destructiveProjectEnumData",
    "destructiveInjectEnumTag",
    "getEnumTagSinglePayload",
    "storeEnumTagSinglePayload",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum TypePrinting {
    NoType,
    WithColon,
    FunctionStyle,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SugarType {
    None,
    Optional,
    ImplicitlyUnwrappedOptional,
    Array,
    Dictionary,
}

/// Prints a node tree (`NodePrinter`).
pub(crate) struct NodePrinter<'a> {
    f: &'a NodeFactory,
    printer: Vec<u8>,
    options: DemangleOptions,
    specialization_prefix_printed: bool,
    is_valid: bool,
    calls: usize,
    /// How many enclosing printers demangled a symbol to print this one.
    nesting: u8,
}

/// `nodeToString`: the printed tree, or `None` if it is invalid, empty or too long.
pub(crate) fn node_to_string(f: &NodeFactory, root: NodeId, options: &DemangleOptions, nesting: u8) -> Option<Vec<u8>> {
    let mut printer = NodePrinter {
        f,
        printer: Vec::new(),
        options: options.clone(),
        specialization_prefix_printed: false,
        is_valid: true,
        calls: 0,
        nesting,
    };
    printer.print_root(root);
    (printer.is_valid && !printer.printer.is_empty() && printer.printer.len() <= MAX_OUTPUT).then_some(printer.printer)
}

/// `demangleSymbolAsString` with default options, as the printer calls it for constants that are symbols: the
/// mangled text itself when it does not demangle.
fn demangle_symbol_as_string(text: &[u8], nesting: u8) -> Vec<u8> {
    if nesting >= MAX_NESTED_DEMANGLING {
        return text.to_vec();
    }
    crate::demangle_symbol_bytes(text, &DemangleOptions::default(), None, nesting + 1).unwrap_or_else(|| text.to_vec())
}

impl NodePrinter<'_> {
    fn print_root(&mut self, root: NodeId) {
        self.is_valid = true;
        self.print(Some(root), 0, false);
    }

    fn set_invalid(&mut self) {
        self.is_valid = false;
    }

    fn w(&mut self, text: &str) {
        self.printer.extend_from_slice(text.as_bytes());
    }

    fn wb(&mut self, text: &[u8]) {
        self.printer.extend_from_slice(text);
    }

    fn wn(&mut self, n: u64) {
        self.w(&n.to_string());
    }

    fn wc(&mut self, c: u8) {
        self.printer.push(c);
    }

    fn kind(&self, node: NodeId) -> Kind {
        self.f.kind(node)
    }

    fn kind_of(&self, node: NodePointer) -> Option<Kind> {
        self.f.kind_of(node)
    }

    fn child(&self, node: NodeId, index: usize) -> NodePointer {
        self.f.child(node, index)
    }

    fn num_children(&self, node: NodeId) -> usize {
        self.f.num_children(node)
    }

    /// The index of a child the C++ reads without checking; a missing child invalidates the output.
    fn child_index(&mut self, node: NodeId, index: usize) -> u64 {
        match self.child(node, index) {
            Some(child) => self.f.index(child),
            None => {
                self.set_invalid();
                0
            }
        }
    }

    /// `print(Node->getChild(index), depth + 1)`.
    fn print_child(&mut self, node: NodeId, index: usize, depth: u32) {
        let child = self.child(node, index);
        self.print(child, depth + 1, false);
    }

    fn print_children_range(&mut self, children: &[NodeId], depth: u32, sep: Option<&str>) {
        for (position, &child) in children.iter().enumerate() {
            if !self.is_valid {
                return;
            }
            self.print(Some(child), depth + 1, false);
            if let Some(sep) = sep
                && position + 1 != children.len()
            {
                self.w(sep);
            }
        }
    }

    fn print_children(&mut self, node: NodePointer, depth: u32, sep: Option<&str>) {
        let Some(node) = node else { return };
        let f = self.f;
        self.print_children_range(f.children(node), depth, sep);
    }

    fn print_bound_generic_no_sugar(&mut self, node: NodeId, depth: u32) {
        if self.num_children(node) < 2 {
            return;
        }
        let typelist = self.child(node, 1);
        self.print_child(node, 0, depth);
        self.w("<");
        self.print_children(typelist, depth, Some(", "));
        self.w(">");
    }

    fn is_existential_type(&self, node: NodePointer) -> bool {
        matches!(
            self.kind_of(node),
            Some(
                Kind::ExistentialMetatype
                    | Kind::ProtocolList
                    | Kind::ProtocolListWithClass
                    | Kind::ProtocolListWithAnyObject
            )
        )
    }

    fn print_optional_index(&mut self, node: NodePointer) {
        if let Some(node) = node
            && self.f.has_index(node)
        {
            self.w("#");
            self.wn(self.f.index(node));
            self.w(" ");
        }
    }

    fn is_swift_module(&self, node: NodePointer) -> bool {
        node.is_some_and(|node| self.kind(node) == Kind::Module && self.f.text(node) == STDLIB_NAME)
    }

    fn is_identifier(&self, node: NodePointer, desired: &str) -> bool {
        node.is_some_and(|node| self.kind(node) == Kind::Identifier && self.f.text(node) == desired.as_bytes())
    }

    fn print_context(&self, context: NodeId) -> bool {
        if !self.options.qualify_entities {
            return false;
        }
        if self.kind(context) == Kind::Module {
            let text = self.f.text(context);
            if text == STDLIB_NAME {
                return self.options.display_stdlib_module;
            }
            if text == MANGLING_MODULE_OBJC {
                return self.options.display_objc_module;
            }
            if text == self.options.hiding_current_module.as_slice() {
                return false;
            }
            if text.starts_with(LLDB_EXPRESSIONS_MODULE_NAME_PREFIX) {
                return self.options.display_debugger_generated_module;
            }
        }
        true
    }

    fn is_simple_type(&self, node: NodePointer, depth: u32) -> bool {
        let Some(node) = node else { return false };
        if depth > MAX_DEPTH {
            return false;
        }
        use Kind::*;
        match self.kind(node) {
            AssociatedType
            | AssociatedTypeRef
            | BoundGenericClass
            | BoundGenericEnum
            | BoundGenericStructure
            | BoundGenericProtocol
            | BoundGenericOtherNominalType
            | BoundGenericTypeAlias
            | BoundGenericFunction
            | BuiltinTypeName
            | BuiltinTupleType
            | BuiltinFixedArray
            | BuiltinBorrow
            | Class
            | DependentGenericType
            | DependentMemberType
            | DependentGenericParamType
            | DynamicSelf
            | Enum
            | ErrorType
            | ExistentialMetatype
            | Metatype
            | MetatypeRepresentation
            | Module
            | Tuple
            | Pack
            | SILPackDirect
            | SILPackIndirect
            | ConstrainedExistentialRequirementList
            | ConstrainedExistentialSelf
            | Protocol
            | ProtocolSymbolicReference
            | ReturnType
            | SILBoxType
            | SILBoxTypeWithLayout
            | Structure
            | OtherNominalType
            | TupleElementName
            | TypeAlias
            | TypeList
            | LabelList
            | TypeSymbolicReference
            | SugaredOptional
            | SugaredArray
            | SugaredInlineArray
            | SugaredDictionary
            | SugaredParen
            | Integer
            | NegativeInteger => true,
            Type => self.is_simple_type(self.child(node, 0), depth + 1),
            ProtocolList => self.child(node, 0).is_some_and(|list| self.num_children(list) <= 1),
            ProtocolListWithAnyObject => self
                .child(node, 0)
                .and_then(|protocols| self.child(protocols, 0))
                .is_some_and(|list| self.num_children(list) == 0),
            _ => false,
        }
    }

    fn print_with_parens(&mut self, ty: NodePointer, depth: u32) {
        let needs_parens = !self.is_simple_type(ty, 0);
        if needs_parens {
            self.w("(");
        }
        self.print(ty, depth + 1, false);
        if needs_parens {
            self.w(")");
        }
    }

    fn find_sugar(&self, node: NodeId, depth: u32) -> SugarType {
        if depth > MAX_DEPTH {
            return SugarType::None;
        }
        if self.num_children(node) == 1 && self.kind(node) == Kind::Type {
            return match self.child(node, 0) {
                Some(child) => self.find_sugar(child, depth + 1),
                None => SugarType::None,
            };
        }

        if self.num_children(node) != 2 {
            return SugarType::None;
        }

        if !matches!(self.kind(node), Kind::BoundGenericEnum | Kind::BoundGenericStructure) {
            return SugarType::None;
        }

        // Drill through Type.
        let Some(unbound_type) = self.child(node, 0).and_then(|ty| self.child(ty, 0)) else { return SugarType::None };
        let Some(type_args) = self.child(node, 1) else { return SugarType::None };
        let name = self.child(unbound_type, 1);
        let module = self.child(unbound_type, 0);
        let arg_count = self.num_children(type_args);

        if self.kind(node) == Kind::BoundGenericEnum {
            // Swift.Optional
            if self.is_identifier(name, "Optional") && arg_count == 1 && self.is_swift_module(module) {
                return SugarType::Optional;
            }
            // Swift.ImplicitlyUnwrappedOptional
            if self.is_identifier(name, "ImplicitlyUnwrappedOptional") && arg_count == 1 && self.is_swift_module(module)
            {
                return SugarType::ImplicitlyUnwrappedOptional;
            }
            return SugarType::None;
        }

        // Array
        if self.is_identifier(name, "Array") && arg_count == 1 && self.is_swift_module(module) {
            return SugarType::Array;
        }
        // Dictionary
        if self.is_identifier(name, "Dictionary") && arg_count == 2 && self.is_swift_module(module) {
            return SugarType::Dictionary;
        }
        SugarType::None
    }

    fn print_bound_generic(&mut self, node: NodeId, depth: u32) {
        if self.num_children(node) < 2 {
            return;
        }
        if self.num_children(node) != 2 {
            self.print_bound_generic_no_sugar(node, depth);
            return;
        }

        if !self.options.synthesize_sugar_on_types || self.kind(node) == Kind::BoundGenericClass {
            // no sugar here
            self.print_bound_generic_no_sugar(node, depth);
            return;
        }

        // Print the conforming type for a "bound" protocol node "as" the protocol type.
        if self.kind(node) == Kind::BoundGenericProtocol {
            let args = self.child(node, 1);
            self.print_children(args, depth, None);
            self.w(" as ");
            self.print_child(node, 0, depth);
            return;
        }

        let sugar_type = self.find_sugar(node, 0);
        let args = self.child(node, 1);
        let first_arg = args.and_then(|args| self.child(args, 0));

        match sugar_type {
            SugarType::None => self.print_bound_generic_no_sugar(node, depth),
            SugarType::Optional | SugarType::ImplicitlyUnwrappedOptional => {
                self.print_with_parens(first_arg, depth);
                self.w(if sugar_type == SugarType::Optional { "?" } else { "!" });
            }
            SugarType::Array => {
                self.w("[");
                self.print(first_arg, depth + 1, false);
                self.w("]");
            }
            SugarType::Dictionary => {
                let value_type = args.and_then(|args| self.child(args, 1));
                self.w("[");
                self.print(first_arg, depth + 1, false);
                self.w(" : ");
                self.print(value_type, depth + 1, false);
                self.w("]");
            }
        }
    }

    fn get_child_if(&self, node: NodeId, kind: Kind) -> NodePointer {
        self.f.children(node).iter().copied().find(|&child| self.kind(child) == kind)
    }

    fn print_function_parameters(
        &mut self,
        label_list: NodePointer,
        parameter_type: NodePointer,
        depth: u32,
        show_types: bool,
    ) {
        let Some(parameter_type) = parameter_type.filter(|&ty| self.kind(ty) == Kind::ArgumentTuple) else {
            self.set_invalid();
            return;
        };

        let Some(parameters) = self.child(parameter_type, 0).and_then(|ty| self.child(ty, 0)) else {
            self.set_invalid();
            return;
        };
        if self.kind(parameters) != Kind::Tuple {
            // only a single not-named parameter
            if show_types {
                self.w("(");
                self.print(Some(parameters), depth + 1, false);
                self.w(")");
            } else {
                self.w("(_:)");
            }
            return;
        }

        let has_labels = label_list.is_some_and(|list| self.num_children(list) > 0);

        self.w("(");
        let f = self.f;
        let params = f.children(parameters);
        for (param_index, &param) in params.iter().enumerate() {
            if param_index != 0 && show_types {
                self.w(", ");
            }
            if has_labels {
                let label = label_list.and_then(|list| self.child(list, param_index));
                match self.kind_of(label) {
                    Some(Kind::Identifier) => {
                        let text = label.map_or(&[][..], |label| f.text(label));
                        self.wb(text);
                    }
                    Some(Kind::FirstElementMarker) => self.w("_"),
                    _ => {
                        self.set_invalid();
                        return;
                    }
                }
                self.w(":");
            } else if !show_types {
                if let Some(label) = self.get_child_if(param, Kind::TupleElementName) {
                    self.wb(f.text(label));
                    self.w(":");
                } else {
                    self.w("_:");
                }
            }

            if has_labels && show_types {
                self.w(" ");
            }

            if show_types {
                self.print(Some(param), depth + 1, false);
            }
        }
        self.w(")");
    }

    fn print_function_type(&mut self, label_list: NodePointer, node: NodePointer, depth: u32) {
        let Some(node) = node.filter(|&node| self.num_children(node) >= 2) else {
            self.set_invalid();
            return;
        };

        let print_convention_with_mangled_c_type = |this: &mut Self, convention: &str| {
            this.w("@convention(");
            this.w(convention);
            if this.kind_of(this.child(node, 0)) == Some(Kind::ClangType) {
                this.w(", mangledCType: \"");
                this.print_child(node, 0, depth);
                this.w("\"");
            }
            this.w(") ");
        };

        match self.kind(node) {
            Kind::FunctionType | Kind::UncurriedFunctionType | Kind::NoEscapeFunctionType => {}
            Kind::AutoClosureType | Kind::EscapingAutoClosureType => self.w("@autoclosure "),
            Kind::ThinFunctionType => self.w("@convention(thin) "),
            Kind::CFunctionPointer => print_convention_with_mangled_c_type(self, "c"),
            Kind::EscapingObjCBlock => {
                self.w("@escaping ");
                print_convention_with_mangled_c_type(self, "block");
            }
            Kind::ObjCBlock => print_convention_with_mangled_c_type(self, "block"),
            _ => {}
        }

        let arg_index = self.num_children(node) - 2;
        let mut start_index = 0;
        let mut is_sendable = false;
        let mut is_async = false;
        let mut has_sending_result = false;
        let mut diff_kind = 0u64;
        let kind_at = |this: &Self, index: usize| this.kind_of(this.child(node, index));
        if kind_at(self, start_index) == Some(Kind::ClangType) {
            // handled earlier
            start_index += 1;
        }

        // Be sure to check for function signature components in the same order that they're added by the
        // demangler, which is the reverse of the order that they appear in the mangling grammar.

        if kind_at(self, start_index) == Some(Kind::SendingResultFunctionType) {
            start_index += 1;
            has_sending_result = true;
        }

        // function-isolation; note that these can't actually both appear.
        if kind_at(self, start_index) == Some(Kind::IsolatedAnyFunctionType) {
            self.print_child(node, start_index, depth);
            start_index += 1;
        }

        let mut non_isolated_caller_node = None;
        if kind_at(self, start_index) == Some(Kind::NonIsolatedCallerFunctionType) {
            non_isolated_caller_node = self.child(node, start_index);
            start_index += 1;
        }

        if kind_at(self, start_index) == Some(Kind::GlobalActorFunctionType) {
            self.print_child(node, start_index, depth);
            start_index += 1;
        }

        if kind_at(self, start_index) == Some(Kind::DifferentiableFunctionType) {
            diff_kind = self.child_index(node, start_index);
            start_index += 1;
        }

        let mut thrown_error_node = None;
        if matches!(kind_at(self, start_index), Some(Kind::ThrowsAnnotation | Kind::TypedThrowsAnnotation)) {
            thrown_error_node = self.child(node, start_index);
            start_index += 1;
        }

        if kind_at(self, start_index) == Some(Kind::ConcurrentFunctionType) {
            start_index += 1;
            is_sendable = true;
        }
        if kind_at(self, start_index) == Some(Kind::AsyncAnnotation) {
            is_async = true;
        }

        match u8::try_from(diff_kind).unwrap_or(0) {
            b'f' => self.w("@differentiable(_forward) "),
            b'r' => self.w("@differentiable(reverse) "),
            b'l' => self.w("@differentiable(_linear) "),
            b'd' => self.w("@differentiable "),
            _ => {}
        }

        if non_isolated_caller_node.is_some() {
            self.print(non_isolated_caller_node, depth + 1, false);
        }

        if is_sendable {
            self.w("@Sendable ");
        }

        let arguments = self.child(node, arg_index);
        self.print_function_parameters(label_list, arguments, depth, self.options.show_function_argument_types);

        if !self.options.show_function_argument_types {
            return;
        }

        if is_async {
            self.w(" async");
        }

        if thrown_error_node.is_some() {
            self.print(thrown_error_node, depth + 1, false);
        }

        self.w(" -> ");

        if has_sending_result {
            self.w("sending ");
        }

        self.print_child(node, arg_index + 1, depth);
    }

    fn print_impl_function_type(&mut self, fn_node: NodeId, depth: u32) {
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        enum State {
            Attrs,
            Inputs,
            Results,
        }
        let mut pattern_subs = None;
        let mut invocation_subs = None;
        let mut sending_result = None;
        let mut cur_state = State::Attrs;
        let transition_to = |this: &mut Self,
                             cur_state: &mut State,
                             new_state: State,
                             pattern_subs: NodePointer,
                             sending: NodePointer| {
            while *cur_state < new_state {
                match *cur_state {
                    State::Attrs => {
                        if let Some(subs) = pattern_subs {
                            this.w("@substituted ");
                            this.print_child(subs, 0, depth);
                            this.w(" ");
                        }
                        this.w("(");
                        *cur_state = State::Inputs;
                    }
                    State::Inputs => {
                        this.w(") -> ");
                        if sending.is_some() {
                            this.print(sending, depth + 1, false);
                            this.w(" ");
                        }
                        this.w("(");
                        *cur_state = State::Results;
                    }
                    State::Results => break,
                }
            }
        };

        let f = self.f;
        for &child in f.children(fn_node) {
            match self.kind(child) {
                Kind::ImplParameter => {
                    if cur_state == State::Inputs {
                        self.w(", ");
                    }
                    transition_to(self, &mut cur_state, State::Inputs, pattern_subs, sending_result);
                    self.print(Some(child), depth + 1, false);
                }
                Kind::ImplResult | Kind::ImplYield | Kind::ImplErrorResult => {
                    if cur_state == State::Results {
                        self.w(", ");
                    }
                    transition_to(self, &mut cur_state, State::Results, pattern_subs, sending_result);
                    self.print(Some(child), depth + 1, false);
                }
                Kind::ImplPatternSubstitutions => pattern_subs = Some(child),
                Kind::ImplInvocationSubstitutions => invocation_subs = Some(child),
                Kind::ImplSendingResult => sending_result = Some(child),
                _ => {
                    self.print(Some(child), depth + 1, false);
                    self.w(" ");
                }
            }
        }
        transition_to(self, &mut cur_state, State::Results, pattern_subs, sending_result);
        self.w(")");

        if let Some(subs) = pattern_subs {
            self.w(" for <");
            let args = self.child(subs, 1);
            self.print_children(args, depth, None);
            self.w(">");
        }
        if let Some(subs) = invocation_subs {
            self.w(" for <");
            let args = self.child(subs, 0);
            self.print_children(args, depth, None);
            self.w(">");
        }
    }

    fn print_generic_signature(&mut self, node: NodeId, depth: u32) {
        self.w("<");

        let num_children = self.num_children(node);

        let mut num_generic_params = 0;
        while num_generic_params < num_children
            && self.kind_of(self.child(node, num_generic_params)) == Some(Kind::DependentGenericParamCount)
        {
            num_generic_params += 1;
        }

        let mut first_requirement = num_generic_params;
        while first_requirement < num_children {
            let Some(mut child) = self.child(node, first_requirement) else { break };
            if self.kind(child) == Kind::Type
                && let Some(inner) = self.child(child, 0)
            {
                child = inner;
            }
            if !matches!(
                self.kind(child),
                Kind::DependentGenericParamPackMarker | Kind::DependentGenericParamValueMarker
            ) {
                break;
            }
            first_requirement += 1;
        }

        // The C++ compares the parameter's index with the marker's first (depth) child and the depth with its
        // second (index) child; the port keeps that.
        let marker_param = |this: &Self, i: usize, marker: Kind| -> Option<(NodeId, NodeId)> {
            let child = this.child(node, i).filter(|&child| this.kind(child) == marker)?;
            let ty = this.child(child, 0).filter(|&ty| this.kind(ty) == Kind::Type)?;
            let param = this.child(ty, 0).filter(|&param| this.kind(param) == Kind::DependentGenericParamType)?;
            Some((ty, param))
        };
        let matches_param = |this: &Self, param: NodeId, depth: u64, index: u64| {
            let first = this.child(param, 0).map(|child| this.f.index(child));
            let second = this.child(param, 1).map(|child| this.f.index(child));
            first == Some(index) && second == Some(depth)
        };
        let is_generic_param_pack = |this: &Self, depth: u64, index: u64| {
            (num_generic_params..first_requirement).any(|i| {
                marker_param(this, i, Kind::DependentGenericParamPackMarker)
                    .is_some_and(|(_, param)| matches_param(this, param, depth, index))
            })
        };
        let is_generic_param_value = |this: &Self, depth: u64, index: u64| -> (bool, NodePointer) {
            for i in num_generic_params..first_requirement {
                let Some(child) =
                    this.child(node, i).filter(|&child| this.kind(child) == Kind::DependentGenericParamValueMarker)
                else {
                    continue;
                };
                let Some(ty) = this.child(child, 0).filter(|&ty| this.kind(ty) == Kind::Type) else { continue };
                let param = this.child(ty, 0);
                let value_type = this.child(ty, 1);
                let Some(param) = param.filter(|&param| this.kind(param) == Kind::DependentGenericParamType) else {
                    continue;
                };
                if matches_param(this, param, depth, index) {
                    return (true, value_type);
                }
            }
            (false, None)
        };

        for gp_depth in 0..num_generic_params {
            if gp_depth != 0 {
                self.w("><");
            }

            let count = self.child_index(node, gp_depth) as u32;
            for index in 0..count {
                if index != 0 {
                    self.w(", ");
                }

                // Limit the number of printed generic parameters. In practice this it will never be exceeded.
                // The limit is only important for malformed symbols where count can be really huge.
                if index >= 128 {
                    self.w("...");
                    break;
                }

                let (depth64, index64) = (gp_depth as u64, u64::from(index));
                if is_generic_param_pack(self, depth64, index64) {
                    self.w("each ");
                }

                let value = is_generic_param_value(self, depth64, index64);
                if value.0 {
                    self.w("let ");
                }

                // FIXME: Depth won't match when a generic signature applies to a method in generic type context.
                self.w(&generic_parameter_name(depth64, index64));

                if value.1.is_some() {
                    self.w(": ");
                    self.print(value.1, depth + 1, false);
                }
            }
        }

        if first_requirement != num_children && self.options.display_where_clauses {
            self.w(" where ");
            for i in first_requirement..num_children {
                if i > first_requirement {
                    self.w(", ");
                }
                self.print_child(node, i, depth);
            }
        }
        self.w(">");
    }

    /// Print the relevant parameters.
    fn print_function_sig_specialization_params(&mut self, node: NodeId, depth: u32) {
        use spec_param::*;
        let mut idx = 0usize;
        let mut arg_idx = 0usize;
        let end = self.num_children(node);
        while idx < end && self.is_valid {
            let Some(child) = self.child(node, idx) else { return };
            if !self.f.has_index(child) {
                return;
            }
            let v = u64::from(self.f.index(child) as u32);
            match v {
                BOX_TO_VALUE | BOX_TO_STACK | IN_OUT_TO_OUT => {
                    self.print_child(node, idx, depth);
                    idx += 1;
                }
                CONSTANT_PROP_FUNCTION | CONSTANT_PROP_GLOBAL => {
                    self.w("[");
                    self.print_child(node, idx, depth);
                    idx += 1;
                    self.w(" : ");
                    self.print_next_param_child_node(node, &mut arg_idx, v, depth);
                    self.w("]");
                }
                CONSTANT_PROP_INTEGER | CONSTANT_PROP_FLOAT => {
                    if idx + 2 > end {
                        return;
                    }
                    self.w("[");
                    self.print_child(node, idx, depth);
                    self.w(" : ");
                    self.print_child(node, idx + 1, depth);
                    idx += 2;
                    self.w("]");
                }
                CONSTANT_PROP_STRING => {
                    if idx + 2 > end {
                        return;
                    }
                    self.w("[");
                    self.print_child(node, idx, depth);
                    self.w(" : ");
                    self.print_child(node, idx + 1, depth);
                    idx += 2;
                    self.w("'");
                    self.print_next_param_child_node(node, &mut arg_idx, v, depth);
                    self.w("'");
                    self.w("]");
                }
                CONSTANT_PROP_KEY_PATH => {
                    self.w("[");
                    self.print_child(node, idx, depth);
                    idx += 1;
                    self.w(" : ");
                    self.print_next_param_child_node(node, &mut arg_idx, v, depth);
                    self.w("<");
                    self.print_next_param_child_node(node, &mut arg_idx, v, depth);
                    self.w(",");
                    self.print_next_param_child_node(node, &mut arg_idx, v, depth);
                    self.w(">]");
                }
                CONSTANT_PROP_STRUCT => {
                    self.w("[");
                    self.print_child(node, idx, depth);
                    idx += 1;
                    self.w(" : ");
                    self.print_next_param_child_node(node, &mut arg_idx, v, depth);
                    self.w("]");
                }
                CLOSURE_PROP | ESCAPING_CLOSURE_PROP => {
                    if idx + 2 > end {
                        return;
                    }
                    self.w("[");
                    self.print_child(node, idx, depth);
                    self.w(" : ");
                    self.print_child(node, idx + 1, depth);
                    idx += 2;
                    self.w(", Argument Types : [");
                    while idx < end {
                        let Some(child) = self.child(node, idx) else { break };
                        // Until we no longer have a type node, keep demangling.
                        if self.kind(child) != Kind::Type {
                            break;
                        }
                        self.print(Some(child), depth + 1, false);
                        idx += 1;

                        // If we are not done, print the ", ".
                        if idx < end && self.child(node, idx).is_some_and(|next| self.f.has_text(next)) {
                            self.w(", ");
                        }
                    }
                    self.w("]");
                }
                CLOSURE_PROP_PREVIOUS_ARG => {
                    if idx + 2 > end {
                        return;
                    }
                    self.w("[");
                    self.print_child(node, idx, depth);
                    self.w(" ");
                    self.print_child(node, idx + 1, depth);
                    idx += 2;
                    self.w("]");
                }
                _ => {
                    self.print_child(node, idx, depth);
                    idx += 1;
                }
            }
        }
    }

    fn print_next_param_child_node(&mut self, nd: NodeId, idx: &mut usize, kind: u64, depth: u32) {
        use spec_param::*;
        while *idx < self.num_children(nd) {
            let Some(child) = self.child(nd, *idx) else { return };
            *idx += 1;
            if matches!(
                self.kind(child),
                Kind::FunctionSignatureSpecializationParamKind | Kind::FunctionSignatureSpecializationParamPayload
            ) {
                continue;
            }
            match kind {
                CONSTANT_PROP_INTEGER | CONSTANT_PROP_FLOAT => {
                    if !self.f.has_text(child) {
                        return;
                    }
                    let text = self.f.text(child);
                    let demangled = demangle_symbol_as_string(text, self.nesting);
                    if demangled.is_empty() {
                        self.wb(text);
                    } else {
                        self.wb(&demangled);
                    }
                }
                CONSTANT_PROP_STRING => {
                    if self.f.has_text(child) {
                        let text = self.f.text(child);
                        if let Some(rest) = text.strip_prefix(b"_") {
                            self.wb(rest);
                            return;
                        }
                    }
                    self.print(Some(child), depth + 1, false);
                }
                CONSTANT_PROP_FUNCTION | CONSTANT_PROP_GLOBAL => {
                    let text = self.f.text(child);
                    let demangled = demangle_symbol_as_string(text, self.nesting);
                    if demangled.is_empty() {
                        self.wb(text);
                    } else {
                        self.wb(&demangled);
                    }
                }
                _ => {
                    self.print(Some(child), depth + 1, false);
                }
            }
            return;
        }
    }

    fn print_specialization_prefix(&mut self, node: NodeId, description: &str, depth: u32, param_prefix: &str) {
        if !self.options.display_generic_specializations {
            if !self.specialization_prefix_printed {
                self.w("specialized ");
                self.specialization_prefix_printed = true;
            }
            return;
        }
        if self.kind_of(self.child(node, 0)) == Some(Kind::RepresentationChanged) {
            self.w("representation changed of ");
            return;
        }
        self.w(description);
        self.w(" <");
        let mut separator = "";
        let mut arg_num = 0u64;
        let f = self.f;
        for &child in f.children(node) {
            match self.kind(child) {
                // We skip those nodes since it does not contain any information that is useful to our users.
                Kind::SpecializationPassID | Kind::DroppedArgument => {}
                Kind::IsSerialized => {
                    self.w(separator);
                    separator = ", ";
                    self.print(Some(child), depth + 1, false);
                }
                child_kind => {
                    // Ignore empty specializations.
                    if self.num_children(child) > 0 {
                        self.w(separator);
                        self.w(param_prefix);
                        separator = ", ";
                        match child_kind {
                            Kind::FunctionSignatureSpecializationParam => {
                                self.w("Arg[");
                                self.wn(arg_num);
                                self.w("] = ");
                                self.print_function_sig_specialization_params(child, depth);
                            }
                            Kind::FunctionSignatureSpecializationReturn => {
                                self.w("Return = ");
                                self.print_function_sig_specialization_params(child, depth);
                            }
                            _ => {
                                self.print(Some(child), depth + 1, false);
                            }
                        }
                    }
                    arg_num += 1;
                }
            }
        }
        self.w("> of ");
    }

    fn need_space_before_type(&self, ty: NodePointer, depth: u32) -> bool {
        let Some(ty) = ty else { return true };
        match self.kind(ty) {
            Kind::Type if depth <= MAX_DEPTH => self.need_space_before_type(self.child(ty, 0), depth + 1),
            Kind::FunctionType
            | Kind::NoEscapeFunctionType
            | Kind::UncurriedFunctionType
            | Kind::DependentGenericType => false,
            _ => true,
        }
    }

    /// Determine whether to print an entity's type.
    fn should_show_entity_type(&self, entity_kind: Kind) -> bool {
        match entity_kind {
            // The signature of a closure (its `Type` node) can optionally be omitted.
            Kind::ExplicitClosure | Kind::ImplicitClosure => self.options.show_closure_signature,
            _ => true,
        }
    }

    /// `print`: prints `node` and returns the context left to print in postfix form, if any.
    fn print(&mut self, node: NodePointer, depth: u32, as_prefix_context: bool) -> NodePointer {
        self.calls += 1;
        if !self.is_valid || self.calls > MAX_PRINT_CALLS || self.printer.len() > MAX_OUTPUT {
            self.set_invalid();
            return None;
        }
        // The C++ prints `<<too complex>>` and `<null node pointer>` here; the port reports the name as not
        // demangled instead.
        if depth > MAX_DEPTH {
            self.set_invalid();
            return None;
        }

        let Some(node) = node else {
            self.set_invalid();
            return None;
        };

        let kind = self.kind(node);
        let f = self.f;
        use Kind::*;
        match kind {
            Static => self.prefixed("static ", node, depth),
            AsyncRemoved => self.prefixed("async demotion of ", node, depth),
            RepresentationChanged => self.prefixed("representation changed of ", node, depth),
            CurryThunk => self.prefixed("curry thunk of ", node, depth),
            SILThunkIdentity => self.prefixed("identity thunk of ", node, depth),
            DispatchThunk => self.prefixed("dispatch thunk of ", node, depth),
            MethodDescriptor => self.prefixed("method descriptor for ", node, depth),
            MethodLookupFunction => self.prefixed("method lookup function for ", node, depth),
            ObjCMetadataUpdateFunction => self.prefixed("ObjC metadata update function for ", node, depth),
            ObjCResilientClassStub => self.prefixed("ObjC resilient class stub for ", node, depth),
            FullObjCResilientClassStub => self.prefixed("full ObjC resilient class stub for ", node, depth),
            OutlinedBridgedMethod => {
                self.w("outlined bridged method (");
                self.wb(f.text(node));
                self.w(") of ");
            }
            OutlinedCopy | OutlinedConsume => {
                self.w(if kind == OutlinedCopy { "outlined copy of " } else { "outlined consume of " });
                self.print_child(node, 0, depth);
                if self.num_children(node) > 1 {
                    self.print_child(node, 1, depth);
                }
            }
            OutlinedRetain => self.prefixed("outlined retain of ", node, depth),
            OutlinedRelease => self.prefixed("outlined release of ", node, depth),
            OutlinedInitializeWithTake | OutlinedInitializeWithTakeNoValueWitness => {
                self.prefixed("outlined init with take of ", node, depth)
            }
            OutlinedInitializeWithCopy | OutlinedInitializeWithCopyNoValueWitness => {
                self.prefixed("outlined init with copy of ", node, depth)
            }
            OutlinedAssignWithTake | OutlinedAssignWithTakeNoValueWitness => {
                self.prefixed("outlined assign with take of ", node, depth)
            }
            OutlinedAssignWithCopy | OutlinedAssignWithCopyNoValueWitness => {
                self.prefixed("outlined assign with copy of ", node, depth)
            }
            OutlinedDestroy | OutlinedDestroyNoValueWitness => self.prefixed("outlined destroy of ", node, depth),
            OutlinedEnumProjectDataForLoad => self.prefixed("outlined enum project data for load of ", node, depth),
            OutlinedEnumTagStore => self.prefixed("outlined enum tag store of ", node, depth),
            OutlinedEnumGetTag => self.prefixed("outlined enum get tag of ", node, depth),
            OutlinedVariable => {
                self.w("outlined variable #");
                self.wn(f.index(node));
                self.w(" of ");
            }
            OutlinedReadOnlyObject => {
                self.w("outlined read-only object #");
                self.wn(f.index(node));
                self.w(" of ");
            }
            Directness => match f.index(node) {
                0 => self.w("direct "),
                1 => self.w("indirect "),
                _ => self.set_invalid(),
            },
            AnonymousContext => {
                if self.options.qualify_entities && self.options.display_extension_contexts {
                    self.print_child(node, 1, depth);
                    self.w(".(unknown context at ");
                    self.print_child(node, 0, depth);
                    self.w(")");
                    if self.num_children(node) >= 3 && self.child(node, 2).is_some_and(|c| self.num_children(c) > 0) {
                        self.w("<");
                        self.print_child(node, 2, depth);
                        self.w(">");
                    }
                }
            }
            Extension => {
                if self.options.qualify_entities && self.options.display_extension_contexts {
                    self.w("(extension in ");
                    // Print the module where extension is defined.
                    let module = self.child(node, 0);
                    self.print(module, depth + 1, true);
                    self.w("):");
                }
                self.print_child(node, 1, depth);
                if self.num_children(node) == 3 {
                    // Currently the runtime does not mangle the generic signature.
                    if !self.options.print_for_type_name {
                        self.print_child(node, 2, depth);
                    }
                }
            }
            Variable => {
                return self.print_entity(node, depth, as_prefix_context, TypePrinting::WithColon, true, b"", -1, "");
            }
            Function | BoundGenericFunction => {
                return self.print_entity(
                    node,
                    depth,
                    as_prefix_context,
                    TypePrinting::FunctionStyle,
                    true,
                    b"",
                    -1,
                    "",
                );
            }
            Subscript => {
                return self.print_entity(
                    node,
                    depth,
                    as_prefix_context,
                    TypePrinting::FunctionStyle,
                    false,
                    b"",
                    -1,
                    "subscript",
                );
            }
            Macro => {
                let type_printing =
                    if self.num_children(node) == 3 { TypePrinting::WithColon } else { TypePrinting::FunctionStyle };
                return self.print_entity(node, depth, as_prefix_context, type_printing, true, b"", -1, "");
            }
            AccessorAttachedMacroExpansion
            | MemberAttributeAttachedMacroExpansion
            | MemberAttachedMacroExpansion
            | PeerAttachedMacroExpansion
            | ConformanceAttachedMacroExpansion
            | ExtensionAttachedMacroExpansion
            | PreambleAttachedMacroExpansion
            | BodyAttachedMacroExpansion => {
                let description = match kind {
                    AccessorAttachedMacroExpansion => "accessor",
                    MemberAttributeAttachedMacroExpansion => "memberAttribute",
                    MemberAttachedMacroExpansion => "member",
                    PeerAttachedMacroExpansion => "peer",
                    ConformanceAttachedMacroExpansion => "conformance",
                    ExtensionAttachedMacroExpansion => "extension",
                    PreambleAttachedMacroExpansion => "preamble",
                    _ => "body",
                };
                let macro_name = match self.child(node, 2) {
                    Some(child) => {
                        node_to_string(f, child, &DemangleOptions::default(), self.nesting).unwrap_or_default()
                    }
                    None => Vec::new(),
                };
                let mut extra_name = format!("{description} macro @").into_bytes();
                extra_name.extend_from_slice(&macro_name);
                extra_name.extend_from_slice(b" expansion #");
                let extra_index = self.child_index(node, 3).wrapping_add(1) as i32;
                return self.print_entity(
                    node,
                    depth,
                    as_prefix_context,
                    TypePrinting::NoType,
                    true,
                    &extra_name,
                    extra_index,
                    "",
                );
            }
            FreestandingMacroExpansion => {
                let extra_index = self.child_index(node, 2).wrapping_add(1) as i32;
                return self.print_entity(
                    node,
                    depth,
                    as_prefix_context,
                    TypePrinting::NoType,
                    true,
                    b"freestanding macro expansion #",
                    extra_index,
                    "",
                );
            }
            MacroExpansionLoc => {
                let n = self.num_children(node);
                if n > 0 {
                    self.w("module ");
                    self.print_child(node, 0, depth);
                }
                if n > 1 {
                    self.w(" file ");
                    self.print_child(node, 1, depth);
                }
                if n > 2 {
                    self.w(" line ");
                    self.print_child(node, 2, depth);
                }
                if n > 3 {
                    self.w(" column ");
                    self.print_child(node, 3, depth);
                }
            }
            MacroExpansionUniqueName => {
                let extra_index = self.child_index(node, 2).wrapping_add(1) as i32;
                return self.print_entity(
                    node,
                    depth,
                    as_prefix_context,
                    TypePrinting::NoType,
                    true,
                    b"unique name #",
                    extra_index,
                    "",
                );
            }
            GenericTypeParamDecl => {
                return self.print_entity(node, depth, as_prefix_context, TypePrinting::NoType, true, b"", -1, "");
            }
            ExplicitClosure | ImplicitClosure => {
                let type_printing = if self.options.show_function_argument_types {
                    TypePrinting::FunctionStyle
                } else {
                    TypePrinting::NoType
                };
                let extra_name: &[u8] = if kind == ExplicitClosure { b"closure #" } else { b"implicit closure #" };
                let extra_index = self.child_index(node, 1).wrapping_add(1) as i32;
                return self.print_entity(
                    node,
                    depth,
                    as_prefix_context,
                    type_printing,
                    false,
                    extra_name,
                    extra_index,
                    "",
                );
            }
            Global => self.print_children(Some(node), depth, None),
            Suffix => {
                if self.options.display_unmangled_suffix {
                    self.w(" with unmangled suffix ");
                    self.print_quoted_string(f.text(node));
                }
            }
            Initializer => {
                return self.print_entity(
                    node,
                    depth,
                    as_prefix_context,
                    TypePrinting::NoType,
                    false,
                    b"variable initialization expression",
                    -1,
                    "",
                );
            }
            PropertyWrapperBackingInitializer => {
                return self.print_entity(
                    node,
                    depth,
                    as_prefix_context,
                    TypePrinting::NoType,
                    false,
                    b"property wrapper backing initializer",
                    -1,
                    "",
                );
            }
            PropertyWrappedFieldInitAccessor => {
                return self.print_entity(
                    node,
                    depth,
                    as_prefix_context,
                    TypePrinting::NoType,
                    false,
                    b"property wrapped field init accessor",
                    -1,
                    "",
                );
            }
            PropertyWrapperInitFromProjectedValue => {
                return self.print_entity(
                    node,
                    depth,
                    as_prefix_context,
                    TypePrinting::NoType,
                    false,
                    b"property wrapper init from projected value",
                    -1,
                    "",
                );
            }
            DefaultArgumentInitializer => {
                let extra_index = self.child_index(node, 1) as i32;
                return self.print_entity(
                    node,
                    depth,
                    as_prefix_context,
                    TypePrinting::NoType,
                    false,
                    b"default argument ",
                    extra_index,
                    "",
                );
            }
            DeclContext | Type => self.print_child(node, 0, depth),
            TypeMangling => {
                let first = self.child(node, 0);
                if self.kind_of(first) == Some(LabelList) {
                    let function = self.child(node, 1).and_then(|ty| self.child(ty, 0));
                    self.print_function_type(first, function, depth);
                } else {
                    self.print(first, depth + 1, false);
                }
            }
            Class | Structure | Enum | Protocol | TypeAlias | OtherNominalType => {
                return self.print_entity(node, depth, as_prefix_context, TypePrinting::NoType, true, b"", -1, "");
            }
            LocalDeclName => {
                self.print_child(node, 1, depth);
                if self.options.display_local_name_contexts {
                    self.w(" #");
                    let index = self.child_index(node, 0);
                    self.wn(index.wrapping_add(1));
                }
            }
            PrivateDeclName => {
                let discriminator = self.child(node, 0).map_or(&[][..], |child| f.text(child));
                if self.num_children(node) > 1 {
                    if self.options.show_private_discriminators {
                        self.w("(");
                    }
                    self.print_child(node, 1, depth);
                    if self.options.show_private_discriminators {
                        self.w(" in ");
                        self.wb(discriminator);
                        self.w(")");
                    }
                } else if self.options.show_private_discriminators {
                    self.w("(in ");
                    self.wb(discriminator);
                    self.w(")");
                }
            }
            RelatedEntityDeclName => {
                self.w("related decl '");
                let text = self.child(node, 0).map_or(&[][..], |child| f.text(child));
                self.wb(text);
                self.w("' for ");
                self.print_child(node, 1, depth);
            }
            Module => {
                if self.options.display_module_names {
                    self.wb(f.text(node));
                }
            }
            Identifier
            | ClangType
            | BuiltinTypeName
            | MetatypeRepresentation
            | ImplConvention
            | ImplFunctionAttribute => self.wb(f.text(node)),
            Index | Number | SpecializationPassID | Integer => self.wn(f.index(node)),
            UnknownIndex => self.w("unknown index"),
            FunctionType
            | UncurriedFunctionType
            | NoEscapeFunctionType
            | AutoClosureType
            | EscapingAutoClosureType
            | ThinFunctionType
            | CFunctionPointer
            | ObjCBlock
            | EscapingObjCBlock => self.print_function_type(None, Some(node), depth),
            ArgumentTuple => {
                self.print_function_parameters(None, Some(node), depth, self.options.show_function_argument_types)
            }
            Tuple => {
                self.w("(");
                self.print_children(Some(node), depth, Some(", "));
                self.w(")");
            }
            TupleElement => {
                if let Some(label) = self.get_child_if(node, TupleElementName) {
                    self.wb(f.text(label));
                    self.w(": ");
                }
                let ty = self.get_child_if(node, Type);
                self.print(ty, depth + 1, false);
                if self.get_child_if(node, VariadicMarker).is_some() {
                    self.w("...");
                }
            }
            TupleElementName => {
                self.wb(f.text(node));
                self.w(": ");
            }
            Pack => {
                self.w("Pack{");
                self.print_children(Some(node), depth, Some(", "));
                self.w("}");
            }
            SILPackDirect | SILPackIndirect => {
                self.w(if kind == SILPackDirect { "@direct" } else { "@indirect" });
                self.w(" Pack{");
                self.print_children(Some(node), depth, Some(", "));
                self.w("}");
            }
            PackExpansion => self.prefixed("repeat ", node, depth),
            PackElement => {
                self.w("/* level: ");
                let level = self.child_index(node, 1);
                self.wn(level);
                self.w(" */ ");
                self.w("each ");
                self.print_child(node, 0, depth);
            }
            ReturnType => {
                if self.num_children(node) == 0 {
                    self.wb(f.text(node));
                } else {
                    self.print_children(Some(node), depth, None);
                }
            }
            RetroactiveConformance => {
                if self.num_children(node) == 2 {
                    self.w("retroactive @ ");
                    self.print_child(node, 0, depth);
                    self.print_child(node, 1, depth);
                }
            }
            Weak => self.prefixed("weak ", node, depth),
            Unowned => self.prefixed("unowned ", node, depth),
            Unmanaged => self.prefixed("unowned(unsafe) ", node, depth),
            InOut => self.prefixed("inout ", node, depth),
            Isolated => self.prefixed("isolated ", node, depth),
            Sending => self.prefixed("sending ", node, depth),
            CompileTimeLiteral => self.prefixed("_const ", node, depth),
            ConstValue => self.prefixed("@const ", node, depth),
            Shared => self.prefixed("__shared ", node, depth),
            Owned => self.prefixed("__owned ", node, depth),
            NoDerivative => self.prefixed("@noDerivative ", node, depth),
            NonObjCAttribute => self.w("@nonobjc "),
            ObjCAttribute => self.w("@objc "),
            DirectMethodReferenceAttribute => self.w("super "),
            DynamicAttribute => self.w("dynamic "),
            VTableAttribute => self.w("override "),
            FunctionSignatureSpecialization => {
                self.print_specialization_prefix(node, "function signature specialization", depth, "")
            }
            GenericPartialSpecialization => {
                self.print_specialization_prefix(node, "generic partial specialization", depth, "Signature = ")
            }
            GenericPartialSpecializationNotReAbstracted => self.print_specialization_prefix(
                node,
                "generic not-reabstracted partial specialization",
                depth,
                "Signature = ",
            ),
            GenericSpecialization | GenericSpecializationInResilienceDomain => {
                self.print_specialization_prefix(node, "generic specialization", depth, "")
            }
            GenericSpecializationPrespecialized => {
                self.print_specialization_prefix(node, "generic pre-specialization", depth, "")
            }
            GenericSpecializationNotReAbstracted => {
                self.print_specialization_prefix(node, "generic not re-abstracted specialization", depth, "")
            }
            InlinedGenericFunction => self.print_specialization_prefix(node, "inlined generic function", depth, ""),
            IsSerialized => self.w("serialized"),
            DroppedArgument => {
                self.w("param");
                self.wn(f.index(node));
                self.w("-removed");
            }
            GenericSpecializationParam => {
                self.print_child(node, 0, depth);
                for i in 1..self.num_children(node) {
                    self.w(if i == 1 { " with " } else { " and " });
                    self.print_child(node, i, depth);
                }
            }
            FunctionSignatureSpecializationReturn | FunctionSignatureSpecializationParam => {
                // "should be handled in printSpecializationPrefix"
                self.set_invalid();
            }
            FunctionSignatureSpecializationParamPayload => {
                if f.has_text(node) {
                    let text = f.text(node);
                    let demangled = demangle_symbol_as_string(text, self.nesting);
                    if demangled.is_empty() {
                        self.wb(text);
                    } else {
                        self.wb(&demangled);
                    }
                } else if f.has_index(node) {
                    self.wn(f.index(node));
                }
            }
            FunctionSignatureSpecializationParamKind => self.print_function_signature_specialization_param_kind(node),
            BuiltinTupleType => self.w("Builtin.TheTupleType"),
            BuiltinFixedArray => {
                self.w("Builtin.FixedArray<");
                self.print_child(node, 0, depth);
                self.w(", ");
                self.print_child(node, 1, depth);
                self.w(">");
            }
            BuiltinBorrow => {
                self.w("Builtin.Borrow<");
                self.print_child(node, 0, depth);
                self.w(">");
            }
            InfixOperator | PrefixOperator | PostfixOperator => {
                self.wb(f.text(node));
                self.w(match kind {
                    InfixOperator => " infix",
                    PrefixOperator => " prefix",
                    _ => " postfix",
                });
            }
            LazyProtocolWitnessTableAccessor | LazyProtocolWitnessTableCacheVariable => {
                self.w(if kind == LazyProtocolWitnessTableAccessor {
                    "lazy protocol witness table accessor for type "
                } else {
                    "lazy protocol witness table cache variable for type "
                });
                self.print_child(node, 0, depth);
                self.w(" and conformance ");
                self.print_child(node, 1, depth);
            }
            ProtocolSelfConformanceWitnessTable => {
                self.prefixed("protocol self-conformance witness table for ", node, depth)
            }
            ProtocolWitnessTableAccessor => self.prefixed("protocol witness table accessor for ", node, depth),
            ProtocolWitnessTable => self.prefixed("protocol witness table for ", node, depth),
            ProtocolWitnessTablePattern => self.prefixed("protocol witness table pattern for ", node, depth),
            GenericProtocolWitnessTable => self.prefixed("generic protocol witness table for ", node, depth),
            GenericProtocolWitnessTableInstantiationFunction => {
                self.prefixed("instantiation function for generic protocol witness table for ", node, depth)
            }
            ResilientProtocolWitnessTable => self.prefixed("resilient protocol witness table for ", node, depth),
            VTableThunk => {
                self.w("vtable thunk for ");
                self.print_child(node, 1, depth);
                self.w(" dispatching to ");
                self.print_child(node, 0, depth);
            }
            ProtocolSelfConformanceWitness => self.prefixed("protocol self-conformance witness for ", node, depth),
            ProtocolWitness => {
                self.w("protocol witness for ");
                self.print_child(node, 1, depth);
                self.w(" in conformance ");
                self.print_child(node, 0, depth);
            }
            PartialApplyForwarder | PartialApplyObjCForwarder => {
                if self.options.shorten_partial_apply {
                    self.w("partial apply");
                } else if kind == PartialApplyForwarder {
                    self.w("partial apply forwarder");
                } else {
                    self.w("partial apply ObjC forwarder");
                }
                if self.num_children(node) > 0 {
                    self.w(" for ");
                    self.print_children(Some(node), depth, None);
                }
            }
            KeyPathGetterThunkHelper
            | KeyPathSetterThunkHelper
            | KeyPathUnappliedMethodThunkHelper
            | KeyPathAppliedMethodThunkHelper => {
                self.w(match kind {
                    KeyPathGetterThunkHelper => "key path getter for ",
                    KeyPathSetterThunkHelper => "key path setter for ",
                    KeyPathUnappliedMethodThunkHelper => "key path unapplied method ",
                    _ => "key path applied method ",
                });
                self.print_child(node, 0, depth);
                self.w(" : ");
                for index in 1..self.num_children(node) {
                    let child = self.child(node, index);
                    if self.kind_of(child) == Some(IsSerialized) {
                        self.w(", ");
                    }
                    self.print(child, depth + 1, false);
                }
            }
            KeyPathEqualsThunkHelper | KeyPathHashThunkHelper => {
                self.w("key path index ");
                self.w(if kind == KeyPathEqualsThunkHelper { "equality" } else { "hash" });
                self.w(" operator for ");

                let mut last_child_index = self.num_children(node);
                let mut last_child = last_child_index.checked_sub(1).and_then(|i| self.child(node, i));
                if self.kind_of(last_child) == Some(IsSerialized) {
                    last_child_index -= 1;
                    last_child = last_child_index.checked_sub(1).and_then(|i| self.child(node, i));
                }

                if self.kind_of(last_child) == Some(DependentGenericSignature) {
                    self.print(last_child, depth + 1, false);
                    last_child_index -= 1;
                }

                self.w("(");
                for i in 0..last_child_index {
                    if i != 0 {
                        self.w(", ");
                    }
                    self.print_child(node, i, depth);
                }
                self.w(")");
            }
            FieldOffset => {
                // directness
                self.print_child(node, 0, depth);
                self.w("field offset for ");
                self.print_child(node, 1, depth);
            }
            EnumCase => self.prefixed("enum case for ", node, depth),
            ReabstractionThunk | ReabstractionThunkHelper => {
                if self.options.shorten_thunk {
                    self.w("thunk for ");
                    let last = self.num_children(node).saturating_sub(1);
                    self.print_child(node, last, depth);
                    return None;
                }
                self.w("reabstraction thunk ");
                if kind == ReabstractionThunkHelper {
                    self.w("helper ");
                }
                let mut idx = 0;
                if self.num_children(node) == 3 {
                    idx = 1;
                    self.print_child(node, 0, depth);
                    self.w(" ");
                }
                self.w("from ");
                self.print_child(node, idx + 1, depth);
                self.w(" to ");
                self.print_child(node, idx, depth);
            }
            ReabstractionThunkHelperWithGlobalActor => {
                self.print_child(node, 0, depth);
                self.w(" with global actor constraint ");
                self.print_child(node, 1, depth);
            }
            ReabstractionThunkHelperWithSelf => {
                self.w("reabstraction thunk ");
                let mut idx = 0;
                if self.num_children(node) == 4 {
                    idx = 1;
                    self.print_child(node, 0, depth);
                    self.w(" ");
                }
                self.w("from ");
                self.print_child(node, idx + 2, depth);
                self.w(" to ");
                self.print_child(node, idx + 1, depth);
                self.w(" self ");
                self.print_child(node, idx, depth);
            }
            AutoDiffFunction | AutoDiffDerivativeVTableThunk => self.print_auto_diff_function(node, depth),
            AutoDiffSelfReorderingReabstractionThunk => {
                self.w("autodiff self-reordering reabstraction thunk ");
                let children = f.children(node);
                let (Some(&from_type), Some(&to_type)) = (children.first(), children.get(1)) else {
                    self.set_invalid();
                    return None;
                };
                if self.options.shorten_thunk {
                    self.w("for ");
                    self.print(Some(from_type), depth + 1, false);
                    return None;
                }
                let mut next = 2;
                let optional_gen_sig =
                    children.get(next).copied().filter(|&child| self.kind(child) == DependentGenericSignature);
                if optional_gen_sig.is_some() {
                    next += 1;
                }
                self.w("for ");
                // kind
                self.print(children.get(next).copied(), depth + 1, false);
                if optional_gen_sig.is_some() {
                    self.print(optional_gen_sig, depth + 1, false);
                    self.w(" ");
                }
                self.w(" from ");
                self.print(Some(from_type), depth + 1, false);
                self.w(" to ");
                self.print(Some(to_type), depth + 1, false);
            }
            AutoDiffSubsetParametersThunk => {
                self.w("autodiff subset parameters thunk for ");
                let Some(mut current_index) = self.num_children(node).checked_sub(1) else {
                    self.set_invalid();
                    return None;
                };
                let mut take = |this: &Self| {
                    let child = this.child(node, current_index);
                    current_index = current_index.wrapping_sub(1);
                    child
                };
                let to_param_indices = take(self);
                let result_indices = take(self);
                let param_indices = take(self);
                let diff_kind = take(self);
                self.print(diff_kind, depth + 1, false);
                self.w(" from ");
                // Print the "from" thing.
                if current_index == 0 {
                    // the "from" type
                    self.print_child(node, 0, depth);
                } else if current_index < self.num_children(node) {
                    // the "from" global
                    for i in 0..current_index {
                        self.print_child(node, i, depth);
                    }
                }
                if self.options.shorten_thunk {
                    return None;
                }
                self.w(" with respect to parameters ");
                self.print(param_indices, depth + 1, false);
                self.w(" and results ");
                self.print(result_indices, depth + 1, false);
                self.w(" to parameters ");
                self.print(to_param_indices, depth + 1, false);
                if current_index > 0 && current_index < self.num_children(node) {
                    self.w(" of type ");
                    // "to" type
                    self.print_child(node, current_index, depth);
                }
            }
            AutoDiffFunctionKind => match u8::try_from(f.index(node)).unwrap_or(0) {
                b'f' => self.w("forward-mode derivative"),
                b'r' => self.w("reverse-mode derivative"),
                b'd' => self.w("differential"),
                b'p' => self.w("pullback"),
                _ => {}
            },
            DifferentiabilityWitness => self.print_differentiability_witness(node, depth),
            IndexSubset => {
                self.w("{");
                let mut printed_any_index = false;
                for (i, &c) in f.text(node).iter().enumerate() {
                    if c != b'S' {
                        continue;
                    }
                    if printed_any_index {
                        self.w(", ");
                    }
                    self.wn(i as u64);
                    printed_any_index = true;
                }
                self.w("}");
            }
            MergedFunction => {
                if !self.options.shorten_thunk {
                    self.w("merged ");
                }
            }
            TypeSymbolicReference | OpaqueTypeDescriptorSymbolicReference => {
                self.w(if kind == TypeSymbolicReference {
                    "type symbolic reference 0x"
                } else {
                    "opaque type symbolic reference 0x"
                });
                if let Some((address, space)) = f.remote_address(node) {
                    self.w(&format!("{address:X} ({space})"));
                } else if f.has_index(node) {
                    self.w(&format!("{:X}", f.index(node)));
                }
            }
            DistributedThunk => self.unless_shortened("distributed thunk "),
            DistributedAccessor => self.unless_shortened("distributed accessor for "),
            AccessibleFunctionRecord => self.unless_shortened("accessible function runtime record for "),
            DynamicallyReplaceableFunctionKey => self.unless_shortened("dynamically replaceable key for "),
            DynamicallyReplaceableFunctionImpl => self.unless_shortened("dynamically replaceable thunk for "),
            DynamicallyReplaceableFunctionVar => self.unless_shortened("dynamically replaceable variable for "),
            BackDeploymentThunk => self.unless_shortened("back deployment thunk for "),
            BackDeploymentFallback => self.w("back deployment fallback for "),
            ProtocolSymbolicReference => {
                self.w("protocol symbolic reference 0x");
                self.w(&format!("{:X}", f.index(node)));
            }
            GenericTypeMetadataPattern => self.prefixed("generic type metadata pattern for ", node, depth),
            Metaclass => self.prefixed("metaclass for ", node, depth),
            ProtocolSelfConformanceDescriptor => {
                self.prefixed("protocol self-conformance descriptor for ", node, depth)
            }
            ProtocolConformanceDescriptor => self.prefixed("protocol conformance descriptor for ", node, depth),
            ProtocolConformanceDescriptorRecord => {
                self.prefixed("protocol conformance descriptor runtime record for ", node, depth)
            }
            ProtocolDescriptor => self.prefixed("protocol descriptor for ", node, depth),
            ProtocolDescriptorRecord => self.prefixed("protocol descriptor runtime record for ", node, depth),
            ProtocolRequirementsBaseDescriptor => {
                self.prefixed("protocol requirements base descriptor for ", node, depth)
            }
            FullTypeMetadata => self.prefixed("full type metadata for ", node, depth),
            TypeMetadata => self.prefixed("type metadata for ", node, depth),
            TypeMetadataAccessFunction => self.prefixed("type metadata accessor for ", node, depth),
            TypeMetadataInstantiationCache => self.prefixed("type metadata instantiation cache for ", node, depth),
            TypeMetadataInstantiationFunction => {
                self.prefixed("type metadata instantiation function for ", node, depth)
            }
            TypeMetadataSingletonInitializationCache => {
                self.prefixed("type metadata singleton initialization cache for ", node, depth)
            }
            TypeMetadataCompletionFunction => self.prefixed("type metadata completion function for ", node, depth),
            TypeMetadataDemanglingCache => {
                self.prefixed("demangling cache variable for type metadata for ", node, depth)
            }
            TypeMetadataMangledNameRef => self.prefixed("mangled name ref for type metadata for ", node, depth),
            TypeMetadataLazyCache => self.prefixed("lazy cache variable for type metadata for ", node, depth),
            AssociatedConformanceDescriptor | DefaultAssociatedConformanceAccessor => {
                self.w(if kind == AssociatedConformanceDescriptor {
                    "associated conformance descriptor for "
                } else {
                    "default associated conformance accessor for "
                });
                self.print_child(node, 0, depth);
                self.w(".");
                self.print_child(node, 1, depth);
                self.w(": ");
                self.print_child(node, 2, depth);
            }
            AssociatedTypeDescriptor => self.prefixed("associated type descriptor for ", node, depth),
            AssociatedTypeMetadataAccessor => {
                self.w("associated type metadata accessor for ");
                self.print_child(node, 1, depth);
                self.w(" in ");
                self.print_child(node, 0, depth);
            }
            BaseConformanceDescriptor => {
                self.w("base conformance descriptor for ");
                self.print_child(node, 0, depth);
                self.w(": ");
                self.print_child(node, 1, depth);
            }
            DefaultAssociatedTypeMetadataAccessor => {
                self.prefixed("default associated type metadata accessor for ", node, depth)
            }
            AssociatedTypeWitnessTableAccessor => {
                self.w("associated type witness table accessor for ");
                self.print_child(node, 1, depth);
                self.w(" : ");
                self.print_child(node, 2, depth);
                self.w(" in ");
                self.print_child(node, 0, depth);
            }
            BaseWitnessTableAccessor => {
                self.w("base witness table accessor for ");
                self.print_child(node, 1, depth);
                self.w(" in ");
                self.print_child(node, 0, depth);
            }
            ClassMetadataBaseOffset => self.prefixed("class metadata base offset for ", node, depth),
            PropertyDescriptor => self.prefixed("property descriptor for ", node, depth),
            NominalTypeDescriptor => self.prefixed("nominal type descriptor for ", node, depth),
            NominalTypeDescriptorRecord => self.prefixed("nominal type descriptor runtime record for ", node, depth),
            OpaqueTypeDescriptor => self.prefixed("opaque type descriptor for ", node, depth),
            OpaqueTypeDescriptorRecord => self.prefixed("opaque type descriptor runtime record for ", node, depth),
            OpaqueTypeDescriptorAccessor => self.prefixed("opaque type descriptor accessor for ", node, depth),
            OpaqueTypeDescriptorAccessorImpl => self.prefixed("opaque type descriptor accessor impl for ", node, depth),
            OpaqueTypeDescriptorAccessorKey => self.prefixed("opaque type descriptor accessor key for ", node, depth),
            OpaqueTypeDescriptorAccessorVar => self.prefixed("opaque type descriptor accessor var for ", node, depth),
            CoroutineContinuationPrototype => self.prefixed("coroutine continuation prototype for ", node, depth),
            ValueWitness => {
                let witness = self.child_index(node, 0);
                let Some(name) = usize::try_from(witness).ok().and_then(|i| VALUE_WITNESS_NAMES.get(i)) else {
                    self.set_invalid();
                    return None;
                };
                self.w(name);
                self.w(if self.options.shorten_value_witness { " for " } else { " value witness for " });
                self.print_child(node, 1, depth);
            }
            ValueWitnessTable => self.prefixed("value witness table for ", node, depth),
            BoundGenericClass
            | BoundGenericStructure
            | BoundGenericEnum
            | BoundGenericProtocol
            | BoundGenericOtherNominalType
            | BoundGenericTypeAlias => self.print_bound_generic(node, depth),
            DynamicSelf => self.w("Self"),
            SILBoxType => self.prefixed("@box ", node, depth),
            Metatype => {
                let mut idx = 0;
                if self.num_children(node) == 2 {
                    self.print_child(node, idx, depth);
                    self.w(" ");
                    idx += 1;
                }
                let ty = self.child(node, idx).and_then(|ty| self.child(ty, 0));
                self.print_with_parens(ty, depth);
                if self.is_existential_type(ty) {
                    self.w(".Protocol");
                } else {
                    self.w(".Type");
                }
            }
            ConstrainedExistential => {
                self.w("any ");
                self.print_child(node, 0, depth);
                self.w("<");
                self.print_child(node, 1, depth);
                self.w(">");
            }
            ConstrainedExistentialRequirementList => self.print_children(Some(node), depth, Some(", ")),
            ExistentialMetatype => {
                let mut idx = 0;
                if self.num_children(node) == 2 {
                    self.print_child(node, idx, depth);
                    self.w(" ");
                    idx += 1;
                }
                self.print_child(node, idx, depth);
                self.w(".Type");
            }
            ConstrainedExistentialSelf => self.w("Self"),
            AssociatedTypeRef => {
                self.print_child(node, 0, depth);
                self.w(".");
                let name = self.child(node, 1).map_or(&[][..], |child| f.text(child));
                self.wb(name);
            }
            ProtocolList => {
                let type_list = self.child(node, 0)?;
                if self.num_children(type_list) == 0 {
                    self.w("Any");
                } else {
                    self.print_children(Some(type_list), depth, Some(" & "));
                }
            }
            ProtocolListWithClass => {
                if self.num_children(node) < 2 {
                    return None;
                }
                let protocols = self.child(node, 0);
                self.print_child(node, 1, depth);
                self.w(" & ");
                let protocols = protocols.filter(|&p| self.num_children(p) >= 1)?;
                let type_list = self.child(protocols, 0);
                self.print_children(type_list, depth, Some(" & "));
            }
            ProtocolListWithAnyObject => {
                let protocols = self.child(node, 0)?;
                let type_list = self.child(protocols, 0)?;
                if self.num_children(type_list) > 0 {
                    self.print_children(Some(type_list), depth, Some(" & "));
                    self.w(" & ");
                }
                if self.options.qualify_entities && self.options.display_stdlib_module {
                    self.wb(STDLIB_NAME);
                    self.w(".");
                }
                self.w("AnyObject");
            }
            // Don't print for now.
            AssociatedType => {}
            OwningAddressor => return self.print_abstract_storage(node, depth, as_prefix_context, "owningAddressor"),
            OwningMutableAddressor => {
                return self.print_abstract_storage(node, depth, as_prefix_context, "owningMutableAddressor");
            }
            NativeOwningAddressor => {
                return self.print_abstract_storage(node, depth, as_prefix_context, "nativeOwningAddressor");
            }
            NativeOwningMutableAddressor => {
                return self.print_abstract_storage(node, depth, as_prefix_context, "nativeOwningMutableAddressor");
            }
            NativePinningAddressor => {
                return self.print_abstract_storage(node, depth, as_prefix_context, "nativePinningAddressor");
            }
            NativePinningMutableAddressor => {
                return self.print_abstract_storage(node, depth, as_prefix_context, "nativePinningMutableAddressor");
            }
            UnsafeAddressor => return self.print_abstract_storage(node, depth, as_prefix_context, "unsafeAddressor"),
            UnsafeMutableAddressor => {
                return self.print_abstract_storage(node, depth, as_prefix_context, "unsafeMutableAddressor");
            }
            GlobalGetter | Getter => return self.print_abstract_storage(node, depth, as_prefix_context, "getter"),
            Setter => return self.print_abstract_storage(node, depth, as_prefix_context, "setter"),
            MaterializeForSet => {
                return self.print_abstract_storage(node, depth, as_prefix_context, "materializeForSet");
            }
            WillSet => return self.print_abstract_storage(node, depth, as_prefix_context, "willset"),
            DidSet => return self.print_abstract_storage(node, depth, as_prefix_context, "didset"),
            ReadAccessor => return self.print_abstract_storage(node, depth, as_prefix_context, "read"),
            YieldingBorrowAccessor => {
                return self.print_abstract_storage(node, depth, as_prefix_context, "yielding_borrow");
            }
            ModifyAccessor => return self.print_abstract_storage(node, depth, as_prefix_context, "modify"),
            YieldingMutateAccessor => {
                return self.print_abstract_storage(node, depth, as_prefix_context, "yielding_mutate");
            }
            InitAccessor => return self.print_abstract_storage(node, depth, as_prefix_context, "init"),
            BorrowAccessor => return self.print_abstract_storage(node, depth, as_prefix_context, "borrow"),
            MutateAccessor => return self.print_abstract_storage(node, depth, as_prefix_context, "mutate"),
            Allocator => {
                let name = if self.kind_of(self.child(node, 0)) == Some(Class) { "__allocating_init" } else { "init" };
                return self.print_entity(
                    node,
                    depth,
                    as_prefix_context,
                    TypePrinting::FunctionStyle,
                    false,
                    name.as_bytes(),
                    -1,
                    "",
                );
            }
            Constructor => {
                let has_name = self.num_children(node) > 2;
                return self.print_entity(
                    node,
                    depth,
                    as_prefix_context,
                    TypePrinting::FunctionStyle,
                    has_name,
                    b"init",
                    -1,
                    "",
                );
            }
            Destructor => {
                return self.print_entity(
                    node,
                    depth,
                    as_prefix_context,
                    TypePrinting::NoType,
                    false,
                    b"deinit",
                    -1,
                    "",
                );
            }
            Deallocator | IsolatedDeallocator => {
                let is_class = self.kind_of(self.child(node, 0)) == Some(Class);
                let name: &[u8] = match (kind, is_class) {
                    (Deallocator, true) => b"__deallocating_deinit",
                    (_, true) => b"__isolated_deallocating_deinit",
                    _ => b"deinit",
                };
                return self.print_entity(node, depth, as_prefix_context, TypePrinting::NoType, false, name, -1, "");
            }
            IVarInitializer => {
                return self.print_entity(
                    node,
                    depth,
                    as_prefix_context,
                    TypePrinting::NoType,
                    false,
                    b"__ivar_initializer",
                    -1,
                    "",
                );
            }
            IVarDestroyer => {
                return self.print_entity(
                    node,
                    depth,
                    as_prefix_context,
                    TypePrinting::NoType,
                    false,
                    b"__ivar_destroyer",
                    -1,
                    "",
                );
            }
            ProtocolConformance => {
                if self.num_children(node) == 4 {
                    // TODO: check if this is correct
                    self.w("property behavior storage of ");
                    self.print_child(node, 2, depth);
                    self.w(" in ");
                    self.print_child(node, 0, depth);
                    self.w(" : ");
                    self.print_child(node, 1, depth);
                } else {
                    self.print_child(node, 0, depth);
                    if self.options.display_protocol_conformances {
                        self.w(" : ");
                        self.print_child(node, 1, depth);
                        self.w(" in ");
                        self.print_child(node, 2, depth);
                    }
                }
            }
            TypeList => self.print_children(Some(node), depth, None),
            LabelList => {}
            ImplDifferentiabilityKind => {
                self.w("@differentiable");
                match u8::try_from(f.index(node)).unwrap_or(0) {
                    b'l' => self.w("(_linear)"),
                    b'f' => self.w("(_forward)"),
                    b'r' => self.w("(reverse)"),
                    _ => {}
                }
            }
            ImplEscaping => self.w("@escaping"),
            ImplNonisolatedNonsendingIsolation => self.w("@caller_isolated"),
            ImplErasedIsolation => self.w("@isolated(any)"),
            ImplCoroutineKind => {
                // Skip if text is empty. Otherwise, print with leading @.
                if !f.text(node).is_empty() {
                    self.w("@");
                    self.wb(f.text(node));
                }
            }
            ImplSendingResult => self.w("sending"),
            ImplParameterResultDifferentiability
            | ImplParameterSending
            | ImplParameterIsolated
            | ImplParameterImplicitLeading => {
                // Skip if text is empty. Otherwise, print with trailing space.
                if !f.text(node).is_empty() {
                    self.wb(f.text(node));
                    self.w(" ");
                }
            }
            ImplFunctionConvention => {
                self.w("@convention(");
                let name = self.child(node, 0).map_or(&[][..], |child| f.text(child));
                match self.num_children(node) {
                    1 => self.wb(name),
                    2 => {
                        self.wb(name);
                        self.w(", mangledCType: \"");
                        self.print_child(node, 1, depth);
                        self.w("\"");
                    }
                    _ => {}
                }
                self.w(")");
            }
            ImplFunctionConventionName => {}
            ImplErrorResult => {
                self.w("@error ");
                self.print_children(Some(node), depth, Some(" "));
            }
            ImplYield => {
                self.w("@yields ");
                self.print_children(Some(node), depth, Some(" "));
            }
            ImplParameter | ImplResult => {
                // Children: `convention, differentiability?, type`
                // Print convention.
                self.print_child(node, 0, depth);
                self.w(" ");
                let n = self.num_children(node);
                // Print differentiability, if it exists.
                if n == 3 {
                    self.print_child(node, 1, depth);
                }
                // Print differentiability and sending if it exists.
                if n == 4 {
                    self.print_child(node, 1, depth);
                    self.print_child(node, 2, depth);
                }
                // Print type.
                let last = f.last_child(node);
                self.print(last, depth + 1, false);
            }
            ImplFunctionType => self.print_impl_function_type(node, depth),
            ImplInvocationSubstitutions => {
                self.w("for <");
                let args = self.child(node, 0);
                self.print_children(args, depth, Some(", "));
                self.w(">");
            }
            ImplPatternSubstitutions => {
                self.w("@substituted ");
                self.print_child(node, 0, depth);
                self.w(" for <");
                let args = self.child(node, 1);
                self.print_children(args, depth, Some(", "));
                self.w(">");
            }
            ErrorType => self.w("<ERROR TYPE>"),
            DependentPseudogenericSignature | DependentGenericSignature => self.print_generic_signature(node, depth),
            DependentGenericParamCount | DependentGenericParamPackMarker | DependentGenericParamValueMarker => {
                // "should be printed as a child of a DependentGenericSignature"
                self.set_invalid();
            }
            DependentGenericConformanceRequirement => {
                self.print_child(node, 0, depth);
                self.w(": ");
                self.print_child(node, 1, depth);
            }
            DependentGenericInverseConformanceRequirement => {
                self.print_child(node, 0, depth);
                self.w(": ~");
                // InvertibleProtocols.def
                match self.child_index(node, 1) {
                    0 => self.w("Swift.Copyable"),
                    1 => self.w("Swift.Escapable"),
                    bit => {
                        self.w("Swift.<bit ");
                        self.wn(bit);
                        self.w(">");
                    }
                }
            }
            DependentGenericLayoutRequirement => {
                self.print_child(node, 0, depth);
                self.w(": ");
                let layout = self.child(node, 1).and_then(|layout| f.text(layout).first().copied());
                let name = match layout {
                    Some(b'U') => "_UnknownLayout",
                    Some(b'R') => "_RefCountedObject",
                    Some(b'N') => "_NativeRefCountedObject",
                    Some(b'C') => "AnyObject",
                    Some(b'D') => "_NativeClass",
                    Some(b'T' | b'E' | b'e') => "_Trivial",
                    Some(b'M' | b'm') => "_TrivialAtMost",
                    _ => "",
                };
                self.w(name);
                if self.num_children(node) > 2 {
                    self.w("(");
                    self.print_child(node, 2, depth);
                    if self.num_children(node) > 3 {
                        self.w(", ");
                        self.print_child(node, 3, depth);
                    }
                    self.w(")");
                }
            }
            DependentGenericSameTypeRequirement => {
                self.print_child(node, 0, depth);
                self.w(" == ");
                self.print_child(node, 1, depth);
            }
            DependentGenericSameShapeRequirement => {
                self.print_child(node, 0, depth);
                self.w(".shape == ");
                self.print_child(node, 1, depth);
                self.w(".shape");
            }
            DependentGenericParamType => {
                let index = self.child_index(node, 1) as u32;
                let param_depth = self.child_index(node, 0) as u32;
                self.w(&generic_parameter_name(u64::from(param_depth), u64::from(index)));
            }
            DependentGenericType => {
                let dep_ty = self.child(node, 1);
                self.print_child(node, 0, depth);
                if self.need_space_before_type(dep_ty, 0) {
                    self.w(" ");
                }
                self.print(dep_ty, depth + 1, false);
            }
            DependentMemberType => {
                self.print_child(node, 0, depth);
                self.w(".");
                self.print_child(node, 1, depth);
            }
            DependentAssociatedTypeRef => {
                if self.num_children(node) > 1 {
                    self.print_child(node, 1, depth);
                    self.w(".");
                }
                self.print_child(node, 0, depth);
            }
            ReflectionMetadataBuiltinDescriptor => {
                self.prefixed("reflection metadata builtin descriptor ", node, depth)
            }
            ReflectionMetadataFieldDescriptor => self.prefixed("reflection metadata field descriptor ", node, depth),
            ReflectionMetadataAssocTypeDescriptor => {
                self.prefixed("reflection metadata associated type descriptor ", node, depth)
            }
            ReflectionMetadataSuperclassDescriptor => {
                self.prefixed("reflection metadata superclass descriptor ", node, depth)
            }
            ConcurrentFunctionType => self.w("@Sendable "),
            DifferentiableFunctionType => {
                self.w("@differentiable");
                match u8::try_from(f.index(node)).unwrap_or(0) {
                    b'f' => self.w("(_forward)"),
                    b'r' => self.w("(reverse)"),
                    b'l' => self.w("(_linear)"),
                    _ => {}
                }
                self.w(" ");
            }
            GlobalActorFunctionType => {
                if self.num_children(node) > 0 {
                    self.w("@");
                    self.print_child(node, 0, depth);
                    self.w(" ");
                }
            }
            IsolatedAnyFunctionType => self.w("@isolated(any) "),
            NonIsolatedCallerFunctionType => self.w("nonisolated(nonsending) "),
            SendingResultFunctionType => self.w("sending "),
            AsyncAnnotation => self.w(" async"),
            ThrowsAnnotation => self.w(" throws"),
            TypedThrowsAnnotation => {
                self.w(" throws(");
                if self.num_children(node) == 1 {
                    self.print_child(node, 0, depth);
                }
                self.w(")");
            }
            EmptyList => self.w(" empty-list "),
            FirstElementMarker => self.w(" first-element-marker "),
            VariadicMarker => self.w(" variadic-marker "),
            SILBoxTypeWithLayout => {
                let layout = self.child(node, 0);
                let mut generic_args = None;
                if self.num_children(node) == 3 {
                    generic_args = self.child(node, 2);
                    self.print_child(node, 1, depth);
                    self.w(" ");
                }
                self.print(layout, depth + 1, false);
                if let Some(generic_args) = generic_args {
                    self.w(" <");
                    for i in 0..self.num_children(generic_args) {
                        if i > 0 {
                            self.w(", ");
                        }
                        self.print_child(generic_args, i, depth);
                    }
                    self.w(">");
                }
            }
            SILBoxLayout => {
                self.w("{");
                for i in 0..self.num_children(node) {
                    if i > 0 {
                        self.w(",");
                    }
                    self.w(" ");
                    self.print_child(node, i, depth);
                }
                self.w(" }");
            }
            SILBoxImmutableField | SILBoxMutableField => {
                self.w(if kind == SILBoxImmutableField { "let " } else { "var " });
                self.print_child(node, 0, depth);
            }
            AssocTypePath => self.print_children(Some(node), depth, Some(".")),
            ModuleDescriptor => self.prefixed("module descriptor ", node, depth),
            AnonymousDescriptor => self.prefixed("anonymous descriptor ", node, depth),
            ExtensionDescriptor => self.prefixed("extension descriptor ", node, depth),
            AssociatedTypeGenericParamRef => {
                self.w("generic parameter reference for associated type ");
                self.print_children(Some(node), depth, None);
            }
            AnyProtocolConformanceList => {
                if self.num_children(node) > 0 {
                    self.w("(");
                    for i in 0..self.num_children(node) {
                        if i > 0 {
                            self.w(", ");
                        }
                        self.print_child(node, i, depth);
                    }
                    self.w(")");
                }
            }
            ConcreteProtocolConformance => {
                self.w("concrete protocol conformance ");
                if f.has_index(node) {
                    self.w("#");
                    self.wn(f.index(node));
                    self.w(" ");
                }
                self.print_child(node, 0, depth);
                self.w(" to ");
                self.print_child(node, 1, depth);
                if self.num_children(node) > 2 && self.child(node, 2).is_some_and(|c| self.num_children(c) > 0) {
                    self.w(" with conditional requirements: ");
                    self.print_child(node, 2, depth);
                }
            }
            PackProtocolConformance => {
                self.w("pack protocol conformance ");
                self.print_children(Some(node), depth, None);
            }
            DependentAssociatedConformance => {
                self.w("dependent associated conformance ");
                self.print_children(Some(node), depth, None);
            }
            DependentProtocolConformanceAssociated
            | DependentProtocolConformanceInherited
            | DependentProtocolConformanceRoot => {
                self.w(match kind {
                    DependentProtocolConformanceAssociated => "dependent associated protocol conformance ",
                    DependentProtocolConformanceInherited => "dependent inherited protocol conformance ",
                    _ => "dependent root protocol conformance ",
                });
                let index = self.child(node, 2);
                self.print_optional_index(index);
                self.print_child(node, 0, depth);
                self.w(" to ");
                self.print_child(node, 1, depth);
            }
            DependentProtocolConformanceOpaque => {
                self.w("opaque result conformance ");
                self.print_child(node, 0, depth);
                self.w(" of ");
                self.print_child(node, 1, depth);
            }
            ProtocolConformanceRefInTypeModule => {
                self.w("protocol conformance ref (type's module) ");
                self.print_children(Some(node), depth, None);
            }
            ProtocolConformanceRefInProtocolModule => {
                self.w("protocol conformance ref (protocol's module) ");
                self.print_children(Some(node), depth, None);
            }
            ProtocolConformanceRefInOtherModule => {
                self.w("protocol conformance ref (retroactive) ");
                self.print_children(Some(node), depth, None);
            }
            SugaredOptional => {
                let child = self.child(node, 0);
                self.print_with_parens(child, depth);
                self.w("?");
            }
            SugaredArray => {
                self.w("[");
                self.print_child(node, 0, depth);
                self.w("]");
            }
            SugaredInlineArray => {
                self.w("[");
                self.print_child(node, 0, depth);
                self.w(" of ");
                self.print_child(node, 1, depth);
                self.w("]");
            }
            SugaredDictionary => {
                self.w("[");
                self.print_child(node, 0, depth);
                self.w(" : ");
                self.print_child(node, 1, depth);
                self.w("]");
            }
            SugaredParen => {
                self.w("(");
                self.print_child(node, 0, depth);
                self.w(")");
            }
            OpaqueReturnType => self.w("some"),
            OpaqueReturnTypeOf => {
                self.w("<<opaque return type of ");
                self.print_children(Some(node), depth, None);
                self.w(">>");
            }
            OpaqueType => {
                self.print_child(node, 0, depth);
                self.w(".");
                self.print_child(node, 1, depth);
            }
            AccessorFunctionReference => {
                self.w("accessor function at ");
                self.wn(f.index(node));
            }
            CanonicalSpecializedGenericMetaclass => self.prefixed("specialized generic metaclass for ", node, depth),
            CanonicalSpecializedGenericTypeMetadataAccessFunction => {
                self.prefixed("canonical specialized generic type metadata accessor for ", node, depth)
            }
            MetadataInstantiationCache => self.prefixed("metadata instantiation cache for ", node, depth),
            NoncanonicalSpecializedGenericTypeMetadata => {
                self.prefixed("noncanonical specialized generic type metadata for ", node, depth)
            }
            NoncanonicalSpecializedGenericTypeMetadataCache => {
                self.prefixed("cache variable for noncanonical specialized generic type metadata for ", node, depth)
            }
            GlobalVariableOnceToken | GlobalVariableOnceFunction => {
                self.w(if kind == GlobalVariableOnceToken {
                    "one-time initialization token for "
                } else {
                    "one-time initialization function for "
                });
                // The C++ calls printContext here and discards the answer.
                self.print_child(node, 1, depth);
            }
            GlobalVariableOnceDeclList => {
                if self.num_children(node) == 1 {
                    self.print_child(node, 0, depth);
                } else {
                    self.w("(");
                    for i in 0..self.num_children(node) {
                        if i != 0 {
                            self.w(", ");
                        }
                        self.print_child(node, i, depth);
                    }
                    self.w(")");
                }
            }
            CheckedObjCAsyncCompletionHandlerImpl | ObjCAsyncCompletionHandlerImpl => {
                if kind == CheckedObjCAsyncCompletionHandlerImpl {
                    self.w("checked ");
                }
                self.w("@objc completion handler block implementation for ");
                if self.num_children(node) >= 4 {
                    self.print_child(node, 3, depth);
                }
                self.print_child(node, 0, depth);
                self.w(" with result type ");
                self.print_child(node, 1, depth);
                match self.child_index(node, 2) {
                    0 => {}
                    1 => self.w(" nonzero on error"),
                    2 => self.w(" zero on error"),
                    _ => self.w(" <invalid error flag>"),
                }
            }
            CanonicalPrespecializedGenericTypeCachingOnceToken => {
                self.prefixed("flag for loading of canonical specialized generic type metadata for ", node, depth)
            }
            AsyncFunctionPointer => self.w("async function pointer to "),
            AsyncAwaitResumePartialFunction | AsyncSuspendResumePartialFunction => {
                if self.options.show_async_resume_partial {
                    self.w("(");
                    self.print_child(node, 0, depth);
                    self.w(")");
                    self.w(if kind == AsyncAwaitResumePartialFunction {
                        " await resume partial function for "
                    } else {
                        " suspend resume partial function for "
                    });
                }
            }
            Uniquable => self.prefixed("uniquable ", node, depth),
            ExtendedExistentialTypeShape => {
                // Printing the requirement signature is pretty useless if we don't print `where` clauses.
                let saved_display_where_clauses = self.options.display_where_clauses;
                self.options.display_where_clauses = true;

                // The C++ reads the children one past where they are; the port keeps that.
                let (gen_sig, ty) = if self.num_children(node) == 2 {
                    (self.child(node, 1), self.child(node, 2))
                } else {
                    (None, self.child(node, 1))
                };

                self.w("existential shape for ");
                if gen_sig.is_some() {
                    self.print(gen_sig, depth + 1, false);
                    self.w(" ");
                }
                self.w("any ");
                self.print(ty, depth + 1, false);

                self.options.display_where_clauses = saved_display_where_clauses;
            }
            UniqueExtendedExistentialTypeShapeSymbolicReference => {
                self.w("unique existential shape symbolic reference 0x");
                self.w(&format!("{:X}", f.index(node)));
            }
            NonUniqueExtendedExistentialTypeShapeSymbolicReference => {
                self.w("non-unique existential shape symbolic reference 0x");
                self.w(&format!("{:X}", f.index(node)));
            }
            ObjectiveCProtocolSymbolicReference => {
                self.w("objective-c protocol symbolic reference 0x");
                self.w(&format!("{:X}", f.index(node)));
            }
            SymbolicExtendedExistentialType => {
                let shape = self.child(node, 0);
                let is_unique = self.kind_of(shape) == Some(UniqueExtendedExistentialTypeShapeSymbolicReference);
                self.w("symbolic existential type (");
                if !is_unique {
                    self.w("non-");
                }
                self.w("unique) 0x");
                let index = shape.map_or(0, |shape| f.index(shape));
                self.w(&format!("{index:X}"));
                self.w(" <");
                self.print_child(node, 1, depth);
                if self.num_children(node) > 2 {
                    self.w(", ");
                    self.print_child(node, 2, depth);
                }
                self.w(">");
            }
            HasSymbolQuery => self.w("#_hasSymbol query for "),
            OpaqueReturnTypeIndex | OpaqueReturnTypeParent => {}
            NegativeInteger => self.w(&(f.index(node) as i64).to_string()),
            CoroFunctionPointer => self.w("coro function pointer to "),
            DefaultOverride => self.w("default override of "),
            PackElementLevel => {
                // "should be handled in Node::Kind::PackElement"
                self.set_invalid();
            }
        }
        None
    }

    /// The many `Printer << "prefix "; print(Node->getChild(0), depth + 1);` cases.
    fn prefixed(&mut self, prefix: &str, node: NodeId, depth: u32) {
        self.w(prefix);
        self.print_child(node, 0, depth);
    }

    /// The `if (!Options.ShortenThunk) Printer << "..."` cases.
    fn unless_shortened(&mut self, text: &str) {
        if !self.options.shorten_thunk {
            self.w(text);
        }
    }

    fn print_quoted_string(&mut self, value: &[u8]) {
        self.w("\"");
        for &c in value {
            match c {
                b'\\' => self.w("\\\\"),
                b'\t' => self.w("\\t"),
                b'\n' => self.w("\\n"),
                b'\r' => self.w("\\r"),
                b'"' => self.w("\\\""),
                0 => self.w("\\0"),
                // Other control or high-bit characters should get escaped.
                _ if !(0x20..0x7F).contains(&c) => self.w(&format!("\\x{c:02X}")),
                _ => self.wc(c),
            }
        }
        self.w("\"");
    }

    fn print_function_signature_specialization_param_kind(&mut self, node: NodeId) {
        use spec_param::*;
        let raw = self.f.index(node);

        let mut printed_option_set = false;
        if raw & EXISTENTIAL_TO_GENERIC != 0 {
            printed_option_set = true;
            self.w("Existential To Protocol Constrained Generic");
        }
        for (flag, text) in
            [(DEAD, "Dead"), (OWNED_TO_GUARANTEED, "Owned To Guaranteed"), (GUARANTEED_TO_OWNED, "Guaranteed To Owned")]
        {
            if raw & flag != 0 {
                if printed_option_set {
                    self.w(" and ");
                }
                printed_option_set = true;
                self.w(text);
            }
        }
        if raw & SROA != 0 {
            if printed_option_set {
                self.w(" and ");
            }
            self.w("Exploded");
            return;
        }
        if printed_option_set {
            return;
        }

        let text = match raw {
            BOX_TO_VALUE => "Value Promoted from Box",
            BOX_TO_STACK => "Stack Promoted from Box",
            IN_OUT_TO_OUT => "InOut Converted to Out",
            CONSTANT_PROP_FUNCTION => "Constant Propagated Function",
            CONSTANT_PROP_GLOBAL => "Constant Propagated Global",
            CONSTANT_PROP_INTEGER => "Constant Propagated Integer",
            CONSTANT_PROP_FLOAT => "Constant Propagated Float",
            CONSTANT_PROP_STRING => "Constant Propagated String",
            CONSTANT_PROP_KEY_PATH => "Constant Propagated KeyPath",
            CONSTANT_PROP_STRUCT => "Constant Propagated Struct",
            CLOSURE_PROP => "Closure Propagated",
            ESCAPING_CLOSURE_PROP => "Escaping Closure Propagated",
            CLOSURE_PROP_PREVIOUS_ARG => "Same As Argument",
            _ => "",
        };
        self.w(text);
    }

    fn print_auto_diff_function(&mut self, node: NodeId, depth: u32) {
        let n = self.num_children(node);
        let mut prefix_end_index = 0;
        while prefix_end_index != n
            && self.kind_of(self.child(node, prefix_end_index)) != Some(Kind::AutoDiffFunctionKind)
        {
            prefix_end_index += 1;
        }
        let func_kind = self.child(node, prefix_end_index);
        let param_indices = self.child(node, prefix_end_index + 1);
        let result_indices = self.child(node, prefix_end_index + 2);
        if self.kind(node) == Kind::AutoDiffDerivativeVTableThunk {
            self.w("vtable thunk for ");
        }
        self.print(func_kind, depth + 1, false);
        self.w(" of ");
        let mut optional_gen_sig = None;
        for i in 0..prefix_end_index {
            // The last node may be a generic signature. If so, print it later.
            if i == prefix_end_index - 1 && self.kind_of(self.child(node, i)) == Some(Kind::DependentGenericSignature) {
                optional_gen_sig = self.child(node, i);
                break;
            }
            self.print_child(node, i, depth);
        }
        if self.options.shorten_thunk {
            return;
        }
        self.w(" with respect to parameters ");
        self.print(param_indices, depth + 1, false);
        self.w(" and results ");
        self.print(result_indices, depth + 1, false);
        if optional_gen_sig.is_some() && self.options.display_where_clauses {
            self.w(" with ");
            self.print(optional_gen_sig, depth + 1, false);
        }
    }

    fn print_differentiability_witness(&mut self, node: NodeId, depth: u32) {
        let n = self.num_children(node);
        let has_sig = self.kind_of(self.f.last_child(node)) == Some(Kind::DependentGenericSignature);
        let Some(kind_node_index) = n.checked_sub(if has_sig { 4 } else { 3 }) else {
            self.set_invalid();
            return;
        };
        match u8::try_from(self.child_index(node, kind_node_index)).unwrap_or(0) {
            b'f' => self.w("forward-mode"),
            b'r' => self.w("reverse-mode"),
            b'd' => self.w("normal"),
            b'l' => self.w("linear"),
            _ => {}
        }
        self.w(" differentiability witness for ");
        let mut idx = 0;
        while idx < n && self.kind_of(self.child(node, idx)) != Some(Kind::Index) {
            self.print_child(node, idx, depth);
            idx += 1;
        }
        // kind (handled earlier)
        idx += 1;
        self.w(" with respect to parameters ");
        // parameter indices
        self.print_child(node, idx, depth);
        idx += 1;
        self.w(" and results ");
        self.print_child(node, idx, depth);
        idx += 1;
        if idx < n {
            self.w(" with ");
            self.print_child(node, idx, depth);
        }
    }

    fn print_abstract_storage(
        &mut self,
        node: NodeId,
        depth: u32,
        as_prefix_content: bool,
        extra_name: &str,
    ) -> NodePointer {
        let Some(storage) = self.child(node, 0) else {
            self.set_invalid();
            return None;
        };
        match self.kind(storage) {
            Kind::Variable => self.print_entity(
                storage,
                depth,
                as_prefix_content,
                TypePrinting::WithColon,
                true,
                extra_name.as_bytes(),
                -1,
                "",
            ),
            Kind::Subscript => self.print_entity(
                storage,
                depth,
                as_prefix_content,
                TypePrinting::WithColon,
                false,
                extra_name.as_bytes(),
                -1,
                "subscript",
            ),
            _ => {
                // "Not an abstract storage node"
                self.set_invalid();
                None
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn print_entity(
        &mut self,
        entity: NodeId,
        depth: u32,
        as_prefix_context: bool,
        mut type_pr: TypePrinting,
        has_name: bool,
        extra_name: &[u8],
        extra_index: i32,
        overwrite_name: &str,
    ) -> NodePointer {
        let mut entity = entity;
        let mut generic_function_type_list = None;
        if self.kind(entity) == Kind::BoundGenericFunction {
            generic_function_type_list = self.child(entity, 1);
            let Some(inner) = self.child(entity, 0) else {
                self.set_invalid();
                return None;
            };
            entity = inner;
        }

        // Either we print the context in prefix form "<context>.<name>" or in suffix form
        // "<name> in <context>".
        let mut multi_word_name = extra_name.contains(&b' ');
        // Also a local name (e.g. Mystruct #1) does not look good if its context is printed in prefix form.
        let local_name = has_name && self.kind_of(self.child(entity, 1)) == Some(Kind::LocalDeclName);
        if local_name && self.options.display_local_name_contexts {
            multi_word_name = true;
        }

        if as_prefix_context && (type_pr != TypePrinting::NoType || multi_word_name) {
            // If the context has a type to be printed, we can't use the prefix form.
            return Some(entity);
        }

        let mut postfix_context = None;
        let Some(context) = self.child(entity, 0) else {
            self.set_invalid();
            return None;
        };
        if self.print_context(context) {
            if multi_word_name {
                // If the name contains some spaces we don't print the context now but later in suffix form.
                postfix_context = Some(context);
            } else {
                let current_pos = self.printer.len();
                postfix_context = self.print(Some(context), depth + 1, true);

                // Was the context printed as prefix?
                if self.printer.len() != current_pos {
                    self.w(".");
                }
            }
        }

        self.print_function_name(has_name, overwrite_name, extra_name, multi_word_name, extra_index, entity, depth);

        if type_pr != TypePrinting::NoType {
            let Some(ty) = self.get_child_if(entity, Kind::Type).and_then(|ty| self.child(ty, 0)) else {
                self.set_invalid();
                return None;
            };
            if type_pr == TypePrinting::FunctionStyle {
                // We expect to see a function type here, but if we don't, use the colon.
                let mut t = Some(ty);
                let mut steps = 0;
                while self.kind_of(t) == Some(Kind::DependentGenericType) && steps <= MAX_DEPTH {
                    t = t.and_then(|t| self.child(t, 1)).and_then(|t| self.child(t, 0));
                    steps += 1;
                }
                if !matches!(
                    self.kind_of(t),
                    Some(
                        Kind::FunctionType
                            | Kind::NoEscapeFunctionType
                            | Kind::UncurriedFunctionType
                            | Kind::CFunctionPointer
                            | Kind::ThinFunctionType
                    )
                ) {
                    type_pr = TypePrinting::WithColon;
                }
            }

            if type_pr == TypePrinting::WithColon {
                if self.options.display_entity_types {
                    self.w(" : ");
                    self.print_entity_type(entity, ty, generic_function_type_list, depth);
                }
            } else if self.should_show_entity_type(self.kind(entity)) {
                if multi_word_name || self.need_space_before_type(Some(ty), 0) {
                    self.w(" ");
                }
                self.print_entity_type(entity, ty, generic_function_type_list, depth);
            }
        }
        if !as_prefix_context && postfix_context.is_some() && (!local_name || self.options.display_local_name_contexts)
        {
            // Print any left over context which couldn't be printed in prefix form.
            if matches!(
                self.kind(entity),
                Kind::DefaultArgumentInitializer
                    | Kind::Initializer
                    | Kind::PropertyWrapperBackingInitializer
                    | Kind::PropertyWrappedFieldInitAccessor
                    | Kind::PropertyWrapperInitFromProjectedValue
            ) {
                self.w(" of ");
            } else {
                self.w(" in ");
            }
            self.print(postfix_context, depth + 1, false);
            postfix_context = None;
        }
        postfix_context
    }

    #[allow(clippy::too_many_arguments)]
    fn print_function_name(
        &mut self,
        has_name: bool,
        overwrite_name: &str,
        mut extra_name: &[u8],
        multi_word_name: bool,
        mut extra_index: i32,
        entity: NodeId,
        depth: u32,
    ) {
        if has_name || !overwrite_name.is_empty() {
            if !extra_name.is_empty() && multi_word_name {
                self.wb(extra_name);
                if extra_index >= 0 {
                    self.wn(extra_index as u64);
                }
                self.w(" of ");
                extra_name = b"";
                extra_index = -1;
            }
            let current_pos = self.printer.len();
            if !overwrite_name.is_empty() {
                self.w(overwrite_name);
            } else {
                let name = self.child(entity, 1);
                if self.kind_of(name) != Some(Kind::PrivateDeclName) {
                    self.print(name, depth + 1, false);
                }
                if let Some(private_name) = self.get_child_if(entity, Kind::PrivateDeclName) {
                    self.print(Some(private_name), depth + 1, false);
                }
            }
            if self.printer.len() != current_pos && !extra_name.is_empty() {
                self.w(".");
            }
        }
        if !extra_name.is_empty() {
            self.wb(extra_name);
            if extra_index >= 0 {
                self.wn(extra_index as u64);
            }
        }
    }

    fn print_entity_type(&mut self, entity: NodeId, ty: NodeId, generic_function_type_list: NodePointer, depth: u32) {
        let label_list = self.get_child_if(entity, Kind::LabelList);
        if label_list.is_some() || generic_function_type_list.is_some() {
            let mut ty = Some(ty);
            if generic_function_type_list.is_some() {
                self.w("<");
                self.print_children(generic_function_type_list, depth, Some(", "));
                self.w(">");
            }
            if self.kind_of(ty) == Some(Kind::DependentGenericType) {
                let generic = ty.unwrap_or(entity);
                if generic_function_type_list.is_none() {
                    // generic signature
                    self.print_child(generic, 0, depth);
                }
                let dependent_type = self.child(generic, 1);
                if self.need_space_before_type(dependent_type, 0) {
                    self.w(" ");
                }
                ty = dependent_type.and_then(|dependent| self.child(dependent, 0));
            }
            self.print_function_type(label_list, ty, depth);
        } else {
            self.print(Some(ty), depth + 1, false);
        }
    }
}
