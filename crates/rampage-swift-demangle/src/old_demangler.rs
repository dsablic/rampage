// This file is a Rust port of part of the Swift project's lib/Demangling/OldDemangler.cpp (the `OldDemangler`
// class), at swift-6.4.2-RELEASE.
// Copyright (c) 2014-2025 Apple Inc. and the Swift project authors.
// Licensed under the Apache License v2.0 with Runtime Library Exception (see LICENSE-swift.txt).
// Ported to Rust and modified by the Rampage Authors.
//
// Modifications: functions keep their C++ names in snake_case so this file can be read side by side with
// OldDemangler.cpp. Only type manglings (`_Tt`) are read, the form the Objective-C runtime names of Swift classes
// and protocols still have, with the entities a local type's context names; the thunks, witnesses, metadata and
// specializations of Swift 1-3 symbols (`demangleGlobal` and its helpers) are left out. A name with characters left
// over fails instead of getting a suffix node. Hostile input is bounded: recursion through contexts, archetypes and
// generic arguments is capped like that through types, and so is the node count.

use crate::demangler::{MANGLING_MODULE_CLANG_IMPORTER, MANGLING_MODULE_OBJC, MAX_NODES, STDLIB_NAME};
use crate::node::{Kind, NodeFactory, NodeId};
use crate::punycode;

type NodePointer = Option<NodeId>;

/// `OldDemangler::MaxDepth`.
const MAX_DEPTH: u32 = 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ImplConventionContext {
    Callee,
    Parameter,
    Result,
}

pub(crate) struct OldDemangler<'t> {
    pub(crate) f: NodeFactory,
    text: &'t [u8],
    substitutions: Vec<NodeId>,
}

impl<'t> OldDemangler<'t> {
    pub(crate) fn new(mangled: &'t [u8]) -> Self {
        Self { f: NodeFactory::new(), text: mangled, substitutions: Vec::new() }
    }

    /// `demangleTopLevel` for a type mangling.
    pub(crate) fn demangle_top_level(&mut self) -> NodePointer {
        if !self.next_if_str(b"_Tt") {
            return None;
        }
        let ty = self.demangle_type(1)?;
        if !self.text.is_empty() || self.over_limit() {
            return None;
        }
        let mangling = self.with_children(Kind::TypeMangling, &[ty]);
        Some(self.with_children(Kind::Global, &[mangling]))
    }

    fn over_limit(&self) -> bool {
        self.f.len() > MAX_NODES || self.f.over_budget()
    }

    fn with_children(&mut self, kind: Kind, children: &[NodeId]) -> NodeId {
        let node = self.f.create_node(kind);
        for &child in children {
            self.f.add_child(node, child);
        }
        node
    }

    // `NameSource`.

    /// The next character, or `.` (unused in manglings) at the end.
    fn peek(&self) -> u8 {
        self.text.first().copied().unwrap_or(b'.')
    }

    fn next(&mut self) -> u8 {
        let c = self.peek();
        self.text = self.text.get(1..).unwrap_or_default();
        c
    }

    fn next_if(&mut self, c: u8) -> bool {
        self.next_if_str(&[c])
    }

    fn next_if_str(&mut self, prefix: &[u8]) -> bool {
        match self.text.strip_prefix(prefix) {
            Some(rest) => {
                self.text = rest;
                true
            }
            None => false,
        }
    }

    /// Wraps on overflow, as the C++ does.
    fn demangle_natural(&mut self) -> Option<u64> {
        if !self.peek().is_ascii_digit() {
            return None;
        }
        let mut number = 0u64;
        while self.peek().is_ascii_digit() {
            number = number.wrapping_mul(10).wrapping_add(u64::from(self.next() - b'0'));
        }
        Some(number)
    }

    fn demangle_builtin_size(&mut self) -> Option<u64> {
        let size = self.demangle_natural()?;
        self.next_if(b'_').then_some(size)
    }

    fn demangle_decl_name(&mut self) -> NodePointer {
        // decl-name ::= local-decl-name
        // local-decl-name ::= 'L' index identifier
        if self.next_if(b'L') {
            let discriminator = self.demangle_index_as_node()?;
            let name = self.demangle_identifier(None)?;
            return Some(self.with_children(Kind::LocalDeclName, &[discriminator, name]));
        }
        if self.next_if(b'P') {
            let discriminator = self.demangle_identifier(None)?;
            let name = self.demangle_identifier(None)?;
            return Some(self.with_children(Kind::PrivateDeclName, &[discriminator, name]));
        }
        // decl-name ::= identifier
        self.demangle_identifier(None)
    }

    fn demangle_identifier(&mut self, kind: Option<Kind>) -> NodePointer {
        let is_punycoded = self.next_if(b'X');
        let mut operator = None;
        if self.next_if(b'o') {
            // Operator identifiers aren't valid in the contexts that are building more specific identifiers.
            if kind.is_some() {
                return None;
            }
            operator = Some(match self.next() {
                b'p' => Kind::PrefixOperator,
                b'P' => Kind::PostfixOperator,
                b'i' => Kind::InfixOperator,
                _ => return None,
            });
        }
        let length = usize::try_from(self.demangle_natural()?).ok()?;
        let (identifier, rest) = self.text.split_at_checked(length)?;
        self.text = rest;
        let decoded;
        let identifier = if is_punycoded {
            decoded = punycode::decode_punycode_utf8(identifier)?;
            decoded.as_slice()
        } else {
            identifier
        };
        if identifier.is_empty() {
            return None;
        }
        let Some(operator) = operator else {
            return Some(self.f.create_text_node(kind.unwrap_or(Kind::Identifier), identifier));
        };
        //                       abcdefghijklmnopqrstuvwxyz
        const OPERATORS: &[u8] = b"& @/= >    <*!|+?%-~   ^ .";
        let mut name = Vec::with_capacity(identifier.len());
        for &c in identifier {
            // Pass through Unicode characters.
            if !c.is_ascii() {
                name.push(c);
                continue;
            }
            let index = usize::from(c.checked_sub(b'a')?);
            name.push(*OPERATORS.get(index).filter(|&&c| c != b' ')?);
        }
        Some(self.f.create_text_node(operator, &name))
    }

    fn demangle_index(&mut self) -> Option<u64> {
        if self.next_if(b'_') {
            return Some(0);
        }
        let natural = self.demangle_natural()?;
        self.next_if(b'_').then(|| natural.wrapping_add(1))
    }

    fn demangle_index_as_node(&mut self) -> NodePointer {
        let index = self.demangle_index()?;
        Some(self.f.create_index_node(Kind::Number, index))
    }

    fn create_swift_type(&mut self, kind: Kind, name: &str) -> NodeId {
        let module = self.f.create_text_node(Kind::Module, STDLIB_NAME);
        let name = self.f.create_text_node(Kind::Identifier, name.as_bytes());
        self.with_children(kind, &[module, name])
    }

    /// A `<substitution>`, after its `S`.
    fn demangle_substitution_index(&mut self) -> NodePointer {
        let (kind, name) = match self.peek() {
            b'o' => {
                self.next();
                return Some(self.f.create_text_node(Kind::Module, MANGLING_MODULE_OBJC));
            }
            b'C' => {
                self.next();
                return Some(self.f.create_text_node(Kind::Module, MANGLING_MODULE_CLANG_IMPORTER));
            }
            b'a' => (Kind::Structure, "Array"),
            b'b' => (Kind::Structure, "Bool"),
            b'c' => (Kind::Structure, "UnicodeScalar"),
            b'd' => (Kind::Structure, "Double"),
            b'f' => (Kind::Structure, "Float"),
            b'i' => (Kind::Structure, "Int"),
            b'V' => (Kind::Structure, "UnsafeRawPointer"),
            b'v' => (Kind::Structure, "UnsafeMutableRawPointer"),
            b'P' => (Kind::Structure, "UnsafePointer"),
            b'p' => (Kind::Structure, "UnsafeMutablePointer"),
            b'q' => (Kind::Enum, "Optional"),
            b'Q' => (Kind::Enum, "ImplicitlyUnwrappedOptional"),
            b'R' => (Kind::Structure, "UnsafeBufferPointer"),
            b'r' => (Kind::Structure, "UnsafeMutableBufferPointer"),
            b'S' => (Kind::Structure, "String"),
            b'u' => (Kind::Structure, "UInt"),
            _ => {
                let index = usize::try_from(self.demangle_index()?).ok()?;
                return self.substitutions.get(index).copied();
            }
        };
        self.next();
        Some(self.create_swift_type(kind, name))
    }

    fn demangle_module(&mut self) -> NodePointer {
        if self.next_if(b's') {
            return Some(self.f.create_text_node(Kind::Module, STDLIB_NAME));
        }
        if self.next_if(b'S') {
            return self.demangle_substitution_index().filter(|&module| self.f.kind(module) == Kind::Module);
        }
        let module = self.demangle_identifier(Some(Kind::Module))?;
        self.substitutions.push(module);
        Some(module)
    }

    fn demangle_declaration_name(&mut self, kind: Kind, depth: u32) -> NodePointer {
        let context = self.demangle_context(depth + 1)?;
        self.demangle_name_given_context(kind, context)
    }

    fn demangle_name_given_context(&mut self, kind: Kind, context: NodeId) -> NodePointer {
        let name = self.demangle_decl_name()?;
        let decl = self.with_children(kind, &[context, name]);
        self.substitutions.push(decl);
        Some(decl)
    }

    fn demangle_protocol_name(&mut self, depth: u32) -> NodePointer {
        let proto = self.demangle_protocol_name_impl(depth)?;
        Some(self.with_children(Kind::Type, &[proto]))
    }

    fn demangle_protocol_name_impl(&mut self, depth: u32) -> NodePointer {
        if depth > MAX_DEPTH {
            return None;
        }
        // There's an ambiguity in <protocol> between a substitution of the protocol and a substitution of the
        // protocol's context, so we have to duplicate some of the logic from demangleDeclarationName.
        if self.next_if(b'S') {
            let sub = self.demangle_substitution_index()?;
            return match self.f.kind(sub) {
                Kind::Protocol => Some(sub),
                Kind::Module => self.demangle_name_given_context(Kind::Protocol, sub),
                _ => None,
            };
        }
        if self.next_if(b's') {
            let stdlib = self.f.create_text_node(Kind::Module, STDLIB_NAME);
            return self.demangle_name_given_context(Kind::Protocol, stdlib);
        }
        self.demangle_declaration_name(Kind::Protocol, depth + 1)
    }

    fn demangle_nominal_type(&mut self, depth: u32) -> NodePointer {
        let kind = match self.peek() {
            b'S' => {
                self.next();
                return self.demangle_substitution_index();
            }
            b'V' => Kind::Structure,
            b'O' => Kind::Enum,
            b'C' => Kind::Class,
            b'P' => Kind::Protocol,
            _ => return None,
        };
        self.next();
        self.demangle_declaration_name(kind, depth + 1)
    }

    fn demangle_bound_generic_args(&mut self, mut nominal_type: NodeId, depth: u32) -> NodePointer {
        // Generic arguments for the outermost type come first.
        let parent_or_module = self.f.first_child(nominal_type)?;
        // Substitutions nest contexts deeper than the parser went.
        if depth > MAX_DEPTH || self.over_limit() {
            return None;
        }
        if !matches!(self.f.kind(parent_or_module), Kind::Module | Kind::Function | Kind::Extension) {
            let parent = self.demangle_bound_generic_args(parent_or_module, depth + 1)?;
            // Rebuild this type with the new parent type, which may have had its generic arguments applied.
            let mut children = self.f.children(nominal_type).to_vec();
            *children.first_mut()? = parent;
            nominal_type = self.with_children(self.f.kind(nominal_type), &children);
        }
        let args = self.f.create_node(Kind::TypeList);
        while !self.next_if(b'_') {
            let ty = self.demangle_type(depth + 1)?;
            self.f.add_child(args, ty);
            if self.text.is_empty() {
                return None;
            }
        }
        // If there were no arguments at this level there is nothing left to do.
        if self.f.num_children(args) == 0 {
            return Some(nominal_type);
        }
        // Otherwise, build a bound generic type node from the unbound type and arguments.
        let kind = match self.f.kind(nominal_type) {
            Kind::Class => Kind::BoundGenericClass,
            Kind::Structure => Kind::BoundGenericStructure,
            Kind::Enum => Kind::BoundGenericEnum,
            _ => return None,
        };
        let unbound_type = self.with_children(Kind::Type, &[nominal_type]);
        Some(self.with_children(kind, &[unbound_type, args]))
    }

    /// `bound-generic-type ::= 'G' nominal-type (args+ '_')+`: each level of nominal type nesting has its own list
    /// of arguments.
    fn demangle_bound_generic_type(&mut self, depth: u32) -> NodePointer {
        let nominal_type = self.demangle_nominal_type(depth + 1)?;
        self.demangle_bound_generic_args(nominal_type, depth + 1)
    }

    fn demangle_context(&mut self, depth: u32) -> NodePointer {
        // context ::= module
        // context ::= entity
        // context ::= 'E' module context (extension defined in a different module)
        // context ::= 'e' module context generic-signature (constrained extension)
        if depth > MAX_DEPTH || self.text.is_empty() {
            return None;
        }
        if self.next_if(b'E') {
            let def_module = self.demangle_module()?;
            let ty = self.demangle_context(depth + 1)?;
            return Some(self.with_children(Kind::Extension, &[def_module, ty]));
        }
        if self.next_if(b'e') {
            let def_module = self.demangle_module()?;
            let sig = self.demangle_generic_signature(depth + 1, false)?;
            let ty = self.demangle_context(depth + 1)?;
            return Some(self.with_children(Kind::Extension, &[def_module, ty, sig]));
        }
        if self.next_if(b'S') {
            return self.demangle_substitution_index();
        }
        if self.next_if(b's') {
            return Some(self.f.create_text_node(Kind::Module, STDLIB_NAME));
        }
        if self.next_if(b'G') {
            return self.demangle_bound_generic_type(depth + 1);
        }
        // isStartOfEntity
        if matches!(self.peek(), b'F' | b'I' | b'v' | b'P' | b's' | b'Z' | b'C' | b'V' | b'O') {
            return self.demangle_entity(depth + 1);
        }
        self.demangle_module()
    }

    fn demangle_protocol_list(&mut self, depth: u32) -> NodePointer {
        let type_list = self.f.create_node(Kind::TypeList);
        while !self.next_if(b'_') {
            let proto = self.demangle_protocol_name(depth + 1)?;
            self.f.add_child(type_list, proto);
        }
        Some(self.with_children(Kind::ProtocolList, &[type_list]))
    }

    // entity ::= entity-kind context entity-name
    // entity ::= nominal-type
    fn demangle_entity(&mut self, depth: u32) -> NodePointer {
        if depth > MAX_DEPTH || self.over_limit() {
            return None;
        }
        let is_static = self.next_if(b'Z');
        let basic_kind = match self.peek() {
            b'F' => Kind::Function,
            b'v' => Kind::Variable,
            b'I' => Kind::Initializer,
            b'i' => Kind::Subscript,
            _ => return self.demangle_nominal_type(depth + 1),
        };
        self.next();
        let context = self.demangle_context(depth + 1)?;

        // entity-name
        let mut has_type = true;
        let mut name = None;
        // An accessor wraps the variable or subscript it accesses.
        let mut accessor = None;
        let mut kind = basic_kind;
        match self.peek() {
            c @ (b'D' | b'Z' | b'd' | b'e' | b'E' | b'C' | b'c') => {
                self.next();
                has_type = matches!(c, b'C' | b'c');
                kind = match c {
                    b'D' => Kind::Deallocator,
                    b'Z' => Kind::IsolatedDeallocator,
                    b'd' => Kind::Destructor,
                    b'e' => Kind::IVarInitializer,
                    b'E' => Kind::IVarDestroyer,
                    b'C' => Kind::Allocator,
                    _ => Kind::Constructor,
                };
            }
            c @ (b'a' | b'l') => {
                self.next();
                accessor = Some(match (c, self.next()) {
                    (b'a', b'O') => Kind::OwningMutableAddressor,
                    (b'a', b'o') => Kind::NativeOwningMutableAddressor,
                    (b'a', b'p') => Kind::NativePinningMutableAddressor,
                    (b'a', b'u') => Kind::UnsafeMutableAddressor,
                    (_, b'O') => Kind::OwningAddressor,
                    (_, b'o') => Kind::NativeOwningAddressor,
                    (_, b'p') => Kind::NativePinningAddressor,
                    (_, b'u') => Kind::UnsafeAddressor,
                    _ => return None,
                });
            }
            c @ (b'g' | b'G' | b's' | b'm' | b'w' | b'W' | b'r' | b'M') => {
                self.next();
                accessor = Some(match c {
                    b'g' => Kind::Getter,
                    b'G' => Kind::GlobalGetter,
                    b's' => Kind::Setter,
                    b'm' => Kind::MaterializeForSet,
                    b'w' => Kind::WillSet,
                    b'W' => Kind::DidSet,
                    b'r' => Kind::ReadAccessor,
                    _ => Kind::ModifyAccessor,
                });
            }
            c @ (b'U' | b'u') => {
                self.next();
                kind = if c == b'U' { Kind::ExplicitClosure } else { Kind::ImplicitClosure };
                name = Some(self.demangle_index_as_node()?);
            }
            _ if basic_kind == Kind::Initializer => {
                has_type = false;
                // entity-name ::= 'A' index
                if self.next_if(b'A') {
                    kind = Kind::DefaultArgumentInitializer;
                    name = Some(self.demangle_index_as_node()?);
                // entity-name ::= 'i'
                } else if !self.next_if(b'i') {
                    return None;
                }
            }
            _ => name = Some(self.demangle_decl_name()?),
        }

        let entity = if let Some(accessor) = accessor {
            let name = self.demangle_decl_name()?;
            let accessed = self.accessed_entity(context, name, depth)?;
            self.with_children(accessor, &[accessed])
        } else {
            let entity = self.with_children(kind, &[context]);
            if let Some(name) = name {
                self.f.add_child(entity, name);
            }
            if has_type {
                let ty = self.demangle_type(depth + 1)?;
                self.f.add_child(entity, ty);
            }
            entity
        };
        Some(if is_static { self.with_children(Kind::Static, &[entity]) } else { entity })
    }

    /// The variable or subscript an accessor named `name` belongs to; its type follows in the mangling. A subscript's
    /// name is rewritten to match the new mangling: it has none but the file discriminator, which goes last.
    fn accessed_entity(&mut self, context: NodeId, name: NodeId, depth: u32) -> NodePointer {
        let is_subscript = |node: NodePointer| node.is_some_and(|node| self.f.text(node) == b"subscript");
        let discriminator = match self.f.kind(name) {
            Kind::Identifier if is_subscript(Some(name)) => Some(None),
            Kind::PrivateDeclName if is_subscript(self.f.child(name, 1)) => Some(self.f.first_child(name)),
            _ => None,
        };
        let Some(discriminator) = discriminator else {
            let ty = self.demangle_type(depth + 1)?;
            return Some(self.with_children(Kind::Variable, &[context, name, ty]));
        };
        let ty = self.demangle_type(depth + 1)?;
        let subscript = self.with_children(Kind::Subscript, &[context, ty]);
        if let Some(discriminator) = discriminator {
            let name = self.with_children(Kind::PrivateDeclName, &[discriminator]);
            self.f.add_child(subscript, name);
        }
        Some(subscript)
    }

    fn get_dependent_generic_param_type(&mut self, depth: u64, index: u64) -> NodeId {
        let depth = self.f.create_index_node(Kind::Index, depth);
        let index = self.f.create_index_node(Kind::Index, index);
        self.with_children(Kind::DependentGenericParamType, &[depth, index])
    }

    fn demangle_generic_param_index(&mut self) -> NodePointer {
        let (depth, index) = if self.next_if(b'd') {
            (self.demangle_index()?.wrapping_add(1), self.demangle_index()?)
        } else if self.next_if(b'x') {
            (0, 0)
        } else {
            (0, self.demangle_index()?.wrapping_add(1))
        };
        Some(self.get_dependent_generic_param_type(depth, index))
    }

    fn demangle_dependent_member_type_name(&mut self, base: NodeId, depth: u32) -> NodePointer {
        let assoc_ty = if self.next_if(b'S') {
            self.demangle_substitution_index().filter(|&sub| self.f.kind(sub) == Kind::DependentAssociatedTypeRef)?
        } else {
            let protocol = if self.next_if(b'P') { Some(self.demangle_protocol_name(depth + 1)?) } else { None };
            let id = self.demangle_identifier(None)?;
            let assoc_ty = self.with_children(Kind::DependentAssociatedTypeRef, &[id]);
            if let Some(protocol) = protocol {
                self.f.add_child(assoc_ty, protocol);
            }
            self.substitutions.push(assoc_ty);
            assoc_ty
        };
        Some(self.with_children(Kind::DependentMemberType, &[base, assoc_ty]))
    }

    fn demangle_associated_type_simple(&mut self, depth: u32) -> NodePointer {
        let base = self.demangle_generic_param_index()?;
        let ty = self.with_children(Kind::Type, &[base]);
        self.demangle_dependent_member_type_name(ty, depth + 1)
    }

    fn demangle_associated_type_compound(&mut self, depth: u32) -> NodePointer {
        let mut base = self.demangle_generic_param_index()?;
        while !self.next_if(b'_') {
            let ty = self.with_children(Kind::Type, &[base]);
            base = self.demangle_dependent_member_type_name(ty, depth + 1)?;
        }
        Some(base)
    }

    fn demangle_dependent_type(&mut self, depth: u32) -> NodePointer {
        // A dependent member type begins with a non-index, non-'d' character.
        let c = self.peek();
        if !self.text.is_empty() && c != b'd' && c != b'_' && !c.is_ascii_digit() {
            let base_type = self.demangle_type(depth + 1)?;
            return self.demangle_dependent_member_type_name(base_type, depth + 1);
        }
        // Otherwise, we have a generic parameter.
        self.demangle_generic_param_index()
    }

    fn demangle_constrained_type(&mut self, depth: u32) -> NodePointer {
        // The constrained type can only be a generic parameter or an associated type thereof. The 'q' introducer is
        // thus left off of generic params.
        let ty = if self.next_if(b'w') {
            self.demangle_associated_type_simple(depth + 1)?
        } else if self.next_if(b'W') {
            self.demangle_associated_type_compound(depth + 1)?
        } else {
            self.demangle_generic_param_index()?
        };
        Some(self.with_children(Kind::Type, &[ty]))
    }

    fn demangle_generic_signature(&mut self, depth: u32, is_pseudogeneric: bool) -> NodePointer {
        let sig = self.f.create_node(if is_pseudogeneric {
            Kind::DependentPseudogenericSignature
        } else {
            Kind::DependentGenericSignature
        });
        // First read in the parameter counts at each depth. No mangled parameters means we have exactly one.
        let mut counts = Vec::new();
        while !matches!(self.peek(), b'R' | b'r') {
            counts.push(if self.next_if(b'z') { 0 } else { self.demangle_index()?.wrapping_add(1) });
        }
        if counts.is_empty() {
            counts.push(1);
        }
        for count in counts {
            let count = self.f.create_index_node(Kind::DependentGenericParamCount, count);
            self.f.add_child(sig, count);
        }
        // Next read in the generic requirements, if any.
        if self.next() == b'r' {
            return Some(sig);
        }
        while !self.next_if(b'r') {
            let reqt = self.demangle_generic_requirement(depth + 1)?;
            self.f.add_child(sig, reqt);
        }
        Some(sig)
    }

    fn demangle_metatype_representation(&mut self) -> NodePointer {
        let text: &[u8] = match self.next() {
            b't' => b"@thin",
            b'T' => b"@thick",
            b'o' => b"@objc_metatype",
            _ => return None,
        };
        Some(self.f.create_text_node(Kind::MetatypeRepresentation, text))
    }

    fn demangle_generic_requirement(&mut self, depth: u32) -> NodePointer {
        let constrained_type = self.demangle_constrained_type(depth + 1)?;
        if self.next_if(b'z') {
            let second = self.demangle_type(depth + 1)?;
            return Some(self.with_children(Kind::DependentGenericSameTypeRequirement, &[constrained_type, second]));
        }
        if self.next_if(b'l') {
            let layout = self.next();
            let (mut size, mut alignment) = (None, None);
            match layout {
                b'U' | b'R' | b'N' | b'T' | b'B' => {}
                b'E' | b'M' => {
                    size = Some(self.demangle_builtin_size()?);
                    alignment = Some(self.demangle_natural()?);
                }
                b'e' | b'm' | b'S' => size = Some(self.demangle_natural()?),
                _ => return None,
            }
            let name = self.f.create_text_node(Kind::Identifier, &[layout]);
            let reqt = self.with_children(Kind::DependentGenericLayoutRequirement, &[constrained_type, name]);
            for number in [size, alignment].into_iter().flatten() {
                let number = self.f.create_index_node(Kind::Number, number);
                self.f.add_child(reqt, number);
            }
            return Some(reqt);
        }
        // Base class constraints are introduced by a class type mangling, which will begin with either 'C' or 'S'.
        let constraint = match self.peek() {
            b'C' => self.demangle_type(depth + 1)?,
            // A substitution may be either the module name of a protocol or a full type name.
            b'S' => {
                self.next();
                let sub = self.demangle_substitution_index()?;
                let type_name = match self.f.kind(sub) {
                    Kind::Protocol | Kind::Class => sub,
                    Kind::Module => self.demangle_name_given_context(Kind::Protocol, sub)?,
                    _ => return None,
                };
                self.with_children(Kind::Type, &[type_name])
            }
            _ => self.demangle_protocol_name(depth + 1)?,
        };
        Some(self.with_children(Kind::DependentGenericConformanceRequirement, &[constrained_type, constraint]))
    }

    fn demangle_archetype_type(&mut self, depth: u32) -> NodePointer {
        if depth > MAX_DEPTH {
            return None;
        }
        let root = match self.next() {
            b'Q' => self.demangle_archetype_type(depth + 1)?,
            b'S' => self.demangle_substitution_index()?,
            b's' => self.f.create_text_node(Kind::Module, STDLIB_NAME),
            _ => return None,
        };
        let name = self.demangle_identifier(None)?;
        let assoc_type = self.with_children(Kind::AssociatedTypeRef, &[root, name]);
        self.substitutions.push(assoc_type);
        Some(assoc_type)
    }

    fn demangle_tuple(&mut self, is_variadic: bool, depth: u32) -> NodePointer {
        let mut elements = Vec::new();
        while !self.next_if(b'_') {
            if self.text.is_empty() {
                return None;
            }
            let mut children = Vec::with_capacity(3);
            // isStartOfIdentifier
            if self.peek().is_ascii_digit() || self.peek() == b'o' {
                children.push(self.demangle_identifier(Some(Kind::TupleElementName))?);
            }
            children.push(self.demangle_type(depth + 1)?);
            elements.push(children);
        }
        if is_variadic && let Some(last) = elements.last_mut() {
            last.insert(0, self.f.create_node(Kind::VariadicMarker));
        }
        let tuple = self.f.create_node(Kind::Tuple);
        for children in elements {
            let element = self.with_children(Kind::TupleElement, &children);
            self.f.add_child(tuple, element);
        }
        Some(tuple)
    }

    fn demangle_type(&mut self, depth: u32) -> NodePointer {
        let ty = self.demangle_type_impl(depth)?;
        Some(self.with_children(Kind::Type, &[ty]))
    }

    fn demangle_function_type(&mut self, kind: Kind, depth: u32) -> NodePointer {
        let throws = self.next_if(b'z');
        let concurrent = self.next_if(b'y');
        let is_async = self.next_if(b'Z');
        let differentiable = if self.next_if(b'D') { Some(self.next()).filter(|c| b"frdl".contains(c)) } else { None };
        let global_actor = if self.next_if(b'Y') { Some(self.demangle_type(depth + 1)?) } else { None };
        let in_args = self.demangle_type(depth + 1)?;
        let out_args = self.demangle_type(depth + 1)?;
        let block = self.f.create_node(kind);
        for (present, annotation) in [
            (throws, Kind::ThrowsAnnotation),
            (is_async, Kind::AsyncAnnotation),
            (concurrent, Kind::ConcurrentFunctionType),
        ] {
            if present {
                let annotation = self.f.create_node(annotation);
                self.f.add_child(block, annotation);
            }
        }
        if let Some(differentiable) = differentiable {
            let node = self.f.create_index_node(Kind::DifferentiableFunctionType, u64::from(differentiable));
            self.f.add_child(block, node);
        }
        if let Some(global_actor) = global_actor {
            let node = self.with_children(Kind::GlobalActorFunctionType, &[global_actor]);
            self.f.add_child(block, node);
        }
        let in_node = self.with_children(Kind::ArgumentTuple, &[in_args]);
        self.f.add_child(block, in_node);
        let out_node = self.with_children(Kind::ReturnType, &[out_args]);
        self.f.add_child(block, out_node);
        Some(block)
    }

    fn demangle_builtin_type(&mut self) -> NodePointer {
        let name = match self.next() {
            b'b' => "BridgeObject".to_owned(),
            b'B' => "UnsafeValueBuffer".to_owned(),
            b'f' => format!("FPIEEE{}", self.demangle_builtin_size()?),
            b'i' => format!("Int{}", self.demangle_builtin_size()?),
            b'v' => {
                let elements = self.demangle_natural()?;
                if !self.next_if(b'B') {
                    return None;
                }
                match self.next() {
                    b'i' => format!("Vec{elements}xInt{}", self.demangle_builtin_size()?),
                    b'f' => format!("Vec{elements}xFPIEEE{}", self.demangle_builtin_size()?),
                    b'p' => format!("Vec{elements}xRawPointer"),
                    _ => return None,
                }
            }
            b'O' => "UnknownObject".to_owned(),
            b'o' => "NativeObject".to_owned(),
            b'p' => "RawPointer".to_owned(),
            b't' => "SILToken".to_owned(),
            b'w' => "Word".to_owned(),
            _ => return None,
        };
        Some(self.f.create_text_node(Kind::BuiltinTypeName, format!("Builtin.{name}").as_bytes()))
    }

    /// A type wrapped in a node of `kind`.
    fn demangle_wrapped_type(&mut self, kind: Kind, depth: u32) -> NodePointer {
        let ty = self.demangle_type(depth + 1)?;
        Some(self.with_children(kind, &[ty]))
    }

    fn demangle_type_impl(&mut self, depth: u32) -> NodePointer {
        if depth > MAX_DEPTH || self.over_limit() || self.text.is_empty() {
            return None;
        }
        match self.next() {
            b'B' => self.demangle_builtin_type(),
            b'a' => self.demangle_declaration_name(Kind::TypeAlias, depth + 1),
            b'b' => self.demangle_function_type(Kind::ObjCBlock, depth + 1),
            b'c' => self.demangle_function_type(Kind::CFunctionPointer, depth + 1),
            b'D' => self.demangle_wrapped_type(Kind::DynamicSelf, depth),
            b'E' => self.next_if_str(b"RR").then(|| self.f.create_text_node(Kind::ErrorType, b"")),
            b'F' => self.demangle_function_type(Kind::FunctionType, depth + 1),
            b'f' => self.demangle_function_type(Kind::UncurriedFunctionType, depth + 1),
            b'G' => self.demangle_bound_generic_type(depth + 1),
            b'K' => self.demangle_function_type(Kind::AutoClosureType, depth + 1),
            b'M' => self.demangle_wrapped_type(Kind::Metatype, depth),
            b'P' if self.next_if(b'M') => self.demangle_wrapped_type(Kind::ExistentialMetatype, depth),
            b'P' => self.demangle_protocol_list(depth + 1),
            // Special manglings for opaque return types.
            b'Q' if self.next_if(b'u') => Some(self.f.create_node(Kind::OpaqueReturnType)),
            b'Q' if self.next_if(b'U') => {
                let ordinal = self.demangle_index()?;
                let ordinal = self.f.create_index_node(Kind::OpaqueReturnTypeIndex, ordinal);
                Some(self.with_children(Kind::OpaqueReturnType, &[ordinal]))
            }
            b'Q' => self.demangle_archetype_type(depth + 1),
            b'q' => self.demangle_dependent_type(depth + 1),
            // Special mangling for the first generic param.
            b'x' => Some(self.get_dependent_generic_param_type(0, 0)),
            b'w' => self.demangle_associated_type_simple(depth + 1),
            b'W' => self.demangle_associated_type_compound(depth + 1),
            c @ (b'R' | b'k') => {
                let ty = self.demangle_type_impl(depth + 1)?;
                Some(self.with_children(if c == b'R' { Kind::InOut } else { Kind::NoDerivative }, &[ty]))
            }
            b'S' => self.demangle_substitution_index(),
            b'T' => self.demangle_tuple(false, depth + 1),
            b't' => self.demangle_tuple(true, depth + 1),
            b'u' => {
                let sig = self.demangle_generic_signature(depth + 1, false)?;
                let sub = self.demangle_type(depth + 1)?;
                Some(self.with_children(Kind::DependentGenericType, &[sig, sub]))
            }
            b'X' => self.demangle_extended_type(depth),
            b'C' => self.demangle_declaration_name(Kind::Class, depth + 1),
            b'V' => self.demangle_declaration_name(Kind::Structure, depth + 1),
            b'O' => self.demangle_declaration_name(Kind::Enum, depth + 1),
            _ => None,
        }
    }

    /// The types after an `X`.
    fn demangle_extended_type(&mut self, depth: u32) -> NodePointer {
        match self.next() {
            b'b' => self.demangle_wrapped_type(Kind::SILBoxType, depth),
            b'B' => self.demangle_sil_box_type_with_layout(depth),
            b'M' => self.demangle_represented_metatype(Kind::Metatype, depth),
            b'P' if self.next_if(b'M') => self.demangle_represented_metatype(Kind::ExistentialMetatype, depth),
            b'P' => self.demangle_protocol_list(depth + 1),
            b'f' => self.demangle_function_type(Kind::ThinFunctionType, depth + 1),
            b'o' => self.demangle_wrapped_type(Kind::Unowned, depth),
            b'u' => self.demangle_wrapped_type(Kind::Unmanaged, depth),
            b'w' => self.demangle_wrapped_type(Kind::Weak, depth),
            // type ::= 'XF' impl-function-type
            b'F' => self.demangle_impl_function_type(depth + 1),
            _ => None,
        }
    }

    fn demangle_represented_metatype(&mut self, kind: Kind, depth: u32) -> NodePointer {
        let representation = self.demangle_metatype_representation()?;
        let ty = self.demangle_type(depth + 1)?;
        Some(self.with_children(kind, &[representation, ty]))
    }

    fn demangle_sil_box_type_with_layout(&mut self, depth: u32) -> NodePointer {
        let signature = if self.next_if(b'G') { Some(self.demangle_generic_signature(depth, false)?) } else { None };
        let layout = self.f.create_node(Kind::SILBoxLayout);
        while !self.next_if(b'_') {
            let kind = match self.next() {
                b'm' => Kind::SILBoxMutableField,
                b'i' => Kind::SILBoxImmutableField,
                _ => return None,
            };
            let field = self.demangle_wrapped_type(kind, depth)?;
            self.f.add_child(layout, field);
        }
        let box_type = self.with_children(Kind::SILBoxTypeWithLayout, &[layout]);
        if let Some(signature) = signature {
            let generic_args = self.f.create_node(Kind::TypeList);
            while !self.next_if(b'_') {
                let ty = self.demangle_type(depth + 1)?;
                self.f.add_child(generic_args, ty);
            }
            self.f.add_child(box_type, signature);
            self.f.add_child(box_type, generic_args);
        }
        Some(box_type)
    }

    // impl-function-type ::= impl-callee-convention impl-function-attribute*
    //                        generics? '_' impl-parameter* '_' impl-result* '_'
    // impl-function-attribute ::= 'Cb'            // compatible with C block invocation function
    // impl-function-attribute ::= 'Cc'            // compatible with C global function
    // impl-function-attribute ::= 'Cm'            // compatible with Swift method
    // impl-function-attribute ::= 'CO'            // compatible with ObjC method
    // impl-function-attribute ::= 'Cw'            // compatible with protocol witness
    // impl-function-attribute ::= 'G'             // generic
    fn demangle_impl_function_type(&mut self, depth: u32) -> NodePointer {
        let ty = self.f.create_node(Kind::ImplFunctionType);
        let callee = if self.next_if(b't') {
            "@convention(thin)"
        } else {
            self.demangle_impl_convention(ImplConventionContext::Callee)?
        };
        self.add_text_child(ty, Kind::ImplConvention, callee);
        if self.next_if(b'C') {
            let name = match self.next() {
                b'b' => "block",
                b'c' => "c",
                b'm' => "method",
                b'O' => "objc_method",
                b'w' => "witness_method",
                _ => return None,
            };
            let convention = self.f.create_node(Kind::ImplFunctionConvention);
            self.add_text_child(convention, Kind::ImplFunctionConventionName, name);
            self.f.add_child(ty, convention);
        }
        if self.next_if(b'h') {
            self.add_text_child(ty, Kind::ImplFunctionAttribute, "@Sendable");
        }
        if self.next_if(b'H') {
            self.add_text_child(ty, Kind::ImplFunctionAttribute, "@async");
        }
        // Enter a new generic context if this type is generic.
        if matches!(self.peek(), b'G' | b'g') {
            let is_pseudogeneric = self.next() == b'g';
            let generics = self.demangle_generic_signature(depth + 1, is_pseudogeneric)?;
            self.f.add_child(ty, generics);
        }
        // Expect the attribute terminator.
        if !self.next_if(b'_') {
            return None;
        }
        for kind in [Kind::ImplParameter, Kind::ImplResult] {
            while !self.next_if(b'_') {
                let node = self.demangle_impl_parameter_or_result(kind, depth + 1)?;
                self.f.add_child(ty, node);
            }
        }
        Some(ty)
    }

    fn add_text_child(&mut self, parent: NodeId, kind: Kind, text: &str) {
        let node = self.f.create_text_node(kind, text.as_bytes());
        self.f.add_child(parent, node);
    }

    /// impl-convention ::= 'a'                     // direct, autoreleased
    /// impl-convention ::= 'd'                     // direct, no ownership transfer
    /// impl-convention ::= 'D'                     // direct, no ownership transfer, dependent on self
    /// impl-convention ::= 'g'                     // direct, guaranteed
    /// impl-convention ::= 'e'                     // direct, deallocating
    /// impl-convention ::= 'i'                     // indirect, ownership transfer
    /// impl-convention ::= 'l'                     // indirect, inout
    /// impl-convention ::= 'o'                     // direct, ownership transfer
    fn demangle_impl_convention(&mut self, context: ImplConventionContext) -> Option<&'static str> {
        use ImplConventionContext::{Callee, Parameter, Result};
        Some(match (self.next(), context) {
            (b'a', Result) => "@autoreleased",
            (b'd', Callee) => "@callee_unowned",
            (b'd', Parameter | Result) => "@unowned",
            (b'D', Result) => "@unowned_inner_pointer",
            (b'g', Callee) => "@callee_guaranteed",
            (b'g', Parameter) => "@guaranteed",
            (b'e', Parameter) => "@deallocating",
            (b'i', Parameter) => "@in",
            (b'i', Result) => "@out",
            (b'l', Parameter) => "@inout",
            (b'o', Callee) => "@callee_owned",
            (b'o', Parameter | Result) => "@owned",
            _ => return None,
        })
    }

    fn demangle_impl_parameter_or_result(&mut self, mut kind: Kind, depth: u32) -> NodePointer {
        if self.next_if(b'z') {
            // Only valid for a result.
            if kind != Kind::ImplResult {
                return None;
            }
            kind = Kind::ImplErrorResult;
        }
        let context =
            if kind == Kind::ImplParameter { ImplConventionContext::Parameter } else { ImplConventionContext::Result };
        let convention = self.demangle_impl_convention(context)?;
        let ty = self.demangle_type(depth + 1)?;
        let node = self.f.create_node(kind);
        self.add_text_child(node, Kind::ImplConvention, convention);
        self.f.add_child(node, ty);
        Some(node)
    }
}
