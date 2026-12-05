// This file is a Rust port of part of the Swift project's demangler: the `Node` and `NodeFactory` classes of
// include/swift/Demangling/Demangle.h and Demangler.h and their member functions in lib/Demangling/Demangler.cpp,
// at swift-6.4.2-RELEASE.
// Copyright (c) 2014-2025 Apple Inc. and the Swift project authors.
// Licensed under the Apache License v2.0 with Runtime Library Exception (see LICENSE-swift.txt).
// Ported to Rust and modified by the Rampage Authors.

pub use crate::node_kinds::{Kind, is_context};

/// A node in a [`NodeFactory`]. The C++ `NodePointer` is `Option<NodeId>` here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NodeId(u32);

impl NodeId {
    fn index(self) -> usize {
        self.0 as usize
    }
}

/// A node's payload. As in the C++ union, a node with text, an index or a remote address has no children.
#[derive(Clone, Debug)]
enum Payload {
    None,
    Text(Box<[u8]>),
    Index(u64),
    RemoteAddress(u64, u8),
}

#[derive(Clone, Debug)]
struct Node {
    kind: Kind,
    payload: Payload,
    children: Vec<NodeId>,
}

/// The most text bytes one arena holds. Substitutions let a short mangling copy long identifiers many times; past
/// this budget text is dropped and [`NodeFactory::over_budget`] says so (the demangling then fails).
pub(crate) const MAX_TEXT_BYTES: usize = 1 << 20;
/// The most child links one arena holds (copies of a node with many children multiply them).
pub(crate) const MAX_CHILD_LINKS: usize = 1 << 20;

/// The arena demangling nodes live in. A symbolic-reference resolver builds the nodes it returns here.
///
/// A [`NodeId`] is an index into one arena and is not tagged with it: an id used with another arena reads an
/// unrelated node (or none), never panics. Keep a tree's ids with the factory that built them.
#[derive(Debug, Default)]
pub struct NodeFactory {
    nodes: Vec<Node>,
    text_bytes: usize,
    child_links: usize,
    over_budget: bool,
}

impl NodeFactory {
    pub fn new() -> Self {
        Self { nodes: Vec::with_capacity(64), ..Self::default() }
    }

    /// The text bytes the arena's nodes hold.
    pub fn text_bytes(&self) -> usize {
        self.text_bytes
    }

    /// The child links the arena's nodes hold.
    pub fn child_links(&self) -> usize {
        self.child_links
    }

    /// Whether text or child links were dropped for exceeding the arena's budget.
    pub fn over_budget(&self) -> bool {
        self.over_budget
    }

    /// How many nodes the arena holds.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Whether the arena holds no node.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    fn push(&mut self, kind: Kind, payload: Payload) -> NodeId {
        // The demangler caps the node count well below `u32::MAX` (`MAX_NODES`), so the index always fits.
        let id = NodeId(u32::try_from(self.nodes.len()).unwrap_or(u32::MAX));
        self.nodes.push(Node { kind, payload, children: Vec::new() });
        id
    }

    /// `NodeFactory::createNode(Kind)`.
    pub fn create_node(&mut self, kind: Kind) -> NodeId {
        self.push(kind, Payload::None)
    }

    /// `NodeFactory::createNode(Kind, Index)`.
    pub fn create_index_node(&mut self, kind: Kind, index: u64) -> NodeId {
        self.push(kind, Payload::Index(index))
    }

    /// `NodeFactory::createNode(Kind, StringRef)`.
    /// Past the arena's text budget the node gets no text and [`NodeFactory::over_budget`] turns true.
    pub fn create_text_node(&mut self, kind: Kind, text: &[u8]) -> NodeId {
        let total = self.text_bytes.saturating_add(text.len());
        if total > MAX_TEXT_BYTES {
            self.over_budget = true;
            return self.push(kind, Payload::Text(Box::default()));
        }
        self.text_bytes = total;
        self.push(kind, Payload::Text(text.into()))
    }

    /// `NodeFactory::createNode(Kind, RemoteAddress, AddressSpace)`.
    pub fn create_remote_address_node(&mut self, kind: Kind, address: u64, address_space: u8) -> NodeId {
        self.push(kind, Payload::RemoteAddress(address, address_space))
    }

    /// Whether `id` names a node of this arena.
    pub fn contains(&self, id: NodeId) -> bool {
        id.index() < self.nodes.len()
    }

    fn node(&self, id: NodeId) -> Option<&Node> {
        self.nodes.get(id.index())
    }

    /// `Node::addChild`. Like the C++ (whose payload union has no room for children next to text or an index),
    /// a child added to a node with text, an index or an address is dropped.
    /// Past the arena's budget of child links the child is dropped and [`NodeFactory::over_budget`] turns true.
    pub fn add_child(&mut self, parent: NodeId, child: NodeId) {
        if let Some(node) = self.nodes.get_mut(parent.index())
            && matches!(node.payload, Payload::None)
        {
            if self.child_links >= MAX_CHILD_LINKS {
                self.over_budget = true;
                return;
            }
            self.child_links += 1;
            node.children.push(child);
        }
    }

    /// The node's kind. An id from another arena reads as `EmptyList`.
    pub fn kind(&self, id: NodeId) -> Kind {
        self.node(id).map_or(Kind::EmptyList, |node| node.kind)
    }

    /// The kind of a node that may be absent.
    pub fn kind_of(&self, id: Option<NodeId>) -> Option<Kind> {
        id.map(|id| self.kind(id))
    }

    pub fn has_text(&self, id: NodeId) -> bool {
        self.node(id).is_some_and(|node| matches!(node.payload, Payload::Text(_)))
    }

    /// The node's text; empty if it has none.
    pub fn text(&self, id: NodeId) -> &[u8] {
        match self.node(id).map(|node| &node.payload) {
            Some(Payload::Text(text)) => text,
            _ => &[],
        }
    }

    pub fn has_index(&self, id: NodeId) -> bool {
        self.node(id).is_some_and(|node| matches!(node.payload, Payload::Index(_)))
    }

    /// The node's index; 0 if it has none.
    pub fn index(&self, id: NodeId) -> u64 {
        match self.node(id).map(|node| &node.payload) {
            Some(Payload::Index(index)) => *index,
            _ => 0,
        }
    }

    pub fn remote_address(&self, id: NodeId) -> Option<(u64, u8)> {
        match self.node(id).map(|node| &node.payload) {
            Some(Payload::RemoteAddress(address, space)) => Some((*address, *space)),
            _ => None,
        }
    }

    pub fn num_children(&self, id: NodeId) -> usize {
        self.node(id).map_or(0, |node| node.children.len())
    }

    /// `Node::getChild`: `None` past the last child.
    pub fn child(&self, id: NodeId, index: usize) -> Option<NodeId> {
        self.node(id).and_then(|node| node.children.get(index).copied())
    }

    pub fn first_child(&self, id: NodeId) -> Option<NodeId> {
        self.child(id, 0)
    }

    pub fn last_child(&self, id: NodeId) -> Option<NodeId> {
        self.node(id).and_then(|node| node.children.last().copied())
    }

    pub fn children(&self, id: NodeId) -> &[NodeId] {
        self.node(id).map_or(&[], |node| &node.children)
    }

    /// `Node::reverseChildren(StartingAt)`.
    pub(crate) fn reverse_children(&mut self, id: NodeId, starting_at: usize) {
        if let Some(node) = self.nodes.get_mut(id.index())
            && let Some(tail) = node.children.get_mut(starting_at..)
        {
            tail.reverse();
        }
    }

    /// `Node::removeChildAt`.
    pub(crate) fn remove_child_at(&mut self, id: NodeId, position: usize) {
        if let Some(node) = self.nodes.get_mut(id.index())
            && position < node.children.len()
        {
            node.children.remove(position);
        }
    }
}
