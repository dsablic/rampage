// Owned fixture: C++ types nested in classes, for DWARF type lookup.
namespace geo {
struct Point { int x, y; };
class Tree {
public:
    struct Node {
        enum Colour : unsigned char { red, black };
        union Payload { long integer; double real; };
        Node *left, *right;
        Colour colour;
        Payload payload;
    };
    typedef Node *Link;
    Link find(int key);
    Node *root;
    Node inline_nodes[4];
    Point origin;
};
}
struct Outer {
    struct Node { char tag; Outer *owner; };
    Node node;
};
geo::Tree tree;
Outer outer;
geo::Tree::Link geo::Tree::find(int key) {
    Node *node = root;
    while (node && node->payload.integer != key) node = node->payload.integer < key ? node->right : node->left;
    return node;
}
extern "C" void _start() { outer.node.owner = &outer; tree.find(3); for (;;) {} }
