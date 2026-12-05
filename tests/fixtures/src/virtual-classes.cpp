// recover_classes fixture: virtual methods that never call each other still hold one object, the `this` their
// class's vtable passes them, so they share one structure named from the class's RTTI. `hit` and `miss` are listed
// by both vtables (Doubler inherits them) and belong to Counter, the base. Node's `next` is passed to `length`,
// which also takes Node's `this`: a pointer to Node; `twice` calls through the vtable pointer at offset 0.
// Buffer's constructor is listed by no vtable: the vtable it stores makes its `this` Buffer's; `operator new`'s
// size (40) is the class's, past the last field any method reads.
struct Counter {
    virtual ~Counter() {}
    virtual long total() const { return hits + misses; }
    virtual void hit() { hits += step; }
    virtual void miss() { misses += 1; }
    long hits = 0;
    long misses = 0;
    long step = 1;
};

struct Doubler : Counter {
    long scale = 2;
    long total() const override { return scale * (hits + misses); }
};

struct Node;
__attribute__((noinline)) long length(const Node *node);

struct Node {
    virtual ~Node() {}
    virtual long weight() const { return value; }
    virtual long twice() const { return 2 * weight(); }
    // Not tail calls, which a decompiler may fold into the caller.
    virtual long total() const { return 3 * length(this); }
    virtual long rest() const { return 5 * length(next); }
    Node *next = nullptr;
    long value = 1;
};

long length(const Node *node) {
    long sum = 0;
    for (; node != nullptr; node = node->next) sum += node->value;
    return sum;
}

struct Buffer {
    __attribute__((noinline)) Buffer();
    virtual ~Buffer() {}
    virtual long first() const { return data[0]; }
    long data[4];
};

Buffer::Buffer() { data[0] = 7; }

int main(int argc, char **) {
    Node *list = new Node;
    list->next = argc > 2 ? new Node : nullptr;
    long chained = list->total() + list->rest() + list->twice();
    Counter *counter = argc > 1 ? new Doubler : new Counter;
    counter->hit();
    counter->miss();
    long total = counter->total();
    delete counter;
    Buffer *buffer = new Buffer;
    long first = buffer->first();
    delete buffer;
    return static_cast<int>(total + chained + first);
}
