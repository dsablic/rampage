// SPDX-License-Identifier: Apache-2.0
// Constructor discovery fixture: a stripped, statically linked A32 executable whose constructors are reached only
// through a table of factory functions, so recursive descent never calls them. Each constructor loads its vtable
// from a literal pool (built with -mno-movt) and stores it at offset 0 of the object. The C++ runtime pieces RTTI
// and `new`/`delete` need are defined here, since nothing else is linked.
extern "C" void abort(void) {
    for (;;) {
    }
}
extern "C" void __cxa_pure_virtual() { abort(); }
void operator delete(void *, unsigned) noexcept {}
void operator delete(void *) noexcept {}
static char arena[4096];
static unsigned used;
void *operator new(unsigned size) {
    void *pointer = arena + used;
    used += (size + 7) & ~7u;
    return pointer;
}
namespace __cxxabiv1 {
struct __class_type_info {
    virtual ~__class_type_info();
};
__class_type_info::~__class_type_info() {}
struct __si_class_type_info : __class_type_info {
    ~__si_class_type_info();
};
__si_class_type_info::~__si_class_type_info() {}
struct __vmi_class_type_info : __class_type_info {
    ~__vmi_class_type_info();
};
__vmi_class_type_info::~__vmi_class_type_info() {}
} // namespace __cxxabiv1

#define NOINLINE __attribute__((noinline))
struct Node {
    NOINLINE Node(int weight) : weight(weight) {}
    virtual ~Node();
    virtual int step(int x) = 0;
    virtual int cost() const { return 0; }
    virtual void clear() {}
    int weight;
};
Node::~Node() {}
struct Timer : Node {
    NOINLINE Timer(int weight, int period) : Node(weight), period(period) {}
    ~Timer() override;
    int step(int x) override { return x * weight + period; }
    int cost() const override { return period; }
    virtual int ticks() const { return 2; }
    int period;
};
Timer::~Timer() { period = 0; }
struct OneShot : Timer {
    NOINLINE OneShot(int weight) : Timer(weight, 7) {}
    ~OneShot() override;
    int step(int x) override { return x + period * 3; }
    int ticks() const override { return 1; }
};
OneShot::~OneShot() { weight = 1; }
struct Buffer : Node {
    NOINLINE Buffer(int weight, int scale) : Node(weight), scale(scale) {
        for (int i = 0; i < 8; ++i)
            cells[i] = i * scale;
    }
    ~Buffer() override;
    int step(int x) override {
        int sum = 0;
        for (int i = 0; i < 8; ++i)
            sum += cells[i] * x;
        return sum;
    }
    void clear() override { scale = 0; }
    int scale;
    int cells[8];
};
Buffer::~Buffer() { scale = -1; }
struct Latch : Node {
    NOINLINE Latch(int weight) : Node(weight) {}
    ~Latch() override;
    int step(int x) override { return x > weight ? x : 0; }
};
Latch::~Latch() {}
struct Observer {
    virtual ~Observer();
    virtual void notify(int) = 0;
};
Observer::~Observer() {}
struct Counter : Node, Observer {
    NOINLINE Counter(int weight) : Node(weight), total(0) {}
    ~Counter() override;
    int step(int x) override {
        total = x;
        return x;
    }
    void notify(int value) override { total += value; }
    int total;
};
Counter::~Counter() {}

static Node *make_timer() { return new Timer(2, 5); }
static Node *make_one_shot() { return new OneShot(3); }
static Node *make_buffer() { return new Buffer(1, 4); }
static Node *make_latch() { return new Latch(9); }
static Node *make_counter() { return new Counter(1); }
typedef Node *(*Factory)();
extern "C" {
Factory volatile factories[] = {make_timer, make_one_shot, make_buffer, make_latch, make_counter};
volatile int which;
}
extern "C" void _start() {
    Node *node = factories[which]();
    int result = node->step(3) + node->cost();
    delete node;
    which = result;
    for (;;) {
    }
}
