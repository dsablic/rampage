// recover_classes fixture: virtual methods that never call each other still hold one object, the `this` their
// class's vtable passes them, so they share one structure named from the class's RTTI. `hit` and `miss` are listed
// by both vtables (Doubler inherits them) and belong to Counter, the base.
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

int main(int argc, char **) {
    Counter *counter = argc > 1 ? new Doubler : new Counter;
    counter->hit();
    counter->miss();
    long total = counter->total();
    delete counter;
    return static_cast<int>(total);
}
