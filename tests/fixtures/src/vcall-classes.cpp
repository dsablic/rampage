// SPDX-License-Identifier: Apache-2.0
// Virtual-call and hard-float fixture: a stripped, statically linked A32 executable built for the hard-float ABI
// (AAPCS-VFP), so float arguments travel in s0-s15. A constructor takes (this, name, block, float, float); a base
// method calls an overridden method through this's vtable; small slots read or write one field. The C++ runtime
// pieces RTTI and `new` need are defined here, since nothing else is linked.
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
} // namespace __cxxabiv1

#define NOINLINE __attribute__((noinline))
extern "C" NOINLINE float round_up(float value) {
    int whole = (int)value;
    return (float)whole < value ? (float)(whole + 1) : (float)whole;
}

struct Stage {
    NOINLINE Stage(const char *name, int block, float rate, float limit)
        : name(name), block(block), rate(rate), limit(limit) {}
    virtual ~Stage();
    virtual float shape(float x) { return x * limit; }
    virtual float run(float x) { return shape(x) + rate; }
    virtual int blockSize() const { return block; }
    virtual void setBlock(int size) { block = size; }
    virtual void reset() {}
    const char *name;
    int block;
    float rate;
    float limit;
};
Stage::~Stage() {}

struct Smooth : Stage {
    NOINLINE Smooth(const char *name, int block, float rate, float limit) : Stage(name, block, rate, limit) {}
    ~Smooth() override;
    float shape(float x) override { return round_up(x * rate / limit); }
};
Smooth::~Smooth() {}

extern "C" {
volatile int which;
volatile float input = 2.5f;
volatile float output;
}

extern "C" void _start() {
    Stage *stage = which ? new Stage("plain", 32, 22050.0f, 0.25f) : new Smooth("smooth", 64, 48000.0f, 0.5f);
    stage->setBlock(stage->blockSize() * 2);
    output = stage->run(input);
    delete stage;
    for (;;) {
    }
}
