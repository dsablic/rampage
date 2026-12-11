// SPDX-License-Identifier: Apache-2.0
// Call-argument fixture: stripped, statically linked MIPS32 and A32 executables whose calls pass arguments that are
// register copies made earlier: a call's result copied into the next call's first argument (on MIPS in that call's
// delay slot), and a parameter kept across branches that leave it alone, or across one that changes it; on A32 also
// VFP registers copied whole into a double that holds a single, or written in part. Nothing else is linked.
#define NOINLINE __attribute__((noinline))

volatile int sink;
static char heap[256];

NOINLINE void *alloc(int size) {
    sink = size;
    return heap;
}
NOINLINE void fill(void *place, int value, int size) { sink = value + size + (int)(long)place; }
NOINLINE void note(int value) { sink = value; }
NOINLINE void keep(void *place) { sink = (int)(long)place; }

// alloc's result goes straight into keep's argument (on MIPS in keep's delay slot), and fill's first argument is
// alloc's result kept across keep.
NOINLINE void *fresh(int size) {
    void *place = alloc(size);
    keep(place);
    fill(place, 0, size);
    return place;
}

// `size` is kept across an if/else that leaves it alone, then across one branch that changes it.
NOINLINE void branches(int which, int size) {
    if (which)
        note(1);
    else
        keep(heap);
    note(which);
    fill(heap, 1, size);
    if (which > 1) {
        note(3);
        size = sink;
    }
    note(4);
    fill(heap, 2, size);
    note(5);
}

#ifdef __arm__
NOINLINE void single(float value) { sink = (int)value; }
NOINLINE void wide(double value) { sink = (int)value; }

// s17 is half of d8: copying d1 into d8 sets s17 from s3, a parameter.
__attribute__((naked)) void halves(void) {
    __asm__("push {r4, lr}\n"
            "vpush {d8}\n"
            "vmov.f64 d8, d1\n"
            "vmov.f32 s0, s17\n"
            "bl single\n"
            "vpop {d8}\n"
            "pop {r4, pc}\n");
}

// Writing s17 changes half of d8, which then holds neither d2 nor anything known.
__attribute__((naked)) void part(void) {
    __asm__("push {r4, lr}\n"
            "vpush {d8}\n"
            "vmov.f64 d8, d2\n"
            "vmov.f32 s17, s6\n"
            "vmov.f64 d0, d8\n"
            "bl wide\n"
            "vpop {d8}\n"
            "pop {r4, pc}\n");
}
#endif

void _start(void) {
    fresh(sink);
    branches(sink, 48);
#ifdef __arm__
    halves();
    part();
#endif
    for (;;) {
    }
}
