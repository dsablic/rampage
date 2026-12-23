// SPDX-License-Identifier: Apache-2.0
// Pass-through fixture: a stripped, statically linked A32 executable built for the hard-float ABI (AAPCS-VFP).
// Callers hand parameters on to a call without writing the register they came in, a result is left in s0 by a function
// that also stores it, and a table of code pointers starts with bytes that read as text (the build script
// places the code so that the first pointer is three printable bytes and a zero). Nothing else is linked.
#define NOINLINE __attribute__((noinline))

// An object whose first word addresses a read-only table of code pointers, as a vtable pointer does.
struct Stage;
struct Methods {
    int (*shape)(Stage *, int);
    int (*width)(Stage *);
};
struct Stage {
    const Methods *methods;
    const char *label;
    int channels;
};
// First in .text: their addresses are the table's words.
extern "C" NOINLINE int stage_shape(Stage *stage, int value) { return value * stage->channels; }
extern "C" NOINLINE int stage_width(Stage *stage) { return stage->channels + 1; }
extern "C" const Methods stage_methods = {stage_shape, stage_width};

typedef void (*Hook)(int);
extern "C" {
volatile int sink;
volatile float fsink;
Hook volatile hook;
}
static char arena[256] __attribute__((aligned(8)));

// Stores the table's address and a real string three characters long.
extern "C" NOINLINE Stage *make_stage(Stage *stage, int channels) {
    stage->methods = &stage_methods;
    stage->label = "LED";
    stage->channels = channels;
    return stage;
}

struct Unit {
    float level;
    float state;
    int block;
    float gain;
};

extern "C" {
NOINLINE void note(int value) { sink = value; }

// Takes a float in s0 and only stores it.
NOINLINE void apply(float *slot, float value) { *slot = value; }

// Reads r1 and s0, then calls through a pointer, so nothing about it can be locked.
NOINLINE void configure(Unit *unit, int block, float gain) {
    unit->block = block;
    unit->gain = gain;
    hook(3);
    unit->state = 0.0f;
}

// r1 is stored, then passed on in place.
NOINLINE Unit *build(Unit *unit, int block, float gain) {
    unit->block = block;
    configure(unit + 1, block, gain * 0.5f);
    note(1);
    return unit;
}

// s0 is copied to s16 for later and passed on in place: `vmov s16, s0; mov r0, r4; bl apply`.
NOINLINE void set_level(Unit *unit, int both, float value) {
    apply(&unit->level, value);
    if (both != 0) unit->state = value;
}

// A value loaded for the call, and stored elsewhere as well.
NOINLINE void load_level(Unit *unit, const float *value) {
    note(2);
    unit->gain = *value;
    apply(&unit->level, *value);
    note(3);
}

// Never touches r1 or s0, and neither does its caller.
NOINLINE void forward(Unit *unit, int block, float gain) {
    configure(unit, block, gain);
    note(4);
}
NOINLINE void outer(Unit *unit, int block, float gain) {
    forward(unit, block, gain);
    note(5);
}

// Reads r0 only, and uses r1 and s0 as scratch.
NOINLINE void reset(Unit *unit) {
    int block = unit->block;
    unit->block = block * 5 + 1;
    unit->level = unit->gain * unit->state;
    hook(4);
    unit->state = 1.0f;
}
// Its r1 and s0 still hold its own parameters at the call, which takes neither.
NOINLINE void keep(Unit *unit, int block, float gain) {
    reset(unit);
    note(6);
}
// The same through a pointer: nothing is known of what it takes.
NOINLINE void unknown(int value, int block, float gain) {
    hook(value);
    note(7);
}
// The variadic callee saves r1-r3 whether or not they were passed.
NOINLINE int total(int count, ...) {
    __builtin_va_list list;
    __builtin_va_start(list, count);
    int sum = 0;
    for (int i = 0; i < count; ++i) sum += __builtin_va_arg(list, int);
    __builtin_va_end(list);
    hook(sum);
    return sum;
}
NOINLINE void sum_none(int count, int block) {
    total(count);
    note(8);
}

// Leaves its result in s0 and stores it too; its caller reads the register.
NOINLINE float step(Unit *unit) {
    float value = unit->level * unit->gain + unit->state;
    unit->state = value;
    unit->level = value;
    return value;
}
// Returns nothing though it leaves the stored value in s0: s0 is scratch, and its caller writes s0 before reading it.
NOINLINE void settle(Unit *unit) {
    float value = unit->level * unit->gain;
    unit->state = value;
    unit->level = value;
}
NOINLINE void run(Unit *unit) {
    fsink = step(unit) * 3.0f;
    settle(unit);
    fsink = fsink + 1.0f;
}

void _start() {
    Stage *stage = make_stage(reinterpret_cast<Stage *>(arena), sink);
    sink = stage->methods->shape(stage, 2) + stage->methods->width(stage);
    sink = stage_shape(stage, 3) + stage_width(stage);
    Unit *unit = reinterpret_cast<Unit *>(arena + 64);
    build(unit, sink, fsink);
    set_level(unit, sink, fsink);
    load_level(unit, reinterpret_cast<const float *>(arena + 32));
    outer(unit, sink, fsink);
    keep(unit, sink, fsink);
    unknown(sink, sink, fsink);
    sum_none(sink, sink);
    run(unit);
    for (;;) {
    }
}
}
