// SPDX-License-Identifier: Apache-2.0
// Functions that take a double in d0 to d7, alone or beside floats and other parameters, and calls that pass one:
// hard-float ARM. Built by build-double-args.sh; tests/double_args.rs of rampage-api says what each shows. Never run.
#define NOINLINE __attribute__((noinline))
#ifdef SUPPORT_LIBRARY
extern "C" {
// Soft-float arithmetic, which a processor whose FPU has no doubles calls.
#define EXPORT(name)                                                                                                   \
    __attribute__((visibility("default"))) void name() {}
EXPORT(sin)
EXPORT(__aeabi_dmul)
EXPORT(__aeabi_dadd)
EXPORT(__aeabi_f2d)
EXPORT(__aeabi_dcmplt)
}
#else
extern "C" {
double sin(double);
struct Unit {
    double left, right, state;
    float level, gain;
    int count;
};
volatile double source, other, sink;
volatile float fsource, gsource, fsink;
Unit units[4];

NOINLINE void consume(double value) { sink = value * 2.0; }
// Stored only, after a pointer.
NOINLINE void keep(Unit *unit, double value) { unit->state = value; }
NOINLINE double sum(double left, double right) { return left + right; }
// The double starts at the next even register: s1 stays empty, or takes a later float.
NOINLINE double mixed(float scale, double value) { return value * scale; }
NOINLINE double filled(float scale, double value, float offset) { return value * scale + offset; }
// Two floats, which are no double.
NOINLINE float product(float left, float right) { return left * right; }
// Does not read its first parameter.
NOINLINE double second(double, double right) { return right * 3.0; }
// Passes its parameter on in place, by a tail call and with work around the call.
NOINLINE void pass(double value) { consume(value); }
NOINLINE void pass_later(Unit *unit, double value) {
    unit->count = 1;
    keep(unit, value);
    unit->count = 2;
}
// Reads it after a call.
NOINLINE double after(Unit *unit, double value) {
    unit->state = sin(unit->left);
    return value + unit->state;
}

NOINLINE void loaded(Unit *unit) { consume(unit->left); }
NOINLINE void constant() { consume(2.5); }
NOINLINE void result(Unit *unit) { consume(sum(unit->left, unit->right)); }
NOINLINE void stored(Unit *unit) {
    double value = unit->left * unit->right;
    unit->state = value;
    consume(value);
}
NOINLINE void mix(Unit *unit) { unit->state = mixed(unit->level, unit->left); }
NOINLINE void fill(Unit *unit) { unit->state = filled(unit->level, unit->left, unit->gain); }
NOINLINE void multiply(Unit *unit) { unit->level = product(unit->level, unit->gain); }

void _start() {
    for (int index = 0;; index++) {
        double value = source, extra = other;
        float scale = fsource, offset = gsource;
        consume(value);
        keep(units, value);
        sink = sum(value, extra);
        sink = mixed(scale, value);
        sink = filled(scale, value, offset);
        fsink = product(scale, offset);
        sink = second(value, extra);
        pass(value);
        pass_later(units, value);
        sink = after(units, value);
        loaded(units);
        constant();
        result(units);
        stored(units);
        mix(units);
        fill(units);
        multiply(units);
    }
}
}
#endif
