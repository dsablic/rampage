// SPDX-License-Identifier: Apache-2.0
// Functions that store their result and also leave it in s0, whose callers only pass it on to another call, and ones
// that return or store the result of a call: hard-float ARM. Built by build-float-results.sh; tests/float_results.rs of
// rampage-api says what each shows. Never run.
#define NOINLINE __attribute__((noinline))
#ifdef MATH_LIBRARY
extern "C" __attribute__((visibility("default"))) void ceilf() {}
#else
extern "C" {
float ceilf(float);
struct Unit {
    float level, gain, state;
    double wide;
};
struct Pair {
    float x, y;
};
volatile float fsink;
volatile double dsink;
Unit units[4];

#define RESULT(name, op)                                                                                               \
    NOINLINE float name(Unit *unit) {                                                                                  \
        float value = unit->level op unit->gain;                                                                       \
        unit->state = value;                                                                                           \
        return value;                                                                                                  \
    }
#define NO_RESULT(name, op)                                                                                            \
    NOINLINE void name(Unit *unit) { unit->state = unit->level op unit->gain; }

NOINLINE void consume(float value) { fsink = value * 2.0f; }
NOINLINE void apply(Unit *unit, float value) { unit->gain = value + unit->level; }
// Passes its parameter on in place.
NOINLINE void relay(float value) { consume(value); }
// Uses s0 as scratch only.
NOINLINE void refresh(Unit *unit) { unit->gain = unit->level * 3.0f; }
NOINLINE void consume_pair(Pair pair) { fsink = pair.x - pair.y; }
NOINLINE void consume_double(double value) { dsink = value * 2.0; }

RESULT(nested_result, *)
NOINLINE void nested(Unit *unit) {
    apply(unit, nested_result(unit));
    unit->state = 0;
}
RESULT(tail_result, +)
NOINLINE void tail(Unit *unit) { consume(tail_result(unit)); }
RESULT(relayed_result, -)
NOINLINE void relayed(Unit *unit) {
    relay(relayed_result(unit));
    unit->state = 0;
}
RESULT(imported_result, /)
NOINLINE void imported(Unit *unit) { unit->gain = ceilf(imported_result(unit)); }

// Nothing is passed on: the next callee writes s0 first.
NO_RESULT(settle, *)
NOINLINE void settled(Unit *unit) {
    settle(unit);
    refresh(unit);
    unit->state = 0;
}
// Nor here: the caller sets s0 for the next callee.
NO_RESULT(reset, +)
NOINLINE void restarted(Unit *unit) {
    reset(unit);
    consume(1.0f);
    unit->state = 0;
}
// Two floats, which one register does not hold.
NOINLINE Pair pair_result(Unit *unit) {
    Pair pair = {unit->level * unit->gain, unit->level + unit->gain};
    unit->state = pair.x;
    unit->level = pair.y;
    return pair;
}
NOINLINE void paired(Unit *unit) {
    consume_pair(pair_result(unit));
    unit->state = 0;
}
// A double.
NOINLINE double double_result(Unit *unit) {
    double value = unit->wide * unit->wide;
    unit->wide = value;
    return value;
}
NOINLINE void doubled(Unit *unit) {
    consume_double(double_result(unit));
    unit->state = 0;
}

// Returns a call's result as it is.
NOINLINE float scale(float value) { return value * 0.5f; }
NOINLINE float converted(Unit *unit) { return scale(unit->level); }
NOINLINE void convert(Unit *unit) { consume(converted(unit)); }
// Returns a double, or half of one as far as s0 shows: its own, and a call's.
NOINLINE double widen(Unit *unit) { return unit->wide * 0.5; }
NOINLINE double widened(Unit *unit) { return widen(unit + 1); }
// Stores a call's result, which its caller reads too, by a tail call.
NOINLINE float rounded(Unit *unit) {
    float value = ceilf(unit->level);
    unit->state = value;
    return value;
}
NOINLINE float forwarded(Unit *unit) {
    unit->gain = 0;
    return rounded(unit);
}
NOINLINE void forward(Unit *unit) { consume(forwarded(unit)); }
// Stores a call's result, and may be called by code that is not seen.
NOINLINE void pointed(Unit *unit) { unit->state = ceilf(unit->gain); }
void (*volatile hook)(Unit *) = pointed;
// Stores a call's result, and is last in a function that is called itself.
NOINLINE void stored(Unit *unit) { unit->state = ceilf(unit->wide > 0 ? unit->gain : unit->level); }
NOINLINE void last(Unit *unit) {
    unit->gain = 0;
    stored(unit);
}

void _start() {
    nested(units);
    tail(units);
    relayed(units + 1);
    imported(units + 1);
    settled(units + 2);
    restarted(units + 2);
    paired(units + 3);
    doubled(units + 3);
    convert(units);
    dsink = widened(units);
    forward(units);
    pointed(units);
    hook(units);
    last(units);
    restarted(units);
    for (;;) {
    }
}
}
#endif
