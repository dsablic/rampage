// SPDX-License-Identifier: Apache-2.0
// Calls of the C library's math functions, imported from a shared library: how a float reaches them depends on the ABI.
// Built by build-math-args.sh; tests/math_args.rs of rampage-api says what each shows. Never run.
#define NOINLINE __attribute__((noinline))
#ifdef MATH_LIBRARY
#define FUNCTION(name) __attribute__((visibility("default"))) void name(void) {}
FUNCTION(ceilf) FUNCTION(floor) FUNCTION(frexpf) FUNCTION(ldexpf) FUNCTION(log10f) FUNCTION(log) FUNCTION(powf)
#ifdef __mips_soft_float
FUNCTION(__mulsf3) FUNCTION(__addsf3) FUNCTION(__adddf3) FUNCTION(__fixsfsi) FUNCTION(__fixdfsi)
FUNCTION(__floatsisf)
#endif
#else
float ceilf(float), frexpf(float, int *), ldexpf(float, int), log10f(float), powf(float, float);
double floor(double), log(double);
volatile float level;
volatile double wide;
volatile int count;

// The caller's own parameter, passed on in place.
NOINLINE float decibels(float value) { return 20.0f * log10f(value); }

// A loaded value the caller also stores.
NOINLINE int round_up(float *values) {
    float value = values[0];
    values[1] = value;
    return (int)ceilf(value);
}

// Two floats, the first of which is used again.
NOINLINE float raised(float base, float power) { return powf(base, power) + base; }

NOINLINE double whole(double value) { return floor(value) + value; }

// A float and an integer, whose registers are counted apart or together.
NOINLINE float scaled(float value, int power) { return ldexpf(value, power) + level; }

NOINLINE float mantissa(float value) {
    int power;
    float part = frexpf(value, &power);
    return part + power;
}

NOINLINE double natural(double *values) {
    double value = values[0];
    values[1] = value;
    return log(value) + value;
}

// An integer computed in a float register and moved to the integer result's, on one of two ways out.
NOINLINE int whole_or_seven(double *value) {
    if (!value) return 7;
    return (int)floor(*value);
}

// A float result whose bits are stored as an integer: the integer register is scratch.
NOINLINE float squared(float value, int *bits) {
    union {
        float number;
        int bits;
    } result = {powf(value, value)};
    *bits = result.bits;
    return result.number;
}

// The program's own function of a library name: this one takes a message.
NOINLINE void logf(const char *format, int value) {
    count = format[0] + value;
}

NOINLINE void complain(int value) { logf("bad level %d", value); }

void _start(void) {
    level = decibels(level) + raised(level, level) + scaled(level, count) + mantissa(level);
    count = round_up((float *)&level) + whole_or_seven((double *)&wide);
    level = squared(level, (int *)&count);
    wide = whole(wide) + natural((double *)&wide);
    complain(count);
    for (;;) {
    }
}
#endif
