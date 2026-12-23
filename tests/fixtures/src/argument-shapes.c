/* SPDX-License-Identifier: Apache-2.0
 * Argument-scoring corpus: the call and signature shapes whose arguments or results decompiled C gets wrong. Built
 * for several processors and optimisation levels by build-argument-shapes.sh, which also reads each function's
 * declared signature, each call's source arguments and which parameters the code reads from the compiler. Nothing is
 * linked and nothing is ever run. */
#include <stdarg.h>

#define KEEP __attribute__((noinline))

typedef long long wide;

struct stage {
    float gain;
    float state;
    int mode;
    double level;
    const char *name;
    wide stamp;
};
struct spot {
    int x;
    int y;
};
struct box {
    long left, top, right, bottom, depth;
};

volatile int as_int;
volatile float as_float;
volatile double as_double;
volatile wide as_wide;
extern struct stage as_stage;

/* Leaves that read every parameter. */
KEEP void as_put(int value) { as_int = value; }
KEEP void as_putf(float value) { as_float = value; }
KEEP void as_putd(double value) { as_double = value; }
KEEP void as_put2(int a, int b) { as_int = a - b; }
KEEP void as_put_float(float *slot, float value) { *slot = value; }
KEEP void as_put_double(double *slot, double value) { *slot = value; }
KEEP void as_put_int(int *slot, int value) { *slot = value; }
KEEP int as_read(int channel) { return as_int + channel; }
KEEP float as_readf(int channel) { return as_float * (float)channel; }
KEEP double as_readd(int channel) { return as_double + channel; }
KEEP void as_reset(void) { as_int = 0; }
KEEP int as_tick(void) { return ++as_int; }

/* Mixed integer, float, double and 64-bit parameters. */
KEEP double as_mix_ifdi(int a, float b, double c, int d) { return a * b + c * d; }
KEEP float as_mix_fif(float a, int b, float c) { return a * (float)b - c; }
KEEP double as_mix_dfi(double a, float b, int c) { return a / b + c; }
KEEP wide as_wide_after_int(int a, wide b) { return b + a; }
KEEP wide as_wide_two(wide a, wide b) { return a - b; }
KEEP int as_wide_mid(int a, wide b, int c) { return (int)(b >> 3) + a * c; }
KEEP int as_six(int a, int b, int c, int d, int e, int f) { return a + b * c - d + e * f; }
KEEP float as_stack_float(int a, int b, int c, int d, int e, float f) { return (float)(a + b * c - d + e) * f; }
KEEP int as_narrow(char a, short b, _Bool c) { return c ? a : b; }
KEEP void as_mix_calls(int n) {
    as_putd(as_mix_ifdi(n, 1.5f, 2.5, n + 1));
    as_putf(as_mix_fif(0.25f, n, 3.0f));
    as_putd(as_mix_dfi(as_double, as_float, n));
    as_wide = as_wide_after_int(n, as_wide);
    as_wide = as_wide_two(as_wide, 5);
    as_put(as_wide_mid(n, as_wide, 7));
    as_put(as_six(n, 2, 3, 4, 5, as_int));
    as_putf(as_stack_float(n, 2, 3, 4, 5, as_float));
    as_put(as_narrow((char)n, (short)as_int, n > 3));
}

/* Parameters passed straight on. */
KEEP void as_set_gain(struct stage *stage, float gain) { as_put_float(&stage->gain, gain); }
KEEP void as_set_level(struct stage *stage, double level) { as_put_double(&stage->level, level); }
KEEP void as_set_mode(struct stage *stage, int mode) { as_put_int(&stage->mode, mode); }
KEEP void as_set_gain_mark(struct stage *stage, float gain) {
    as_put_float(&stage->gain, gain);
    as_int = 1;
}
KEEP void as_set_mode_mark(struct stage *stage, int mode) {
    as_put_int(&stage->mode, mode);
    as_int = 2;
}
KEEP int as_forward(int a, int b, int c) { return as_wide_mid(a, as_wide, c) + b; }
KEEP int as_forward_tail(int a, int b, int c, int d, int e, int f) { return as_six(a + 1, b, c, d, e, f); }
KEEP void as_swap(int a, int b) { as_put2(b, a); }
KEEP void as_keep(int a, float b) {
    as_reset();
    as_put(a);
    as_putf(b);
}
KEEP float as_forward_float(int a, float b, float c) {
    as_put(a);
    return as_mix_fif(b, a, c);
}

/* Parameters read on one path only. */
KEEP int as_either(int which, int a, int b) {
    if (which) return a;
    return b * 3;
}
KEEP void as_if_float(int which, float value) {
    if (which > 2) as_float = value;
}
KEEP int as_early(struct stage *stage, int mode, float gain) {
    if (!stage) return -1;
    if (stage->mode == mode) return 0;
    stage->mode = mode;
    stage->gain = gain;
    return 1;
}
KEEP void as_if_pass(int which, int a, double b) {
    if (which)
        as_put(a);
    else
        as_putd(b);
}

/* Parameters nothing reads. */
KEEP void as_callback(void *context, int event, void *unused) { as_int = event; }
KEEP int as_unused_middle(int a, int unused, int c) { return a ^ c; }
KEEP float as_unused_float(float unused, float b) { return b + 1.0f; }

/* An optional variadic argument, like open(). */
KEEP int as_open(const char *path, int flags, ...) {
    int mode = 0;
    if (flags & 0x40) {
        va_list list;
        va_start(list, flags);
        mode = va_arg(list, int);
        va_end(list);
    }
    return path[0] + flags + mode;
}
KEEP int as_open_calls(const char *path) {
    int total = as_open(path, 0);
    total += as_open("log", 0x41, 0x1b6);
    total += as_open(path, as_int, as_int);
    return total + as_open("data", 2);
}

/* A variadic function that does not return, like die(), and one that does. */
__attribute__((noinline, noreturn)) void as_die(const char *format, ...) {
    va_list list;
    va_start(list, format);
    as_int = va_arg(list, int);
    va_end(list);
    for (;;) as_int = format[0];
}
KEEP int as_warn(int level, const char *format, ...) {
    va_list list;
    va_start(list, format);
    int count = level;
    for (; *format; format++) {
        if (*format == 'd') count += va_arg(list, int);
        if (*format == 'f') count += (int)va_arg(list, double);
        if (*format == 'l') count += (int)va_arg(list, wide);
        if (*format == 's') count += *va_arg(list, const char *);
    }
    va_end(list);
    return count;
}
KEEP void as_check(struct stage *stage, int line) {
    if (!stage) as_die("no stage at line %d", line);
    if (stage->mode > 9) as_die("mode %d of %s", stage->mode, stage->name);
    if (stage->mode < 0) as_die("negative mode");
    as_int = line;
}
KEEP void as_warn_calls(int n, double level) {
    as_warn(1, "plain");
    as_warn(2, "n=%d", n);
    as_warn(3, "level=%f", level);
    as_warn(n, "%d %f %s", n, level * 2, "tail");
    as_warn(4, "wide %l", as_wide);
}

/* Calls whose result is ignored. */
KEEP int as_init(struct stage *stage) {
    stage->mode = 1;
    stage->gain = 1.0f;
    return as_int;
}
KEEP int as_clock(int source) {
    int old = as_int;
    as_int = source;
    return old;
}
KEEP float as_trim(struct stage *stage, float amount) {
    float old = stage->gain;
    stage->gain = old - amount;
    return old;
}
KEEP void as_setup(struct stage *stage) {
    as_init(stage);
    as_clock(3);
    as_trim(stage, 0.5f);
    as_reset();
}
KEEP void as_setup_only(struct stage *stage) {
    as_init(stage);
    as_reset();
}

/* Results only passed to another call. */
KEEP float as_shape(float x) { return x * x + 0.5f; }
KEEP float as_limit(float x) { return x > 1.0f ? 1.0f : x; }
KEEP double as_curve(double x) { return x * 3.0 - 1.0; }
KEEP void as_chain(float x) { as_putf(as_limit(as_shape(x))); }
KEEP void as_chain_double(double x) { as_putd(as_curve(x)); }
KEEP void as_chain_int(int x) { as_put(as_read(x)); }
KEEP float as_relay(int channel) { return as_readf(channel); }

/* A float or double result that is also stored. */
KEEP float as_step(struct stage *stage, float in) {
    float out = in * stage->gain + stage->state;
    stage->state = out;
    return out;
}
KEEP double as_step_double(struct stage *stage, double in) {
    stage->level = in + stage->level;
    return stage->level;
}
KEEP float as_two_steps(struct stage *stage, float in) { return as_step(stage, as_step(stage, in)); }

/* Values left in argument registers when a call takes fewer: the call must not show them. */
KEEP int as_leftover(int a, int b, int c) {
    as_int = a * b + c;
    as_reset();
    int first = as_tick();
    as_put(b);
    return first + c;
}
KEEP int as_leftover_result(int a) {
    int value = as_six(a, 1, 2, 3, 4, 5);
    as_reset();
    return value;
}
KEEP float as_leftover_float(float a, float b) {
    as_float = a * b;
    as_reset();
    as_putf(b);
    return as_readf(4);
}

/* Structures, 64-bit results, a call through a pointer, recursion. */
KEEP struct box as_box(long origin, long size) {
    struct box box = {origin, origin, origin + size, origin + size, size};
    return box;
}
KEEP struct spot as_spot(int x, int y) {
    struct spot spot = {x + 1, y - 1};
    return spot;
}
KEEP int as_spot_sum(struct spot spot, int scale) { return (spot.x + spot.y) * scale; }
KEEP long as_box_calls(int n) {
    struct box box = as_box(n, 16);
    struct spot spot = as_spot(n, 2);
    return box.right + box.depth + as_spot_sum(spot, 3);
}
KEEP int as_apply(int (*callback)(int), int value) { return callback(value) + 1; }
KEEP int as_depth(int n) { return n <= 1 ? 1 : n * as_depth(n - 1) + as_read(n); }

/* Functions the compiler may give another signature, and one it inlines. */
static KEEP int as_private(int used, int unused) { return used * as_int; }
static int as_inlined(int a, int b) { return a * 5 - b; }
KEEP int as_private_calls(int n) { return as_private(n, 9) + as_private(as_int, n) + as_inlined(n, as_int); }

#if defined(__ARM_ARCH_7EM__)
/* Exception handlers: no parameters, no result, reached only through the vector table. */
extern void as_start(void);
void as_fault_handler(void) {
    as_put(3);
    for (;;) as_int = 1;
}
void as_tick_handler(void) { as_tick(); }
void as_uart_handler(void) {
    int status = as_read(2);
    if (status & 1) as_put2(status, 4);
}
void as_adc_handler(void) { as_float = as_readf(1); }
__attribute__((section(".vectors"), used)) void *const as_vectors[24] = {
    (void *)0x20004000, as_start,        as_fault_handler, as_fault_handler, as_fault_handler, as_fault_handler,
    as_fault_handler,   0,               0,                0,                0,                as_fault_handler,
    as_fault_handler,   0,               as_fault_handler, as_tick_handler,  as_uart_handler,  as_adc_handler,
};
#endif

struct stage as_stage;
extern int main(void);
extern void as_cpp(int n);

KEEP void as_start_passed(struct stage *stage, int n) {
    as_mix_calls(n);
    as_set_gain(stage, as_float);
    as_set_level(stage, as_double);
    as_set_mode(stage, n);
    as_set_gain_mark(stage, 0.75f);
    as_set_mode_mark(stage, 4);
    n += as_forward(n, 2, 3) + as_forward_tail(n, 2, 3, 4, 5, 6);
    as_swap(n, 8);
    as_keep(n, as_float);
    as_putf(as_forward_float(n, 1.0f, as_float));
}
KEEP void as_start_paths(struct stage *stage, int n) {
    n += as_either(n, 5, 6);
    as_if_float(n, 2.0f);
    n += as_early(stage, n, 0.1f);
    as_if_pass(n, 1, 2.0);
    as_callback(stage, n, &n);
    n += as_unused_middle(n, 1, 2);
    as_putf(as_unused_float(1.0f, 2.0f));
    n += as_open_calls("path");
    as_check(stage, 77);
    as_warn_calls(n, as_double);
}
KEEP void as_start_results(struct stage *stage, int n) {
    as_setup(stage);
    as_setup_only(stage);
    as_chain(as_float);
    as_chain_double(as_double);
    as_chain_int(n);
    as_putf(as_relay(n));
    as_putf(as_two_steps(stage, as_float));
    as_putd(as_step_double(stage, 1.0));
}
void as_start(void) {
    int n = as_int;
    as_start_passed(&as_stage, n);
    as_start_paths(&as_stage, n);
    as_start_results(&as_stage, n);
    n += as_leftover(n, 1, 2) + as_leftover_result(n);
    as_putf(as_leftover_float(as_float, 2.0f));
    n += (int)as_box_calls(n) + as_apply(as_read, n) + as_depth(n) + as_private_calls(n);
    as_cpp(n);
    as_put(main());
    for (;;) as_int = n;
}
