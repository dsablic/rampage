/* SPDX-License-Identifier: Apache-2.0
 * What a callee's code says of the arguments of its calls. Built for several ABIs by build-call-args.sh.
 * No function here has a prototype the decompiler can settle from its own code alone: each calls through `hook`. */
#define NOINLINE __attribute__((noinline))

typedef void (*Hook)(int);
typedef int (*Unary)(int);
typedef struct {
    float a, b, c;
} Triple;
typedef struct {
    float x, y;
} Pair;
typedef float Lanes __attribute__((vector_size(16)));
typedef struct {
    const Unary *methods;
    const Unary *single;
    const char *const *labels;
    const char *label;
    const char *text;
} Panel;

Hook volatile hook;
volatile int sink, other;
volatile float fsink;
volatile long long wide;
int table[64];

/* First, so that its address reads as text and equals the bytes of `real`. */
NOINLINE int first_method(int a) { return a + 1; }
NOINLINE int second_method(int a) { return a * 3; }
NOINLINE int third_method(int a) { return a ^ 7; }

/* Optional variadic argument, as open() has: read only with the flag. */
NOINLINE int open_like(const char *path, int flags, ...) {
    int mode = 0;
    if (flags & 0x40) {
        __builtin_va_list list;
        __builtin_va_start(list, flags);
        mode = __builtin_va_arg(list, int);
        __builtin_va_end(list);
    }
    hook(flags);
    return mode + path[0];
}
/* One that always reads it, as fcntl() may, called without it. */
NOINLINE int control(int fd, int request, ...) {
    __builtin_va_list list;
    __builtin_va_start(list, request);
    int argument = __builtin_va_arg(list, int);
    __builtin_va_end(list);
    hook(fd + request);
    return argument + fd;
}
NOINLINE int read_config(int unit) {
    table[unit] = 7;
    sink = unit;
    return open_like("/etc/x", 0) & 7;
}
NOINLINE int read_scaled(int *from, int n) {
    int t = from[n] * from[n + 1];
    table[t & 63] = t;
    return open_like("/etc/y", 0) & 7;
}
NOINLINE long long square(int a) {
    hook(a);
    sink = a;
    return (long long)a * a;
}
NOINLINE int after_call(int a) {
    sink = (int)square(a);
    return control(5, 3) & 7;
}

/* Parameters read on some paths, across joins, and before an indirect tail call. */
NOINLINE void one_path(int a, int b) {
    if (a) sink = b;
    hook(a);
    sink = 99;
}
NOINLINE void one_path_caller(int a, int b) {
    one_path(a, b);
    sink = 1;
}
NOINLINE void after_join(int a, int b) {
    other = a;
    if (a > 3) other = 5;
    sink = b;
    hook(3);
    sink = 99;
}
NOINLINE void after_join_caller(int a, int b) {
    after_join(a, b);
    sink = 1;
}
NOINLINE void tail_call(int a, int b) {
    other = b;
    hook(a);
}
NOINLINE void tail_call_caller(int a, int b) {
    tail_call(a, b);
    sink = 1;
}
/* A parameter the callee takes on some path only, given a value the caller made for something else. */
NOINLINE void one_path_scratch(int a) {
    ((void (*)(int))one_path)(a);
    sink = 7;
}

/* Named parameters kept in the frame, as unoptimised code and code short of registers do. */
__attribute__((noinline, optnone)) void framed(int a, int b) {
    hook(a);
    other = b;
}
NOINLINE void framed_caller(int a, int b) {
    framed(a, b);
    sink = 1;
}

/* Floats kept in the frame, two of them the same constant: one register is copied to the other. */
__attribute__((noinline, optnone)) void framed_floats(Triple *t, float a, float b, float c) {
    t->a = a;
    t->b = b;
    t->c = c;
}
NOINLINE void framed_floats_caller(Triple *t, float a) {
    framed_floats(t, a, 0.7f, a);
    sink = 2;
}

/* A parameter the caller sets nothing for, before one it does. */
NOINLINE void mixed(Triple *t, int b, float f) {
    other = b;
    t->a = f;
}
__asm__(".globl mixed_wrong\n.set mixed_wrong, mixed");
void mixed_wrong(Triple *t, float f);
NOINLINE void mixed_caller(Triple *t) {
    hook(3);
    mixed_wrong(t, 1.5f);
    sink = 4;
}

/* Where a long long needs an even register, the odd one before it is no argument. */
NOINLINE void aligned(int a, long long b) {
    sink = a;
    wide = b;
    hook(1);
    sink = 99;
}
NOINLINE void aligned_caller(int a, int unrelated, long long b) {
    aligned(a, b);
    sink = 2;
}

/* Two floats back, in s0 and s1 where the ABI has them. */
NOINLINE Pair turn(Triple *t) {
    Pair p = {t->a * t->b, t->a * t->c};
    t->a = p.x;
    t->b = p.y;
    return p;
}
NOINLINE void use_turn(Triple *t) {
    Pair p = turn(t);
    fsink = p.x * 2;
    if (sink) fsink = 5;
    fsink = p.y * 3;
}
NOINLINE float scale(Triple *t) {
    float v = t->a * t->b;
    t->c = v;
    return v;
}
NOINLINE void use_scale(Triple *t) {
    float v = scale(t);
    fsink = v * 3;
}
/* The same result as every lane of a vector: with NEON, d0[0]. */
NOINLINE void use_scale_vector(Triple *t, Lanes *out) {
    float v = scale(t);
    fsink = v * 3;
    *out *= (Lanes){v, v, v, v};
}

/* Tables whose first bytes read as text, and text whose bytes read as an address. */
const Unary methods[2] = {first_method, second_method};
const Unary single[1] = {third_method};
const char *const labels[3] = {"abc", "def", "LED"};
const char real[] __attribute__((aligned(4))) = "@BA\0kept with more text";
NOINLINE void fill(Panel *p) {
    p->methods = methods;
    p->single = single;
    p->labels = labels;
    p->label = "LED";
    p->text = real;
    sink = 1;
}

void _start(void) {
    int s = sink;
    Triple t = {1, 2, 3};
    Panel p;
    sink = read_config(s) + read_scaled(table, s) + after_call(s) + open_like("z", 0x40, s) + control(s, s, s);
    one_path_caller(s, s);
    after_join_caller(s, s);
    tail_call_caller(s, s);
    one_path_scratch(s);
    aligned_caller(s, s, wide);
    use_turn(&t);
    use_scale(&t);
    Lanes lanes = {1, 2, 3, 4};
    use_scale_vector(&t, &lanes);
    fsink = lanes[s & 3];
    framed_caller(s, s);
    framed_floats_caller(&t, fsink);
    mixed_caller(&t);
    fill(&p);
    sink = p.methods[1](p.single[0](s)) + p.text[s] + p.labels[1][s];
    for (;;) {
    }
}
