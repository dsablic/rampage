/* SPDX-License-Identifier: Apache-2.0
 * Registers a callee seems to read as parameters and does not, and arguments that must stay as they are when others are
 * added. Built for several ABIs by build-unsure-args.sh. Each callee calls through `hook`, so none has a prototype the
 * decompiler can settle from its own code alone. */
#define NOINLINE __attribute__((noinline))
/* The callee's result is of no use, so the call would end the function as a jump. */
#define CALLER __attribute__((noinline, disable_tail_calls))

typedef void (*Hook)(int);
typedef struct Node {
    struct Node *next;
    int value;
} Node;

Hook volatile hook;
volatile int sink, other, values[8];
volatile float fsink;
volatile double dsink;
volatile long long wide;

/* An optional argument read with a flag, and a named parameter before it, in the frame without optimisation. */
NOINLINE int optional(int n, ...) {
    int argument = 0;
    if (n & 4) {
        __builtin_va_list list;
        __builtin_va_start(list, n);
        argument = __builtin_va_arg(list, int);
        __builtin_va_end(list);
    }
    hook(n);
    sink = argument;
    return argument;
}
CALLER void optional_caller(int a, int b, int c) {
    optional(a);
    sink = 1;
}

/* Local variables that are not set on every path: the turn before's value, and one a flag says is there. */
NOINLINE void previous(int n) {
    int last;
    for (int i = 0; i < n; i++) {
        int value = values[i & 7];
        if (i > 0) sink = last;
        last = value;
    }
    hook(n);
    sink = 1;
}
CALLER void previous_caller(int a, int b, int c, int d) {
    previous(a);
    sink = 1;
}
NOINLINE void found(int n) {
    int have = 0, at;
    for (int i = 0; i < n; i++) {
        int value = values[i & 7];
        if (value == 3) {
            have = 1;
            at = value + other;
        }
    }
    other = n;
    if (have) sink = at;
    hook(n);
    sink = 1;
}
CALLER void found_caller(int a, int b, int c, int d) {
    found(a);
    sink = 1;
}
/* A parameter that changes in a loop only some paths enter is read all the same. */
NOINLINE void walk(int all, const Node *node) {
    if (all & 1)
        do {
            sink = node->value;
            node = node->next;
        } while (sink);
    hook(all);
    sink = 1;
}
CALLER void walk_caller(int a, const Node *node) {
    walk(a, node);
    sink = 1;
}

/* Where a long long needs an even register, the odd one before it is no argument, though the call through `hook` could
 * take it. */
NOINLINE void aligned(int a, long long b) {
    wide = b;
    hook(a);
    sink = 1;
}
CALLER void aligned_caller(int a, int unrelated, long long b) {
    other = unrelated;
    aligned(a, b);
    sink = unrelated;
}

/* Floats in s0 and s1, used elsewhere in the caller as the halves of d0; and doubles. */
NOINLINE void mix(float a, int n, float b) {
    fsink = a * n - b;
    hook(n);
    sink = 1;
}
NOINLINE void both(double a, int n, double b) {
    dsink = a * n - b;
    hook(n);
    sink = 1;
}
/* A variable without a symbol: its address prints as `&uRam...`. */
__asm__(".bss\n.p2align 2\n.Lunnamed: .space 4\n.text");
extern volatile int unnamed __asm__(".Lunnamed");
NOINLINE void raise(volatile int *flag) {
    *flag = 1;
}
CALLER void mix_caller(int n) {
    other = unnamed;
    mix(0.25f, n, 3.0f);
    both(dsink, n, dsink);
    mix(1.5f, n + 1, 2.0f);
    raise(&unnamed);
    sink = 1;
}
NOINLINE void keep(double *to, int n, double value) {
    to[n] = value;
    hook(n);
    sink = 1;
}
CALLER void keep_caller(double *to, int n) {
    keep(to, n, dsink);
    sink = 1;
}

void _start(void) {
    int s = sink;
    Node node = {0, 1};
    double kept[4];
    optional(4, s);
    optional_caller(s, s, s);
    previous_caller(s, s, s, s);
    found_caller(s, s, s, s);
    walk_caller(s, &node);
    aligned_caller(s, s, wide);
    mix_caller(s);
    keep_caller(kept, 1);
    sink = (int)kept[s & 3];
    for (;;) {
    }
}
