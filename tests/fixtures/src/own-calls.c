/* A shared library that calls functions it exports itself, which a program may replace, so each call goes through a PLT
   stub or the global offset table. Built by ../build-own-calls.sh. */
#define EXPORT __attribute__((noinline, visibility("default")))
#define HIDDEN __attribute__((noinline, visibility("hidden")))

EXPORT int combine(int a, int b, int c) {
    volatile int kept = a * b + c;
    return kept;
}

/* Passes all it gets on and returns what it gets: by a jump on x86-64, by a call on MIPS. */
EXPORT int forward(int a, int b, int c) { return combine(a, b, c); }

/* Passes all it gets on by a call. */
EXPORT int forward_and_add(int a, int b, int c) { return combine(a, b, c) + 1; }

/* Nothing but the jump below leads to it, and a stripped library does not name it. */
HIDDEN int scale(int a, int b) {
    volatile int kept = a * b;
    return kept - 3;
}

EXPORT int jump_to_hidden(int a, int b) { return scale(a, b); }
