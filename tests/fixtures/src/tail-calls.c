// SPDX-License-Identifier: Apache-2.0
// Functions that end in a jump to another function (a tail call). The C must show the call, not the callee's body.
// Built by build-tail-calls.sh; tests/tail_calls.rs of rampage-api says what each shows. Never run.
#define NOINLINE __attribute__((noinline))
#define TAIL __attribute__((musttail)) return

volatile int state;
volatile int log_count;

// An empty stub, as a release build leaves of a log function: followed instead of called, it leaves no trace.
NOINLINE void log_off(const char *message) { __asm__ volatile("" : : "r"(message)); }

NOINLINE void log_on(const char *message) {
    log_count = log_count + 1;
    state = message[0];
}

NOINLINE int scale(int value, int factor) {
    state = factor;
    return value * factor + 7;
}

// Each case tail-calls the stub with its message.
NOINLINE void report(const char *name) {
    switch (name[0]) {
    case 0: state = 10; TAIL log_off("idle");
    case 1: state = 21; TAIL log_off("running");
    case 2: state = 32; TAIL log_off("stopped");
    default: state = 43; TAIL log_off("unknown");
    }
}

// A frame to pop before the jump.
NOINLINE void store_and_log(const char *message) {
    state = scale(state, 3);
    TAIL log_on(message);
}

// The result is the callee's.
NOINLINE int scaled(int value, int factor) {
    TAIL scale(value + 1, factor);
}

// A thunk: nothing but the jump.
NOINLINE int scale_thunk(int value, int factor) { TAIL scale(value, factor); }

// A jump only one path takes.
NOINLINE void log_if(const char *message) {
    if (message) TAIL log_on(message);
}

// Another jump where the first is not taken; on x86-64 right after a conditional one.
#ifdef __x86_64__
void log_either(const char *);
__asm__(".text\n.p2align 4\n.type log_either, @function\n.globl log_either\nlog_either:\n"
        "testq %rdi, %rdi\n jne log_on\n movl $none, %edi\n jmp log_off\n.size log_either, .-log_either\n"
        ".section .rodata\nnone: .asciz \"none\"\n.text\n");
#else
NOINLINE void log_either(const char *message) {
    if (message) TAIL log_on(message);
    TAIL log_off("none");
}
#endif

// A jump to its own start is a loop.
NOINLINE int countdown(int value, int total) {
    if (value == 0) return total;
    state = value;
    TAIL countdown(value - 1, total + value);
}

#ifdef __arm__
// `piece` runs on the frame of the function that jumps to it, as part of a large function does that Thumb-1 code reaches
// with `bl` for its range: although something calls it, the jump is no call.
__asm__(".text\n.p2align 2\n"
#ifdef __thumb__
        ".thumb\n.thumb_func\n"
#endif
        ".type framed, %function\n.globl framed\nframed:\n"
        "push {r4, lr}\n sub sp, #8\n str r0, [sp, #4]\n mov r4, r1\n b piece\n.size framed, .-framed\n"
        ".p2align 2\n"
#ifdef __thumb__
        ".thumb_func\n"
#endif
        ".type piece, %function\n.globl piece\npiece:\n"
        "ldr r0, [sp, #4]\n add r0, r0, r4\n add sp, #8\n pop {r4, pc}\n.size piece, .-piece\n"
        ".p2align 2\n"
#ifdef __thumb__
        ".thumb_func\n"
#endif
        // Returns early on one path, with a frame that is then still there on the other.
        ".type early, %function\n.globl early\nearly:\n"
        "push {r4, lr}\n mov r4, r0\n mov r1, #3\n bl scale\n cmp r0, #0\n"
#ifdef __thumb__
        "it eq\n"
#endif
        "popeq {r4, pc}\n mov r0, r4\n mov r1, #9\n pop {r4, lr}\n b scale\n.size early, .-early\n");
int framed(int, int);
int piece(void);
int early(int);
#endif

void _start(void) {
#ifdef __arm__
    state = framed(state, 2) + piece() + early(state);
#endif
    const char *text = "text";
    report(text);
    store_and_log(text);
    log_if(state ? text : 0);
    log_either(state ? text : 0);
    log_on(text);
    log_off(text);
    state = scaled(state, 5) + scale_thunk(state, 6) + scale(state, 7) + countdown(state, 0);
    for (;;) state = 0;
}
