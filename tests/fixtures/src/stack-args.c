/* SPDX-License-Identifier: Apache-2.0
 * What lies at the bottom of the caller's frame when a call fills every argument register: an argument only where the
 * callee reads it there. Built for four ABIs by build-stack-args.sh. Each callee calls through `hook`, so none has a
 * prototype the decompiler can settle from its own code alone. */
#define NOINLINE __attribute__((noinline))
/* The callee's result is of no use, so the call would end the function as a jump. */
#define CALLER __attribute__((noinline, disable_tail_calls))

typedef void (*Hook)(int);
Hook volatile hook;
volatile int sink, second, third, fourth, fifth;

NOINLINE void four(int a, int b, int c, int d) {
    second = b;
    third = c;
    fourth = d;
    hook(a);
    sink = 1;
}
NOINLINE void five(int a, int b, int c, int d, int e) {
    second = b;
    third = c;
    fourth = d;
    fifth = e;
    hook(a);
    sink = 1;
}
/* Reads its fifth parameter on one path only, as a variadic function does one that not every call passes. */
NOINLINE void maybe_five(int a, int b, int c, int d, int e) {
    second = b;
    third = c;
    fourth = d;
    if (a & 4) fifth = e;
    hook(a);
    sink = 1;
}

/* A store nothing reads, and a local array: no arguments. */
CALLER void dead_store(int a, int b, int c, int d) {
    volatile int copy = a;
    four(a, b, c, d);
    sink = 1;
}
CALLER void local_array(int a, int b, int c, int d) {
    int copy[4];
    copy[0] = a;
    copy[1] = b;
    __asm__ volatile("" : : "r"(copy) : "memory");
    four(a, b, c, d);
    sink = 1;
}
CALLER void passes_five(int a, int b, int c, int d) {
    five(a, b, c, d, 7);
    sink = 1;
}
/* Locals above the fifth argument. */
CALLER void five_and_array(int a, int b, int c, int d) {
    int copy[4];
    copy[0] = a;
    copy[1] = b;
    __asm__ volatile("" : : "r"(copy) : "memory");
    five(a, b, c, d, 7);
    sink = 1;
}
CALLER void passes_maybe(int a, int b, int c, int d) {
    maybe_five(a, b, c, d, 7);
    sink = 1;
}

/* The fifth argument of the first call still lies there at the second. */
CALLER void five_then_four(int a, int b, int c, int d, int e, int f, int g) {
    five(a, b, c, d, e);
    four(a, second, f, g);
    sink = 1;
}
/* The program's own function of a library function's name, which takes one optional argument at most. */
NOINLINE int fcntl(int a, int b, int c, int d, int e) {
    sink = a + b + c + d + e;
    return 1;
}
CALLER void own_fcntl(int a, int b, int c) {
    fcntl(a, b, c, 4, 5);
    sink = 1;
}

#ifdef __thumb__
/* GCC's prologue where the frame needs no room: r3 is pushed to keep the stack aligned to eight bytes. */
__attribute__((naked, noinline)) void aligned_frame(int a, int b, int c, int d) {
    __asm__("push {r3, lr}\n bl four\n ldr r3, =sink\n movs r2, #1\n str r2, [r3]\n pop {r3, pc}\n .ltorg");
}
__attribute__((naked, noinline)) void aligned_frame_maybe(int a, int b, int c, int d) {
    __asm__("push {r3, lr}\n bl maybe_five\n ldr r3, =sink\n movs r2, #1\n str r2, [r3]\n pop {r3, pc}\n .ltorg");
}
/* A frame popped on two paths, before jumps to pieces of the function with frames of their own (no function starts
   there, so they are no calls): Ghidra restarts its analysis. */
__attribute__((naked, noinline)) void restarts(int *a, int b, int c, int d) {
    __asm__("push {r7, lr}\n mov r7, sp\n cbz r0, 1f\n ldr r3, [r0, #4]\n cmp r3, #0\n itt ne\n popne.w {r7, lr}\n"
            "bne.w 2f\n 1: mov r0, r1\n pop.w {r7, lr}\n b.w 3f\n"
            "2: push {r7, lr}\n sub sp, #8\n str r0, [sp, #4]\n bl four\n ldr r0, =sink\n movs r1, #1\n str r1, [r0]\n"
            "add sp, #8\n pop {r7, pc}\n"
            "3: push {r7, lr}\n sub sp, #8\n movs r3, #5\n str r3, [sp]\n movs r3, #4\n bl fcntl\n ldr r0, =sink\n"
            "movs r1, #1\n str r1, [r0]\n add sp, #8\n pop {r7, pc}\n .ltorg");
}
__attribute__((naked, noinline)) void aligned_frame_five(int a, int b, int c, int d) {
    __asm__("push {r1, r2, r3, lr}\n movs r4, #7\n str r4, [sp]\n bl five\n ldr r3, =sink\n movs r2, #1\n"
            "str r2, [r3]\n pop {r1, r2, r3, pc}\n .ltorg");
}
#endif

__attribute__((used)) void _start(void) {
    for (;;) hook(1);
}
