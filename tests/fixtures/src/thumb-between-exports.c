/* A Thumb shared library whose exported functions stand at both ends of its code. Stripped, nothing says what the ones
   between them are. Built by ../build-thumb-between-exports.sh. */
#define EXPORT __attribute__((visibility("default")))
/* `used` keeps the functions in the order of this file. */
#define ALONE static __attribute__((noinline, used))

extern int outside(int);
volatile int state;

EXPORT int first(int value) { return outside(value) + 1; }

/* A switch as GCC writes it for size in position-independent code: a table of words, each a case less the table. Its
   address is formed as a function's would be, but is even. */
__attribute__((naked, used)) static int pick(int which) {
    __asm__("cmp r0, #3\n"
            "bhi 5f\n"
            "adr r3, 6f\n"
            "ldr.w r2, [r3, r0, lsl #2]\n"
            "add r3, r2\n"
            "bx r3\n"
            ".p2align 2\n"
            "6: .word 1f + 1 - 6b, 2f + 1 - 6b, 3f + 1 - 6b, 4f + 1 - 6b\n"
            "1: movs r0, #10\n bx lr\n"
            "2: movs r0, #21\n bx lr\n"
            "3: movs r0, #32\n bx lr\n"
            "4: movs r0, #43\n bx lr\n"
            "5: movs r0, #0\n bx lr\n");
}

/* A32 code that only a pointer names. */
__attribute__((target("arm"), noinline, used)) static int scale(int value) {
    state = value * 3;
    return outside(state) - value;
}
ALONE int apply(int (*function)(int), int value) {
    state = value;
    return function(value + 1) ^ outside(value);
}

EXPORT int last(int value) {
    int (*function)(int) = scale;
    __asm__("" : "+r"(function)); /* hides which one it is */
    return apply(function, value) + pick(value);
}
