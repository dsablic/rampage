// SPDX-License-Identifier: Apache-2.0
// What router firmware for 32-bit PowerPC (e500) has: `isel`, musl's entry point, and read-only data behind the code in the same segment.
typedef unsigned int u32;

__attribute__((noinline)) int pick(int a, int b, int c) { return a < b ? c : b; }
__attribute__((noinline)) int unless_equal(int a, int b) { return a == b ? 0 : b; }
__attribute__((noinline)) u32 larger(u32 a, u32 b) { return a > b ? a : b; }

// SHA-256's first round constants. The first would decode as a conditional branch.
static const u32 rounds[8] = {0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
                              0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5};

__attribute__((noinline)) u32 mix(const u32 *table, u32 state) {
    for (int i = 0; i < 8; ++i) state = (state << 5 | state >> 27) + table[i];
    return state;
}

__attribute__((noinline)) u32 length(const char *text) {
    u32 count = 0;
    while (text[count]) ++count;
    return count;
}

volatile u32 sink;

// musl's: it calls over a word to take that word's address.
__asm__(".text\n.globl _start\n.type _start, @function\n_start:\n"
        "bl 1f\n.long _DYNAMIC - .\n1: mflr 4\nlwz 3, 0(4)\nadd 4, 3, 4\nmr 3, 1\nclrrwi 1, 1, 4\nli 0, 0\n"
        "stwu 1, -16(1)\nmtlr 0\nstw 0, 0(1)\nbl start\n.size _start, . - _start\n");

__attribute__((noinline)) void start(const u32 *stack, const u32 *dynamic) {
    sink = *stack + *dynamic;
    u32 value = mix(rounds, sink);
    value += length("Usage: firmware [-v]");
    sink = larger(value, (u32)pick((int)value, 7, 9)) + (u32)unless_equal((int)value, 3);
    for (;;) {}
}

__attribute__((section(".fini"))) void _fini(void) { sink = 0; }
