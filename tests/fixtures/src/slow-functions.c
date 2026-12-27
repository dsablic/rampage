/* SPDX-License-Identifier: Apache-2.0
 * Functions that once took the decompiler without end or far too long (build-slow-functions.sh). */
typedef unsigned long size_t;

struct pair { size_t key, value; };

/* Sorts each half in a buffer on the stack. `hole[-1]` steps back from a pointer with two indexes, the half's start and
 * the place in it. */
__attribute__((noinline)) void sort_halves(struct pair *pairs, size_t length, size_t sorted) {
    struct pair buffer[48];
    size_t half = length / 2;
    if (length < 2 || length > 48) return;
    buffer[0] = pairs[0];
    buffer[half] = pairs[half];
    for (size_t start = 0; start <= half; start += half) {
        struct pair *run = buffer + start;
        size_t count = start == 0 ? half : length - half;
        for (size_t i = sorted; i < count; ++i) {
            run[i] = pairs[start + i];
            struct pair next = run[i];
            struct pair *hole = &run[i];
            if (next.key < hole[-1].key) {
                do {
                    hole[0] = hole[-1];
                    --hole;
                } while (hole != run && next.key < hole[-1].key);
                *hole = next;
            }
        }
    }
    for (size_t i = 0; i < length; ++i) pairs[i] = buffer[i];
}

/* The inner loop of Rust's sort of a small slice, in assembly since compilers choose other addresses for it in C:
 * buffer[length - 1] reads from before the buffer's start, and the loop shifts a run that starts at a variable index
 * with a byte offset, whose step back is added to the offset and not to the pointer. */
__attribute__((naked, noinline)) void shift_run(size_t *entries, size_t length, size_t start) {
    __asm__(".intel_syntax noprefix\n"
            "sub rsp, 0x488\n"
            "lea rax, [rsi + 2*rsi]\n"
            "shl rax, 3\n"
            "mov r8, [rdi]\n"
            "mov [rsp], r8\n"
            "mov r8, [rsp + rax - 0x18]\n" /* buffer[length - 1] */
            "mov [rdi], r8\n"
            "lea rcx, [rdx + 2*rdx]\n"
            "lea rcx, [rsp + 8*rcx]\n" /* run = buffer + start */
            "mov r9, [rdi + 0x10]\n"
            "mov [rcx + rax], r9\n"
            "mov r10, rax\n"
            "1:\n"
            "lea r11, [rcx + r10]\n"
            "cmp r8, [rcx + r10 - 0x18]\n"
            "jae 2f\n"
            "lea r15, [rcx + r10]\n"
            "add r15, -0x18\n"
            "mov r9, [r15 + 0x10]\n"
            "mov [r11 + 0x10], r9\n"
            "mov r9, [r15]\n"
            "mov [r11], r9\n"
            "add r10, -0x18\n"
            "jne 1b\n"
            "mov r11, rcx\n"
            "2:\n"
            "mov [r11], r8\n"
            "mov r9, [rsp + 0x30]\n"
            "mov [rdi + 8], r9\n"
            "add rsp, 0x488\n"
            "ret\n"
            ".att_syntax\n");
}

/* A function too large to be decompiled only to see what it returns, and one that ends with a jump to it. */
#define STEP                                                                                                           \
    x = (x ^ table[(x >> 7) & 63]) * 0x9e3779b1u + table[(x + 11) & 63];                                               \
    if (x & 32) table[x & 63] += x;
#define FOUR(step) step step step step

__attribute__((noinline)) unsigned mix(unsigned x, unsigned *table) {
    FOUR(FOUR(FOUR(FOUR(STEP STEP))))
    return table[x & 63] + 1;
}

/* One step of it. */
__attribute__((noinline)) unsigned mix_few(unsigned x, unsigned *table) {
    STEP
    return table[x & 63] + 1;
}

__attribute__((noinline)) unsigned pass_on(unsigned x, unsigned *table) { return mix(x + 1, table); }
__attribute__((noinline)) unsigned pass_on_few(unsigned x, unsigned *table) { return mix_few(x + 1, table); }

void _start(struct pair *pairs, size_t length, unsigned *table) {
    sort_halves(pairs, length, length & 3);
    shift_run((size_t *)pairs, length, length & 3);
    table[0] = pass_on(table[1], table);
    table[2] = pass_on_few(table[3], table);
}
