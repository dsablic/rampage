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
    table[0] = pass_on(table[1], table);
    table[2] = pass_on_few(table[3], table);
}
