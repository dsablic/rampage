/* SPDX-License-Identifier: Apache-2.0
 * A search that compares 16 bytes at once (build-vector-lanes.sh). The second pair of vectors takes the first one's
 * registers in the loop's second pass, so that all their bytes get a new value at one place, the same way. */
#include <emmintrin.h>

typedef unsigned long size;

__attribute__((noinline)) int check(const char *at, unsigned mask, int skip) {
    while (!skip && mask) {
        if (at[__builtin_ctz(mask)] == 7) return 1;
        mask &= mask - 1;
    }
    return 0;
}

__attribute__((noinline)) int contains(const char *text, size length, const char *word, size last) {
    const __m128i head = _mm_set1_epi8(word[0]), tail = _mm_set1_epi8(word[last]);
    int found = 0;
    for (size i = 0; i + 32 <= length && !found; i += 32) {
        __m128i a[2], b[2];
        for (int k = 0; k < 2; ++k) {
            a[k] = _mm_loadu_si128((const __m128i *)(text + i) + k);
            b[k] = _mm_loadu_si128((const __m128i *)(text + i + last) + k);
        }
        for (int k = 0; k < 2; ++k) {
            const __m128i both = _mm_and_si128(_mm_cmpeq_epi8(a[k], head), _mm_cmpeq_epi8(b[k], tail));
            const unsigned mask = _mm_movemask_epi8(both);
            if (mask && !found) found |= check(text + i + 16 * k, mask, found);
        }
    }
    return found;
}

const char *volatile text, *volatile word;
size volatile length;

void _start(void) {
    length = contains(text, length, word, length);
    for (;;) {}
}
