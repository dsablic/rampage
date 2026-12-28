// SPDX-License-Identifier: Apache-2.0
// What a compiler writes without optimisation: jumps to the very next instruction, between blocks that keep every
// variable in the function's frame (build-unoptimised.sh). None of them starts a function.

typedef unsigned int u32;

volatile u32 state[8];

static u32 grows(u32 x) {
    if (x > 3) x++;
    else x--;
    return x;
}

static u32 leaves_early(u32 x, u32 y) {
    while (x < y) {
        x += 3;
        if (x == 7) break;
        if (x & 1) continue;
        y--;
    }
    return x;
}

static u32 counts(const char *text) {
    u32 n = 0;
    for (; *text; text++) {
        if (*text == 'a' || *text == 'b') n++;
        else if (*text == 'c') n += 2;
    }
    return n;
}

static u32 chooses(u32 kind) {
    switch (kind) {
    case 1: return 3;
    case 20: state[1] = kind; break;
    case 300: return state[2];
    default: break;
    }
    return kind ? 4 : 5;
}

static u32 calls(u32 x) {
    do {
        state[3] = grows(x) + leaves_early(x, 9);
    } while (x--);
    return counts("abcabc") + chooses(state[3]);
}

// Nothing refers to these.
u32 unused_leaf(u32 x) { return x ? state[4] : 9; }
u32 unused(u32 x) {
    for (u32 i = 0; i < x; i++) {
        if (grows(i) == 4) return calls(i);
    }
    return unused_leaf(x);
}

void _start(void) {
    state[0] = calls(state[5]);
    for (;;) state[6]++;
}
