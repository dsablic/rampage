// SPDX-License-Identifier: Apache-2.0
// Functions that one other function reaches, by a tail call, functions nothing reaches, and code a jump reaches that is
// no function (build-lone-tail-calls.sh). -fno-toplevel-reorder keeps the functions in this order.

typedef unsigned int u32;

#define NOINLINE __attribute__((noinline, noclone))

volatile u32 state[8];
volatile u32 far_away[8] __attribute__((section(".far")));

u32 far_leaf(u32 x);
u32 far_framed(u32 x);
u32 chain_first(u32 x);
u32 chain_last(u32 x);

NOINLINE u32 step(u32 x) { return state[x & 7] + 3; }

// A jump over other functions to one without a frame, to one with a frame, and to one that ends in the same way.
NOINLINE u32 calls_leaf(u32 x) { return far_leaf(x ^ 0x55); }
NOINLINE u32 calls_framed(u32 x) { return far_framed(x + 1); }
NOINLINE u32 calls_chain(u32 x) { return chain_first(x << 1); }

// The next function, past this one's literals.
u32 next_leaf(u32 x);
NOINLINE u32 calls_next(u32 x) {
    far_away[1] = x;
    return next_leaf(x);
}
NOINLINE u32 next_leaf(u32 x) {
    state[2] = x;
    return x * 9;
}

NOINLINE __attribute__((noreturn)) void halt(u32 code) {
    for (;;) state[7] = code;
}

// Parts of one function: loops, and the default cases, which alone need a frame. In A32 code a jump leads to pick's.
NOINLINE u32 loops(volatile u32 *at, u32 count) {
    u32 sum = 0;
    while (count != 0) {
        sum += *at++ * count;
        count--;
    }
    return sum;
}
NOINLINE const char *name_of(u32 kind) {
    switch (kind) {
    case 0: return "zero";
    case 1: return "one and more";
    case 2: return "two";
    case 3: return "three of them";
    case 4: return "four";
    case 5: return "five, the last";
    case 6: return "six";
    default: step(kind); halt(step(kind + 1));
    }
}
NOINLINE u32 pick(u32 kind, u32 x) {
    switch (kind) {
    case 0: return x * 3 + state[0];
    case 1: state[1] = x; return 7;
    case 2: return state[2] ^ x;
    case 3: state[3] += x; return x;
    case 4: return state[4] >> (x & 3);
    case 5: state[5] = kind; return 0;
    case 6: return x >> 7;
    default: halt(step(kind) + step(x));
    }
}

NOINLINE u32 far_leaf(u32 x) {
    if (x > 100) state[0] = x;
    return x + state[1];
}
NOINLINE u32 far_framed(u32 x) {
    u32 y = step(x);
    return y * step(y);
}
NOINLINE u32 chain_first(u32 x) {
    state[3] = x;
    return chain_last(x - 1);
}
// Nothing refers to these three; only the last one calls unused_step.
NOINLINE u32 unused_step(u32 x) {
    for (u32 i = 0; i < x; i++) state[i & 7] ^= x;
    return x + 2;
}
NOINLINE u32 unused_leaf(u32 x) { return state[x & 1] + far_away[2]; }
NOINLINE u32 unused_framed(u32 x) { return unused_step(x) + step(x + 4); }
NOINLINE u32 between(u32 x) { return step(x) ^ 5; }
NOINLINE u32 chain_last(u32 x) { return x ? state[x & 3] : 9; }

__attribute__((noreturn)) void _start(void) {
    u32 x = state[6];
    x += calls_leaf(x) + calls_framed(x);
    x += calls_chain(x) + calls_next(x);
    x += loops(state, x) + (u32)name_of(x)[1] + pick(x, 4) + between(x);
    halt(x);
}
