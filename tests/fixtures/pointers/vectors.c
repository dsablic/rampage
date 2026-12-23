// SPDX-License-Identifier: Apache-2.0
// A Cortex-M vector table of 16 words, with a command table right behind it in the same section.
typedef int (*F)(int);
volatile unsigned ticks;
void reset(void);
void tick(void) { ticks++; }
int first(int x) { return x ^ 5; }
int second(int x) { return x * 9; }
int third(int x) { return x - 9; }
__attribute__((section(".text.0vectors"), used)) void (*const vectors[16])(void) = {
    (void (*)(void))0x20010000, reset, tick, tick, [15] = tick};
__attribute__((section(".text.1commands"), used)) F const commands[3] = {first, second, third};
void reset(void) { for (;;) ticks += commands[ticks % 3](2); }
