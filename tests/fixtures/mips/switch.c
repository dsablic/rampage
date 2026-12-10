// SPDX-License-Identifier: Apache-2.0
// Dense switches whose cases call helpers that nothing else reaches, so a helper has a caller only once the
// switch's jump table is followed (see build-switches.sh). GCC emits MIPS16e tables inline in the code, as
// halfword offsets from the table whose targets carry the ISA bit, and MIPS32 tables as `.gpword` entries (PIC)
// or absolute words (non-PIC) in read-only data.
#include <stdio.h>

volatile int sink;

__attribute__((noinline)) int mode_add(int value) { sink = value + 11; return sink; }
__attribute__((noinline)) int mode_xor(int value) { sink = value ^ 23; return sink; }
__attribute__((noinline)) int mode_mul(int value) { sink = value * 37; return sink; }
__attribute__((noinline)) int mode_sub(int value) { sink = value - 53; return sink; }
__attribute__((noinline)) int mode_or(int value) { sink = value | 71; return sink; }
__attribute__((noinline)) int mode_and(int value) { sink = value & 89; return sink; }
__attribute__((noinline)) int mode_shl(int value) { sink = value << 3; return sink; }
__attribute__((noinline)) int mode_shr(int value) { sink = value >> 2; return sink; }
__attribute__((noinline)) int mode_neg(int value) { sink = -value; return sink; }

__attribute__((noinline)) int dispatch(int option, int value) {
  switch (option) {
  case 'a': return mode_add(value);
  case 'b': return mode_xor(value);
  case 'c': return mode_mul(value);
  case 'd': return mode_sub(value);
  case 'f': return mode_or(value);
  case 'g': return mode_and(value);
  case 'h': return mode_shl(value);
  case 'k': return mode_shr(value);
  case 'm': return mode_neg(value);
  default: return -1;
  }
}

int main(int argc, char **argv) {
  int total = 0;
  for (int i = 1; i < argc; i++) {
    total += dispatch(argv[i][0], argc);
  }
  printf("%d\n", total);
  return 0;
}
