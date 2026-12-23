/* SPDX-License-Identifier: Apache-2.0
 * Stand-ins for the compiler support routines the argument-scoring corpus calls (soft floating point, 64-bit
 * division, operator delete). They only satisfy the linker: the corpus is never run and their results are wrong.
 * They are built without debug information, so no call to one is scored. */
typedef unsigned int word;
typedef unsigned long long pair;
extern volatile int as_int;
void _ZdlPvj(void *block, word size) { as_int = *(char *)block + (int)size; }
void _ZdlPvm(void *block, unsigned long size) { as_int = *(char *)block + (int)size; }
#if defined(__arm__) || defined(__mips__)
#define BASE
#if defined(__arm__)
#undef BASE
#define BASE __attribute__((pcs("aapcs")))
#endif
BASE word __aeabi_i2f(int a) { return (word)a << 9; }
BASE word __aeabi_fadd(word a, word b) { return a + b; }
BASE word __aeabi_fsub(word a, word b) { return a - b; }
BASE word __aeabi_fmul(word a, word b) { return a ^ b; }
BASE word __aeabi_fdiv(word a, word b) { return a & b; }
BASE int __aeabi_fcmpgt(word a, word b) { return a > b; }
BASE int __aeabi_f2iz(word a) { return (int)(a >> 9); }
BASE pair __aeabi_i2d(int a) { return (pair)a << 32; }
BASE pair __aeabi_f2d(word a) { return (pair)a << 29; }
BASE pair __aeabi_dadd(pair a, pair b) { return a + b; }
BASE pair __aeabi_dmul(pair a, pair b) { return a ^ b; }
BASE pair __aeabi_ddiv(pair a, pair b) { return a & b; }
BASE int __aeabi_d2iz(pair a) { return (int)(a >> 32); }
BASE word __aeabi_d2f(pair a) { return (word)(a >> 29); }
BASE pair __aeabi_ldivmod(pair a, pair b) { return a - b; }
BASE int __aeabi_idiv(int a, int b) { return a - b; }
BASE pair __divdi3(pair a, pair b) { return a - b; }
#endif
