// SPDX-License-Identifier: Apache-2.0
// A record of plain numbers and pointers in a shared library: `size` equals the address of `big`, and `limit` that
// of a data word, but no relocation makes either a pointer. constants.ld places both.
__attribute__((noinline, section(".text.big"))) int big(int x) { return x ^ 5; }
char pad[64] = {1};
unsigned long words[4] = {7, 8, 9, 10};
struct { unsigned long size, limit; char *low; int (*function)(int); } record = {0x11000, 0x12040, pad, big};
int use(int i) { return big(i) + record.size + pad[i] + words[i]; }
