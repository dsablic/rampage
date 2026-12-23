// SPDX-License-Identifier: Apache-2.0
// Weak functions the image defines: their pointers in data are binds, not rebases, in chained fixups.
extern "C" __attribute__((weak, noinline)) int hook(int x) { return x * 3; }
extern "C" __attribute__((noinline)) int plain(int x) { return x * 5; }
typedef int (*F)(int);
extern "C" { F weak_table[] = {hook}; F plain_table[] = {plain}; }
extern "C" int use(int i, int j) { return weak_table[j](i) + plain_table[j](i); }
