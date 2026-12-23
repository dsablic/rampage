// SPDX-License-Identifier: Apache-2.0
// Two functions named only by a constant table the linker puts into the code section.
typedef int (*F)(int);
#ifdef _WIN32
#define SHARED __declspec(dllexport)
#else
#define SHARED
#endif
SHARED __attribute__((noinline)) int first(int x) { return x ^ 5; }
SHARED __attribute__((noinline)) int second(int x) { return x ^ 9; }
F const table[] = {first, second};
SHARED int _start(int i, int j) { return table[i](j); }
