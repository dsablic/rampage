// SPDX-License-Identifier: Apache-2.0
// The program of the flywheel's PE+PDB truth fixture (build.sh): its own functions are left out of the truth.

#define NOINLINE __declspec(noinline)

int lib_twice(int value);
int lib_double(int value);
int lib_mix(int left, int right);
int __stdcall lib_std(int value);
int __fastcall lib_fast(int left, int right);
int pe_scale_one(int value);
int pe_scale_two(int value, int by);

volatile int prog_value = 5;

NOINLINE static int prog_helper(int value) { return value * 17 + 3; }

int pe_entry(void) {
    int (*volatile one[])(int) = {lib_twice, lib_double, prog_helper, pe_scale_one};
    int total = 0;
    for (int index = 0; index < 4; index++) total += one[index](prog_value);
    return total + lib_mix(prog_value, 2) + lib_std(prog_value) + lib_fast(prog_value, 3) + pe_scale_two(1, 2);
}
