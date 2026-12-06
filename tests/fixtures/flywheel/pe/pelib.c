// SPDX-License-Identifier: Apache-2.0
// Owned stand-in for a runtime library in the flywheel's PE+PDB truth fixture (build.sh). No CRT or SDK header is
// included and nothing Microsoft ships is linked. lib_twice and lib_double are byte-identical, so /OPT:ICF folds
// them into one body that the PDB names twice.

#define NOINLINE __declspec(noinline)

NOINLINE int lib_twice(int value) { return value * 2 + 11; }
NOINLINE int lib_double(int value) { return value * 2 + 11; }

NOINLINE static int lib_hidden(int value) { return (value ^ 0x5a) - 3; }

NOINLINE int lib_mix(int left, int right) { return lib_hidden(left) * 7 + right; }

NOINLINE int __stdcall lib_std(int value) { return value - 99; }

NOINLINE int __fastcall lib_fast(int left, int right) { return left * right + 1; }
