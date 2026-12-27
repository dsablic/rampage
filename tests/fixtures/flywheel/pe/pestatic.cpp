// SPDX-License-Identifier: Apache-2.0
// A static C++ function whose own name starts with underscores, as the C runtime's do (`__scrt_common_main_seh`): its
// CodeView procedure name has no decoration to take off. Beside it a static C one, whose symbol has.
static __declspec(noinline) int __own_underscores(int value) { return value * 11 + (value >> 3) - 29; }
extern "C" {
static __declspec(noinline) int __c_underscores(int value) { return value * 13 - (value >> 2) + 31; }
int pe_static(int value) { return __own_underscores(value) ^ __c_underscores(value + 1); }
}
