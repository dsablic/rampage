// SPDX-License-Identifier: Apache-2.0
// The C++ part of the PE+PDB truth fixture's library (build.sh): overloads, whose decorated names tell them apart.
// No CRT or SDK code.

#define NOINLINE __declspec(noinline)

namespace pe {
NOINLINE int scale(int value) { return value * 13 - 4; }
NOINLINE int scale(int value, int by) { return value * by - 5; }
}  // namespace pe

namespace {
// A static C++ function: its archive symbol is decorated and the PDB names it only by its procedure record.
NOINLINE int hidden_scale(int value) { return value * 19 + 6; }
}  // namespace

extern "C" NOINLINE int pe_scale_one(int value) { return pe::scale(value) + 1; }
extern "C" NOINLINE int pe_scale_two(int value, int by) { return pe::scale(value, by) + hidden_scale(by); }
