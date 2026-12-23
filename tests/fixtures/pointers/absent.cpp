// SPDX-License-Identifier: Apache-2.0
// An executable whose GNU hash table is empty: it exports nothing, and calls two functions of absent-lib.cpp.
extern "C" int foo(int);
namespace ns { int bar(int); }
extern "C" void _start() {
  volatile int kept = foo(1) + ns::bar(2);
  for (;;) kept = kept + 1;
}
