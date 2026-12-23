// SPDX-License-Identifier: Apache-2.0
// Imports whose demangled names carry a return type, template arguments or a qualifier (overloads-lib.cpp).
namespace ns {
template <class T> T convert(T);
int bar(int);
int bar(char);
struct S { int method(int) const; int operator()(int); int operator<(int) const; int k; };
}
extern "C" __attribute__((noinline)) int use_convert(int x) { return ns::convert<int>(x); }
extern "C" __attribute__((noinline)) int use_bar(int x) { return ns::bar(x); }
extern "C" __attribute__((noinline)) int use_bar_char(int x) { return ns::bar((char)x) + 1; }
extern "C" __attribute__((noinline)) int use_method(ns::S *s) { return s->method(1); }
extern "C" __attribute__((noinline)) int use_call(ns::S *s) { return (*s)(1); }
extern "C" __attribute__((noinline)) int use_less(ns::S *s) { return *s < 1; }
extern "C" void _start() {
  ns::S s = {1};
  volatile int kept = use_convert(1) + use_bar(2) + use_bar_char(3) + use_method(&s) + use_call(&s) + use_less(&s);
  for (;;) kept = kept + 1;
}
