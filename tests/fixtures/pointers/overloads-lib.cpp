// SPDX-License-Identifier: Apache-2.0
// What overloads.cpp imports.
namespace ns {
template <class T> T convert(T x) { return x; }
template int convert<int>(int);
int bar(int) { return 1; }
int bar(char) { return 2; }
struct S { int method(int) const; int operator()(int); int operator<(int) const; int k; };
int S::method(int x) const { return x + k; }
int S::operator()(int x) { return x - k; }
int S::operator<(int x) const { return k < x; }
}
