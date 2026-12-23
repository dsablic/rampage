// SPDX-License-Identifier: Apache-2.0
// What special.cpp imports: special symbols of classes, and functions whose names are not one word.
extern "C" int chance() { return 1; }
namespace ns {
struct A { virtual int f(); int a; };
struct B { virtual int g(); int b; };
int A::f() { return a; }
int B::g() { return b; }
struct D : A, B { int g(); };
int D::g() { return a + b; }
struct Q { virtual int q(); };
int Q::q() { return 3; }
struct T { virtual int t(); };
int T::t() { return 4; }
template <class X> struct V { virtual int v(); };
template <class X> int V<X>::v() { return 5; }
template struct V<int>;
struct C { operator int(); operator unsigned long() const; [[gnu::abi_tag("v2")]] int tagged(); };
C::operator int() { return 6; }
C::operator unsigned long() const { return 7; }
int C::tagged() { return 8; }
inline int &counter() { static int kept = chance(); return kept; }
int &use() { return counter(); }
}
void *operator new(unsigned long) { return (void *)64; }
void *operator new[](unsigned long) { return (void *)64; }
// The C++ runtime's own vtables, which type information points to.
long class_info[4] asm("_ZTVN10__cxxabiv117__class_type_infoE") = {1};
long vmi_info[4] asm("_ZTVN10__cxxabiv121__vmi_class_type_infoE") = {1};
