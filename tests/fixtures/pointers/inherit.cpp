// SPDX-License-Identifier: Apache-2.0
// One virtual call, three implementations of its method, and three classes that inherit the first.
// The C++ runtime's type information classes are defined here, since nothing else is linked.
#define KEEP __attribute__((noinline))
struct Base { virtual int run(int); virtual int step(int); int k; };
KEEP int Base::run(int x) { return step(x) + 1; }
KEEP int Base::step(int x) { return x + k; }
struct One : Base { int step(int) override; };
struct Two : Base { int step(int) override; };
KEEP int One::step(int x) { return x * k; }
KEEP int Two::step(int x) { return x - k; }
struct Same1 : Base { virtual int own1(int); };
struct Same2 : Base { virtual int own2(int); };
struct Same3 : Base { virtual int own3(int); };
KEEP int Same1::own1(int x) { return x + 3; }
KEEP int Same2::own2(int x) { return x + 4; }
KEEP int Same3::own3(int x) { return x + 5; }
namespace __cxxabiv1 {
struct __class_type_info { virtual void root(); };
void __class_type_info::root() {}
struct __si_class_type_info : __class_type_info { void root() override; };
void __si_class_type_info::root() {}
} // namespace __cxxabiv1
extern "C" void _start() {
  Base base; One one; Two two; Same1 same1; Same2 same2; Same3 same3;
  Base *volatile objects[] = {&base, &one, &two, &same1, &same2, &same3};
  volatile int kept = 0;
  for (int index = 0;; index = (index + 1) % 6) kept = kept + objects[index]->run(index);
}
