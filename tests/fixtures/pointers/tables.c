// SPDX-License-Identifier: Apache-2.0
// Functions named only by constant records the linker puts into the code section: a call table (name, function,
// nothing) and a method record (version, two functions, name). tables.ld fixes every address. Built stripped.
#define KEEP __attribute__((noinline, used))
typedef int (*F)(int);
struct call { const char *name; F function; F original; };
struct methods { unsigned long version; F start; F stop; const char *name; };
KEEP int call_open(int x) { return x ^ 5; }
KEEP int call_close(int x) { return x * 9; }
KEEP int call_read(int x) { return x - 7; }
KEEP int start(int x) { return x + 11; }
KEEP int stop(int x) { return x | 6; }
const struct call calls[] = {{"open", call_open, 0}, {"close", call_close, 0}, {"read", call_read, 0}};
const struct methods methods = {3, start, stop, "methods"};
const struct call *volatile table;
const struct methods *volatile current;
KEEP int _start(int i, int j) {
  table = calls;
  current = &methods;
  return table[i].function(j) + current->start(i) + current->stop(j) + table[i].name[j];
}
