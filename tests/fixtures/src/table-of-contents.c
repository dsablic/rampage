// SPDX-License-Identifier: Apache-2.0
// Calls of imports and of the library's own functions, and data between them, all reached through PowerPC64's table of
// contents (build-table-of-contents.sh).
extern int puts(const char *);
extern int printf(const char *, ...);
extern void *malloc(unsigned long);
extern int limit;

int counter;
static int state;

__attribute__((noinline)) static int helper(int by) {
  state += by;
  return state * 3;
}

int bump(int by) {
  counter += by;
  puts("bumped");
  printf("%d %d\n", counter, helper(by));
  return counter + limit;
}

void *make(int count) {
  int *made = malloc(count * 4ul);
  if (!made) {
    puts("none");
    return 0;
  }
  made[0] = helper(count);
  bump(count);
  return made;
}
