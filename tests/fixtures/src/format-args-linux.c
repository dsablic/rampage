// Calls with a format string on Linux, where it says which registers and stack slots hold what it asks for: a double or
// a `long long` takes two, the first of them even, on 32-bit ARM and MIPS. tests/fixtures/build-format-args-linux.sh
#ifdef SUPPORT_LIBRARY
int printf(const char *format, ...) { return format[0]; }
int fprintf(void *file, const char *format, ...) { return format[0]; }
int snprintf(char *to, unsigned long size, const char *format, ...) { return format[0]; }
int sscanf(const char *text, const char *format, ...) { return format[0]; }
int __snprintf_chk(char *to, unsigned long size, int flag, unsigned long room, const char *format, ...) {
  return format[0];
}
long input(void) { return 1; }
#else
int printf(const char *format, ...);
int fprintf(void *file, const char *format, ...);
int snprintf(char *to, unsigned long size, const char *format, ...);
int sscanf(const char *text, const char *format, ...);
int __snprintf_chk(char *to, unsigned long size, int flag, unsigned long room, const char *format, ...);
long input(void);

volatile long sink;
volatile double share;

// The double leaves the register after the format free.
__attribute__((noinline)) void mixed(long total, const char *name) { printf("%g %ld %s\n", share, total, name); }

// One register is left, and is passed over.
__attribute__((noinline)) void passed_over(char *to, long total) { snprintf(to, 64, "%.2f of %ld\n", share, total); }

// The double is in the registers right after the format.
__attribute__((noinline)) void pair(void *file, const char *name) { fprintf(file, "%f %s\n", share, name); }

__attribute__((noinline)) void wide(void *file, long long size, int count) {
  fprintf(file, "%d: %lld, %d\n", count, size, count);
}

__attribute__((noinline)) void several(int count, long total, const char *name) {
  printf("%-*s %d%% of %ld, %s, %d\n", count, name, count, total, name, count + 1);
}

// It asks for nothing, whatever the registers hold.
__attribute__((noinline)) void none(long value) {
  volatile long kept[2] = {value, value + 1};
  printf("100%%\n");
  sink = kept[0] + kept[1];
}

// What the call before leaves in the registers is no argument.
__attribute__((noinline)) void one(const char *name, long a, long b) {
  sink = a * b;
  printf("%s\n", name);
}

__attribute__((noinline)) int scan(const char *text) {
  int first, second;
  if (sscanf(text, "%d %*d %3[]x] %d", &first, (char *)&sink, &second) != 3) return -1;
  return first + second;
}

// With `_FORTIFY_SOURCE`: the format string is the fifth argument, and what it asks for is also used after the call.
__attribute__((noinline)) void fortified(char *to, const int *count, const double *part) {
  int number = *count;
  double value = *part;
  __snprintf_chk(to, 64, 1, 64, "J%1d: %.1f\n", number, value);
  sink = number;
  share = value;
}

#ifdef MANY_ARGUMENTS
// More than the registers hold.
__attribute__((noinline)) void many(void *file, const int *counts, const double *parts) {
  fprintf(file, "%d %.1f %d %d %d %.2f %d %d %d\n", counts[0], parts[0], counts[1], counts[2], counts[3], parts[1],
          counts[4], counts[5], counts[6]);
}
#endif

void _start(void) {
  char text[64];
  mixed(input(), text);
  passed_over(text, input());
  pair(text, (const char *)input());
  wide(text, input(), 3);
  several(input(), input(), text);
  none(input());
  one(text, input(), input());
  sink = scan(text);
  int count = input();
  double part = share;
  fortified(text, &count, &part);
#ifdef MANY_ARGUMENTS
  int counts[7];
  double parts[2] = {share, share};
  for (int index = 0; index < 7; ++index) counts[index] = input();
  many(text, counts, parts);
#endif
}
#endif
