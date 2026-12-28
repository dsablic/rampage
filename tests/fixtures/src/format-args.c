// Calls with a format string. Apple's convention for ARM64 passes what it asks for on the stack, though argument
// registers are left. tests/fixtures/build-format-args.sh
typedef __builtin_va_list va_list;

volatile long sink;

__attribute__((noinline)) void report(int level, const char *format, ...) {
  va_list arguments;
  __builtin_va_start(arguments, format);
  sink = level + format[0] + __builtin_va_arg(arguments, long);
  __builtin_va_end(arguments);
}

__attribute__((noinline)) void one(const char *name) { report(1, "%s\n", name); }

__attribute__((noinline)) void several(int count, long total, double share, const char *name) {
  report(2, "%-*s %d%% of %ld, %.2f\n", count, name, count, total, share);
}

// Neither asks for more than the other.
__attribute__((noinline)) void plural(int count) { report(3, count == 1 ? "%d file" : "%d files", count); }

// The array is where arguments on the stack would be.
__attribute__((noinline)) void none(long value) {
  volatile long kept[2] = {value, value + 1};
  report(4, "100%%\n");
  sink = kept[0] + kept[1];
}

int sscanf(const char *text, const char *format, ...);

// Pointers, and none for the number skipped.
__attribute__((noinline)) int scan(const char *text) {
  int first, second;
  if (sscanf(text, "%d %*d %3[]x] %d", &first, (char *)&sink, &second) != 3) return -1;
  return first + second;
}

int main(int count, char **names) {
  one(names[0]);
  several(count, sink, (double)sink, names[1]);
  plural(count);
  none(sink);
  return scan(names[0]);
}
