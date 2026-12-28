// A statically linked MIPS program of position-independent code, as musl's libc.a is built: its functions, constants
// and jump tables are reached through a global offset table that nothing fills or moves.
struct file {
  int descriptor, flags;
};

struct file output_file = {1, 0};
// Weak, so that the compiler reads it.
__attribute__((weak)) struct file *const output = &output_file;

__attribute__((noinline)) int record(struct file *file, const char *text) {
  file->flags += text[0];
  return file->flags;
}

// The address of a function in the table.
__attribute__((noinline)) int apply(int (*function)(struct file *, const char *), int value) {
  struct file file = {value, 0};
  return function(&file, "applied");
}

int start_record(int value) { return apply(record, value); }

int greet(void) { return record(output, "greeting"); }

__attribute__((noinline)) int choose(int kind, int a, int b) {
  switch (kind) {
    case 0: return a + b;
    case 1: return a * b;
    case 2: return a - b * 3;
    case 3: return a ^ (b << 2);
    case 4: return record(output, "four") + a;
    case 5: return a / (b | 1);
    case 6: return a & ~b;
    default: return -1;
  }
}

void __start(void) {
  volatile int value = 3;
  value = choose(value, value, greet());
  value = start_record(value);
  for (;;) {
  }
}
