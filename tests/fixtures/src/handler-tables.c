// SPDX-License-Identifier: Apache-2.0
// Firmware whose functions are named only by its data: a command table, an array of handlers, device records, a
// callback and an initializer. Built by build-handler-tables.sh, linked at 0, where a table's address is a small
// number. Other data points into code without naming a function: labels of a computed goto, a switch's table and small
// odd constants.
typedef unsigned int u32;
typedef unsigned char u8;

extern volatile u32 reg[64];
volatile u32 reg[64] = {1};
int level = 3;
char line[32] = "status";

__attribute__((noinline)) void put(const char *text) {
  while (*text) reg[0] = (u8)*text++;
}
__attribute__((noinline)) int equal(const char *a, const char *b) {
  while (*a && *a == *b) a++, b++;
  return *a == *b;
}
__attribute__((noinline)) u32 number(const char *text) {
  u32 value = 0;
  while (*text >= '0' && *text <= '9') value = value * 10 + (u32)(*text++ - '0');
  return value;
}

// A command table: one function every three words.
struct command {
  const char *name;
  int (*run)(int count, const char **words);
  const char *help;
};
int cmd_status(int count, const char **words) { put("ready\n"); return level; }
int cmd_zero(int count, const char **words) { return 0; }
int cmd_level(int count, const char **words) { return level; }
int cmd_led(int count, const char **words) {
  reg[1] = count > 1 ? number(words[1]) : 0; // may save lr only on one path
  return 0;
}
int cmd_reset(int count, const char **words) { put("reset\n"); for (;;) reg[2] = 0x05fa0004; }
const struct command commands[] = {
    {"status", cmd_status, "show the state"}, {"zero", cmd_zero, "do nothing"}, {"level", cmd_level, "show the level"},
    {"led", cmd_led, "set the light"},        {"reset", cmd_reset, "restart"},
};

// Adjacent handlers: leaves, tail calls and functions that save lr, with literal pools between them.
#define HANDLER(n)                                                                                                    \
  void handler_##n(u32 value) {                                                                                       \
    reg[n + 8] = value * (n + 3);                                                                                     \
    if (n % 3 == 0) put("handler " #n);                                                                               \
    if (n % 4 == 1) level += value;                                                                                   \
  }
#define EACH(X) X(0) X(1) X(2) X(3) X(4) X(5) X(6) X(7) X(8) X(9) X(10) X(11) X(12) X(13) X(14) X(15)
EACH(HANDLER)
#define NAME(n) handler_##n,
void (*const handlers[])(u32) = {EACH(NAME)};

// Device records that point at their operations.
struct operations {
  int (*open)(void *device);
  int (*read)(void *device, char *to, int length);
  int (*write)(void *device, const char *from, int length);
  void (*close)(void *device);
};
struct device {
  const char *name;
  u32 base;
  const struct operations *operations;
  unsigned short interrupt;
  u8 priority;
};
int serial_open(void *device) { reg[40] = 1; return 1; }
int serial_read(void *device, char *to, int length) { put("read"); to[0] = (char)reg[41]; return 1; }
int serial_write(void *device, const char *from, int length) {
  for (int i = 0; i < length; i++) reg[41] = (u8)from[i];
  return length;
}
void serial_close(void *device) { reg[40] = 0; }
int bus_open(void *device) { put("bus"); return 0; }
int bus_read(void *device, char *to, int length) { to[0] = (char)reg[43]; return 1; }
const struct operations serial = {serial_open, serial_read, serial_write, serial_close};
const struct operations bus = {bus_open, bus_read, 0, serial_close};
const struct device devices[] = {{"serial0", 0x40001000, &serial, 5, 1}, {"bus0", 0x40002000, &bus, 9, 2}};

// Odd constants that reach into the code at 0, and labels, which are no functions.
const u32 primes[] = {257, 263, 269, 271, 277, 281, 283, 293, 307, 311, 313, 317, 331, 337, 347, 349, 353, 359, 367,
                      373, 379, 383, 389, 397, 401, 409, 419, 421, 431, 433, 439, 443, 449, 457, 461, 463, 467, 479,
                      487, 491, 499, 503, 509, 521, 523, 541, 547, 557, 563, 569, 571, 577, 587, 593, 599, 601, 607};
__attribute__((noinline)) int run(const u8 *code) {
  static const void *const labels[] = {&&add, &&subtract, &&multiply, &&show, &&stop};
  int value = 0;
  goto *labels[*code++];
add: value += *code++; goto *labels[*code++];
subtract: value -= *code++; goto *labels[*code++];
multiply: value *= *code++; goto *labels[*code++];
show: put("value"); goto *labels[*code++];
stop: return value;
}
__attribute__((noinline)) int state(int next) {
  switch (next) {
  case 0: return (int)reg[50];
  case 1: reg[51] = 4; return 7;
  case 2: put("two"); return 1;
  case 3: return level * 3;
  case 4: level = 0; return 9;
  case 5: return (int)reg[52] ^ 5;
  case 6: put("six"); reg[53] = 1; return 2;
  default: return -1;
  }
}

__attribute__((constructor)) void prepare(void) { reg[60] = 1; }
extern void (*const __init_array_start[])(void), (*const __init_array_end[])(void);

void _start(void) {
  const char *words[2] = {line, line + 8};
  for (void (*const *each)(void) = __init_array_start; each != __init_array_end; each++) (*each)();
  for (;;) {
    for (u32 i = 0; i < sizeof commands / sizeof *commands; i++)
      if (equal(commands[i].name, line)) commands[i].run(2, words);
    handlers[level & 15](reg[3]);
    for (int i = 0; i < 2; i++) {
      const struct operations *operations = devices[i].operations;
      if (operations->open((void *)&devices[i]) && operations->write) operations->write(0, line, 4);
      operations->read(0, line, 1);
      operations->close(0);
    }
    level += state((int)reg[4]) + run((const u8 *)line) + (int)primes[reg[5] & 31];
  }
}
extern char stack_top[];
__attribute__((section(".vectors"), used)) const void *const vectors[] = {stack_top, (const void *)_start};
