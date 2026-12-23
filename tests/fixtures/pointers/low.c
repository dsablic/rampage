// SPDX-License-Identifier: Apache-2.0
// Firmware linked at address 0, where every function's address is also a plausible small number: tables of
// functions, and tables of numbers that equal some. low.ld fixes the addresses the numbers rely on.
#define KEEP __attribute__((noinline, used))
typedef int (*F)(int);
typedef unsigned u32;
extern u32 stack[];
volatile u32 port;
void reset(void);
KEEP void fault(void) { for (;;) port = 1; }
KEEP void tick(void) { port++; }
__attribute__((section(".vectors"), used)) void (*const vectors[16])(void) = {(void (*)(void))stack, reset, fault, fault, [15] = tick};

KEEP int set_clock(int x) { port = x; return x ^ 5; }     // 0x200
KEEP int cmd_help(int x) { port = 2; return x * 9; }      // 0x300
KEEP int cmd_read(int x) { port = 3; return x - 7; }      // 0x340
KEEP int cmd_write(int x) { port = 4; return x + 11; }    // 0x380
KEEP int state_idle(int x) { port = 5; return x | 6; }    // 0x400
KEEP int state_run(int x) { port = 6; return x & 14; }    // 0x440
KEEP int state_stop(int x) { port = 7; return x << 3; }   // 0x480
KEEP int uart_open(int x) { port = 8; return x + 21; }    // 0x500
KEEP int uart_close(int x) { port = 9; return x + 22; }   // 0x540
KEEP int on_alarm(int x) { port = 10; return x + 23; }    // 0x580

struct command { const char *name; F run; const char *help; };
const struct command commands[] = {{"help", cmd_help, "list the commands"}, {"read", cmd_read, "read a register"},
                                   {"write", cmd_write, "write a register"}};
const F states[] = {state_idle, state_run, state_stop};
struct driver { u32 flags; F open; F close; };
const struct driver uart = {3, uart_open, uart_close};
struct callback { u32 period; F run; };
const struct callback alarm = {250, on_alarm};

// Numbers: 0x201, 0x301 and 0x401 are set_clock, cmd_help and state_idle with the Thumb bit.
const u32 dividers[] = {0x201, 0x201, 0x32, 0x201, 0x12c, 0x7d0, 0x201, 0x64};
struct pin { unsigned char port, number, mode, pull; };
const struct pin pins[] = {{1, 2, 0, 0}, {1, 3, 0, 0}, {1, 4, 0, 0}, {7, 1, 1, 0}, {1, 2, 0, 0}, {0, 0, 0, 0}};
const u32 limits[] = {0x401, 5, 9, 0x301, 77, 0x10000, 12};

KEEP int run(int i, int x) {
  const struct command *volatile c = commands;
  const F *volatile s = states;
  const struct driver *volatile d = &uart;
  const struct callback *volatile a = &alarm;
  const u32 *volatile n = dividers, *volatile l = limits;
  const struct pin *volatile p = pins;
  return c[i].name[x] + c[i].run(x) + c[i].help[x] + s[i](x) + d->open(x) + d->close(d->flags) + a->run(a->period) +
         n[i] + l[x] + p[i].number + p[x].port;
}
void reset(void) { for (;;) port = set_clock(run(port, 2)); }
