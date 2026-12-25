// SPDX-License-Identifier: Apache-2.0
// Constant structures passed by address, as firmware passes pin and bus descriptors: decompiled C shows what they hold.
// Built by build-constant-structures.sh.
typedef unsigned char u8; typedef unsigned short u16; typedef unsigned int u32;
#define NOINLINE __attribute__((noinline, used))
struct pin { u32 port; u16 mask; u8 mode; u8 pull; };
struct bus {
  u32 base; u32 speed; const struct pin *scl; const struct pin *sda; const char *label;
  void (*done)(int); float scale; u16 timeout; u8 address; u8 irq;
};
volatile u32 state; volatile float gain; const struct bus *volatile active; const char *volatile shown;
NOINLINE void bus_done(int x) { state += x; }
const struct pin scl_pin = {0x40020400, 0x40, 2, 1};
const struct pin sda_pin = {0x40020800, 0x80, 3, 0};
struct pin live_pin = {0x40020c00, 0x100, 1, 2};  // Written at run time: its first values say little.
const struct bus sensor_bus = {0x40005400, 400000, &scl_pin, &sda_pin, "sensor bus", bus_done, 1.5f, 1000, 0x68, 31};
NOINLINE void pin_init(const struct pin *p) {
  state += p->port; state ^= p->mask; state += p->mode; state ^= p->pull;
}
NOINLINE int bus_open(const struct bus *b, int retries) {
  if (!b) return -1;
  pin_init(b->scl); pin_init(b->sda);
  state += b->base; state ^= b->speed; state += b->address; state ^= b->irq; state += b->timeout;
  gain *= b->scale; shown = b->label;
  active = b; b->done(retries);
  return retries;
}
// Only passes its parameter on.
NOINLINE int bus_retry(const struct bus *b) { state = 7; return bus_open(b, 2) + 1; }
// The null pointer is no structure, though a position-independent image maps its header at 0.
NOINLINE int board_init(void) { pin_init(&sda_pin); return bus_open(&sensor_bus, 5) + bus_open(0, 1); }
NOINLINE int board_retry(void) { return bus_retry(&sensor_bus) + 1; }
NOINLINE void board_live(void) { pin_init(&live_pin); live_pin.mode ^= 1; }
int main(void) { state = board_init(); board_live(); return board_retry(); }
void _start(void) { main(); for (;;); }
