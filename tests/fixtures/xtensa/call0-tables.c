// SPDX-License-Identifier: Apache-2.0
// Call0 code (the ESP8266's ABI) laid out as Arduino builds lay it out, for function discovery (see build-moved.sh).
// Literals stand in the code ahead of each function (-mtext-section-literals). It links nothing but itself.
//   - commands[] is all that names its handlers, which open with literal loads and end in a jump to another function
//   - pooled() keeps a frame and follows its own literal, the address of a string, 0x40288018, whose bytes would
//     also read as two loads ahead of the stack adjustment
//   - lone_name is one word that points into the middle of a function: no table
#include <stdint.h>

#define NOINLINE __attribute__((noinline))

extern const char texts[];
volatile uint32_t settings[64];
volatile uint32_t flags[8];

NOINLINE void respond(uint32_t value) { flags[0] = value; }
NOINLINE void respond_text(const char *text, uint32_t value) {
  flags[1] = value + (uint32_t)text[0];
}

#define HANDLER(name, index, most)                                                                                     \
  static void name(void) {                                                                                             \
    if (settings[index] < most) {                                                                                      \
      settings[index + 1] = settings[index] + most;                                                                    \
    }                                                                                                                  \
    respond(settings[index + 2]);                                                                                      \
  }
HANDLER(set_dimmer, 3, 100)
HANDLER(set_color, 7, 512)
HANDLER(set_fade, 11, 2)
HANDLER(set_speed, 17, 40)
HANDLER(set_retry, 23, 32)
HANDLER(set_port, 29, 1000)

typedef void (*handler_t)(void);
__attribute__((section(".tables.commands"))) handler_t const commands[] = {
    set_dimmer, set_color, set_fade, set_speed, set_retry, set_port,
};

NOINLINE uint32_t pooled(uint32_t index) {
  volatile uint32_t kept[4];
  for (int i = 0; i < 4; i++) {
    kept[i] = index + i;
  }
  respond_text(texts, kept[index & 3]);
  return kept[0];
}

void call_user_start(void) {
  uint32_t index = settings[0];
  if (index < sizeof(commands) / sizeof(commands[0])) {
    commands[index]();
  }
  flags[2] = pooled(index);
  for (;;) {
  }
}

__attribute__((section(".tables.texts"))) const char texts[] = "one string of many";
extern const char inside_start[] __asm__("call_user_start");
__attribute__((section(".tables.texts"), aligned(4))) const char *const lone_name = inside_start + 8;
