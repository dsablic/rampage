// SPDX-License-Identifier: Apache-2.0
// A headerless Cortex-M3 firmware whose crc32_lazy fills its table in SRAM on the first call, as compact CRC code
// does (built by build-raw-cortex-m-lazy-crc.sh), for check_claim: the image has no bytes for the SRAM, and nothing in
// it says that the table starts zeroed. crc32_filled reads the same table and never fills it.
#include <stddef.h>
#include <stdint.h>

extern uint32_t __stack_top;

static uint32_t table[256] __attribute__((section(".ram")));

__attribute__((noinline)) uint32_t crc32_filled(const uint8_t *data, size_t length) {
  uint32_t crc = 0xffffffffu;
  while (length--) {
    crc = (crc >> 8) ^ table[(crc ^ *data++) & 0xff];
  }
  return ~crc;
}

__attribute__((noinline)) uint32_t crc32_lazy(const uint8_t *data, size_t length) {
  if (table[255] == 0) {
    for (uint32_t index = 0; index < 256; index++) {
      uint32_t value = index;
      for (int bit = 0; bit < 8; bit++) {
        value = (value >> 1) ^ (0xedb88320u & (0u - (value & 1)));
      }
      table[index] = value;
    }
  }
  uint32_t crc = 0xffffffffu;
  while (length--) {
    crc = (crc >> 8) ^ table[(crc ^ *data++) & 0xff];
  }
  return ~crc;
}

__attribute__((noreturn)) void default_handler(void) {
  for (;;) {
  }
}

__attribute__((noreturn)) void reset_handler(void) {
  volatile uint32_t *result = (volatile uint32_t *)0x40011004u;
  *result = crc32_lazy((const uint8_t *)0x08000000u, 64);
  *result = crc32_filled((const uint8_t *)0x08000000u, 64);
  default_handler();
}

__attribute__((section(".vectors"), used)) const void *const vectors[16] = {
    &__stack_top,    reset_handler,   default_handler, default_handler, default_handler, default_handler,
    default_handler, default_handler, default_handler, default_handler, default_handler, default_handler,
    default_handler, default_handler, default_handler, default_handler,
};
