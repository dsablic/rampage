// SPDX-License-Identifier: Apache-2.0
// Cortex-M3 firmware kept as its static ELF32 executable, whose checksum covers its whole flash image: the code, the
// .data initial values the boot code copies to SRAM, and the erased flash up to the CRC-32 at 0x080003fc. The .data
// bytes are a configuration block behind a CRC-32 of its own, which the code checks in SRAM. So the outer check holds
// only at load addresses, and covers the stored value of the inner one. (With the inner CRC right after its block the
// outer CRC would not depend on the block at all: a CRC over data and its CRC is a constant.) Both values are written by
// build-elf-cortex-m-flashcrc.sh after linking.
#include <stdint.h>

#define FLASH_START 0x08000000u
#define IMAGE_CRC_ADDRESS 0x080003fcu

struct config {
  uint32_t crc;
  uint32_t words[16];
};

extern uint32_t __stack_top, __data_start, __data_end, __data_load, __bss_start, __bss_end;

volatile uint32_t boot_status;

__attribute__((section(".data.config"), used)) struct config config = {
    0x5a5a5a5au,
    {0x00012345u, 115200u, 0x20u, 0x3u, 0x9c4u, 0x1f4u, 0x64u, 0x7u, 0xa5a5u, 0x11u, 0x2710u, 0x5u, 0x8u, 0x50u, 0x3e8u,
     0x1u},
};

/* Bitwise CRC-32 (IEEE 802.3, reflected polynomial 0xedb88320). */
__attribute__((noinline)) uint32_t crc32_compute(const uint8_t *data, uint32_t length) {
  uint32_t crc = 0xffffffffu;
  while (length--) {
    crc ^= *data++;
    for (int bit = 0; bit < 8; bit++) {
      crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
    }
  }
  return ~crc;
}

__attribute__((noreturn)) void default_handler(void) {
  for (;;) {
  }
}

__attribute__((noreturn)) void reset_handler(void) {
  const uint32_t *from = &__data_load;
  for (uint32_t *to = &__data_start; to < &__data_end;) {
    *to++ = *from++;
  }
  for (uint32_t *to = &__bss_start; to < &__bss_end;) {
    *to++ = 0;
  }
  if (crc32_compute((const uint8_t *)FLASH_START, IMAGE_CRC_ADDRESS - FLASH_START) !=
      *(const volatile uint32_t *)IMAGE_CRC_ADDRESS) {
    boot_status = 0xbad;
    default_handler();
  }
  if (crc32_compute((const uint8_t *)config.words, sizeof config.words) != config.crc) {
    boot_status = 0xbadc;
    default_handler();
  }
  boot_status = config.words[1];
  default_handler();
}

__attribute__((section(".vectors"), used)) void *const vector_table[16] = {
    &__stack_top,    reset_handler,   default_handler, default_handler, default_handler, default_handler,
    default_handler, 0,               0,               0,               0,               default_handler,
    default_handler, 0,               default_handler, default_handler,
};

/* Placeholder the build replaces with the flash image's CRC-32. */
__attribute__((section(".image_crc"), used)) const uint32_t image_crc = 0xffffffffu;
