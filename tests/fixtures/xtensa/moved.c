// SPDX-License-Identifier: Apache-2.0
// Two builds of an ESP32 application between which nearly everything only moves (see build-moved.sh): the second
// (MOVED) has one more variable, one more string and one more function ahead of the rest. It links nothing but itself.
//   - variables in RAM, strings in flash and strings the linker leaves out of the file (NOLOAD) change their address
//   - a table's address is loaded whose first word, a pointer to a function, reads as text ("Ha @")
//   - close() of four drivers are the same code (twins), called from functions that differ in nothing else
//   - area() is the one function that changed: its constant, a float that would be an address in flash code
#include <stdint.h>

#define NOINLINE __attribute__((noinline))
#define NOLOAD __attribute__((section(".noload")))

extern int ets_printf(const char *format, ...);

typedef struct {
  uint32_t magic_word;
  uint32_t secure_version;
  uint32_t reserv1[2];
  char version[32];
  char project_name[32];
  char time[16];
  char date[16];
  char idf_ver[32];
  uint8_t app_elf_sha256[32];
  uint32_t reserv2[20];
} esp_app_desc_t;

__attribute__((section(".rodata_desc"), used)) const esp_app_desc_t esp_app_desc = {
    .magic_word = 0xabcd5432,
    .version = "1.0.0",
    .project_name = "moved",
    .time = "12:00:00",
    .date = "Dec 27 2026",
    .idf_ver = "v5.4-fixture",
};

#ifdef MOVED
NOLOAD const char noload_added[] = "one more string left out of the file\n";
volatile uint32_t added_state[9] = {1, 2, 3};
NOINLINE int added(int value) {
  added_state[value & 7] += 3;
  return ets_printf(noload_added) + ets_printf("a string the first version has not: %d\n", value);
}
#endif

// Strings of which only the address is in the file.
NOLOAD const char noload_open[] = "driver %d opened, %u in all\n";
NOLOAD const char noload_close[] = "driver %d closed, %u in all\n";

volatile uint32_t opened = 5;
volatile uint32_t closed = 6;
volatile uint32_t samples[16];

NOINLINE int driver_open(int id) {
  opened += (uint32_t)id;
  return ets_printf(noload_open, id, opened);
}

NOINLINE int driver_close(int id) {
  closed += (uint32_t)id * 3;
  samples[id & 15] = 0;
  return ets_printf(noload_close, id, closed);
}

// The same code four times.
#define TWIN(name)                                                                                                     \
  NOINLINE int name(volatile uint32_t *state) {                                                                        \
    uint32_t sum = 0;                                                                                                  \
    for (int i = 0; i < 4; i++) {                                                                                      \
      sum = (sum << 3) ^ state[i];                                                                                     \
      state[i] = 0;                                                                                                    \
    }                                                                                                                  \
    __asm__ volatile("");                                                                                              \
    return (int)sum;                                                                                                   \
  }
TWIN(close_a)
TWIN(close_b)
TWIN(close_c)
TWIN(close_d)

// Alike but for the variable, so that calls and neighbours alone cannot tell them apart.
#define STEP(name, close, offset, add)                                                                                 \
  NOINLINE int name(int value) {                                                                                       \
    samples[offset] += (uint32_t)value + add;                                                                          \
    if (value > 9) {                                                                                                   \
      return close(samples + offset);                                                                                  \
    }                                                                                                                  \
    return (int)samples[offset + 1];                                                                                   \
  }
STEP(step_a, close_a, 0, 1)
STEP(step_b, close_b, 1, 2)
STEP(step_c, close_c, 2, 3)
STEP(step_d, close_d, 3, 4)

typedef int (*step_t)(int);
const step_t steps[] = {step_a, 0};

NOINLINE int run_steps(const step_t *table, int value) {
  int sum = 0;
  while (*table) {
    sum += (*table++)(value);
  }
  return sum;
}

NOINLINE int run_all(int value) {
  return run_steps(steps, value) + step_b(value) + step_c(value) + step_d(value);
}

// The bits of pi, 0x40490fdb, then of e: both are addresses in the flash code range of the ESP32 memory map.
NOINLINE int area(uint32_t radius) {
#ifdef MOVED
  return ets_printf("area: %x\n", radius ^ 0x402df854u);
#else
  return ets_printf("area: %x\n", radius ^ 0x40490fdbu);
#endif
}

void app_main(void) {
#ifdef MOVED
  added(4);
#endif
  driver_open(1);
  ets_printf("steps: %d\n", run_all(3));
  area(opened);
  driver_close(1);
}

__attribute__((section(".iram1.text"), noinline)) void call_start_cpu0(void) {
  app_main();
  for (;;) {
  }
}
