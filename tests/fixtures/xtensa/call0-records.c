// SPDX-License-Identifier: Apache-2.0
// Call0 code (the ESP8266's ABI) and the constant objects an interpreter keeps beside it, for function discovery (see
// build-moved.sh). It links nothing but itself. In the order of the C file:
//   - records[] pairs a type with a handler, all that names the handlers: one pointer each, no table of them
//   - the types and arguments[] are data that code loads the address of: a type opens with a pointer, arguments with
//     small numbers and blank with zeros, which would read as instructions
//   - first_of() opens with `l32i a2, a3, 0`, the bytes of the text `"#`
//   - late_literal() computes ahead of its stack adjustment, after a literal it loads only behind a branch
#include <stdint.h>

#define NOINLINE __attribute__((noinline))

volatile uint32_t settings[64];

struct type {
  const struct type *base;
  uint16_t flags, name;
  const void *slots[2];
};
struct record {
  const struct type *type;
  uint32_t (*handler)(uint32_t *self, uint32_t *arguments);
};
struct argument {
  uint16_t name, flags;
  uint32_t value;
};

extern const struct type type_type, type_function;
extern const struct argument arguments[3];
extern const uint32_t blank[4];

NOINLINE void show(const void *object, uint32_t value) { settings[0] = value + *(const uint8_t *)object; }

static uint32_t get(uint32_t *self, uint32_t *arguments) { return self[arguments[1] & 3]; }
static uint32_t set(uint32_t *self, uint32_t *arguments) {
  settings[9] = self[2];
  self[2] = arguments[2];
  return 0;
}
uint32_t first_of(uint32_t *self, uint32_t *arguments);
__asm__(".section .text.first_of, \"ax\"\n"
        ".align 4\n"
        ".global first_of\n"
        ".type first_of, @function\n"
        "first_of:\n"
        "  .byte 0x22, 0x23, 0x00\n" /* l32i a2, a3, 0 */
        "  l32i.n a2, a2, 4\n"
        "  ret.n\n"
        ".size first_of, . - first_of\n"
        ".text\n");
uint32_t late_literal(uint32_t *self, uint32_t *arguments);
__asm__(".section .text.late_literal, \"ax\"\n"
        ".align 4\n"
        ".Lnumber: .word 0x12345678\n"
        ".global late_literal\n"
        ".type late_literal, @function\n"
        "late_literal:\n"
        "  l32i.n a4, a3, 0\n"
        "  addi a5, a4, -30\n"
        "  extui a2, a5, 4, 8\n"
        "  addi a1, a1, -16\n"
        "  s32i.n a0, a1, 12\n"
        "  beqz.n a2, 1f\n"
        "  j 2f\n"
        "1:\n"
        "  l32r a3, .Lnumber\n"
        "  call0 show\n"
        "2:\n"
        "  l32i.n a0, a1, 12\n"
        "  addi a1, a1, 16\n"
        "  ret.n\n"
        ".size late_literal, . - late_literal\n"
        ".text\n");

__attribute__((section(".tables.records"))) const struct record get_record = {&type_function, get};
__attribute__((section(".tables.records"))) const struct argument arguments[3] = {
    {0x8b, 0x203, 0x46}, {0x4e, 0x302, 0}, {0x92, 0x103, 1}};
__attribute__((section(".tables.records"))) const struct record set_record = {&type_function, set};
__attribute__((section(".tables.records"))) const struct type type_type = {&type_type, 0, 0x1d2, {0, 0}};
__attribute__((section(".tables.records"))) const struct record first_record = {&type_function, first_of};
__attribute__((section(".tables.records"))) const struct type type_function = {&type_type, 1, 0x1e3, {0, 0}};
__attribute__((section(".tables.records"))) const uint32_t blank[4] = {0, 0x700, 0, 0};
__attribute__((section(".tables.records"))) const struct record late_record = {&type_function, late_literal};

void call_user_start(void) {
  show(&type_function, 1);
  show(arguments, 2);
  show(blank, 3);
  for (;;) {
  }
}
