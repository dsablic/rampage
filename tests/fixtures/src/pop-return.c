// SPDX-License-Identifier: Apache-2.0
// Returns through a predicated load into pc: a `popls {pc}` after `push {lr}` alone is an `ldrls pc, [sp], #4`, and
// its loop stores through a pointer that may, for all the decompiler knows, reach the saved return address. Written in
// assembly for the exact shape. tests/fixtures/build-pop-return.sh builds it as ARM and as Thumb-2 (IT blocks).

__asm__(
    ".syntax unified\n"
    ".text\n"
    ".macro function name\n"
    "  .p2align 2\n"
    "  .global \\name\n"
    "  .type \\name, %function\n"
#ifdef __thumb__
    "  .thumb_func\n"
#endif
    "\\name:\n"
    ".endm\n"

    // One register saved, popped in the middle of a loop.
    "function count_down\n"
    "  push {lr}\n"
    "1:\n"
    "  subs r0, r0, #1\n"
    "  it ls\n"
    "  popls {pc}\n"
    "  str r0, [r1]\n"
    "  b 1b\n"
    ".size count_down, . - count_down\n"

    // Two registers, so an ldmia rather than an ldr.
    "function copy_words\n"
    "  push {r4, lr}\n"
    "1:\n"
    "  cmp r2, #4\n"
    "  it lo\n"
    "  poplo {r4, pc}\n"
    "  ldr r4, [r1], #4\n"
    "  str r4, [r0], #4\n"
    "  sub r2, r2, #4\n"
    "  b 1b\n"
    ".size copy_words, . - copy_words\n"

    // The load spelled out: 32 bits wide in Thumb, where `popeq {pc}` is 16.
    "function find_zero\n"
    "  push {lr}\n"
    "1:\n"
    "  ldr r2, [r0], #4\n"
    "  str r2, [r1]\n"
    "  cmp r2, #0\n"
    "  it eq\n"
    "  ldreq pc, [sp], #4\n"
    "  b 1b\n"
    ".size find_zero, . - find_zero\n"

    // A call on one path only, which may change the saved return address for all the decompiler knows.
    "function call_on_one_path\n"
    "  push {lr}\n"
    "  sub sp, sp, #12\n"
    "  cmp r0, #0\n"
    "  bmi 2f\n"
    "1:\n"
    "  str r0, [r0, #4]\n"
    "  add sp, sp, #12\n"
    "  ldr pc, [sp], #4\n"
    "2:\n"
    "  str r0, [sp, #4]\n"
    "  bl find_zero\n"
    "  ldr r0, [sp, #4]\n"
    "  b 1b\n"
    ".size call_on_one_path, . - call_on_one_path\n"

    // No return: one path puts its second parameter in place of the return address.
    "function jump_on_one_path\n"
    "  push {lr}\n"
    "  cmp r0, #0\n"
    "  bmi 2f\n"
    "1:\n"
    "  str r0, [r0, #4]\n"
    "  ldr pc, [sp], #4\n"
    "2:\n"
    "  str r1, [sp]\n"
    "  b 1b\n"
    ".size jump_on_one_path, . - jump_on_one_path\n"

    // Not returns: the word popped into pc is one this function pushed over the return address.
    "function jump_popped\n"
    "  push {lr}\n"
    "  cmp r0, #0\n"
    "  beq 1f\n"
    "  push {r1}\n"
    "  pop {pc}\n"
    "1:\n"
    "  pop {pc}\n"
    ".size jump_popped, . - jump_popped\n"

    "function jump_popped_predicated\n"
    "  push {lr}\n"
    "1:\n"
    "  str r0, [r2]\n"
    "  push {r1}\n"
    "  cmp r0, #0\n"
    "  it ne\n"
    "  popne {pc}\n"
    "  add sp, sp, #4\n"
    "  subs r0, r0, #1\n"
    "  bne 1b\n"
    "  pop {pc}\n"
    ".size jump_popped_predicated, . - jump_popped_predicated\n"

    "function _start\n"
    "  bl count_down\n"
    "  bl copy_words\n"
    "  bl find_zero\n"
    "  bl call_on_one_path\n"
    "  bl jump_on_one_path\n"
    "  bl jump_popped\n"
    "  bl jump_popped_predicated\n"
    "  b _start\n"
    ".size _start, . - _start\n");
