// SPDX-License-Identifier: Apache-2.0
// Calls through the global offset table as GCC writes them with -fno-plt: of a function of the program itself, whose
// address only a relocation holds, and of an import's stub, whose slot holds the address of the code that binds it.
    .option pic
    .text
    .globl _start
    .type _start, @function
_start:
    addi sp, sp, -16
    sd ra, 8(sp)
    li a1, 2
    la t1, twice
    c.jalr t1
    call outside@plt
    ld ra, 8(sp)
    addi sp, sp, 16
    la t1, twice
    c.jr t1
    .size _start, . - _start

    .globl twice
    .hidden twice
    .type twice, @function
twice:
    mul a0, a0, a1
    slli a0, a0, 1
    ret
    .size twice, . - twice
