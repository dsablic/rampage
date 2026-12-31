# Functions of a 32-bit PowerPC program that nothing refers to, one behind the other (build-unreferenced-ppc.sh). A
# linker has put `nop` for instructions behind a call that it no longer needs, and one function jumps through a table.

    .text
    .globl _start
_start:
    stwu 1, -16(1)
    mflr 0
    stw 0, 20(1)
    bl called
1:  b 1b

called:
    addi 3, 3, 1
    blr

# Goes on behind the `nop`s with what only the middle of a function does.
padded:
    stwu 1, -32(1)
    mflr 0
    stw 0, 36(1)
    stw 31, 28(1)
    mr 31, 3
    bl called
    nop
    nop
    add 31, 31, 3
    mr 3, 31
    lwz 0, 36(1)
    mtlr 0
    lwz 31, 28(1)
    addi 1, 1, 32
    blr

switches:
    stwu 1, -16(1)
    mflr 0
    stw 0, 20(1)
    cmplwi 3, 3
    bgt 5f
    lis 9, table@ha
    addi 9, 9, table@l
    slwi 3, 3, 2
    lwzx 3, 9, 3
    add 3, 3, 9
    mtctr 3
    bctr
1:  li 3, 10
    b 5f
2:  li 3, 20
    b 5f
3:  li 3, 30
    b 5f
4:  li 3, 40
5:  bl called
    lwz 0, 20(1)
    mtlr 0
    addi 1, 1, 16
    blr

last:
    stwu 1, -16(1)
    mflr 0
    stw 0, 20(1)
    bl called
    lwz 0, 20(1)
    mtlr 0
    addi 1, 1, 16
    blr

    .section .rodata,"a"
    .balign 4
table:
    .long 1b-table, 2b-table, 3b-table, 4b-table
