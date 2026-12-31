! A position-independent SPARC V9 program for Linux, laid out as GNU ld does: build-offset-table.sh. It is a whole ELF
! file, headers included: LLD keeps the slots of import stubs elsewhere. Instructions that hold an address are written
! as data.
    .data
    .set BASE, 0x100000             ! what the writable segment's addresses add to file offsets
    .set TABLE, BASE + got - file

    ! sethi %hix(target - TABLE), reg; xor reg, %lox(target - TABLE), reg, where the target lies below the table
    .macro offset target, number
    .word 0x01000000 | \number << 25 | ((~(\target - TABLE)) >> 10 & 0x3fffff)
    .word 0x80182000 | \number << 25 | \number << 14 | 0x1c00 | ((\target - TABLE) & 0x3ff)
    .endm
    ! add %l7, reg, reg
    .macro address number
    .word 0x8005c000 | \number << 25 | \number
    .endm
    .macro call_to target
1:  .word 0x40000000 | ((\target - 1b) >> 2 & 0x3fffffff)
    .endm
    .macro call_stub target
1:  .word 0x40000000 | ((BASE + \target - 1b) >> 2 & 0x3fffffff)
    .endm
    ! %l7 = TABLE, as functions begin.
    .macro table
2:  .word 0x2f000000 | (TABLE - (2b + 4 - file)) >> 10
    call_to add_address
    .word 0xae05e000 | ((TABLE - (2b + 4 - file)) & 0x3ff)
    .endm

file:
    .byte 0x7f, 0x45, 0x4c, 0x46, 2, 2, 1, 0
    .zero 8
    .short 3, 43                    ! ET_DYN, EM_SPARCV9
    .word 1
    .xword _start - file, segments - file, sections - file
    .word 0
    .short 64, 56, 4, 64, 9, 4
segments:
    .word 1, 5
    .xword 0, 0, 0, code_end - file, code_end - file, 0x1000
    .word 1, 6
    .xword dynamic - file, BASE + dynamic - file, BASE + dynamic - file, stubs - dynamic, stubs - dynamic, 0x1000
    .word 1, 7
    .xword stubs - file, BASE + stubs - file, BASE + stubs - file, stubs_end - stubs, stubs_end - stubs, 0x1000
    .word 2, 6
    .xword dynamic - file, BASE + dynamic - file, BASE + dynamic - file, got - dynamic, got - dynamic, 8
hash:
    .word 1, 4, 1, 0, 2, 3, 0, 0
symbols:
    .zero 24
    .word 1
    .byte 0x12, 0
    .short 0
    .xword 0, 0
    .word 6
    .byte 0x12, 0
    .short 0
    .xword 0, 0
    .word 24
    .byte 0x12, 0
    .short 0
    .xword 0, 0
strings:
    .asciz "\0puts\0__libc_start_main\0exit"
    .balign 8
relocations:
    .xword BASE + main_entry - file, 22, main - file                    ! R_SPARC_RELATIVE
    .xword BASE + handlers - file, 22, first_handler - file
    .xword BASE + handlers - file + 8, 22, second_handler - file
stub_relocations:
    .xword BASE + puts_stub - file, 0x100000015, 0                      ! R_SPARC_JMP_SLOT
    .xword BASE + start_stub - file, 0x200000015, 0
    .xword BASE + exit_stub - file, 0x300000015, 0
stub_relocations_end:

    .balign 32
code:
! The table through which `main` dispatches, whose words read as `unimp`.
cases:
    .word zero - cases, one - cases, two - cases, default - cases, four - cases, one - cases
! The one of `listener`.
commands:
    .word first - commands, second - commands, third - commands, first - commands
_start:
    .word 0x82102000                ! mov 0, %g1
    table
    .word 0x9c23a030                ! sub %sp, 48, %sp
    .word 0xd25ba8af                ! ldx [%sp + 2223], %o1
    .word 0x11000000, 0x901a2000 | (main_entry - got)      ! sethi 0, %o0; xor %o0, main_entry, %o0
    call_stub start_stub
    .word 0xd05dc008                ! ldx [%l7 + %o0], %o0
    .word 0x00000000                ! unimp

add_address:
    .word 0x81c3e008, 0xae03c017    ! retl; add %o7, %l7, %l7

! Only the offset table names it.
main:
    .word 0x9de3bf50                ! save %sp, -176, %sp
    table
    call_to prepare
    .word 0x01000000                ! nop
    offset message - file, 8
    call_stub puts_stub
    address 8
    .word 0x80a62005                ! cmp %i0, 5
3:  .word 0x18400000 | (default - 3b) >> 2               ! bgu,pn %icc, default
    .word 0xb1362000                ! srl %i0, 0, %i0
    offset cases - file, 1
    address 1
    .word 0xb12e3002                ! sllx %i0, 2, %i0
    .word 0xc4404018                ! ldsw [%g1 + %i0], %g2
    .word 0x81c04002, 0x01000000    ! jmp %g1 + %g2; nop
zero:
    call_to case_zero
    .word 0x01000000
4:  .word 0x10680000 | (default - 4b) >> 2, 0x01000000   ! ba,pt %xcc, default; nop
one:
    call_to case_one
    .word 0x01000000
4:  .word 0x10680000 | (default - 4b) >> 2, 0x01000000
two:
    call_to case_two
    .word 0x01000000
4:  .word 0x10680000 | (default - 4b) >> 2, 0x01000000
four:
    call_to case_four
    .word 0x01000000
default:
    offset callback - file, 8
    call_to call_back
    address 8
    .word 0x81c7e008, 0x91e82000    ! ret; restore %g0, 0, %o0

prepare:
    .word 0x03000000, 0x82186000 | (counter - got)         ! sethi 0, %g1; xor %g1, counter, %g1
    .word 0x84102007, 0x81c3e008    ! mov 7, %g2; retl
    .word 0xc425c001                ! st %g2, [%l7 + %g1]
case_zero:
    .word 0x81c3e008, 0x90102001    ! retl; mov 1, %o0
case_one:
    .word 0x81c3e008, 0x90102002
case_two:
    .word 0x81c3e008, 0x90102003
case_four:
    .word 0x81c3e008, 0x90102004
callback:
    .word 0x81c3e008, 0x90022001    ! retl; add %o0, 1, %o0
call_back:
    .word 0x9de3bf50                ! save %sp, -176, %sp
    .word 0x9fc60000, 0x90102003    ! call %i0; mov 3, %o0
    .word 0x81c7e008, 0x91e80008    ! ret; restore %g0, %o0, %o0
first_handler:
    .word 0x9de3bf50
    table
    offset message - file, 8
    call_stub puts_stub
    address 8
    .word 0x81c7e008, 0x81e80000    ! ret; restore
second_handler:
    .word 0x9de3bf50
    call_to call_back
    .word 0x90100018                ! mov %i0, %o0
    .word 0x81c7e008, 0x91e80008
! Nothing refers to it. Every command is a byte; %i5 holds the table's address and %l7 that of TABLE, except where the
! program ends. The loop does not keep %o1.
listener:
    .word 0x9de3bf50
    table
    .word 0x92102001                ! mov 1, %o1
restart:
    offset commands - file, 29
    address 29
listen:
    .word 0xc20e0000                ! ldub [%i0], %g1
    .word 0x840860ff, 0x80a0a003    ! and %g1, 0xff, %g2; cmp %g2, 3
3:  .word 0x18400000 | (ignored - 3b) >> 2               ! bgu,pn %icc, ignored
    .word 0x820860ff, 0x83287002    ! and %g1, 0xff, %g1; sllx %g1, 2, %g1
    .word 0xc2474001                ! ldsw [%i5 + %g1], %g1
    .word 0x81c74001, 0x01000000    ! jmp %i5 + %g1; nop
second:
    .word 0xba102000, 0xae102000    ! mov 0, %i5; mov 0, %l7
    call_stub exit_stub
    .word 0x90102002                ! mov 2, %o0
ignored:
    .word 0xb0062001                ! add %i0, 1, %i0
4:  .word 0x10680000 | ((listen - 4b) >> 2 & 0x7ffff), 0x01000000
first:
    call_to command_first
    .word 0x01000000
4:  .word 0x10680000 | ((restart - 4b) >> 2 & 0x7ffff)   ! ba,pt %xcc, restart
    .word 0xb0062001                ! add %i0, 1, %i0
third:
    call_to command_third
    .word 0x01000000
    .word 0x81c7e008, 0x81e80000
command_first:
    .word 0x81c3e008, 0x90102005    ! retl; mov 5, %o0
command_third:
    .word 0x81c3e008, 0x90102006
! Nothing refers to it. It compares the low half of its argument and uses all of it, as the caller extends it.
chooser:
    .word 0x9de3bf50
    table
    .word 0x80a62003                ! cmp %i0, 3
3:  .word 0x18400000 | (neither - 3b) >> 2               ! bgu,pn %icc, neither
    .word 0xb12e3002                ! sllx %i0, 2, %i0
    offset choices - file, 1
    address 1
    .word 0xc4404018                ! ldsw [%g1 + %i0], %g2
    .word 0x81c04002, 0x01000000    ! jmp %g1 + %g2; nop
red:
    .word 0x81c7e008, 0x91e82011    ! ret; restore %g0, 17, %o0
green:
    .word 0x81c7e008, 0x91e82022
blue:
    .word 0x81c7e008, 0x91e82033
neither:
    .word 0x81c7e008, 0x91e82000
choices:
    .word red - choices, green - choices, blue - choices, red - choices
message:
    .asciz "offset table"
    .balign 8
code_end:

dynamic:
    .xword 4, hash - file, 5, strings - file, 6, symbols - file, 10, relocations - strings, 11, 24
    .xword 7, relocations - file, 8, stub_relocations - relocations, 9, 24
    .xword 23, stub_relocations - file, 2, stub_relocations_end - stub_relocations, 20, 7, 3, BASE + stubs - file, 0, 0
got:
    .xword BASE + dynamic - file
main_entry:
    .xword 0
handlers:
    .xword 0, 0
counter:
    .xword 0
    .balign 256
! Four reserved entries, then the imports' stubs, which are the slots that the dynamic linker fills.
stubs:
    .zero 128
puts_stub:
    .word 0x03000080, 0x306fffe7    ! sethi (. - stubs) >> 10, %g1; ba,a,pt %xcc, stubs + 32
    .word 0x01000000, 0x01000000, 0x01000000, 0x01000000, 0x01000000, 0x01000000
start_stub:
    .word 0x030000a0, 0x306fffdf
    .word 0x01000000, 0x01000000, 0x01000000, 0x01000000, 0x01000000, 0x01000000
exit_stub:
    .word 0x030000c0, 0x306fffd7
    .word 0x01000000, 0x01000000, 0x01000000, 0x01000000, 0x01000000, 0x01000000
stubs_end:
names:
    .asciz "\0.plt\0.text\0.got\0.shstrtab\0.dynsym\0.dynstr\0.rela.dyn\0.rela.plt"
    .balign 8
sections:
    .zero 64
    .word 1, 1
    .xword 7, BASE + stubs - file, stubs - file, stubs_end - stubs
    .word 0, 0
    .xword 256, 32
    .word 6, 1
    .xword 6, code - file, code - file, code_end - code
    .word 0, 0
    .xword 32, 0
    .word 12, 1
    .xword 3, BASE + got - file, got - file, stubs - got
    .word 0, 0
    .xword 8, 8
    .word 17, 3
    .xword 0, 0, names - file, sections - names
    .word 0, 0
    .xword 1, 0
    .word 27, 11
    .xword 2, symbols - file, symbols - file, strings - symbols
    .word 6, 1
    .xword 8, 24
    .word 35, 3
    .xword 2, strings - file, strings - file, relocations - strings
    .word 0, 0
    .xword 1, 0
    .word 43, 4
    .xword 2, relocations - file, relocations - file, stub_relocations - relocations
    .word 5, 0
    .xword 8, 24
    .word 53, 4
    .xword 2, stub_relocations - file, stub_relocations - file, stub_relocations_end - stub_relocations
    .word 5, 1
    .xword 8, 24
