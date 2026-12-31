! A position-independent m68k program for Linux, laid out as GNU ld does: build-offset-table.sh. It is a whole ELF file,
! headers included, for lack of a linker for m68k. Instructions that hold an address are written as data, and so
! is the rest: the comments give what they are.
    .data
    .set BASE, 0x80000000
    .set DATA, BASE + 0x2000        ! what the writable segment's addresses add to file offsets
file:
    .byte 0x7f, 0x45, 0x4c, 0x46, 1, 2, 1, 0
    .zero 8
    .short 2, 4                     ! ET_EXEC, EM_68K
    .long 1, BASE + _start - file, segments - file, sections - file, 0
    .short 52, 32, 3, 40, 9, 4
segments:
    .long 1, 0, BASE, BASE, code_end - file, code_end - file, 5, 0x1000
    .long 1, dynamic - file, DATA + dynamic - file, DATA + dynamic - file, data_end - dynamic, data_end - dynamic, 6, 0x1000
    .long 2, dynamic - file, DATA + dynamic - file, DATA + dynamic - file, got - dynamic, got - dynamic, 6, 4
hash:
    .long 1, 3, 1, 0, 2, 0
symbols:
    .zero 16
    .long 1, 0, 0
    .byte 0x12, 0
    .short 0
    .long 6, 0, 0
    .byte 0x12, 0
    .short 0
strings:
    .asciz "\0puts\0__libc_start_main"
    .balign 4
relocations:
    .long DATA + handlers - file, 22, BASE + first_handler - file       ! R_68K_RELATIVE
    .long DATA + handlers - file + 4, 22, BASE + second_handler - file
stub_relocations:
    .long DATA + puts_slot - file, 0x115, 0     ! R_68K_JMP_SLOT
    .long DATA + start_slot - file, 0x215, 0

! `move.l ([got + 4, pc]), -(sp); jmp ([got + 8, pc])`, then a stub for each import.
stubs:
    .short 0x2f3b, 0x0170
    .long DATA - BASE + got + 4 - (stubs + 2)
    .short 0x4efb, 0x0171
    .long DATA - BASE + got + 8 - (stubs + 10)
    .long 0
puts_stub:
    .short 0x4efb, 0x0171           ! jmp ([puts_slot, pc])
    .long DATA - BASE + puts_slot - (puts_stub + 2)
    .short 0x2f3c, 0, 0             ! move.l #0, -(sp)
    .short 0x60ff                   ! bra.l stubs
    .long stubs - (puts_stub + 16)
start_stub:
    .short 0x4efb, 0x0171
    .long DATA - BASE + start_slot - (start_stub + 2)
    .short 0x2f3c, 0, 12
    .short 0x60ff
    .long stubs - (start_stub + 16)
stubs_end:

code:
_start:
    .short 0x9dce, 0x201f, 0x204f   ! suba.l a6, a6; move.l (sp)+, d0; movea.l sp, a0
    .short 0x4857, 0x4851, 0x42a7, 0x42a7
    .short 0x4bfb, 0x0170           ! lea (got, pc), a5
    .long DATA - BASE + got - (. - 2)
    .short 0x4850, 0x2f00
    .short 0x2f35, 0x0170           ! move.l main_entry(a5), -(sp)
    .long main_entry - got
    .short 0x61ff                   ! bsr.l start_stub
    .long start_stub - .
    .short 0x4afc                   ! illegal

! Only the offset table names it.
main:
    .short 0x4e56, -4               ! link.w a6, #-4
    .short 0x4eb9                   ! jsr prepare
    .long BASE + prepare - file
    .short 0x4879                   ! pea message
    .long BASE + message - file
    .short 0x4eb9                   ! jsr puts_stub
    .long BASE + puts_stub - file
    .short 0x588f                   ! addq.l #4, sp
    .short 0x202e, 8                ! move.l 8(a6), d0
    .short 0x7205, 0xb280           ! moveq #5, d1; cmp.l d0, d1
    .short 0x6500, default - .      ! bcs.w default
    .short 0x303b, 0x0a06           ! move.w (cases, pc, d0.l * 2), d0
    .short 0x4efb, 0x0002           ! jmp (cases, pc, d0.w)
cases:
    .short zero - cases, one - cases, two - cases, default - cases, four - cases, one - cases
zero:
    .short 0x4eb9
    .long BASE + case_zero - file
    .short 0x6000, default - .
one:
    .short 0x4eb9
    .long BASE + case_one - file
    .short 0x6000, default - .
two:
    .short 0x4eb9
    .long BASE + case_two - file
    .short 0x6000, default - .
four:
    .short 0x4eb9
    .long BASE + case_four - file
default:
    .short 0x487a, callback - .     ! pea (callback, pc)
    .short 0x4eb9                   ! jsr call_back
    .long BASE + call_back - file
    .short 0x588f, 0x7000           ! addq.l #4, sp; moveq #0, d0
    .short 0x4e5e, 0x4e75           ! unlk a6; rts

prepare:
    .short 0x23fc, 0, 7             ! move.l #7, counter
    .long DATA + counter - file
    .short 0x4e75
case_zero:
    .short 0x7001, 0x4e75
case_one:
    .short 0x7002, 0x4e75
case_two:
    .short 0x7003, 0x4e75
case_four:
    .short 0x7004, 0x4e75
callback:
    .short 0x202f, 4, 0x4e75        ! move.l 4(sp), d0; rts
call_back:
    .short 0x206f, 4                ! movea.l 4(sp), a0
    .short 0x4878, 3                ! pea 3.w
    .short 0x4e90, 0x588f, 0x4e75   ! jsr (a0); addq.l #4, sp; rts
first_handler:
    .short 0x4e56, 0                ! link.w a6, #0
    .short 0x4879                   ! pea message
    .long BASE + message - file
    .short 0x4eb9
    .long BASE + puts_stub - file
    .short 0x4e5e, 0x4e75
second_handler:
    .short 0x48e7, 0x3000           ! movem.l d2-d3, -(sp)
    .short 0x242f, 12, 0x2602       ! move.l 12(sp), d2; move.l d2, d3
    .short 0xd483, 0x2002           ! add.l d3, d2; move.l d2, d0
    .short 0x4cdf, 0x000c, 0x4e75   ! movem.l (sp)+, d2-d3; rts
! Nothing refers to it. Every command is a byte.
listener:
    .short 0x4e56, 0                ! link.w a6, #0
    .short 0x206e, 8, 0x1010        ! movea.l 8(a6), a0; move.b (a0), d0
    .short 0x0600, -97, 0x0c00, 2   ! addi.b #-97, d0; cmpi.b #2, d0
    .short 0x6200, ignored - .      ! bhi.w ignored
    .short 0x0280, 0, 255, 0xd080   ! andi.l #255, d0; add.l d0, d0
    .short 0x303b, 0x0806           ! move.w (commands, pc, d0.l), d0
    .short 0x4efb, 0x0002           ! jmp (commands, pc, d0.w)
commands:
    .short first - commands, ignored - commands, third - commands
first:
    .short 0x4eb9
    .long BASE + command_first - file
ignored:
    .short 0x4e5e, 0x4e75           ! unlk a6; rts
third:
    .short 0x4eb9
    .long BASE + command_third - file
    .short 0x4e5e, 0x4e75
command_first:
    .short 0x7005, 0x4e75
command_third:
    .short 0x7006, 0x4e75
message:
    .asciz "offset table"
    .balign 4
code_end:

dynamic:
    .long 4, BASE + hash - file, 5, BASE + strings - file, 6, BASE + symbols - file, 10, relocations - strings, 11, 16
    .long 7, BASE + relocations - file, 8, stub_relocations - relocations, 9, 12
    .long 23, BASE + stub_relocations - file, 2, stubs - stub_relocations, 20, 7, 3, DATA + got - file, 0, 0
got:
    .long DATA + dynamic - file, 0, 0
puts_slot:
    .long BASE + puts_stub - file + 8
start_slot:
    .long BASE + start_stub - file + 8
main_entry:
    .long BASE + main - file
handlers:
    .long 0, 0
counter:
    .long 0
data_end:
names:
    .asciz "\0.plt\0.text\0.got\0.shstrtab\0.dynsym\0.dynstr\0.rela.dyn\0.rela.plt"
    .balign 4
sections:
    .zero 40
    .long 1, 1, 6, BASE + stubs - file, stubs - file, stubs_end - stubs, 0, 0, 4, 20
    .long 6, 1, 6, BASE + code - file, code - file, code_end - code, 0, 0, 4, 0
    .long 12, 1, 3, DATA + got - file, got - file, handlers - got, 0, 0, 4, 4
    .long 17, 3, 0, 0, names - file, sections - names, 0, 0, 1, 0
    .long 27, 11, 2, BASE + symbols - file, symbols - file, strings - symbols, 6, 1, 4, 16
    .long 35, 3, 2, BASE + strings - file, strings - file, relocations - strings, 0, 0, 1, 0
    .long 43, 4, 2, BASE + relocations - file, relocations - file, stub_relocations - relocations, 5, 0, 4, 12
    .long 53, 4, 2, BASE + stub_relocations - file, stub_relocations - file, stubs - stub_relocations, 5, 3, 4, 12
