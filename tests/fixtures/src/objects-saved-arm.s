@ SPDX-License-Identifier: Apache-2.0
@ Argument registers that are pushed and popped, as GCC's code does, mostly to keep the stack aligned. Built by
@ build-objects.sh as ARM and as Thumb; tests/objects.rs of rampage-api says what each call passes. Nothing but the call
@ tells: `ext_call` is not in the object. Never run.
    .syntax unified
    .text
    .macro function name
    .p2align 2
    .global \name
    .type \name, %function
\name:
    .endm

@ ext_call(x, 1, 2, 3): r3 lies where a fifth argument would.
    function aligned_four
    push {r3, r4, r5, lr}
    mov r4, r0
    movs r1, #1
    movs r2, #2
    movs r3, #3
    bl ext_call
    adds r0, r0, r4
    pop {r3, r4, r5, pc}

@ ext_call(x, 1, 2): with a fifth argument, r3 would be the fourth.
    function aligned_three
    push {r3, r4, r5, lr}
    mov r4, r0
    movs r1, #1
    movs r2, #2
    bl ext_call
    adds r0, r0, r4
    pop {r3, r4, r5, pc}

@ ext_call(x + 4), by a jump: r3 is back in place for it.
    function aligned_jump
    push {r3, r4, r5, lr}
    mov r4, r0
    bl ext_call
    adds r0, r4, #4
    pop {r3, r4, r5, lr}
    b ext_call

@ ext_call(x, 1, 2, 3, d): r3 is stored for it.
    function stored_fifth
    push {r4, lr}
    sub sp, sp, #8
    mov r4, r0
    str r3, [sp]
    movs r1, #1
    movs r2, #2
    movs r3, #3
    bl ext_call
    adds r0, r0, r4
    add sp, sp, #8
    pop {r4, pc}

@ ext_call(x, 1, 2, 3, d, x + 1), both stored by one instruction that leaves the stack pointer alone.
    function stored_two
    push {r4, lr}
    sub sp, sp, #8
    adds r4, r0, #1
    stm sp, {r3, r4}
    movs r1, #1
    movs r2, #2
    movs r3, #3
    bl ext_call
    adds r0, r0, r4
    add sp, sp, #8
    pop {r4, pc}

@ ext_call(a, b, c) by a jump, with its arguments kept across the call before.
    function kept_three
    push {r0, r1, r2, lr}
    movs r0, #9
    bl ext_call
    pop {r0, r1, r2, lr}
    b ext_call

@ ext_call(a) by a jump, its argument kept the same way: one register, but not the last.
    function kept_one
    push {r0, lr}
    movs r0, #9
    bl ext_call
    pop {r0, lr}
    b ext_call

@ ext_call(ext_call(9), b) by a jump.
    function kept_second
    push {r1, lr}
    movs r0, #9
    bl ext_call
    pop {r1, lr}
    b ext_call
