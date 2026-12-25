// SPDX-License-Identifier: Apache-2.0
// Calls that pass the address of a local the caller has just stored through: `v = -1; get(obj, "KEY", &v)`. The callee
// is a function pointer or a shim, so only the call site tells what it takes. Without the address nothing seems to write `v`.
// Assembly for the exact shapes; built by build-out-args.sh as ARM and as Thumb-2. tests/out_args.rs of rampage-api says
// what each shows. Never run.
int (*volatile hook)(void);
volatile int state;

__asm__(
    ".syntax unified\n.text\n"
    // Enters with a frame of 40 bytes, the function pointer in r5 and the first argument kept in r4.
    ".macro enter name\n.p2align 2\n.global \\name\n.type \\name, %function\n"
#ifdef __thumb__
    ".thumb_func\n"
#endif
    "\\name:\n push {r4, r5, r6, lr}\n sub sp, #40\n mov r4, r0\n ldr r5, =hook\n ldr r5, [r5]\n mvn r3, #0\n.endm\n"
    ".macro leave name\n add sp, #40\n pop {r4, r5, r6, pc}\n.ltorg\n.size \\name, . - \\name\n.endm\n"
    // Calls hook(obj, "KEY", r2) until the local at sp+12 has changed, and returns it.
    ".macro until_set\n mov r0, r4\n ldr r1, =key\n blx r5\n ldr r0, [sp, #12]\n cmn r0, #1\n beq 1b\n.endm\n"

    // The store makes the address.
    "enter wait_writeback\n1: mvn r3, #0\n add r2, sp, #16\n str r3, [r2, #-4]!\n until_set\nleave wait_writeback\n"
    // The store goes through the address.
    "enter wait_base\n1: mvn r3, #0\n add r2, sp, #12\n str r3, [r2]\n until_set\nleave wait_base\n"
    // The store goes to the frame, as compilers mostly do it.
    "enter wait_plain\n1: mvn r3, #0\n str r3, [sp, #12]\n add r2, sp, #12\n until_set\nleave wait_plain\n"
    // The callee is known: a shim that drops its first argument, moves the others down and jumps on through a pointer.
    ".p2align 2\n.global shim\n.type shim, %function\n"
#ifdef __thumb__
    ".thumb_func\n"
#endif
    "shim:\n mov r0, r1\n mov r1, r2\n ldr r3, =hook\n ldr r3, [r3]\n bx r3\n.ltorg\n.size shim, . - shim\n"
    "enter wait_shim\n1: mvn r3, #0\n add r2, sp, #16\n str r3, [r2, #-4]!\n mov r0, r4\n ldr r1, =key\n bl shim\n"
    " ldr r0, [sp, #12]\n cmn r0, #1\n beq 1b\nleave wait_shim\n"
    // A field of the object: `obj->count = -1; hook(&obj->count)`.
    "enter pass_field\n str r3, [r0, #8]!\n blx r5\nleave pass_field\n"

    // None of these passes r1: it only helped to store. Several words,
    "enter scratch_words\n mov r6, #7\n add r1, sp, #12\n stm r1, {r3, r6}\n mov r0, r4\n blx r5\n ldr r1, [sp, #12]\n"
    " ldr r2, [sp, #16]\n add r0, r0, r1\n add r0, r0, r2\nleave scratch_words\n"
    // a byte, which the oldest Thumb code cannot store relative to sp,
    "enter scratch_byte\n add r1, sp, #12\n strb r3, [r1]\n mov r0, r4\n blx r5\n ldrb r1, [sp, #12]\n add r0, r0, r1\n"
    "leave scratch_byte\n"
    // a place next to the address,
    "enter scratch_offset\n add r1, sp, #8\n str r3, [r1, #4]\n mov r0, r4\n blx r5\n ldr r1, [sp, #12]\n"
    " add r0, r0, r1\nleave scratch_offset\n"
    // and a loop that stores through a moving pointer.
    "enter scratch_loop\n mov r6, #8\n add r1, sp, #4\n1: str r3, [r1, #4]!\n subs r6, r6, #1\n bne 1b\n mov r0, r4\n"
    " blx r5\n ldr r1, [sp, #12]\n add r0, r0, r1\nleave scratch_loop\n"
    ".section .rodata\nkey: .asciz \"KEY\"\n.text\n");

int wait_writeback(void *), wait_base(void *), wait_plain(void *), wait_shim(void *), pass_field(void *);
int scratch_words(void *), scratch_byte(void *), scratch_offset(void *), scratch_loop(void *);

void _start(void) {
    void *object = (void *)&state;
    state = wait_writeback(object) + wait_base(object) + wait_plain(object) + wait_shim(object);
    state = pass_field(object);
    state = scratch_words(object) + scratch_byte(object) + scratch_offset(object) + scratch_loop(object);
}
