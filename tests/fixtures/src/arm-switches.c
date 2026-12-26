/* SPDX-License-Identifier: Apache-2.0
 * 32-bit ARM switches whose dispatch takes several instructions, as GCC and Clang write them, one function each. Case N
 * returns 10 * N + 1 and the default 0. Built by ../build-arm-switches.sh.
 */
#define THUMB __attribute__((naked, noinline, used, target("thumb"))) int
#define A32 __attribute__((naked, noinline, used, target("arm"))) int
#define CASES "1: movs r0, #1\n bx lr\n2: movs r0, #11\n bx lr\n3: movs r0, #21\n bx lr\n4: movs r0, #31\n bx lr\n"
#define DEFAULT "5: movs r0, #0\n bx lr\n"
#define OFFSETS(bit) ".p2align 2\n6: .word 1f + " #bit " - 6b, 2f + " #bit " - 6b, 3f + " #bit " - 6b, 4f + " #bit " - 6b\n"

/* GCC, position-independent: the index in a high register, the default out of a short branch's reach. */
THUMB offsets_from_the_table(int which) {
    __asm__("mov r12, r0\n cmp.w r12, #3\n bhi.w 5f\n adr r3, 6f\n ldr.w r12, [r3, r12, lsl #2]\n add r3, r12\n bx r3\n"
            OFFSETS(1) CASES DEFAULT);
}

/* GCC, at a fixed address: a table of code pointers. */
THUMB code_pointers(int which) {
    __asm__("cmp r0, #3\n bhi 5f\n adr r3, 6f\n ldr.w pc, [r3, r0, lsl #2]\n"
            ".p2align 2\n6: .word 1f + 1, 2f + 1, 3f + 1, 4f + 1\n" CASES DEFAULT);
}

/* GCC: the default only returns, so no branch leads to it. */
THUMB default_in_an_it_block(int which) {
    __asm__("mov r3, r0\n cmp r3, #3\n itt hi\n movhi r0, #0\n bxhi lr\n tbb [pc, r3]\n"
            "6: .byte (1f - 6b) / 2, (2f - 6b) / 2, (3f - 6b) / 2, (4f - 6b) / 2\n" CASES);
}

/* An instruction the compiler scheduled between the bound and the dispatch. */
THUMB scheduled(int which, int *output) {
    __asm__("cmp r0, #3\n bhi 5f\n str.w r0, [r1, #4]\n tbb [pc, r0]\n"
            "6: .byte (1f - 6b) / 2, (2f - 6b) / 2, (3f - 6b) / 2, (4f - 6b) / 2\n" CASES DEFAULT);
}

/* Clang's A32 switch. */
A32 a32_offsets_from_the_table(int which) {
    __asm__("cmp r0, #3\n bhi 5f\n adr r2, 6f\n ldr r0, [r2, r0, lsl #2]\n add pc, r2, r0\n"
            OFFSETS(0) CASES DEFAULT);
}

/* GCC's position-independent A32 switch: a branch for each case, the default's first. */
A32 a32_branches(int which) {
    __asm__("cmp r0, #3\n addls pc, pc, r0, lsl #2\n b 5f\n b 1f\n b 2f\n b 3f\n b 4f\n" CASES DEFAULT);
}

/* A bound too wide for a compare's immediate is in a register; here it is narrow, and the form the same. */
THUMB bound_in_a_register(int which) {
    __asm__("movw r2, #3\n cmp r0, r2\n bhi 5f\n tbh [pc, r0, lsl #1]\n"
            "6: .short (1f - 6b) / 2, (2f - 6b) / 2, (3f - 6b) / 2, (4f - 6b) / 2\n" CASES DEFAULT);
}

/* GCC loads the bound before a branch over the literal pool, on each path that leads to the compare. */
A32 a32_bound_from_the_literal_pool(int which, int *output) {
    __asm__("cmp r1, #0\n beq 8f\n ldr r2, 7f\n b 9f\n7: .word 3\n8: ldr r2, 7b\n"
            "9: cmp r0, r2\n addls pc, pc, r0, lsl #2\n b 5f\n b 1f\n b 2f\n b 3f\n b 4f\n" CASES DEFAULT);
}

int _start(int which, int *output) {
    return offsets_from_the_table(which) + code_pointers(which) + default_in_an_it_block(which) +
           scheduled(which, output) + a32_offsets_from_the_table(which) + a32_branches(which) +
           bound_in_a_register(which) + a32_bound_from_the_literal_pool(which, output);
}
