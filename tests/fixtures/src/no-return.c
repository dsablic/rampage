// SPDX-License-Identifier: Apache-2.0
// Calls that do not return, and what lies behind them. Routines in assembly, as compilers lay such code out, for A32 and
// Thumb-2; built by build-no-return.sh against a stub library that stands in for libstdc++.

#ifdef __thumb__
#define MODE ".thumb\n"
#define FUNCTION(name) ".p2align 1\n.global " name "\n.type " name ", %function\n.thumb_func\n" name ":\n"
#define UNNAMED(name) ".p2align 2\n.thumb_func\n.L" name ":\n"
#define PADDING "nop\nnop\n"
#else
#define MODE ".arm\n"
#define FUNCTION(name) ".p2align 2\n.global " name "\n.type " name ", %function\n" name ":\n"
#define UNNAMED(name) ".p2align 2\n.L" name ":\n"
#define PADDING "nop\n"
#endif
#define END(name) ".size " name ", . - " name "\n"

__asm__(
    ".syntax unified\n.text\n" MODE

    // Leaves through a context loaded from memory, as an unwinder does. Nothing in it proves that it does not return.
    FUNCTION("resume")
    "ldr sp, [r0, #4]\n"
    "ldr r1, [r0]\n"
    "bx r1\n"
    END("resume")

    // The landing pad ends in a call of the C++ runtime; the next function follows at once.
    FUNCTION("guarded")
    "push {r4, lr}\n"
    "mov r4, r0\n"
    "bl work\n"
    "cmp r0, #0\n"
    "beq 1f\n"
    "mov r0, r4\n"
    "pop {r4, pc}\n"
    "1: mov r0, r4\n"
    "bl destroy\n"
    "bl __cxa_end_cleanup\n"
    END("guarded")

    FUNCTION("behind_guarded")
    "push {r4, lr}\n"
    "mov r4, r0\n"
    "1: mov r0, r4\n"
    "bl work\n"
    "cmp r0, #0\n"
    "bne 1b\n"
    "pop {r4, pc}\n"
    END("behind_guarded")

    // Two landing pads: the second lies behind the first one's end and jumps back into it.
    FUNCTION("two_pads")
    "push {r4, lr}\n"
    "mov r4, r0\n"
    "bl work\n"
    "cmp r0, #0\n"
    "beq 1f\n"
    "cmp r0, #1\n"
    "beq 2f\n"
    "pop {r4, pc}\n"
    "1: mov r0, r4\n"
    "bl destroy\n"
    "bl __cxa_end_cleanup\n"
    "2: add r0, r4, #4\n"
    "bl destroy\n"
    "b 1b\n"
    END("two_pads")

    // The same with a callee that only its name says does not return.
    FUNCTION("two_pads_resume")
    "push {r4, lr}\n"
    "mov r4, r0\n"
    "bl work\n"
    "cmp r0, #0\n"
    "beq 1f\n"
    "cmp r0, #1\n"
    "beq 2f\n"
    "pop {r4, pc}\n"
    "1: mov r0, r4\n"
    "bl resume\n"
    "2: add r0, r4, #4\n"
    "bl destroy\n"
    "b 1b\n"
    END("two_pads_resume")

    // Nothing is known of the callee, but behind padding lies a function without a name, and the frame is still there.
    FUNCTION("runs_into_function")
    "push {r4, lr}\n"
    "mov r4, r0\n"
    "bl work\n"
    "cmp r0, #0\n"
    "beq 1f\n"
    "pop {r4, pc}\n"
    "1: mov r0, r4\n"
    "bl resume\n"
    PADDING
    END("runs_into_function")

    UNNAMED("unnamed")
    "push {r4, lr}\n"
    "mov r4, r0\n"
    "1: mov r0, r4\n"
    "bl destroy\n"
    "mov r0, r4\n"
    "bl work\n"
    "cmp r0, #0\n"
    "bne 1b\n"
    "pop {r4, pc}\n"

    // Behind the call lies a constant the function loads.
    FUNCTION("runs_into_literal")
    "push {r4, lr}\n"
    "ldr r4, .Lliteral\n"
    "bl work\n"
    "cmp r0, #0\n"
    "beq 1f\n"
    "mov r0, r4\n"
    "pop {r4, pc}\n"
    ".p2align 2\n"
    "1: mov r0, r4\n"
    "nop\n"
    "bl resume\n"
    ".Lliteral: .word 0x12345678\n"
    END("runs_into_literal")

    // Startup code without a frame runs into the next function on purpose.
    FUNCTION("startup")
    "bl work\n"
    END("startup")

    FUNCTION("main_loop")
    "bl destroy\n"
    "b main_loop\n"
    END("main_loop")

    // The code behind the first call is called from elsewhere as well, but nothing says that a function starts there.
    FUNCTION("called_inside")
    "push {r4, lr}\n"
    "mov r4, r0\n"
    "bl work\n"
    ".Linside: mov r0, r4\n"
    "bl destroy\n"
    "pop {r4, pc}\n"
    END("called_inside")

    FUNCTION("_start")
    "bl guarded\n"
    "bl behind_guarded\n"
    "bl two_pads\n"
    "bl two_pads_resume\n"
    "bl runs_into_function\n"
    "bl .Lunnamed\n"
    "bl runs_into_literal\n"
    "bl called_inside\n"
    "bl .Linside\n"
    "bl main_loop\n"
    "b startup\n"
    END("_start"));
