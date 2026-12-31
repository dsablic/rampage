# A program whose functions load the address of the one they call in two blocks and call it in a third, where the paths
# join, as GCC does with the load in a branch's delay slot. Built for MIPS o32 and n64 by build-joined-calls.sh.
#if _MIPS_SIM == _ABI64
#define LOAD ld
#define EXIT 5058
#define GLOBAL_POINTER .cpsetup $25, $2, 0b
#else
#define LOAD lw
#define EXIT 4001
#define GLOBAL_POINTER .cpload $25
#endif
    .set noreorder
    .text
    .globl __start
    .globl leave
    .globl stop
    .globl count
    .hidden leave
    .hidden stop
    .hidden count

    .ent __start
__start:
0:  GLOBAL_POINTER
    LOAD $25, %call16(leave)($28)
    jalr $25
    li $4, 1
    .end __start

# Never returns, as the function it calls does not.
    .ent leave
leave:
0:  GLOBAL_POINTER
    beqz $4, 1f
    LOAD $25, %call16(stop)($28)
    li $4, 3
    LOAD $25, %call16(stop)($28)
1:  jalr $25
    nop
    .end leave

# Behind the call: no part of the function before.
    .ent count
count:
    jr $31
    addiu $2, $4, 1
    .end count

    .ent stop
stop:
    li $2, EXIT
    syscall
    teq $0, $0
    .end stop
