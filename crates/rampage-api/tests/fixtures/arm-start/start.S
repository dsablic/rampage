	.syntax unified
	.arm
	.text
	.globl _start
	.type _start, %function
_start:
	mov fp, #0
	mov lr, #0
	pop {r1}
	mov r2, sp
	push {r2}
	push {r0}
	ldr ip, =0
	push {ip}
	ldr r0, =main
	ldr r3, =0
	bl __libc_start_main
	bl abort
	.ltorg
