/* SPDX-License-Identifier: Apache-2.0 */
/* Windowed code (the ESP32's ABI) for function discovery: calls that do not come back, though their callee ends in a
   return (it resumes another frame, as longjmp does), with zeros after them up to the next function or to more code of
   their own. Read as instructions, the zeros reach across what follows. */
  .section .text, "ax"
  .begin no-transform
  .align 4
  .global start
  .type start, @function
start:
  entry a1, 32
  movi.n a10, 5
  call8 checked
  call8 joined
  call8 restart
  .byte 0, 0
  .align 4
  .size start, . - start

  .global resume
  .type resume, @function
resume:
  entry a1, 32
  mov.n a1, a2
  retw.n
  .align 4
  .size resume, . - resume

  /* Its last call is followed by one zero and joined(), whose two jumps to one place checked() must not share. */
  .global checked
  .type checked, @function
checked:
  entry a1, 32
  beqz.n a2, 1f
  retw.n
1:
  mov.n a10, a2
  call8 resume
  .byte 0, 0
  .align 4
  .size checked, . - checked

  .global joined
  .type joined, @function
joined:
  entry a1, 32
  beqi a2, 3, 2f
  bnez.n a2, 1f
  movi.n a2, 7
  j 3f
1:
  movi a2, 257
  j 3f
2:
  movi a2, 259
3:
  retw.n
  .align 4
  .size joined, . - joined

  /* Nothing but its prologue shows this one, and the call it ends in. */
  .global restart
  .type restart, @function
restart:
  entry a1, 32
  call8 resume
  .byte 0, 0
  .align 4
  .size restart, . - restart

  .global last
  .type last, @function
last:
  entry a1, 32
  movi.n a2, 1
  retw.n
  .size last, . - last
  .end no-transform
