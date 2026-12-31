# SPDX-License-Identifier: Apache-2.0
# A big-endian PowerPC64 program with the function descriptors of the ELFv1 ABI, laid out as GNU ld does. LLD links no
# objects of that ABI, so the descriptors, the import slots of three words and the stubs are written out here.
  .abiversion 2
  .text
  .p2align 5
signal_stub:                    # The slot is far from r2
  std 2, 40(1)
  addis 11, 2, signal_slot@toc@ha
  ld 12, signal_slot@toc@l(11)
  mtctr 12
  ld 2, signal_slot@toc@l+8(11)
  bctr
  .p2align 5
exit_stub:                      # and near it
  std 2, 40(1)
  ld 12, exit_slot@toc(2)
  mtctr 12
  ld 2, exit_slot@toc+8(2)
  bctr
  .p2align 5
.L_start:
  mflr 0
  std 0, 16(1)
  stdu 1, -112(1)
  addis 4, 2, on_signal@toc@ha
  addi 4, 4, on_signal@toc@l
  li 3, 2
  bl signal_stub
  ld 2, 40(1)
  li 3, 0
  bl exit_stub
  ld 2, 40(1)
  .p2align 4
.Lon_signal:                    # Only its descriptor leads here
  addis 9, 2, caught@toc@ha
  stw 3, caught@toc@l(9)
  blr

  .section .opd, "aw", @progbits
  .p2align 3
  .globl _start
  .type _start, @function
_start:
  .quad .L_start, .TOC., 0
  .type on_signal, @function
on_signal:
  .quad .Lon_signal, .TOC., 0

  .data
  .p2align 3
signal_slot:
  .quad signal, 0, 0
caught:
  .long 0
  .section .toc, "aw", @progbits
  .p2align 3
exit_slot:
  .quad _exit, 0, 0
  .section .note.GNU-stack, "", @progbits
