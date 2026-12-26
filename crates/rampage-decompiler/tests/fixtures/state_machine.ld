/* SPDX-License-Identifier: Apache-2.0 */
SECTIONS {
  . = 0x1000;
  .text : { *(.text*) }
  . = 0x3000;
  .rodata : { *(.rodata*) }
  /DISCARD/ : { *(.eh_frame*) *(.comment) *(.note*) *(.llvm_addrsig) }
}
