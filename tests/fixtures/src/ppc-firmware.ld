/* SPDX-License-Identifier: Apache-2.0 */
/* Read-only data behind the code, in one segment, as GNU ld lays out a program. */
SECTIONS {
  . = 0x10000000 + SIZEOF_HEADERS;
  .dynsym : { *(.dynsym) }
  .gnu.hash : { *(.gnu.hash) }
  .hash : { *(.hash) }
  .dynstr : { *(.dynstr) }
  .text : { *(.text*) }
  .fini : { *(.fini) }
  .rodata : { *(.rodata*) }
  . = ALIGN(0x10000) + (. & 0xffff);
  .dynamic : { *(.dynamic) }
  .data : { *(.data*) *(.sdata*) }
  .bss : { *(.bss*) *(.sbss*) }
}
