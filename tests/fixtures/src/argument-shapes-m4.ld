/* SPDX-License-Identifier: Apache-2.0
   The argument-scoring corpus as a Cortex-M image: the vector table first, code in flash, data in RAM. */
ENTRY(as_start)
SECTIONS {
    .vectors 0x08000000 : { KEEP(*(.vectors)) }
    .text : { *(.text*) }
    .rodata : { *(.rodata*) }
    .data 0x20000000 : { *(.data*) }
    .bss : { *(.bss*) *(COMMON) }
    /DISCARD/ : { *(.ARM.exidx*) *(.ARM.attributes) *(.comment) *(.note*) }
}
