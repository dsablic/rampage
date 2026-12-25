/* Cortex-M0 firmware linked at 0. */
ENTRY(Reset_Handler)
SECTIONS {
  .text 0 : { KEEP(*(.vectors)) *(.text .text.*) *(.rodata .rodata.*) }
  .bss 0x20000000 (NOLOAD) : { *(.bss .bss.* COMMON) }
  stack_top = 0x20001000;
  /DISCARD/ : { *(.ARM.exidx*) *(.comment) }
}
