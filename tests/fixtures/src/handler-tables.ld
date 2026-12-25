/* Code at 0; `DATA_IN_TEXT` puts the read-only data into the code section, as many embedded scripts do. */
ENTRY(_start)
SECTIONS {
  stack_top = 0x20001000;
  .text 0 : { KEEP(*(.vectors)) *(.text .text.*) *(READ_ONLY_DATA) . = ALIGN(4); }
  .rodata : { *(.rodata .rodata.*) . = ALIGN(4); }
  .init_array : { __init_array_start = .; KEEP(*(.init_array*)) __init_array_end = .; }
  .data 0x20000000 : { *(.data .data.*) }
  .bss : { *(.bss .bss.*) }
  /DISCARD/ : { *(.ARM.exidx* .comment .note*) }
}
