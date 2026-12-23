ENTRY(reset)
SECTIONS {
  .text 0x08000000 : { *(.text.0vectors) *(.text.1commands) *(.text .text.*) }
  .bss 0x20000000 : { *(.bss .bss.*) }
  /DISCARD/ : { *(.comment .note* .ARM.exidx*) }
}
