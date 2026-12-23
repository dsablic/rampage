ENTRY(_start)
SECTIONS {
  .text 0x100000 : {
    *(.text._start) . = 0x100100; *(.text.call_open) . = 0x100120; *(.text.call_close) . = 0x100140; *(.text.call_read)
    . = 0x100160; *(.text.start) . = 0x100180; *(.text.stop)
    . = 0x100200; *(.rodata.calls) . = 0x100280; *(.rodata.methods) . = 0x100300; *(.rodata .rodata.*) *(.text .text.*)
  }
  .bss 0x110000 : { *(.bss .bss.*) }
  /DISCARD/ : { *(.eh_frame .comment .note* .ARM.exidx*) }
}
