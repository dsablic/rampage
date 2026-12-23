ENTRY(reset)
stack = 0x20001000;
SECTIONS {
  .text 0 : {
    KEEP(*(.vectors)) . = 0x100; *(.text.reset .text.fault .text.tick)
    . = 0x200; *(.text.set_clock) . = 0x300; *(.text.cmd_help) . = 0x340; *(.text.cmd_read) . = 0x380; *(.text.cmd_write)
    . = 0x400; *(.text.state_idle) . = 0x440; *(.text.state_run) . = 0x480; *(.text.state_stop)
    . = 0x500; *(.text.uart_open) . = 0x540; *(.text.uart_close) . = 0x580; *(.text.on_alarm)
    . = 0x600; *(.rodata.commands) . = 0x640; *(.rodata.states) . = 0x660; *(.rodata.uart) . = 0x680; *(.rodata.alarm)
    . = 0x700; *(.rodata.dividers) . = 0x740; *(.rodata.pins) . = 0x780; *(.rodata.limits) . = 0x800; *(.rodata .rodata.*) . = 0x900; *(.text.run)
  }
  .bss 0x20000000 : { *(.bss .bss.*) }
  /DISCARD/ : { *(.comment .note* .ARM.exidx*) }
}
