SECTIONS { . = 0x100000; .text : { *(.text .text.*) *(.rodata .rodata.*) } .data : { *(.data .data.*) } /DISCARD/ : { *(.eh_frame .comment .note*) } }
