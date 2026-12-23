SECTIONS {
  . = SIZEOF_HEADERS;
  .dynsym : { *(.dynsym) } .dynstr : { *(.dynstr) } .hash : { *(.hash) } .rela.dyn : { *(.rela.dyn) } .rela.plt : { *(.rela.plt) }
  . = 0x3000; .low : { *(.data.pad) } .dynamic : { *(.dynamic) }
  . = 0x11000; .text : { *(.text.big) *(.text .text.*) } .plt : { *(.plt) }
  . = 0x12040; .data : { *(.data.words) *(.data .data.*) } .got : { *(.got) } .got.plt : { *(.got.plt) }
  /DISCARD/ : { *(.eh_frame .comment .note*) }
}
