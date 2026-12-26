/* SPDX-License-Identifier: Apache-2.0 */
/* The ESP32 application of moved.c: as esp32.ld, with ESP-IDF's section of log strings that stay in the ELF
   (.flash.rodata_noload, past the flash data of the file) and code at 0x40206000, where a pointer to a function
   reads as text ("Ha @"). */
ENTRY(call_start_cpu0)

MEMORY
{
  iram0_0_seg (RX) : org = 0x40080000, len = 0x20000
  dram0_0_seg (RW) : org = 0x3ffb0000, len = 0x2c200
  drom0_0_seg (R)  : org = 0x3f400020, len = 0x3fffe0
  iram0_2_seg (RX) : org = 0x40200020, len = 0x1fffe0
}

PROVIDE(ets_printf = 0x40007d54);

SECTIONS
{
  .iram0.text : ALIGN(4) { *(.iram1.literal .iram1.text .iram1.*) } > iram0_0_seg
  .dram0.data : ALIGN(4) { *(.data .data.*) } > dram0_0_seg
  .dram0.bss (NOLOAD) : ALIGN(8) { *(.bss .bss.* COMMON) } > dram0_0_seg
  .flash.appdesc : ALIGN(0x10) { KEEP(*(.rodata_desc .rodata_desc.*)) } > drom0_0_seg
  .flash.rodata : ALIGN(0x10) { *(.rodata .rodata.*) } > drom0_0_seg
  .flash.rodata_noload (NOLOAD) : { *(.noload .noload.*) } > drom0_0_seg
  .flash.text : ALIGN(4)
  {
    . = 0x6000;
    *(.literal .literal.* .text .text.*)
  } > iram0_2_seg

  /DISCARD/ : { *(.comment) *(.xt.prop*) *(.xt.lit*) *(.note*) }
}
