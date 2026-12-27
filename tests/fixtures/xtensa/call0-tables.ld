/* SPDX-License-Identifier: Apache-2.0 */
/* call0-tables.c as an ESP8266 application: data in DRAM, code and constant tables in flash (IROM). */
ENTRY(call_user_start)

MEMORY
{
  dram0_0_seg (RW) : org = 0x3ffe8000, len = 0x14000
  irom0_0_seg (RX) : org = 0x40201010, len = 0xfeff0
}

SECTIONS
{
  .bss (NOLOAD) : { *(.bss .bss.* COMMON) } > dram0_0_seg
  .irom0.text : { *(.text .text.*) } > irom0_0_seg
  .irom0.tables 0x40288000 : { *(.tables.commands) *(.tables.texts) *(.tables.records) } > irom0_0_seg
  /DISCARD/ : { *(.comment) *(.xt.prop*) *(.xt.lit*) *(.note*) }
}
