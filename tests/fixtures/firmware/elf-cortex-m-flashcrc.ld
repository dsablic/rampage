/* SPDX-License-Identifier: Apache-2.0 */
/* Layout of elf-cortex-m-flashcrc.c: 4 KiB flash at 0x08000000 holding the vector table and code, then the .data
   initial values (copied into SRAM by the boot code), and at 0x080003fc the CRC-32 of all flash before it. */
ENTRY(reset_handler)

MEMORY
{
  FLASH (rx)  : ORIGIN = 0x08000000, LENGTH = 4K
  SRAM  (rwx) : ORIGIN = 0x20000000, LENGTH = 20K
}

__stack_top = ORIGIN(SRAM) + LENGTH(SRAM);

SECTIONS
{
  .text 0x08000000 :
  {
    KEEP(*(.vectors))
    *(.text .text.*)
    *(.rodata .rodata.*)
    . = ALIGN(4);
  } > FLASH

  .data :
  {
    __data_start = .;
    *(.data .data.*)
    . = ALIGN(4);
    __data_end = .;
  } > SRAM AT > FLASH
  __data_load = LOADADDR(.data);

  .bss (NOLOAD) :
  {
    __bss_start = .;
    *(.bss .bss.* COMMON)
    . = ALIGN(4);
    __bss_end = .;
  } > SRAM

  .image_crc 0x080003fc :
  {
    KEEP(*(.image_crc))
  } > FLASH

  /DISCARD/ :
  {
    *(.ARM.exidx*) *(.comment)
  }
}
