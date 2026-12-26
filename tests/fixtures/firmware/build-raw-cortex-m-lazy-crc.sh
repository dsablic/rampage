#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuild raw-cortex-m-lazy-crc.bin (a flash image at 0x08000000) and its ELF, the truth, from
# raw-cortex-m-lazy-crc.c. Needs LLVM with lld (${LLVM:-/opt/homebrew/opt/llvm/bin}).
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
cat > "$scratch/lazy.ld" <<'LD'
ENTRY(reset_handler)
MEMORY { FLASH (rx) : ORIGIN = 0x08000000, LENGTH = 4K  SRAM (rwx) : ORIGIN = 0x20000000, LENGTH = 4K }
__stack_top = ORIGIN(SRAM) + LENGTH(SRAM);
SECTIONS
{
  .text : { KEEP(*(.vectors)) *(.text .text.*) *(.rodata .rodata.*) } > FLASH
  .ram (NOLOAD) : { *(.ram .ram.*) } > SRAM
  /DISCARD/ : { *(.ARM.exidx*) *(.comment) }
}
LD
"$llvm/clang" --target=thumbv7m-none-eabi -Os -g0 -ffreestanding -nostdlib -fno-unwind-tables -fuse-ld=lld \
  -Wl,--build-id=none -Wl,-T,"$scratch/lazy.ld" -o raw-cortex-m-lazy-crc.elf raw-cortex-m-lazy-crc.c
"$llvm/llvm-objcopy" -O binary -j .text raw-cortex-m-lazy-crc.elf raw-cortex-m-lazy-crc.bin
chmod -x raw-cortex-m-lazy-crc.bin
python3 -I ../scrub-paths.py --check raw-cortex-m-lazy-crc.elf
