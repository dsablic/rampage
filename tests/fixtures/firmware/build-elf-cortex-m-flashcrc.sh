#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuild elf-cortex-m-flashcrc.elf (see elf-cortex-m-flashcrc.c): link it with placeholder check values, then write the
# configuration block's CRC-32 into .data and the CRC-32 of the flash image (sections at their load addresses, gaps
# 0xff) into .image_crc. Needs zig, ld.lld, llvm-objcopy and python3.
set -euo pipefail
cd "$(dirname "$0")"
zig version
ld.lld --version
set -x
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
name=elf-cortex-m-flashcrc
# -Os: at -O1/-O2 LLVM turns the bitwise CRC loop into table lookups.
zig cc -target thumb-freestanding-eabi -mcpu=cortex_m3 -Os -g0 -ffreestanding \
  -fno-unwind-tables -fno-asynchronous-unwind-tables -c -o "$scratch/$name.o" "$name.c"
ld.lld --build-id=none --nmagic -e reset_handler -T "$name.ld" -o "$name.elf" "$scratch/$name.o"
llvm-objcopy -O binary -j .data "$name.elf" "$scratch/data.bin"
python3 -I -c '
import struct, sys, zlib
data = open(sys.argv[1], "rb").read()
assert data[:4] == b"\x5a" * 4 and len(data) == 68, data
open(sys.argv[2], "wb").write(struct.pack("<I", zlib.crc32(data[4:])) + data[4:])
' "$scratch/data.bin" "$scratch/data-crc.bin"
llvm-objcopy --update-section .data="$scratch/data-crc.bin" "$name.elf"
llvm-objcopy -O binary --gap-fill 0xff -R .image_crc --pad-to 0x080003fc "$name.elf" "$scratch/flash.bin"
python3 -I -c '
import struct, sys, zlib
flash = open(sys.argv[1], "rb").read()
assert len(flash) == 0x3fc, len(flash)
open(sys.argv[2], "wb").write(struct.pack("<I", zlib.crc32(flash)))
' "$scratch/flash.bin" "$scratch/image-crc.bin"
llvm-objcopy --update-section .image_crc="$scratch/image-crc.bin" "$name.elf"
