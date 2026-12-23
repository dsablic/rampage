#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/stack-args-*.elf and bin/stack-args-win64.exe from src/stack-args.c: values at the bottom of a caller's
# frame that are no arguments, and real ones. Needs LLVM's clang, ld.lld and lld-link (Homebrew's llvm and lld); no
# sysroot. Symbols are kept: the tests find functions by name.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
build() {
  local name=$1
  shift
  "$llvm/clang" "$@" -O2 -ffreestanding -nostdlib -fuse-ld=lld -fno-asynchronous-unwind-tables \
    "-ffile-prefix-map=$PWD=." -o "bin/$name" src/stack-args.c
  python3 -I scrub-paths.py --check "bin/$name"
}
elf=(-fno-pic -static -Wl,-e,_start -Wl,--build-id=none)
build stack-args-arm.elf "${elf[@]}" --target=armv7a-linux-gnueabihf -marm
build stack-args-thumb.elf "${elf[@]}" --target=thumbv7em-none-eabihf -mcpu=cortex-m4
build stack-args-mips.elf "${elf[@]}" --target=mips-linux-gnu -mno-abicalls -G0
# MinGW's linker writes the symbols into the image.
build stack-args-win64.exe --target=x86_64-w64-windows-gnu -Wl,-e,_start -Wl,--no-insert-timestamp
