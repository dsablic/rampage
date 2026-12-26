#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/relocated-tables-{thumb,arm,mips}.so, each with its symbols as bin/relocated-tables-*-symbols.so, from
# src/relocated-tables.c: ELF shared libraries (ARMv7 Thumb-2, ARMv5 A32, big-endian MIPS32) without unwind tables,
# where relocated data alone names most functions. Needs LLVM's clang and ld.lld (Homebrew's llvm and lld); no sysroot.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
build() {
  local name=bin/relocated-tables-$1
  shift
  "$llvm/clang" "$@" -O2 -fPIC -shared -ffreestanding -nostdlib -fuse-ld=lld -fvisibility=hidden \
    -fno-unwind-tables -fno-asynchronous-unwind-tables "-ffile-prefix-map=$PWD=." -o "$name-symbols.so" \
    src/relocated-tables.c
  "$llvm/llvm-strip" --strip-all -o "$name.so" "$name-symbols.so"
  python3 -I scrub-paths.py --check "$name.so" "$name-symbols.so"
}
build thumb --target=armv7-linux-gnueabihf -mthumb
build arm --target=armv5te-linux-gnueabi -marm
build mips --target=mips-linux-gnu -mips32r2
