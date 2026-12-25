#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/double-args-{arm,thumb,m4}.elf from src/double-args.cpp: doubles passed in d0 to d7, for the hard-float
# ABI, as A32 code, as Thumb-2 code, and for a Cortex-M4F, whose FPU has no doubles: code for it moves their halves.
# Needs LLVM's clang++ and ld.lld (Homebrew's llvm and lld); no sysroot: the library they import from is a stub built
# from the same source and thrown away. Symbols are kept: the tests find functions by name.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
build() {
  local name=double-args-$1
  shift
  local flags=("$@" -O2 -ffreestanding -fno-builtin -fno-exceptions -fno-rtti -nostdlib -fuse-ld=lld
    "-ffile-prefix-map=$PWD=.")
  "$llvm/clang++" "${flags[@]}" -DSUPPORT_LIBRARY -fPIC -shared -Wl,-soname,libm.so.6 -o "$work/libm.so" \
    src/double-args.cpp
  "$llvm/clang++" "${flags[@]}" -fno-pic -no-pie -Wl,-e,_start -Wl,--build-id=none -o "bin/$name.elf" \
    src/double-args.cpp "$work/libm.so"
  python3 -I scrub-paths.py --check "bin/$name.elf"
}
build arm --target=armv7a-linux-gnueabihf -marm
build thumb --target=armv7a-linux-gnueabihf -mthumb
build m4 --target=thumbv7em-linux-gnueabihf -mcpu=cortex-m4 -mfpu=fpv4-sp-d16
