#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/math-args-{arm,arm-soft,arm64,x64,x86,mips-soft}.elf from src/math-args.c: calls of imported math
# functions. Needs LLVM's clang and ld.lld (Homebrew's llvm and lld); no sysroot: the library they import from is a stub
# built from the same source and thrown away. Symbols are kept: the tests find functions by name.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
build() {
  local name=math-args-$1
  shift
  local flags=("$@" -O2 -ffreestanding -fno-builtin -nostdlib -fuse-ld=lld "-ffile-prefix-map=$PWD=.")
  "$llvm/clang" "${flags[@]}" -DMATH_LIBRARY -fPIC -shared -Wl,-soname,libm.so.6 -o "$work/libm.so" src/math-args.c
  "$llvm/clang" "${flags[@]}" -fPIE -pie -Wl,-e,_start -Wl,--build-id=none -o "bin/$name.elf" src/math-args.c \
    "$work/libm.so"
  python3 -I scrub-paths.py --check "bin/$name.elf"
}
build arm --target=armv7a-linux-gnueabihf
build arm-soft --target=armv7a-linux-gnueabi -mfloat-abi=softfp -mfpu=vfpv3
build arm64 --target=aarch64-linux-gnu
build x64 --target=x86_64-linux-gnu
build x86 --target=i686-linux-gnu -msse2
build mips-soft --target=mips-linux-gnu -mips32r2 -msoft-float
