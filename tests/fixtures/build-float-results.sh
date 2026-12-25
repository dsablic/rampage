#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/float-results-{arm,thumb}.elf from src/float-results.cpp: results left in s0 that callers only pass on to
# another call, for the hard-float ABI, as A32 and as Thumb-2 code. Needs LLVM's clang++ and ld.lld (Homebrew's llvm and
# lld); no sysroot: the library they import from is a stub built from the same source and thrown away. Symbols are kept:
# the tests find functions by name.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
build() {
  local name=float-results-$1
  shift
  local flags=("$@" --target=armv7a-linux-gnueabihf -O2 -ffreestanding -fno-builtin -fno-exceptions -fno-rtti
    -nostdlib -fuse-ld=lld "-ffile-prefix-map=$PWD=.")
  "$llvm/clang++" "${flags[@]}" -DMATH_LIBRARY -fPIC -shared -Wl,-soname,libm.so.6 -o "$work/libm.so" \
    src/float-results.cpp
  "$llvm/clang++" "${flags[@]}" -fno-pic -no-pie -Wl,-e,_start -Wl,--build-id=none -o "bin/$name.elf" \
    src/float-results.cpp "$work/libm.so"
  python3 -I scrub-paths.py --check "bin/$name.elf"
}
build arm -marm
build thumb -mthumb
