#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/own-calls-x64.so and bin/own-calls-mips.so (stripped ELF shared libraries; the latter big-endian MIPS32)
# from src/own-calls.c: calls of functions the library exports itself, through PLT stubs and the global offset table.
# Needs LLVM's clang and ld.lld (Homebrew's llvm and lld); no sysroot. Prints the addresses of the functions.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
unstripped=$(mktemp)
trap 'rm -f "$unstripped"' EXIT
build() {
  local name=$1
  shift
  "$llvm/clang" "$@" -O2 -fPIC -shared -ffreestanding -nostdlib -fuse-ld=lld "-ffile-prefix-map=$PWD=." \
    -o "$unstripped" src/own-calls.c
  echo "$name"
  "$llvm/llvm-nm" "$unstripped" | grep -E ' [Tt] ' | sort
  "$llvm/llvm-strip" --strip-all -o "bin/$name" "$unstripped"
  python3 -I scrub-paths.py --check "bin/$name"
}
build own-calls-x64.so --target=x86_64-linux-gnu
# clang makes MIPS tail calls only when told to, GCC by default; the linker would make a jump through $t9 a direct one.
build own-calls-mips.so --target=mips-linux-gnu -mips32r2 -mllvm -mips-tail-calls=1 -mno-relax-pic-calls
