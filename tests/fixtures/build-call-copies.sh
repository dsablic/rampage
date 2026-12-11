#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/call-copies-mips.elf (big-endian MIPS32, non-PIC) and bin/call-copies-arm.elf (A32, hard-float), both
# stripped and static, from src/call-copies.c: call arguments that are register copies made earlier, across a call
# delay slot and across branches. Needs LLVM's clang and ld.lld (Homebrew's llvm and lld); no sysroot. Prints the
# functions' addresses, which the tests name.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
unstripped=$(mktemp)
trap 'rm -f "$unstripped"' EXIT
build() {
  local output=$1
  shift
  "$llvm/clang" "$@" -O2 -fno-pic -ffreestanding -nostdlib -static -fuse-ld=lld -Wl,-e,_start \
    "-ffile-prefix-map=$PWD=." -o "$unstripped" src/call-copies.c
  echo "$output:"
  "$llvm/llvm-nm" "$unstripped" | grep -E ' T ' | sort
  "$llvm/llvm-strip" --strip-all -o "$output" "$unstripped"
  python3 -I scrub-paths.py --check "$output"
}
build bin/call-copies-mips.elf --target=mips-linux-gnu -mno-abicalls
build bin/call-copies-arm.elf --target=armv7a-linux-gnueabihf -marm -mno-movt
