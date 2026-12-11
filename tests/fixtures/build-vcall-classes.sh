#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/vcall-classes-arm.elf (a stripped, static A32 executable built for the hard-float ABI),
# bin/vcall-classes-x64.elf and bin/vcall-classes-arm64.elf from src/vcall-classes.cpp: a constructor taking floats,
# a call through this's vtable and field getters and setters. Needs LLVM's clang++ and ld.lld (Homebrew's llvm and
# lld); no sysroot. Prints each build's functions' addresses, which the tests name.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
unstripped=$(mktemp)
trap 'rm -f "$unstripped"' EXIT
build() {
  local output=$1
  shift
  "$llvm/clang++" "$@" -O2 -fno-pic -fno-exceptions -ffreestanding -nostdlib -static -fuse-ld=lld -Wl,-e,_start \
    "-ffile-prefix-map=$PWD=." -o "$unstripped" src/vcall-classes.cpp
  echo "$output:"
  "$llvm/llvm-nm" -C "$unstripped" | grep -E ' [TW] (round_up|_start|Stage::|Smooth::)' | sort
  "$llvm/llvm-strip" --strip-all -o "$output" "$unstripped"
  python3 -I scrub-paths.py --check "$output"
}
build bin/vcall-classes-arm.elf --target=armv7a-linux-gnueabihf -marm -mno-movt
# The same A32 build with its symbol table (vtable and method symbols), for vtable sources found both by RTTI and by
# symbol.
cp "$unstripped" bin/vcall-classes-arm-symbols.elf
python3 -I scrub-paths.py --check bin/vcall-classes-arm-symbols.elf
build bin/vcall-classes-x64.elf --target=x86_64-linux-gnu -fno-stack-protector
build bin/vcall-classes-arm64.elf --target=aarch64-linux-gnu
