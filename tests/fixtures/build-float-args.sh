#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/float-args-arm.elf (a stripped, static A32 executable built for the hard-float ABI) from
# src/float-args.cpp: calls whose arguments are copies of callee-saved registers. Needs LLVM's clang++ and ld.lld
# (Homebrew's llvm and lld); no sysroot. Prints the functions' addresses, which the tests name.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
unstripped=$(mktemp)
trap 'rm -f "$unstripped"' EXIT
"$llvm/clang++" --target=armv7a-linux-gnueabihf -marm -mno-movt -O2 -fno-pic -fno-exceptions -ffreestanding \
  -nostdlib -static -fuse-ld=lld -Wl,-e,_start "-ffile-prefix-map=$PWD=." -o "$unstripped" src/float-args.cpp
"$llvm/llvm-nm" -C "$unstripped" | grep -E ' [TW] ' | sort
"$llvm/llvm-strip" --strip-all -o bin/float-args-arm.elf "$unstripped"
python3 -I scrub-paths.py --check bin/float-args-arm.elf
