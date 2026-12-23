#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/passed-args-arm.elf (a stripped, static A32 executable built for the hard-float ABI) from
# src/passed-args.cpp: parameters passed on in place, a result left in s0, and a code pointer table whose first bytes
# are printable (hence -Ttext). Needs LLVM's clang++ and ld.lld (Homebrew's llvm and lld); no sysroot. Prints the
# functions' addresses, which the tests name.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
unstripped=$(mktemp)
trap 'rm -f "$unstripped"' EXIT
"$llvm/clang++" --target=armv7a-linux-gnueabihf -marm -mno-movt -O2 -fno-pic -fno-exceptions -fno-rtti \
  -ffreestanding -nostdlib -static -fuse-ld=lld -Wl,-e,_start -Wl,-Ttext=0x414240 "-ffile-prefix-map=$PWD=." \
  -o "$unstripped" src/passed-args.cpp
"$llvm/llvm-nm" -C "$unstripped" | grep -E ' [TWVR] ' | sort
"$llvm/llvm-strip" --strip-all -o bin/passed-args-arm.elf "$unstripped"
python3 -I scrub-paths.py --check bin/passed-args-arm.elf
