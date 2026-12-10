#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/ctor-classes-arm.elf: a stripped, static A32 executable whose constructors are reached only through a
# factory table and load their vtables from literal pools (see src/ctor-classes.cpp). Needs LLVM's clang++ and
# ld.lld (Homebrew's llvm and lld); no sysroot. Prints the constructors' addresses, which the tests name.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
unstripped=$(mktemp)
trap 'rm -f "$unstripped"' EXIT
"$llvm/clang++" --target=armv7a-linux-gnueabihf -marm -mno-movt -O2 -fno-pic -fno-exceptions -ffreestanding \
  -nostdlib -static -fuse-ld=lld -Wl,-e,_start "-ffile-prefix-map=$PWD=." -o "$unstripped" src/ctor-classes.cpp
"$llvm/llvm-nm" -C "$unstripped" | grep -E ' W .*::(Node|Timer|OneShot|Buffer|Latch|Counter)\(' | sort
"$llvm/llvm-strip" --strip-all -o bin/ctor-classes-arm.elf "$unstripped"
python3 -I scrub-paths.py --check bin/ctor-classes-arm.elf
