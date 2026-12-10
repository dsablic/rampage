#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/startup-init-thumb.elf: a static Thumb executable with three .init_array constructors (one reaching
# a device path through a callee, one referencing no string) and a main whose callee references a path (see
# src/startup-init.c); and bin/startup-init-x64-pie.elf, the same as an x86-64 PIE, whose .init_array slots hold 0
# until R_X86_64_RELATIVE relocations fill them. Symbols are kept. Needs LLVM's clang and ld.lld (Homebrew's llvm
# and lld); no sysroot.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
"$llvm/clang" --target=armv7a-linux-gnueabihf -mthumb -O2 -fno-pic -ffreestanding -nostdlib -static \
  -fuse-ld=lld -Wl,-e,_start "-ffile-prefix-map=$PWD=." -o bin/startup-init-thumb.elf src/startup-init.c
"$llvm/clang" --target=x86_64-linux-gnu -O2 -fPIE -ffreestanding -nostdlib -pie -fuse-ld=lld -Wl,-e,_start \
  "-ffile-prefix-map=$PWD=." -o bin/startup-init-x64-pie.elf src/startup-init.c
python3 -I scrub-paths.py --check bin/startup-init-thumb.elf bin/startup-init-x64-pie.elf
