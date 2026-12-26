#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/arm-switches.elf from src/arm-switches.c: a static ARMv7 executable, Thumb-2 and A32, with symbols. Needs
# LLVM's clang and ld.lld (Homebrew's llvm and lld); no sysroot.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
"$llvm/clang" --target=armv7-linux-gnueabihf -mthumb -O2 -static -ffreestanding -nostdlib -fuse-ld=lld \
  -fno-unwind-tables -fno-asynchronous-unwind-tables "-ffile-prefix-map=$PWD=." -o bin/arm-switches.elf \
  src/arm-switches.c
python3 -I scrub-paths.py --check bin/arm-switches.elf
