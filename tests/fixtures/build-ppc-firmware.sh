#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/ppc-firmware.elf from src/ppc-firmware.c and src/ppc-firmware.ld: a 32-bit PowerPC program for an e500
# core. Needs LLVM's clang and ld.lld (Homebrew's llvm and lld); no sysroot.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
"$llvm/clang" --target=powerpc-linux-gnu -mcpu=e500 -mno-spe -O2 -ffreestanding -fno-builtin -nostdlib -fno-pic \
  -fuse-ld=lld -fno-asynchronous-unwind-tables "-ffile-prefix-map=$PWD=." -no-pie -Wl,-T,src/ppc-firmware.ld \
  -Wl,--no-rosegment -Wl,-e,_start -Wl,--build-id=none -Wl,--export-dynamic -o bin/ppc-firmware.elf src/ppc-firmware.c
python3 -I scrub-paths.py --check bin/ppc-firmware.elf
