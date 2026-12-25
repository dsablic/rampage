#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/slow-functions-x64.elf from src/slow-functions.c. Needs LLVM's clang and ld.lld (Homebrew's llvm and
# lld); no sysroot. Symbols are kept: the tests find functions by name.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
"$llvm/clang" --target=x86_64-linux-gnu -O2 -ffreestanding -fno-builtin -fno-stack-protector -nostdlib -static \
  -fuse-ld=lld "-ffile-prefix-map=$PWD=." -Wl,-e,_start -Wl,--build-id=none -o bin/slow-functions-x64.elf \
  src/slow-functions.c
python3 -I scrub-paths.py --check bin/slow-functions-x64.elf
