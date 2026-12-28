#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuild bin/static-got-{mips,mips64el}.elf. Needs LLVM's clang and ld.lld.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
for arch in mips mips64el; do
  "$llvm/clang" --target=$arch-linux-gnu -O1 -fPIC -ffreestanding -nostdlib -static -fuse-ld=lld -g0 -fno-ident \
    -fno-asynchronous-unwind-tables -fno-unwind-tables -Wl,--build-id=none,-z,max-page-size=4096,-e,__start \
    -o "bin/static-got-$arch.elf" src/static-got.c
done
