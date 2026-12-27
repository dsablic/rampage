#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds update-v{1,2}-x64.elf, two stripped versions of update.c, and update-v{1,2}-x64-sym.elf, the same with their
# symbols, which say what each function is. Needs LLVM's clang, ld.lld and llvm-strip (Homebrew's llvm and lld).
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
for version in 1 2; do
  out="update-v$version-x64"
  "$llvm/clang" --target=x86_64-linux-gnu "-DVERSION=$version" -O2 -fno-pic -ffreestanding -nostdlib -static \
    -fasynchronous-unwind-tables -fuse-ld=lld -Wl,-e,_start -Wl,--eh-frame-hdr -Wl,--build-id=none \
    "-ffile-prefix-map=$PWD=." -o "$out-sym.elf" update.c
  "$llvm/llvm-strip" --strip-all -o "$out.elf" "$out-sym.elf"
  python3 -I ../../../../tests/fixtures/scrub-paths.py --check "$out-sym.elf" "$out.elf"
done
