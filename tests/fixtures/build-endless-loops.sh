#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/endless-loops-{x64,arm64,thumb}.elf from src/endless-loops.c, with symbols. Needs LLVM's clang and ld.lld;
# no sysroot.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
build() {
  "$llvm/clang" "${@:2}" -O1 -ffreestanding -fno-inline -fno-unwind-tables -fno-asynchronous-unwind-tables -nostdlib \
    -static -fuse-ld=lld -Wl,--build-id=none -o "bin/endless-loops-$1.elf" src/endless-loops.c
  python3 -I scrub-paths.py --check "bin/endless-loops-$1.elf"
}
build x64 --target=x86_64-linux-gnu
build arm64 --target=aarch64-linux-gnu
build thumb --target=armv7-linux-gnueabihf -mthumb
