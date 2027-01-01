#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/addresses-{x64,arm64,thumb}.elf from src/addresses.c, with symbols. Needs LLVM's clang and ld.lld;
# no sysroot.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
build() {
  "$llvm/clang" "${@:2}" -O1 -ffreestanding -fno-inline -fno-unwind-tables -fno-asynchronous-unwind-tables -nostdlib \
    -static -fuse-ld=lld -Wl,--build-id=none -o "bin/addresses-$1.elf" src/addresses.c
  python3 -I scrub-paths.py --check "bin/addresses-$1.elf"
}
build x64 --target=x86_64-linux-gnu
build arm64 --target=aarch64-linux-gnu
build thumb --target=armv7-linux-gnueabihf -mthumb
