#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/pop-return-{arm,thumb}.elf from src/pop-return.c: returns through a predicated load into pc. Needs
# LLVM's clang and ld.lld (Homebrew's llvm and lld); no sysroot. Symbols are kept: the tests find functions by name.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
build() {
  local name=$1
  shift
  "$llvm/clang" "$@" --target=armv7a-linux-gnueabihf -fno-pic -ffreestanding -nostdlib -static -fuse-ld=lld \
    -Wl,-e,_start -Wl,--build-id=none "-ffile-prefix-map=$PWD=." -o "bin/$name.elf" src/pop-return.c
  python3 -I scrub-paths.py --check "bin/$name.elf"
}
build pop-return-arm -marm
build pop-return-thumb -mthumb
