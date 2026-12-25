#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/out-args-{arm,thumb}.elf from src/out-args.c: calls that pass the address of a local just stored through.
# Needs LLVM's clang and ld.lld (Homebrew's llvm and lld); no sysroot. Symbols are kept: the tests find functions by name.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
build() {
  local name=$1
  shift
  "$llvm/clang" "$@" --target=armv7a-linux-gnueabihf -fno-pic -ffreestanding -nostdlib -static -fuse-ld=lld \
    -Wl,-e,_start -Wl,--build-id=none "-ffile-prefix-map=$PWD=." -o "bin/$name.elf" src/out-args.c
  python3 -I scrub-paths.py --check "bin/$name.elf"
}
build out-args-arm -marm
build out-args-thumb -mthumb
