#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/tail-calls-*.elf from src/tail-calls.c: functions that end in a jump to another one. Needs LLVM's clang
# and ld.lld (Homebrew's llvm and lld); no sysroot. Symbols are kept: the tests find functions by name.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
build() {
  local name=$1
  shift
  "$llvm/clang" -O2 "$@" -fno-pic -ffreestanding -nostdlib -static -fuse-ld=lld -Wl,-e,_start -Wl,--build-id=none \
    -fno-asynchronous-unwind-tables "-ffile-prefix-map=$PWD=." -o "bin/$name.elf" src/tail-calls.c
  python3 -I scrub-paths.py --check "bin/$name.elf"
}
build tail-calls-arm --target=armv7a-linux-gnueabihf -marm
build tail-calls-thumb --target=thumbv7em-none-eabi -mcpu=cortex-m4 -mfloat-abi=soft
build tail-calls-arm64 --target=aarch64-linux-gnu
build tail-calls-x64 --target=x86_64-linux-gnu
