#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/call-args-*.elf from src/call-args.c: calls whose arguments only the callee's code tells, results in two
# registers, and tables that read as text (hence -Ttext). Needs LLVM's clang and ld.lld (Homebrew's llvm and lld); no
# sysroot. Symbols are kept: the tests find functions by name.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
build() {
  local name=$1
  shift
  "$llvm/clang" "$@" -O2 -fno-pic -ffreestanding -nostdlib -static -fuse-ld=lld -Wl,-e,_start -Wl,-Ttext=0x414240 \
    -Wl,--build-id=none -fno-asynchronous-unwind-tables "-ffile-prefix-map=$PWD=." -o "bin/call-args-$name.elf" \
    src/call-args.c
  python3 -I scrub-paths.py --check "bin/call-args-$name.elf"
}
build arm --target=armv7a-linux-gnueabihf -marm -mno-movt
build thumb --target=thumbv7em-none-eabihf -mcpu=cortex-m4
build arm64 --target=aarch64-linux-gnu
build x64 --target=x86_64-linux-gnu
build mips --target=mips-linux-gnu -mno-abicalls -G0
