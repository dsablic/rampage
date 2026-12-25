#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/constant-structures-*.elf from src/constant-structures.c: functions given the address of constant
# structures. Needs LLVM's clang and ld.lld (Homebrew's llvm and lld); no sysroot. Symbols are kept: the tests find
# functions by name. The 64-bit builds are position-independent, so their pointers lie in .data.rel.ro.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
build() {
  local name=$1
  shift
  "$llvm/clang" -Os "$@" -ffreestanding -nostdlib -fuse-ld=lld -Wl,-e,_start -Wl,--build-id=none \
    -fno-asynchronous-unwind-tables "-ffile-prefix-map=$PWD=." -o "bin/$name.elf" src/constant-structures.c
  python3 -I scrub-paths.py --check "bin/$name.elf"
}
build constant-structures-thumb --target=thumbv7em-none-eabihf -mcpu=cortex-m4 -static
build constant-structures-mips --target=mips-linux-gnu -mno-abicalls -fno-pic -G0 -static
build constant-structures-arm64 --target=aarch64-linux-gnu -fPIE -pie
build constant-structures-x64 --target=x86_64-linux-gnu -fPIE -pie
