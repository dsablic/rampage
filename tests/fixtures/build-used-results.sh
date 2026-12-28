#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuild bin/used-results-{x86_64,aarch64,arm,mips}.elf. Needs LLVM's clang and ld.lld.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
build() {
  "$llvm/clang" "${@:2}" -O2 -ffreestanding -nostdlib -static -fuse-ld=lld -g0 -fno-ident \
    -fno-asynchronous-unwind-tables -fno-unwind-tables -Wl,--build-id=none,-z,max-page-size=4096,-e,_start \
    -o "bin/used-results-$1.elf" src/used-results.c
}
build x86_64 --target=x86_64-linux-gnu
build aarch64 --target=aarch64-linux-gnu
build arm --target=armv7a-linux-gnueabi -marm -mfloat-abi=soft
build mips --target=mips-linux-gnu -mips32r2 -msoft-float -mno-abicalls -fno-pic
