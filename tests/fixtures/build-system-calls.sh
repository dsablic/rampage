#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuild bin/system-calls-*.elf, static Linux programs without a libc that call the kernel themselves.
# Needs LLVM's clang and ld.lld.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
build() {
  name=$1
  shift
  "$llvm/clang" "$@" -O2 -fno-pic -ffreestanding -fomit-frame-pointer -nostdlib -static -fuse-ld=lld -g0 -fno-ident \
    -fno-asynchronous-unwind-tables -fno-stack-protector \
    -Wl,--build-id=none,-z,max-page-size=4096,-e,_start -o "bin/system-calls-$name.elf" src/system-calls.c
}
build x86_64 --target=x86_64-linux-gnu
build x86 --target=i686-linux-gnu
build aarch64 --target=aarch64-linux-gnu
build arm --target=arm-linux-gnueabi -marm -march=armv7-a
build thumb --target=arm-linux-gnueabi -mthumb -march=armv7-a
build mips --target=mips-linux-gnu -mips32r2 -msoft-float -mno-abicalls -G0
build riscv64 --target=riscv64-linux-gnu -march=rv64gc -mabi=lp64d -mno-relax
