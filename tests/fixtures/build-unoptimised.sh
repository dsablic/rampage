#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuild bin/unoptimised-{aarch64,arm,mips,mips64,x86,x86_64,riscv64,ppc,ppc64le}.elf, C compiled at -O0, and stripped
# copies. Needs LLVM's clang, llvm-strip and ld.lld.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
build() {
  "$llvm/clang" "${@:2}" -O0 -ffreestanding -nostdlib -static -fuse-ld=lld -g0 -fno-ident \
    -fno-asynchronous-unwind-tables -fno-unwind-tables -Wl,--build-id=none,-z,max-page-size=4096,-e,_start \
    -o "bin/unoptimised-$1.elf" src/unoptimised.c
  "$llvm/llvm-strip" -s -o "bin/unoptimised-$1-stripped.elf" "bin/unoptimised-$1.elf"
}
build aarch64 --target=aarch64-linux-gnu
build arm --target=armv7a-linux-gnueabi -marm -mfloat-abi=soft
build mips --target=mips-linux-gnu -mips32r2 -msoft-float
build mips64 --target=mips64-linux-gnuabi64 -mips64r2 -msoft-float
build x86 --target=i686-linux-gnu
build x86_64 --target=x86_64-linux-gnu
build riscv64 --target=riscv64-linux-gnu -march=rv64gc -mabi=lp64d
build ppc --target=powerpc-linux-gnu
build ppc64le --target=powerpc64le-linux-gnu
