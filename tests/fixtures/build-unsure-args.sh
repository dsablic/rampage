#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/unsure-args-*.elf and, without optimisation and so with frame pointers, bin/frame-args-*.elf from
# src/unsure-args.c: registers a callee only seems to read as parameters. Needs LLVM's clang and ld.lld (Homebrew's llvm
# and lld); no sysroot. Symbols are kept: the tests find functions by name.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
build() {
  local name=$1
  shift
  "$llvm/clang" "$@" -fno-pic -ffreestanding -nostdlib -static -fuse-ld=lld -Wl,-e,_start -Wl,--build-id=none \
    -fno-asynchronous-unwind-tables "-ffile-prefix-map=$PWD=." -o "bin/$name.elf" src/unsure-args.c
  python3 -I scrub-paths.py --check "bin/$name.elf"
}
arm=(--target=armv7a-linux-gnueabihf -marm)
mips=(-mno-abicalls -G0)
build unsure-args-arm -O2 "${arm[@]}"
build unsure-args-arm64 -O2 --target=aarch64-linux-gnu
build unsure-args-x64 -O2 --target=x86_64-linux-gnu
build unsure-args-mips -O2 --target=mips-linux-gnu "${mips[@]}"
build frame-args-arm -O0 "${arm[@]}"
build frame-args-arm64 -O0 --target=aarch64-linux-gnu
build frame-args-x64 -O0 --target=x86_64-linux-gnu
build frame-args-mips -O0 --target=mips-linux-gnu "${mips[@]}"
build frame-args-mips64 -O0 --target=mips64-linux-gnuabi64 "${mips[@]}"
build frame-args-riscv64 -O0 --target=riscv64-linux-gnu -mno-relax
build frame-args-ppc -O0 --target=powerpc-linux-gnu
