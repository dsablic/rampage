#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/format-args-*.elf from src/format-args-linux.c: calls with a format string in position-independent
# programs for Linux. Needs LLVM's clang and ld.lld (Homebrew's llvm and lld); no sysroot: the library they import from
# is a stub built from the same source and thrown away. Symbols are kept: the tests find functions by name.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
build() {
  local name=format-args-$1
  shift
  local flags=(-fPIC "$@" -O2 -ffreestanding -fno-builtin -nostdlib -fuse-ld=lld -fno-asynchronous-unwind-tables
    "-ffile-prefix-map=$PWD=.")
  "$llvm/clang" "${flags[@]}" -DSUPPORT_LIBRARY -shared -Wl,-soname,libc.so.6 -o "$work/libc.so" src/format-args-linux.c
  "$llvm/clang" "${flags[@]}" -pie -Wl,-e,_start -Wl,--build-id=none -o "bin/$name.elf" src/format-args-linux.c \
    "$work/libc.so"
  python3 -I scrub-paths.py --check "bin/$name.elf"
}
build arm --target=armv7a-linux-gnueabihf -marm
build mips --target=mipsel-linux-gnu -mabicalls -msoft-float
build x86 --target=i386-linux-gnu
build x64 --target=x86_64-linux-gnu
build arm64 --target=aarch64-linux-gnu
build mips64 --target=mips64-linux-gnuabi64 -DMANY_ARGUMENTS
build mips64el --target=mips64el-linux-gnuabi64 -DMANY_ARGUMENTS
build ppc64le --target=powerpc64le-linux-gnu -DMANY_ARGUMENTS
build riscv32 --target=riscv32-linux-gnu -march=rv32gc -mabi=ilp32d -mno-relax -DMANY_ARGUMENTS
build riscv64 --target=riscv64-linux-gnu -march=rv64gc -mabi=lp64d -mno-relax -DMANY_ARGUMENTS
# LLD's stubs go with the small model (-fpic) only.
build ppc --target=powerpc-linux-gnu -msecure-plt -fpic -DMANY_ARGUMENTS
build ppc-soft --target=powerpc-linux-gnu -msecure-plt -fpic -msoft-float -DMANY_ARGUMENTS
