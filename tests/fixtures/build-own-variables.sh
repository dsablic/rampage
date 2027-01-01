#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/own-variables-{arm,arm64,riscv64}.elf from src/own-variables.c, whose code reaches its variables through
# the global offset table, and prints the addresses the tests use. Needs LLVM's clang and ld.lld; no sysroot.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
build() {
  "$llvm/clang" "${@:2}" -O1 -fPIC -fno-unwind-tables -fno-asynchronous-unwind-tables -ffreestanding -c \
    -o "$work/$1.o" src/own-variables.c
  "$llvm/ld.lld" -pie --no-relax --build-id=none -z relro -o "$work/$1.elf" "$work/$1.o"
  echo "$1"
  "$llvm/llvm-nm" "$work/$1.elf" | grep -E ' (step|name|counter|limit|label)$'
  "$llvm/llvm-strip" -o "bin/own-variables-$1.elf" "$work/$1.elf"
  python3 -I scrub-paths.py --check "bin/own-variables-$1.elf"
}
build arm --target=armv7-linux-gnueabihf -marm
build arm64 --target=aarch64-linux-gnu
build riscv64 --target=riscv64-linux-gnu -march=rv64gc -mno-relax
