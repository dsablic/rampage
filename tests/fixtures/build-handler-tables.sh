#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/handler-tables-*.elf from src/handler-tables.c: firmware linked at 0 whose functions only its data
# names. The M4 build keeps its read-only data in a section of its own, the M0 one inside the code section. Each is
# stored stripped, and with symbols (-symbols) as the tests' truth. Needs LLVM's clang and ld.lld (Homebrew's llvm
# and lld); no sysroot.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
build() {
  local name=$1 data=$2
  shift 2
  sed "s/READ_ONLY_DATA/$data/" src/handler-tables.ld >"$work/link.ld"
  "$llvm/clang" -Os "$@" -ffreestanding -fno-builtin -nostdlib -static -fuse-ld=lld -Wl,-T,"$work/link.ld" \
    -Wl,--build-id=none,-z,max-page-size=4 -fno-asynchronous-unwind-tables -fno-unwind-tables "-ffile-prefix-map=$PWD=." \
    -Wno-unused-parameter -o "bin/$name-symbols.elf" src/handler-tables.c
  "$llvm/llvm-strip" --strip-all "bin/$name-symbols.elf" -o "bin/$name.elf"
  python3 -I scrub-paths.py --check "bin/$name-symbols.elf"
  python3 -I scrub-paths.py --check "bin/$name.elf"
}
build handler-tables-m4 .none --target=thumbv7em-none-eabi -mcpu=cortex-m4 -mfloat-abi=soft
build handler-tables-m0 '.rodata .rodata.*' --target=thumbv6m-none-eabi -mcpu=cortex-m0
