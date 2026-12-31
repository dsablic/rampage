#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/switch-loop-{mips,mips64el,ppc,ppc64le,riscv64,s390x}.elf from src/switch-loop.c: stripped
# position-independent programs with a switch in a loop. Needs LLVM's clang and ld.lld (Homebrew's llvm and lld); no
# sysroot: the library they import from is a stub built from the same source and thrown away.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
build() {
  local name=switch-loop-$1
  shift
  local flags=("$@" -O2 -ffreestanding -fno-builtin -nostdlib -fuse-ld=lld
    -fno-asynchronous-unwind-tables "-ffile-prefix-map=$PWD=.")
  "$llvm/clang" "${flags[@]}" -DSUPPORT_LIBRARY -fPIC -shared -Wl,-soname,libhouse.so -o "$work/libhouse.so" \
    src/switch-loop.c
  "$llvm/clang" "${flags[@]}" -fPIC -pie -s -Wl,-e,_start -Wl,--build-id=none -o "bin/$name.elf" \
    src/switch-loop.c "$work/libhouse.so"
  python3 -I scrub-paths.py --check "bin/$name.elf"
}
# LLVM compares where a PowerPC switch has fewer than 64 cases.
tables="-mllvm -ppc-min-jump-table-entries=4"
build ppc --target=powerpc-linux-gnu -msecure-plt $tables
build ppc64le --target=powerpc64le-linux-gnu $tables
build riscv64 --target=riscv64-linux-gnu -march=rv64gc -mabi=lp64d
build s390x --target=s390x-linux-gnu
build mips64el --target=mips64el-linux-gnuabi64
build mips --target=mips-linux-gnu
