#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/import-stubs-{mips,ppc,ppc-pic}.elf from src/format-args-linux.c: a MIPS program that is not
# position-independent, whose imports are called through a `.plt`, and stripped 32-bit PowerPC ones that are not and
# that are, whose stubs are among the code. Needs LLVM's clang and ld.lld (Homebrew's llvm and
# lld); no sysroot: the library they import from is a stub built from the same source and thrown away.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
build() {
  local name=import-stubs-$1 position=$2
  shift 2
  local flags=("$@" -O2 -ffreestanding -fno-builtin -nostdlib -fuse-ld=lld
    -fno-asynchronous-unwind-tables "-ffile-prefix-map=$PWD=.")
  "$llvm/clang" "${flags[@]}" -DSUPPORT_LIBRARY -fPIC -shared -Wl,-soname,libc.so.6 -o "$work/libc.so" \
    src/format-args-linux.c
  "$llvm/clang" "${flags[@]}" $position -Wl,-e,_start -Wl,--build-id=none -o "bin/$name.elf" \
    src/format-args-linux.c "$work/libc.so"
  python3 -I scrub-paths.py --check "bin/$name.elf"
}
build mips "-fno-pic -no-pie" --target=mips-linux-gnu -mabicalls
build ppc "-fno-pic -no-pie -s" --target=powerpc-linux-gnu -msecure-plt
build ppc-pic "-fpic -pie -s" --target=powerpc-linux-gnu -msecure-plt
