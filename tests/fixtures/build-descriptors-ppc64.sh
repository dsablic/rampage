#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/descriptors-ppc64.elf and its stripped twin from src/descriptors-ppc64.s: PowerPC64 function descriptors
# (ELFv1). Needs LLVM's clang, ld.lld and llvm-strip (Homebrew's llvm and lld); no sysroot: the library is a stub built
# here and thrown away.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
flags=(--target=powerpc64-linux-gnu -mabi=elfv2 -nostdlib -fuse-ld=lld)
echo 'void *signal(int number, void *handler) { return handler; } void _exit(int status) { for (;;) {} }' \
  > "$work/libc.c"
"$llvm/clang" "${flags[@]}" -O2 -ffreestanding -fPIC -shared -Wl,-soname,libc.so.6 -o "$work/libc.so" "$work/libc.c"
"$llvm/clang" "${flags[@]}" -pie -Wl,-e,_start -Wl,--build-id=none -o bin/descriptors-ppc64.elf \
  src/descriptors-ppc64.s "$work/libc.so"
"$llvm/llvm-strip" -o bin/descriptors-ppc64-stripped.elf bin/descriptors-ppc64.elf
for file in bin/descriptors-ppc64.elf bin/descriptors-ppc64-stripped.elf; do
  python3 -I scrub-paths.py --check "$file"
done
