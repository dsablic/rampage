#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuild bin/table-of-contents-{ppc64le,ppc64}.so, stripped shared libraries of the ELFv2 ABI. Needs LLVM's clang,
# llvm-strip and ld.lld.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
for arch in ppc64le ppc64; do
  "$llvm/clang" "--target=${arch/ppc/powerpc}-linux-gnu" -mabi=elfv2 -O2 -fPIC -shared -nostdlib -fuse-ld=lld -g0 \
    -fno-ident -Wl,--build-id=none,--unresolved-symbols=ignore-all -o "bin/table-of-contents-$arch.so" \
    src/table-of-contents.c
  "$llvm/llvm-strip" -s "bin/table-of-contents-$arch.so"
done
