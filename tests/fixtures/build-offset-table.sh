#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/offset-table-m68k.elf and bin/offset-table-sparc64.elf from their sources in src, position-independent
# programs that find their data through an offset table. The sources are whole ELF files written as data, so LLVM's
# clang (which needs only its SPARC target) and llvm-objcopy will do for both.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for name in offset-table-m68k offset-table-sparc64; do
  "$llvm/clang" --target=sparc64-linux-gnu -c -o "$work/$name.o" "src/$name.s"
  "$llvm/llvm-objcopy" -O binary -j .data "$work/$name.o" "bin/$name.elf"
  python3 -I scrub-paths.py --check "bin/$name.elf"
done
