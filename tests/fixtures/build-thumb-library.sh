#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds objects/libthumb.a from src/thumb-library.c, and two programs linked against it at different addresses:
# objects/linked-thumb-symbols keeps its symbols, objects/linked-thumb is stripped and has code and data of its own
# in front, so that every address the library's literal pools hold differs (-mno-movt: clang's Cortex-M3 code has
# movw/movt pairs in their place otherwise). Needs LLVM's clang and llvm-ar and
# ld.lld (Homebrew's llvm and lld); no sysroot.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
flags=(--target=thumbv7m-none-eabi -mcpu=cortex-m3 -mfloat-abi=soft -mno-movt -Os -ffreestanding -fno-builtin
  -fno-asynchronous-unwind-tables -fno-unwind-tables -fno-inline "-ffile-prefix-map=$PWD=.")
link=(-nostdlib -static -fuse-ld=lld -Wl,--build-id=none,-z,max-page-size=4)
"$llvm/clang" "${flags[@]}" -c src/thumb-library.c -o "$work/thumb-library.o"
rm -f objects/libthumb.a
(cd "$work" && "$llvm/llvm-ar" --format=gnu rcsD libthumb.a thumb-library.o)
cp "$work/libthumb.a" objects/
"$llvm/clang" "${flags[@]}" "${link[@]}" -Wl,-Ttext=0x8000100,-Tdata=0x20000000,-Tbss=0x20000100 \
  -o objects/linked-thumb-symbols src/thumb-library-program.c objects/libthumb.a
"$llvm/clang" "${flags[@]}" "${link[@]}" -DOTHER_PROGRAM -s -Wl,-Ttext=0x8020400,-Tdata=0x20001000,-Tbss=0x20003000 \
  -o objects/linked-thumb src/thumb-library-program.c objects/libthumb.a
for file in libthumb.a linked-thumb-symbols linked-thumb; do
  python3 -I scrub-paths.py --check "objects/$file"
done
