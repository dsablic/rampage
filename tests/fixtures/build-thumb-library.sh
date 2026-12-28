#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds objects/libthumb.a from src/thumb-library.c, and two programs linked against it at different addresses:
# objects/linked-thumb-symbols keeps its symbols, objects/linked-thumb is stripped and has code and data of its own
# in front, so that every address the library's literal pools hold differs (-mno-movt: clang's Cortex-M3 code has
# movw/movt pairs in their place otherwise). Then the same three as A32 code (objects/libarm.a and
# objects/linked-arm-symbols, objects/linked-arm) and as big-endian MIPS32 code (objects/libmips.a and
# objects/linked-mips-symbols, objects/linked-mips), whose addresses are lui/addiu pairs. Needs LLVM's clang and llvm-ar and ld.lld (Homebrew's llvm and lld);
# no sysroot.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
common=(-mfloat-abi=soft -Os -ffreestanding -fno-builtin
  -fno-asynchronous-unwind-tables -fno-unwind-tables -fno-inline "-ffile-prefix-map=$PWD=.")
link=(-nostdlib -static -fuse-ld=lld -Wl,--build-id=none,-z,max-page-size=4,-e,_start)

# build NAME TEXT OTHER_TEXT FLAGS...: the library and its two programs.
build() {
  local name=$1 text=$2 other=$3
  shift 3
  local flags=("$@" "${common[@]}")
  mkdir "$work/$name"
  "$llvm/clang" "${flags[@]}" -c src/thumb-library.c -o "$work/$name/$name-library.o"
  rm -f "objects/lib$name.a"
  (cd "$work/$name" && "$llvm/llvm-ar" --format=gnu rcsD "lib$name.a" "$name-library.o")
  cp "$work/$name/lib$name.a" objects/
  "$llvm/clang" "${flags[@]}" "${link[@]}" "-Wl,-Ttext=$text" -Wl,-Tdata=0x20000000,-Tbss=0x20000100 \
    -o "objects/linked-$name-symbols" src/thumb-library-program.c "objects/lib$name.a"
  "$llvm/clang" "${flags[@]}" "${link[@]}" -DOTHER_PROGRAM -s "-Wl,-Ttext=$other" \
    -Wl,-Tdata=0x20001000,-Tbss=0x20003000 -o "objects/linked-$name" src/thumb-library-program.c "objects/lib$name.a"
  for file in "lib$name.a" "linked-$name-symbols" "linked-$name"; do
    python3 -I scrub-paths.py --check "objects/$file"
  done
}
build thumb 0x8000100 0x8020400 --target=thumbv7m-none-eabi -mcpu=cortex-m3 -mno-movt
build arm 0x20100 0x40400 --target=armv5te-none-eabi -marm -mno-movt
build mips 0x400100 0x480400 --target=mips-linux-gnu -mips32r2 -mno-abicalls -fno-pic -G0
