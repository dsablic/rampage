#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/own-slot-riscv64.elf from src/own-slot-riscv64.S: a stripped program that calls a function of its own and
# an import through one global offset table, as GNU ld lays it out. Needs LLVM's clang and ld.lld; no sysroot.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
target=(--target=riscv64-linux-gnu -march=rv64gc -mno-relax)
printf '.globl outside\n.type outside, @function\noutside: ret\n' > "$work/outside.S"
printf 'SECTIONS { .got : { *(.got.plt) *(.got) } } INSERT AFTER .dynamic;\n' > "$work/got.ld"
"$llvm/clang" "${target[@]}" -c -o "$work/outside.o" "$work/outside.S"
"$llvm/ld.lld" -shared -soname liboutside.so -o "$work/liboutside.so" "$work/outside.o"
"$llvm/clang" "${target[@]}" -c -o "$work/own-slot.o" src/own-slot-riscv64.S
"$llvm/ld.lld" -pie --no-relax -z norelro -s -T "$work/got.ld" -o bin/own-slot-riscv64.elf "$work/own-slot.o" \
  "$work/liboutside.so"
python3 -I scrub-paths.py --check bin/own-slot-riscv64.elf
