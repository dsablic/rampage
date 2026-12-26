#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/thumb-between-exports.so, and with its symbols bin/thumb-between-exports-symbols.so, from
# src/thumb-between-exports.c: an ARMv7 Thumb-2 ELF shared library without unwind tables. Needs LLVM's clang and ld.lld
# (Homebrew's llvm and lld); no sysroot.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
name=bin/thumb-between-exports
"$llvm/clang" --target=armv7-linux-gnueabihf -mthumb -O2 -fPIC -shared -ffreestanding -nostdlib -fuse-ld=lld \
  -fvisibility=hidden -fno-unwind-tables -fno-asynchronous-unwind-tables "-ffile-prefix-map=$PWD=." \
  -o "$name-symbols.so" src/thumb-between-exports.c
"$llvm/llvm-strip" --strip-all -o "$name.so" "$name-symbols.so"
python3 -I scrub-paths.py --check "$name.so" "$name-symbols.so"
