#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/computed-goto-{x64,i386}.so from src/computed-goto.c: stripped ELF shared libraries whose jumps go
# through tables of addresses that the loader writes. Needs LLVM's clang and ld.lld (Homebrew's llvm and lld); no
# sysroot.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
build() {
  local name=bin/computed-goto-$1.so
  shift
  "$llvm/clang" "$@" -O2 -fPIC -shared -ffreestanding -nostdlib -fuse-ld=lld -fvisibility=hidden \
    -fasynchronous-unwind-tables "-ffile-prefix-map=$PWD=." -Wl,--build-id=none -s -o "$name" src/computed-goto.c
  python3 -I scrub-paths.py --check "$name"
}
build x64 --target=x86_64-linux-gnu
build i386 --target=i386-linux-gnu
