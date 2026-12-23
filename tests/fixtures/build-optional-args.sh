#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/optional-args-*.elf from src/optional-args.c: dynamic Linux executables that import open, openat, fcntl
# and ioctl, against a stub C library made from the same file. Needs LLVM's clang and ld.lld (Homebrew's llvm and lld);
# no sysroot. Symbols are kept: the tests find functions by name.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
stub=$(mktemp -d)
trap 'rm -rf "$stub"' EXIT
build() {
  local name=$1 linker=$2
  shift 2
  local flags=(-fno-pic -O1 -fno-inline -ffreestanding -nostdlib -fuse-ld=lld -Wl,--build-id=none
    -fno-asynchronous-unwind-tables "-ffile-prefix-map=$PWD=." "$@")
  "$llvm/clang" "${flags[@]}" -DSTUB -fPIC -shared -Wl,-soname,libc.so.6 -o "$stub/libc.so" src/optional-args.c
  "$llvm/clang" "${flags[@]}" -no-pie -Wl,-e,_start "-Wl,--dynamic-linker=$linker" \
    -o "bin/optional-args-$name.elf" src/optional-args.c "$stub/libc.so"
  python3 -I scrub-paths.py --check "bin/optional-args-$name.elf"
}
build arm /lib/ld-linux-armhf.so.3 --target=armv7a-linux-gnueabihf -marm
build arm64 /lib/ld-linux-aarch64.so.1 --target=aarch64-linux-gnu
build x64 /lib64/ld-linux-x86-64.so.2 --target=x86_64-linux-gnu
# Position-independent, as MIPS Linux code is: calls go through the GOT.
build mips /lib/ld.so.1 --target=mips-linux-gnu -mabicalls -fPIC
