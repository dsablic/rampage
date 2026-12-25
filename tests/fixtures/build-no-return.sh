#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/no-return-*.elf from src/no-return.c: calls that do not return, and the code behind them. Needs LLVM's
# clang and ld.lld (Homebrew's llvm and lld); no sysroot. Symbols are kept: the tests find functions by name.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
stubs=$(mktemp -d)
trap 'rm -rf "$stubs"' EXIT
cat > "$stubs/stubs.c" <<'STUBS'
void work(void) {}
void destroy(void) {}
void __cxa_end_cleanup(void) {}
STUBS
build() {
  local name=$1
  shift
  local flags=(-O2 "$@" -ffreestanding -nostdlib -fuse-ld=lld -Wl,--build-id=none -fno-asynchronous-unwind-tables)
  "$llvm/clang" "${flags[@]}" -shared -fPIC -Wl,-soname,libstub.so -o "$stubs/libstub.so" "$stubs/stubs.c"
  "$llvm/clang" "${flags[@]}" -fPIE -pie -Wl,-e,_start "-ffile-prefix-map=$PWD=." -o "bin/$name.elf" src/no-return.c \
    "$stubs/libstub.so"
  python3 -I scrub-paths.py --check "bin/$name.elf"
}
build no-return-arm --target=armv7a-linux-gnueabihf -marm
build no-return-thumb --target=armv7a-linux-gnueabihf -mthumb
