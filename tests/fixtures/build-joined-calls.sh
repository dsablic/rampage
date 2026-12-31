#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/joined-calls-{mips,mips64el}.elf from src/joined-calls-mips.S: stripped programs that load a function's
# address in two blocks and call it in a third. Needs LLVM's clang and ld.lld; no sysroot.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
build() {
  "$llvm/clang" "$2" -fPIC -nostdlib -static -fuse-ld=lld -s -Wl,-e,__start -Wl,--build-id=none \
    -o "bin/joined-calls-$1.elf" src/joined-calls-mips.S
  python3 -I scrub-paths.py --check "bin/joined-calls-$1.elf"
}
build mips --target=mips-linux-gnu
build mips64el --target=mips64el-linux-gnuabi64
