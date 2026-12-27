#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/unbounded-switches-{x64,arm64}.so and bin/unbounded-switches-arm64.dylib from src/unbounded-switches.c.
# Needs LLVM's clang, ld.lld and ld64.lld (Homebrew's llvm and lld); no sysroot.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
flags=(-O2 -fPIC -ffreestanding -nostdlib -fuse-ld=lld "-ffile-prefix-map=$PWD=.")
# LLVM compares one value after the other on AArch64 when there are this few.
arm64=(-mllvm -aarch64-min-jump-table-entries=4)
for target in x64:x86_64 arm64:aarch64; do
  "$llvm/clang" --target="${target#*:}-linux-gnu" "${flags[@]}" "${arm64[@]}" -shared -fasynchronous-unwind-tables \
    -Wl,--build-id=none -s -o "bin/unbounded-switches-${target%:*}.so" src/unbounded-switches.c
done
"$llvm/clang" --target=arm64-apple-macos13 "${flags[@]}" "${arm64[@]}" -dynamiclib -Wl,-install_name,switches.dylib \
  -Wl,-undefined,dynamic_lookup -o bin/unbounded-switches-arm64.dylib src/unbounded-switches.c
python3 -I scrub-paths.py --check bin/unbounded-switches-{x64.so,arm64.so,arm64.dylib}
