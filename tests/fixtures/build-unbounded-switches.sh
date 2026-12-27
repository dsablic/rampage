#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/unbounded-switches-x64.so from src/unbounded-switches.c. Needs LLVM's clang and ld.lld (Homebrew's llvm
# and lld); no sysroot.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
"$llvm/clang" --target=x86_64-linux-gnu -O2 -fPIC -shared -ffreestanding -nostdlib -fuse-ld=lld \
  -fasynchronous-unwind-tables "-ffile-prefix-map=$PWD=." -Wl,--build-id=none -s -o bin/unbounded-switches-x64.so \
  src/unbounded-switches.c
python3 -I scrub-paths.py --check bin/unbounded-switches-x64.so
