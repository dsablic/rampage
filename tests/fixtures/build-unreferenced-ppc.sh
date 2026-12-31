#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/unreferenced-ppc.elf from src/unreferenced-ppc.s: a stripped program with functions nothing refers to.
# Needs LLVM's clang and ld.lld (Homebrew's llvm and lld).
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
"$llvm/clang" --target=powerpc-linux-gnu -nostdlib -static -s -fuse-ld=lld -Wl,-e,_start -Wl,--build-id=none \
  -o bin/unreferenced-ppc.elf src/unreferenced-ppc.s
python3 -I scrub-paths.py --check bin/unreferenced-ppc.elf
