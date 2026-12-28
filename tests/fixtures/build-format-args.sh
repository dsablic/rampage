#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuild bin/format-args-arm64.macho. Needs LLVM's clang and ld64.lld.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
lld=${LLD:-/opt/homebrew/bin/ld64.lld}
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
"$llvm/clang" --target=arm64-apple-macos11 -O2 -ffreestanding -fno-stack-protector -g0 -c src/format-args.c \
  -o "$work/format-args.o"
"$lld" -arch arm64 -platform_version macos 11.0 11.0 -undefined dynamic_lookup -no_uuid -adhoc_codesign -e _main \
  -o bin/format-args-arm64.macho "$work/format-args.o"
