#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/relocated-tables-x86.exe, and the same image with its COFF symbols as
# bin/relocated-tables-x86-symbols.exe, from src/relocated-tables-x86.s: a relocatable 32-bit PE without a C runtime.
# Needs LLVM's clang and lld-link (Homebrew's llvm and lld).
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
linker=${LLD_LINK:-/opt/homebrew/bin/lld-link}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
"$llvm/clang" --target=i686-pc-windows-msvc -c -o "$work/tables.obj" src/relocated-tables-x86.s
link() {
  "$linker" "$work/tables.obj" /nodefaultlib /entry:entry /subsystem:console /machine:x86 /base:0x400000 \
    /safeseh:no /Brepro /timestamp:0 /noimplib "$@"
}
link "/out:bin/relocated-tables-x86.exe"
link /debug:symtab "/out:bin/relocated-tables-x86-symbols.exe"
python3 -I scrub-paths.py --check bin/relocated-tables-x86.exe bin/relocated-tables-x86-symbols.exe
