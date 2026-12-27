#!/bin/sh
# Rebuilds the DWARF type fixtures. Lookup: one C++ source with types nested in classes, its debug information as
# DWARF 5 without type units, as DWARF 4 type units (.debug_types) and as DWARF 5 type units compressed with zstd.
# Selected import: one C source.
# Needs clang++ and ld.lld from LLVM 16 or later on PATH.
set -eu
cd "$(dirname "$0")"
build() {
    out=$1 link=$2
    shift 2
    clang++ -target x86_64-linux-gnu -ffreestanding -fno-exceptions -fno-rtti -O1 -fdebug-compilation-dir=. "$@" \
        -c nested.cc -o "$out.o"
    ld.lld -e _start "$out.o" $link -o "$out.elf"
    rm "$out.o"
}
build nested-dwarf5 "" -gdwarf-5
build nested-units4 "" -gdwarf-4 -fdebug-types-section
build nested-units5-zstd "--compress-debug-sections=zstd" -gdwarf-5 -fdebug-types-section
clang -target x86_64-linux-gnu -ffreestanding -O1 -fdebug-compilation-dir=. -gdwarf-5 -c selected.c -o selected.o
ld.lld -e _start selected.o -o selected.elf
rm selected.o
