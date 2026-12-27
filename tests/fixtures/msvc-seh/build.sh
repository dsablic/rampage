#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuild the owned structured-exception-handling fixtures with clang-cl and lld-link: msvc-seh-{x64,x86,arm64}.exe,
# each with its PDB.
#
# Licence: as for ../msvc-cpp, nothing from the Microsoft CRT or Windows SDK goes in. seh.c includes no header, the
# link uses /nodefaultlib with its own entry point, and the one runtime reference is the language handler, imported by
# name from VCRUNTIME140.dll through an import library generated here.
#
# The source is compiled by a relative name with -fdebug-compilation-dir and /pdbsourcepath, so the PDBs name
# /rampage/msvc-seh/<file> and no local directory; the outputs are checked for one at the end.
set -euo pipefail

source_dir="$(cd "$(dirname "$0")" && pwd)"
clang_cl="${CLANG_CL:-clang-cl}"
linker="$(command -v "${LLD_LINK:-lld-link}")"
dlltool="${LLVM_DLLTOOL:-llvm-dlltool}"
work="$(mktemp -d "${TMPDIR:-/tmp}/rampage-msvc-seh.XXXXXX")"
trap 'rm -rf "$work"' EXIT

cd "$work"
ln -s "$linker" lld-link
cp "$source_dir/seh.c" .

build() {
    local arch="$1" triple="$2" dll_machine="$3" base="$4" handler="$5"
    printf 'LIBRARY VCRUNTIME140.dll\nEXPORTS\n%s\n' "$handler" >"runtime-$arch.def"
    "$dlltool" -m "$dll_machine" -k -d "runtime-$arch.def" -l "runtime-$arch.lib"
    "$clang_cl" --target="$triple" /c /O2 /GS- /Z7 /Zl /Gy -fdebug-compilation-dir=/rampage/msvc-seh \
        -Xclang -object-file-name=/rampage/msvc-seh/seh-"$arch".obj -gno-codeview-command-line \
        "/Fo:seh-$arch.obj" -- seh.c
    ./lld-link "seh-$arch.obj" "runtime-$arch.lib" "/out:msvc-seh-$arch.exe" "/pdb:msvc-seh-$arch.pdb" \
        "/pdbaltpath:msvc-seh-$arch.pdb" /pdbsourcepath:/rampage/msvc-seh /debug:full /nodefaultlib /entry:entry \
        /subsystem:console "/machine:$arch" "/base:$base" /opt:ref /opt:noicf /safeseh:no /Brepro /timestamp:0 \
        /noimplib
    cp "msvc-seh-$arch.exe" "msvc-seh-$arch.pdb" "$source_dir/"
}

build x64 x86_64-pc-windows-msvc i386:x86-64 0x140000000 __C_specific_handler
build x86 i686-pc-windows-msvc i386 0x400000 _except_handler3
build arm64 aarch64-pc-windows-msvc arm64 0x140000000 __C_specific_handler
python3 -I "$source_dir/../scrub-paths.py" --check msvc-seh-x64.exe msvc-seh-x64.pdb msvc-seh-x86.exe \
    msvc-seh-x86.pdb msvc-seh-arm64.exe msvc-seh-arm64.pdb
