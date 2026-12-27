#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds the flywheel's owned PE+PDB truth fixture (crates/rampage-api/src/flywheel/engine.rs tests): pelib.c and
# pelibxx.cpp stand in for a runtime library (an archive, as a runtime's .lib), peprog.c for the program, linked
# for x64 and x86 with lld-link /DEBUG /OPT:REF /OPT:ICF as the Windows corpus links (tools/flywheel/build-windows.sh).
#
# Outputs, per arch: pe-<arch>.exe and pe-<arch>.pdb (the twin), peprog-<arch>.obj (the program's object),
# pelib-<arch>.names.json (the library's functions and archive, as build-windows.sh lists a runtime's archives) and
# pelib-<arch>.lib, the archive itself (the deterministic arm's archive source and the signature builder's tests),
# pelibxx-<arch>.obj (its C++ member as a single object) and pelibxx-nodebug-<arch>.lib (that member built without
# CodeView, whose static functions keep their decorated names). pestatic-x86.obj is pestatic.cpp alone, for how rows
# spell static functions; `build.sh pestatic` rebuilds only that.
#
# Licence: nothing from the Microsoft CRT or Windows SDK goes in. No source includes a header, the link uses
# /nodefaultlib with its own entry point, and nothing is imported. Sources are compiled by relative name with
# -fdebug-compilation-dir, and the PDB path is written as its file name only; the outputs are checked for local paths.
#
# Requires Homebrew LLVM (clang-cl, llvm-nm) and lld-link.
set -euo pipefail

source_dir="$(cd "$(dirname "$0")" && pwd)"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
clang_cl="${CLANG_CL:-$llvm/clang-cl}"
llvm_nm="${LLVM_NM:-$llvm/llvm-nm}"
llvm_lib="${LLVM_LIB:-$llvm/llvm-lib}"
linker="$(command -v "${LLD_LINK:-lld-link}")"
work="$(mktemp -d "${TMPDIR:-/tmp}/rampage-flywheel-pe.XXXXXX")"
trap 'rm -rf "$work"' EXIT

cd "$work"
ln -s "$linker" lld-link
cp "$source_dir/pelib.c" "$source_dir/pelibxx.cpp" "$source_dir/peprog.c" "$source_dir/pestatic.cpp" .

"$clang_cl" --target=i686-pc-windows-msvc /c /O2 /GS- /Z7 /Zl /Gy /Brepro -gno-codeview-command-line \
    -fdebug-compilation-dir=/rampage/flywheel-pe -Xclang -object-file-name=/rampage/flywheel-pe/pestatic-x86.obj \
    /Fo:pestatic-x86.obj -- pestatic.cpp
python3 -I "$source_dir/../../scrub-paths.py" --check pestatic-x86.obj
cp pestatic-x86.obj "$source_dir/"
[[ "${1:-}" != pestatic ]] || exit 0

build() {
    local arch=$1 target=$2 machine=$3 base=$4
    shift 4
    for source in pelib.c pelibxx.cpp peprog.c; do
        local object="${source%.*}-$arch.obj"
        "$clang_cl" --target="$target" /c /O2 /GS- /Z7 /Zl /Gy /Brepro -gno-codeview-command-line \
            -fdebug-compilation-dir=/rampage/flywheel-pe -Xclang -object-file-name="/rampage/flywheel-pe/$object" \
            "/Fo:$object" -- "$source"
    done
    "$llvm_lib" "/out:pelib-$arch.lib" "pelib-$arch.obj" "pelibxx-$arch.obj"
    # The C++ object again without CodeView: an archive whose static functions keep their decorated names.
    "$clang_cl" --target="$target" /c /O2 /GS- /Zl /Gy /Brepro "/Fo:pelibxx-nodebug-$arch.obj" -- pelibxx.cpp
    "$llvm_lib" "/out:pelibxx-nodebug-$arch.lib" "pelibxx-nodebug-$arch.obj"
    ./lld-link "peprog-$arch.obj" "pelib-$arch.lib" "/out:pe-$arch.exe" "/pdb:pe-$arch.pdb" \
        /pdbaltpath:%_PDB% /pdbsourcepath:/rampage/flywheel-pe /debug /nodefaultlib /entry:pe_entry \
        /subsystem:console "/machine:$machine" "/base:$base" /opt:ref /opt:icf /Brepro /timestamp:0 \
        /incremental:no /noimplib "$@"
    "$llvm_nm" --defined-only "pelib-$arch.lib" |
        awk 'NF >= 3 && ($2 == "T" || $2 == "t") { print $3 }' |
        python3 -I -c "
import json, sys
print(json.dumps([{'origin': 'pelib', 'archives': [sys.argv[1]], 'names': sorted(set(sys.stdin.read().split()))}],
                 indent=0))" "pelib-$arch.lib" \
        >"pelib-$arch.names.json"
    cp "pe-$arch.exe" "pe-$arch.pdb" "peprog-$arch.obj" "pelibxx-$arch.obj" "pelib-$arch.names.json" \
        "pelib-$arch.lib" "pelibxx-nodebug-$arch.lib" "$source_dir/"
}

build x64 x86_64-pc-windows-msvc x64 0x140000000
build x86 i686-pc-windows-msvc x86 0x400000 /safeseh:no
python3 -I "$source_dir/../../scrub-paths.py" --check pe-x64.exe pe-x64.pdb peprog-x64.obj pe-x86.exe pe-x86.pdb \
    peprog-x86.obj pelibxx-x64.obj pelibxx-x86.obj pelib-x64.lib pelib-x86.lib pelibxx-nodebug-x64.lib \
    pelibxx-nodebug-x86.lib
