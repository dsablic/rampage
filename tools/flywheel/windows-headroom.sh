#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Windows corpus slice 0 (docs/plans/2026-12-06-windows-corpus.md): builds the owned drivers in
# tools/flywheel/drivers/windows against each CRT sysroot given, per arch (x86, x64), runtime (/MT, /MD) and
# optimisation (/Od, /O2), with clang-cl and lld-link /DEBUG /OPT:REF,ICF (what a release link does); then scores what rampage names today
# (tools/flywheel/windows_headroom.py).
#
# usage: windows-headroom.sh RAMPAGE SYSROOT...   (SYSROOT: an `xwin splat` output directory, named for its CRT
#                                                  version, e.g. target/flywheel/xwin/14.44.17.14)
#
# Output: target/flywheel/windows-headroom/<crt>/<arch>-<runtime>-<opt>/ with <driver>.exe and .pdb (the twin),
# stripped/<driver>.exe (the same image without its PDB) and <driver>.obj. Everything here links Microsoft's
# runtime: it stays local and is never committed.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
rampage="$1"
shift
clang_cl="${CLANG_CL:-clang-cl}"
linker="${LLD_LINK:-lld-link}"
out="$root/target/flywheel/windows-headroom"
drivers=("$here"/drivers/windows/*.c "$here"/drivers/windows/*.cpp)

for sysroot in "$@"; do
    [ -d "$sysroot/crt/lib" ] || { echo "$sysroot: not an xwin splat (run xwin splat first)" >&2; exit 1; }
    crt="$(basename "$sysroot")"
    for arch in x86 x64; do
        case "$arch" in
            x86) target=i686-pc-windows-msvc machine=x86 libarch=x86 ;;
            x64) target=x86_64-pc-windows-msvc machine=x64 libarch=x86_64 ;;
        esac
        for runtime in MT MD; do
            for opt in Od O2; do
                dir="$out/$crt/$arch-$runtime-$opt"
                mkdir -p "$dir/stripped"
                for source in "${drivers[@]}"; do
                    name="$(basename "${source%.*}")"
                    std=/std:c11
                    [[ "$source" == *.cpp ]] && std=/std:c++17
                    "$clang_cl" --target="$target" /c "/$opt" "/$runtime" /EHsc "$std" /Brepro /Z7 -w \
                        /imsvc "$sysroot/crt/include" /imsvc "$sysroot/sdk/include/ucrt" \
                        /imsvc "$sysroot/sdk/include/um" /imsvc "$sysroot/sdk/include/shared" \
                        "/Fo:$dir/$name.obj" -- "$source"
                    "$linker" "$dir/$name.obj" "/out:$dir/$name.exe" "/pdb:$dir/$name.pdb" /debug \
                        /subsystem:console "/machine:$machine" /Brepro /timestamp:0 /incremental:no /opt:ref /opt:icf \
                        "/libpath:$sysroot/crt/lib/$libarch" "/libpath:$sysroot/sdk/lib/ucrt/$libarch" \
                        "/libpath:$sysroot/sdk/lib/um/$libarch" 2> >(grep -v 'LNK4099\|failed to load reference' >&2)
                    cp "$dir/$name.exe" "$dir/stripped/$name.exe"
                done
            done
        done
    done
done
python3 "$here/windows_headroom.py" "$rampage" "$out"
