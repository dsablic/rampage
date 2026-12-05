#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Builds the __CxxFrameHandler4 dev corpus (docs/plans/2026-12-05-msvc-fh4.md) into target/msvc-fh4: stl.exe and
# tasks.exe, clang-cl /O2 /EHsc /MT and lld-link against the xwin sysroot (XWIN, default ~/.cache/rampage-xwin/splat),
# each with its PDB, the handler addresses the PDB names (handlers.txt: `FH4=0x...` `GS_EH4=0x...`) and the truth
# decoder's listing (truth.json). The outputs hold Microsoft runtime code: they stay local, never committed.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
xwin="${XWIN:-$HOME/.cache/rampage-xwin/splat}"
clang_cl="${CLANG_CL:-clang-cl}"
linker="${LLD_LINK:-lld-link}"
pdbutil="${LLVM_PDBUTIL:-llvm-pdbutil}"
out="$root/target/msvc-fh4"
mkdir -p "$out"

# The address of the public symbol NAME in PDB, as an absolute address (image base 0x140000000, .text at 0x1000).
public() {
    "$pdbutil" dump --publics "$1" |
        awk -v want="\`$2\`" '!done && index($0, want) { found = 1; next }
             found && match($0, /addr = 0001:[0-9]+/) { printf "0x%X\n", 5368713216 + substr($0, RSTART + 12, RLENGTH - 12); found = 0; done = 1 }'
}

for program in stl tasks; do
    "$clang_cl" --target=x86_64-pc-windows-msvc /c /O2 /EHsc /MT /std:c++17 \
        /imsvc "$xwin/crt/include" /imsvc "$xwin/sdk/include/ucrt" /imsvc "$xwin/sdk/include/um" \
        /imsvc "$xwin/sdk/include/shared" "/Fo:$out/$program.obj" -- "$here/$program.cpp"
    "$linker" "$out/$program.obj" "/out:$out/$program.exe" "/pdb:$out/$program.pdb" /debug /subsystem:console \
        /machine:x64 /Brepro /timestamp:0 "/libpath:$xwin/crt/lib/x86_64" "/libpath:$xwin/sdk/lib/ucrt/x86_64" \
        "/libpath:$xwin/sdk/lib/um/x86_64" 2> >(grep -v 'LNK4099\|failed to load reference' >&2)
    handlers="FH4=$(public "$out/$program.pdb" __CxxFrameHandler4) GS_EH4=$(public "$out/$program.pdb" __GSHandlerCheck_EH4)"
    echo "$handlers" > "$out/$program.handlers.txt"
    # shellcheck disable=SC2086
    python3 "$here/fh4_truth.py" "$out/$program.exe" $handlers > "$out/$program.truth.json"
    echo "$out/$program.exe: $handlers"
done
