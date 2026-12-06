#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds rules-<arch>.lib and rules-nodebug-<arch>.lib (no CodeView, so the arm sees only decorated names) from
# rules.cpp: an owned archive for the hashed arm's name-rule tests
# (crates/rampage-api/src/flywheel/hash_arm.rs). No header, no runtime library: operator new and delete stay
# undefined, as the archive is never linked. Compiled by relative name with -fdebug-compilation-dir; the outputs are
# checked for local paths.
#
# Requires Homebrew LLVM (clang-cl, llvm-lib).
set -euo pipefail

source_dir="$(cd "$(dirname "$0")" && pwd)"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
work="$(mktemp -d "${TMPDIR:-/tmp}/rampage-flywheel-pe-rules.XXXXXX")"
trap 'rm -rf "$work"' EXIT

cd "$work"
cp "$source_dir/rules.cpp" .
for pair in x64:x86_64-pc-windows-msvc x86:i686-pc-windows-msvc; do
    arch=${pair%%:*}
    target=${pair#*:}
    for variant in rules:/Z7 rules-nodebug:; do
        name=${variant%%:*}
        debug=${variant#*:}
        "$llvm/clang-cl" --target="$target" /c /O2 /GS- $debug /Zl /Gy /Brepro -gno-codeview-command-line \
            -fdebug-compilation-dir=/rampage/flywheel-pe-rules \
            -Xclang -object-file-name="/rampage/flywheel-pe-rules/$name-$arch.obj" "/Fo:$name-$arch.obj" -- rules.cpp
        "$llvm/llvm-lib" "/out:$name-$arch.lib" "$name-$arch.obj"
        cp "$name-$arch.lib" "$source_dir/"
    done
done
python3 -I "$source_dir/../../../scrub-paths.py" --check rules-x64.lib rules-x86.lib rules-nodebug-x64.lib rules-nodebug-x86.lib
