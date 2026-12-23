#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds arguments/<processor>-<level>.{elf,json}, the corpus `rampage-eval arguments` scores decompiled arguments
# and results on (docs/benchmarks.md): src/argument-shapes.{c,cpp}, src/float-args.cpp and tools/types-corpus.c linked
# into one image for each processor and optimisation level. The ELF is stripped; the JSON is the truth, which
# `rampage-eval argument-truth` takes from the same build unstripped: prototypes, call targets and source lines from
# its DWARF and code, each call's source arguments and unused parameters from clang's syntax tree, and the argument
# registers each function reads from clang's machine code. Nothing built is ever run.
# Needs LLVM's clang and ld.lld (Homebrew's llvm and lld; no sysroot) and a rampage-eval build: $RAMPAGE_EVAL, or
# target/release/rampage-eval.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
eval_bin=${RAMPAGE_EVAL:-$PWD/../../target/release/rampage-eval}
sources=(src/argument-shapes.c src/argument-shapes.cpp src/float-args.cpp ../../tools/types-corpus.c)
targets=(
    "x86_64|--target=x86_64-linux-gnu"
    "aarch64|--target=aarch64-linux-gnu"
    "arm-hard|--target=armv7a-linux-gnueabihf -marm"
    "thumb-soft|--target=thumbv7em-none-eabi -mcpu=cortex-m4 -mfloat-abi=soft"
    "thumb-hard|--target=thumbv7em-none-eabihf -mcpu=cortex-m4 -mfpu=fpv4-sp-d16"
    "mips32|--target=mips-linux-gnu -mips32r2 -mno-abicalls"
)
work=$(mktemp -d "${TMPDIR:-/tmp}/rampage-argument-shapes.XXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir -p arguments
for entry in "${targets[@]}"; do
    name=${entry%%|*}
    read -ra target <<<"${entry#*|}"
    link=()
    [[ $name != thumb-* ]] || link=(-Wl,-T,src/argument-shapes-m4.ld -Wl,-z,max-page-size=4)
    for level in O0 O2 Os; do
        flags=("${target[@]}" "-$level" -ffreestanding -fno-pic -fno-stack-protector)
        objects=()
        units=()
        for source in "${sources[@]}"; do
            unit=$(basename "$source")
            extra=()
            # float-args.cpp and types-corpus.c each define their own `sink`.
            [[ $source != *.cpp ]] || extra=(-fno-exceptions -fno-rtti -fno-threadsafe-statics -Dsink=float_sink)
            all=("${flags[@]}" ${extra[@]+"${extra[@]}"})
            "$llvm/clang" "${all[@]}" -g "-ffile-prefix-map=$PWD=." -c "$source" -o "$work/$unit.o" \
                -mllvm -print-after=finalize-isel 2>"$work/$unit.mir"
            "$llvm/clang" "${all[@]}" -fsyntax-only -Xclang -ast-dump=json "$source" >"$work/$unit.ast"
            objects+=("$work/$unit.o")
            units+=(--unit "$source=$work/$unit.ast=$work/$unit.mir")
        done
        "$llvm/clang" "${flags[@]}" -g0 -c src/argument-shapes-runtime.c -o "$work/runtime.o"
        "$llvm/clang" "${target[@]}" -nostdlib -static -fuse-ld=lld -Wl,-e,as_start -Wl,--build-id=none \
            ${link[@]+"${link[@]}"} -o "$work/debug.elf" "${objects[@]}" "$work/runtime.o"
        "$llvm/llvm-strip" --strip-all -o "arguments/$name-$level.elf" "$work/debug.elf"
        "$eval_bin" argument-truth "$work/debug.elf" --stripped "arguments/$name-$level.elf" --processor "$name" \
            --level "$level" --compiler "$("$llvm/clang" --version | head -1)" "${units[@]}" \
            >"$work/truth.json"
        mv "$work/truth.json" "arguments/$name-$level.json"
        [[ -z ${KEEP_DEBUG:-} ]] || { cp "$work/debug.elf" "$KEEP_DEBUG/$name-$level.debug.elf"; cp "$work"/*.mir "$KEEP_DEBUG/"; }
    done
done
python3 -I scrub-paths.py --check arguments/*
