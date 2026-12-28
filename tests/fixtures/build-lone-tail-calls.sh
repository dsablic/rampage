#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuild bin/lone-tail-calls-{arm,thumb,mips,mips64,aarch64,x86,x86_64,riscv32,riscv64,ppc,ppc64le}.elf, functions one
# tail call or nothing reaches, and stripped copies.
# Needs arm-none-eabi-gcc (GCC 8 or later) and binutils, and for the other pairs LLVM's clang, llvm-strip and ld.lld.
set -euo pipefail
cd "$(dirname "$0")"
for mode in arm thumb; do
  if [ "$mode" = arm ]; then flags="-marm -march=armv7-a"; else flags="-mthumb -march=armv7-m"; fi
  # shellcheck disable=SC2086
  arm-none-eabi-gcc $flags -mfloat-abi=soft -Os -fno-toplevel-reorder -ffreestanding -nostdlib -g0 -fno-ident \
    -fno-asynchronous-unwind-tables -Wl,--build-id=none -Wl,-z,max-page-size=4096 -Wl,-Ttext=0x8000 \
    -Wl,--section-start=.far=0x40000 -o "bin/lone-tail-calls-$mode.elf" src/lone-tail-calls.c
  arm-none-eabi-strip -s -o "bin/lone-tail-calls-$mode-stripped.elf" "bin/lone-tail-calls-$mode.elf"
done
# clang puts a function behind its first caller; the linker gives them the order of the source, but for the two that end
# in a call to halt. Nothing proves that an endless loop never returns, so they run on into what follows: a function
# others call.
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
order=$(mktemp)
trap 'rm -f "$order"' EXIT
printf '%s\n' step calls_leaf calls_framed calls_chain calls_next next_leaf halt loops far_leaf far_framed chain_first \
  unused_step unused_leaf unused_framed between chain_last name_of pick _start >"$order"
build() {
  "$llvm/clang" "${@:2}" -Os -ffreestanding -nostdlib -static -fuse-ld=lld -g0 -fno-ident \
    -fno-asynchronous-unwind-tables -Wno-unknown-attributes -ffunction-sections -Wl,--symbol-ordering-file="$order" \
    -Wl,--build-id=none,-z,max-page-size=4096,-e,_start,-Ttext=0x408000,--section-start=.far=0x440000 \
    -o "bin/lone-tail-calls-$1.elf" src/lone-tail-calls.c
  "$llvm/llvm-strip" -s -o "bin/lone-tail-calls-$1-stripped.elf" "bin/lone-tail-calls-$1.elf"
}
build mips --target=mips-linux-gnu -mips32r2 -msoft-float -mno-abicalls -fno-pic -G0 -mllvm -mips-tail-calls=1
build mips64 --target=mips64-linux-gnuabi64 -mips64r2 -msoft-float -mno-abicalls -fno-pic -G0 -mllvm -mips-tail-calls=1
build aarch64 --target=aarch64-linux-gnu -fno-pic
build x86 --target=i686-linux-gnu -fno-pic
build x86_64 --target=x86_64-linux-gnu -fno-pic
build riscv32 --target=riscv32-linux-gnu -march=rv32imac -mabi=ilp32 -fno-pic
build riscv64 --target=riscv64-linux-gnu -march=rv64gc -mabi=lp64d -fno-pic
build ppc64le --target=powerpc64le-linux-gnu -fno-pic -Wl,--image-base=0x400000
build ppc --target=powerpc-linux-gnu -fno-pic -Wl,--image-base=0x400000
