#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuild bin/lone-tail-calls-{arm,thumb}.elf, functions one tail call or nothing reaches, and stripped copies. Needs
# arm-none-eabi-gcc (GCC 8 or later) and binutils.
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
