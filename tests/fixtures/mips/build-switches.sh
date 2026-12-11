#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds the MIPS switch fixtures from switch.c with the toolchain of build-mips16.sh (Debian bookworm's MIPS
# cross GCC 12.2.0, binutils 2.40, glibc 2.36, in the gcc:13 image pinned by digest); no debug info. Each -sym copy
# keeps its symbol table as the truth; the stripped twins come from llvm-strip, which leaves the loaded bytes alone.
# The outputs link GCC's crtbegin/crtend (GPL-3.0 with the GCC Runtime Library Exception) and glibc 2.36's
# crt1/crti/crtn (LGPL-2.1 with its linking exception); see CONTRIBUTING.md.
# The two big-endian builds are PIE only because Debian's cross GCC defaults to it (--enable-default-pie); the
# fixtures rely on that, so pass -fpie -pie when rebuilding with a toolchain that does not.
#   switch16-gnu-mips.elf   big-endian PIE, -O2 -mips16: inline halfword tables relative to themselves
#   switch-gnu-mips.elf     big-endian PIE, -O2: `.gpword` tables, entries relative to the global pointer
#   switch-gnu-mipsel.elf   little-endian, non-PIC (-fno-pic -no-pie), -O2: absolute word tables
set -euo pipefail
cd "$(dirname "$0")"
docker=${DOCKER:-docker}
image=gcc:13@sha256:8c0fe724784c6d617cb582f79ddaf5dd2233aaba2fb7a14e0b9d03348fea8088
"$docker" run --rm -v "$PWD":/w -w /w "$image" bash -c '
  set -e
  apt-get update -qq >/dev/null
  packages=""
  for arch in mips mipsel; do
    packages="$packages gcc-12-$arch-linux-gnu=12.2.0-14cross5 cpp-12-$arch-linux-gnu=12.2.0-14cross5"
    packages="$packages libgcc-12-dev-$arch-cross=12.2.0-14cross5 libc6-dev-$arch-cross=2.36-8cross2"
    packages="$packages binutils-$arch-linux-gnu=2.40-2cross2"
  done
  apt-get install -y -qq --no-install-recommends $packages >/dev/null 2>&1
  mips-linux-gnu-gcc-12 -O2 -g0 -mips16 -o switch16-gnu-mips-sym.elf switch.c
  mips-linux-gnu-gcc-12 -O2 -g0 -o switch-gnu-mips-sym.elf switch.c
  mipsel-linux-gnu-gcc-12 -O2 -g0 -fno-pic -no-pie -o switch-gnu-mipsel-sym.elf switch.c
  chown "$(stat -c %u:%g switch.c)" switch16-gnu-mips-sym.elf switch-gnu-mips-sym.elf switch-gnu-mipsel-sym.elf'
for name in switch16-gnu-mips switch-gnu-mips switch-gnu-mipsel; do
  llvm-strip --strip-all -o "$name.elf" "$name-sym.elf"
done
python3 -I ../scrub-paths.py --check switch16-gnu-mips{,-sym}.elf switch-gnu-mips{,el}{,-sym}.elf
