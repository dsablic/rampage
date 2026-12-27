#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds, with the ESP32 compiler alone:
#   esp32-moved-v1.bin / -v2.bin  ESP32 application images from moved.c (the second with -DMOVED), between which
#                                 nearly everything only moved, for diff_firmware
#   call0-tables.elf              call0 code from call0-tables.c, stripped, whose handlers only a table names, for
#                                 function discovery
#   call0-records.elf             the same from call0-records.c, whose handlers only records of two words name, one
#                                 each, among data that reads as code; -sym keeps its symbols as the truth
#   windowed-padding.elf          windowed code from windowed-padding.S, stripped, with calls that do not come back
#                                 ahead of zeros; -sym keeps its symbols
# With `discovery` as argument only the last two are built. The container, compiler and esptool are the ones build.sh
# pins; see there for the toolchain to download into $XTENSA_TOOLCHAIN.
set -euo pipefail
cd "$(dirname "$0")"
docker=${DOCKER:-docker}
toolchain=${XTENSA_TOOLCHAIN:-/private/var/tmp/xtensa-toolchain}
image=gcc:13@sha256:8c0fe724784c6d617cb582f79ddaf5dd2233aaba2fb7a14e0b9d03348fea8088
"$docker" run --rm -v "$PWD":/w -v "$toolchain":/tc:ro -w /w "$image" bash -c '
  set -e
  case $(uname -m) in
    aarch64) tarball=xtensa-esp-elf-14.2.0_20241119-aarch64-linux-gnu.tar.xz
             sum=ac2b311dc0003386425086bfc813bf2aeb3cdf3b117845802df6ebef5f69955f ;;
    x86_64)  tarball=xtensa-esp-elf-14.2.0_20241119-x86_64-linux-gnu.tar.xz
             sum=e3e6dcf3d275c3c9ab0e4c8a9d93fd10e7efc035d435460576c9d95b4140c676 ;;
  esac
  echo "$sum  /tc/$tarball" | sha256sum -c --quiet
  mkdir -p /opt/esp && tar -xJf "/tc/$tarball" -C /opt/esp
  esp=/opt/esp/xtensa-esp-elf/bin/xtensa-esp32-elf
  owner=$(stat -c %u:%g moved.c)
  $esp-gcc -Os -g0 -mabi=call0 -mlongcalls -mtext-section-literals -ffreestanding -nostdlib -nostartfiles \
    -fno-builtin -ffunction-sections -fno-ipa-icf -fno-toplevel-reorder -Wl,--build-id=none \
    -Wl,-T,call0-tables.ld -o call0-records-sym.elf call0-records.c
  $esp-gcc -g0 -nostdlib -nostartfiles -Wl,--build-id=none -Wl,-Ttext=0x400d0020 -Wl,-e,start \
    -o windowed-padding-sym.elf windowed-padding.S
  for name in call0-records windowed-padding; do
    $esp-strip --strip-all -o $name.elf $name-sym.elf
    chown "$owner" $name.elf $name-sym.elf
  done
  [ "$1" != discovery ] || exit 0
  apt-get update -qq >/dev/null
  apt-get install -y -qq --no-install-recommends python3-pip >/dev/null 2>&1
  pip3 install -q --break-system-packages esptool==4.8.1 >/dev/null 2>&1
  flags="-Os -g0 -mlongcalls -ffreestanding -nostdlib -nostartfiles -fno-builtin -fno-ipa-icf -fno-ipa-ra \
    -fno-toplevel-reorder -Wl,--build-id=none"
  $esp-gcc $flags -Wl,-T,moved.ld -o /tmp/v1.elf moved.c
  $esp-gcc $flags -DMOVED -Wl,-T,moved.ld -o /tmp/v2.elf moved.c
  for name in v1 v2; do
    esptool.py --chip esp32 elf2image --flash_mode dio --flash_freq 40m --flash_size 1MB --elf-sha256-offset 0xb0 \
      -o esp32-moved-$name.bin /tmp/$name.elf >/tmp/log || { cat /tmp/log >&2; exit 1; }
  done
  $esp-gcc -Os -g0 -mabi=call0 -mlongcalls -mtext-section-literals -ffreestanding -nostdlib -nostartfiles \
    -fno-builtin -ffunction-sections -fno-ipa-icf -Wl,--build-id=none -Wl,-T,call0-tables.ld -s \
    -o call0-tables.elf call0-tables.c
  chown "$owner" esp32-moved-* call0-tables.elf' build "${1:-}"
python3 -I ../scrub-paths.py --check call0-tables.elf call0-records.elf windowed-padding.elf
