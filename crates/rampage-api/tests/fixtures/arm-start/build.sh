#!/bin/sh
# Rebuilds start-arm.elf and start-arm-stripped.elf: a dynamically linked, non-PIE 32-bit ARM program whose `_start`
# is glibc's ARM start.S sequence (`ldr r0, =main` from a literal pool, then `bl __libc_start_main`), linked against
# a stub libc.so.6. Needs clang and ld.lld (Homebrew's lld), no sysroot.
set -eu
cd "$(dirname "$0")"
flags="--target=armv7-linux-gnueabihf -marm -O1 -g0 -fno-pic -nostdlib -fuse-ld=lld"
stub=$(mktemp -d)
trap 'rm -rf "$stub"' EXIT
# shellcheck disable=SC2086
clang $flags -fPIC -shared -Wl,-soname,libc.so.6 -o "$stub/libc.so.6" libc-stub.c
for variant in "start-arm.elf" "start-arm-stripped.elf -Wl,-s"; do
    set -- $variant
    # shellcheck disable=SC2086
    clang $flags -no-pie -Wl,--dynamic-linker=/lib/ld-linux-armhf.so.3 -o "../$1" ${2:-} start.S main.c "$stub/libc.so.6"
done
# main in Thumb, as armhf distributions build: the literal pool holds main | 1.
# shellcheck disable=SC2086
clang $flags -Wno-unused-command-line-argument -mthumb -c -o "$stub/main-thumb.o" main.c
# shellcheck disable=SC2086
clang $flags -no-pie -Wl,--dynamic-linker=/lib/ld-linux-armhf.so.3 -Wl,-s -o ../start-thumb-stripped.elf \
    start.S "$stub/main-thumb.o" "$stub/libc.so.6"
