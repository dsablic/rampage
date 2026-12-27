#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/go-headers-x64-pie.elf from src/go-headers.go: a position-independent Go program linked by LLVM's linker,
# as with cgo, which leaves each pointer in data 0 and puts the address in the relocation record. Needs Go, LLVM's
# clang and ld.lld (Homebrew's llvm and lld). It has no C library, so it does not run; the go command refuses to link
# it like that, so the linker is called with the packages the go command built.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
export GOOS=linux GOARCH=amd64 GOFLAGS= GOTOOLCHAIN=go1.27.3
output=$PWD/bin/go-headers-x64-pie.elf
build=$(mktemp -d)
work=
trap 'rm -rf "$build" ${work:+"$work"}' EXIT
cp src/go-headers.go "$build/main.go"
cd "$build"
printf 'module headers\n\ngo 1.27\n' >go.mod
CGO_ENABLED=0 go build -a -work -trimpath -buildmode=pie -o internal.elf . 2>work.txt
work=$(sed -n 's/^WORK=//p' work.txt)
CGO_ENABLED=1 go tool link -o "$output" -importcfg "$work/b001/importcfg.link" -buildmode=pie -s -w -buildid= \
  -linkmode=external "-extld=$llvm/clang" -extldflags "--target=x86_64-linux-gnu -fuse-ld=lld -nostdlib \
  -Wl,--unresolved-symbols=ignore-all -Wl,--build-id=none" "$work/b001/_pkg_.a"
cd - >/dev/null
python3 -I scrub-paths.py --check bin/go-headers-x64-pie.elf
