#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Rebuilds bin/thumb-classes-arm.so: a stripped Thumb shared library with RTTI whose virtual methods are reached only
# through vtables (see src/thumb-classes.cpp). Needs LLVM's clang++ and ld.lld (Homebrew's llvm and lld); no
# sysroot, since the library links nothing and leaves the C++ runtime's symbols to the dynamic linker.
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
"$llvm/clang++" --target=armv7a-linux-gnueabihf -mthumb -O1 -fPIC -shared -nostdlib -fno-exceptions \
  -fvisibility=hidden "-ffile-prefix-map=$PWD=." -fuse-ld=lld -o bin/thumb-classes-arm.so src/thumb-classes.cpp
"$llvm/llvm-strip" --strip-all bin/thumb-classes-arm.so
python3 -I scrub-paths.py --check bin/thumb-classes-arm.so
