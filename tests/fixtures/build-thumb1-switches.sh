#!/usr/bin/env bash
# Rebuilds bin/thumb1-switches-{gcc,clang}.elf from src/thumb1-switches.c: Cortex-M0 firmware whose switches dispatch
# through GCC's __gnu_thumb1_case_* helpers and through offsets added to PC. Each is stored stripped, and with symbols
# (-symbols) as the tests' truth. Needs arm-none-eabi-gcc and LLVM's clang and ld.lld (Homebrew's llvm and lld).
set -euo pipefail
cd "$(dirname "$0")"
llvm=${LLVM:-/opt/homebrew/opt/llvm/bin}
common=(-Os -ffreestanding -fno-builtin -nostdlib -static -fno-asynchronous-unwind-tables -fno-unwind-tables
  "-ffile-prefix-map=$PWD=." -Wl,-T,src/thumb1-switches.ld -Wl,--build-id=none -Wl,-z,max-page-size=4)
arm-none-eabi-gcc -mcpu=cortex-m0 -mthumb "${common[@]}" -o bin/thumb1-switches-gcc-symbols.elf \
  src/thumb1-switches.c -lgcc
"$llvm/clang" --target=thumbv6m-none-eabi -mcpu=cortex-m0 -fuse-ld=lld "${common[@]}" \
  -o bin/thumb1-switches-clang-symbols.elf src/thumb1-switches.c
for name in gcc clang; do
  "$llvm/llvm-strip" --strip-all "bin/thumb1-switches-$name-symbols.elf" -o "bin/thumb1-switches-$name.elf"
  python3 -I scrub-paths.py --check "bin/thumb1-switches-$name-symbols.elf"
  python3 -I scrub-paths.py --check "bin/thumb1-switches-$name.elf"
done
