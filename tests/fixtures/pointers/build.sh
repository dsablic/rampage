#!/bin/sh
# Builds the fixtures of this directory: clang, ld.lld and lld-link for ELF and PE, Apple's linker for the Mach-O one.
set -eu
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
elf="clang --target=x86_64-linux-gnu -O1 -ffreestanding -fno-asynchronous-unwind-tables -fno-stack-protector -fno-ident"

$elf -fPIC -c absent-lib.cpp -o "$work/lib.o"
ld.lld -shared -soname libabsent.so "$work/lib.o" -o "$work/libabsent.so"
$elf -c absent.cpp -o "$work/absent.o"
ld.lld --hash-style=gnu --strip-all "$work/absent.o" "$work/libabsent.so" -o empty-gnu-hash-x64.elf
# GNU ld writes symoffset 1 where nothing is exported (lld the symbol count), and sstrip drops the section headers.
python3 -I - empty-gnu-hash-x64.elf <<'PY'
import struct, sys
data = bytearray(open(sys.argv[1], "rb").read())
offset, size, count = struct.unpack_from("<Q", data, 40)[0], *struct.unpack_from("<HH", data, 58)
for index in range(count):
    kind, _, _, at = struct.unpack_from("<IQQQ", data, offset + index * size + 4)
    if kind == 0x6FFFFFF6:
        struct.pack_into("<I", data, at + 4, 1)
data[40:48] = bytes(8)
data[60:64] = bytes(4)
open(sys.argv[1], "wb").write(data[:offset])
PY

clang -target x86_64-apple-macos12 -O1 -fno-ident -dynamiclib -Wl,-fixup_chains -Wl,-install_name,libweak.dylib \
  weak.cpp -o weak-binds-x64.dylib
strip -x weak-binds-x64.dylib

$elf -fno-pic -c merged.c -o "$work/merged64.o"
ld.lld -T merged.ld -N "$work/merged64.o" -o merged-rodata-x64.elf
clang --target=i386-linux-gnu -O1 -ffreestanding -fno-pic -fno-asynchronous-unwind-tables -fno-ident -c merged.c -o "$work/merged32.o"
ld.lld -T merged.ld -N "$work/merged32.o" -o merged-rodata-x86.elf
clang --target=i686-pc-windows-msvc -O1 -ffreestanding -fno-ident -c merged.c -o "$work/merged.obj"
lld-link -dll -noentry -nodefaultlib -merge:.rdata=.text -Brepro -out:merged-rdata-x86.dll -implib:"$work/merged.lib" "$work/merged.obj"

$elf -fPIC -fvisibility=default -fdata-sections -c constants.c -o "$work/constants.o"
ld.lld -shared --hash-style=sysv -T constants.ld "$work/constants.o" -o constants-x64.so

$elf -fno-pic -fno-exceptions -c inherit.cpp -o "$work/inherit.o"
ld.lld -static "$work/inherit.o" -o inheriting-classes-x64.elf

for target in x86_64-linux-gnu:x64 i386-linux-gnu:x86 armv7a-none-eabi:arm thumbv7em-none-eabi:thumb; do
  clang --target="${target%%:*}" -O1 -ffreestanding -fno-pic -fno-asynchronous-unwind-tables -fno-stack-protector \
    -fomit-frame-pointer -fno-ident -ffunction-sections -fdata-sections -c tables.c -o "$work/tables.o"
  ld.lld -T tables.ld -N --strip-all "$work/tables.o" -o "tables-${target##*:}.elf"
done

clang --target=thumbv7em-none-eabi -O1 -ffreestanding -fno-ident -c vectors.c -o "$work/vectors.o"
ld.lld -T vectors.ld -N "$work/vectors.o" -o vectors-thumb.elf

$elf -fPIC -c overloads-lib.cpp -o "$work/overloads-lib.o"
ld.lld -shared -soname liboverloads.so "$work/overloads-lib.o" -o "$work/liboverloads.so"
$elf -c overloads.cpp -o "$work/overloads.o"
ld.lld "$work/overloads.o" "$work/liboverloads.so" -o overloads-x64.elf

clang --target=thumbv7em-none-eabi -O1 -ffreestanding -fno-ident -ffunction-sections -fdata-sections -c low.c \
  -o "$work/low.o"
ld.lld -T low.ld -N "$work/low.o" -o low-thumb.elf
"$(command -v llvm-objcopy || echo "$(brew --prefix llvm)/bin/llvm-objcopy")" -O binary -j .text low-thumb.elf low-thumb.bin

$elf -fPIC -fno-threadsafe-statics -c special-lib.cpp -o "$work/special-lib.o"
ld.lld -shared -soname libspecial.so "$work/special-lib.o" -o "$work/libspecial.so"
$elf -c special.s -o "$work/special.o"
ld.lld --no-relax "$work/special.o" "$work/libspecial.so" -o special-x64.elf
