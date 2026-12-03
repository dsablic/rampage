#!/usr/bin/env bash
# Builds the C++ class-layout corpus (docs/plans/2026-12-03-cpp-class-layout.md): `zig c++ -g`, static against
# Zig's musl and libc++, x86-64 and AArch64. SET `dev` is tinyxml2 10.0.0 and jsoncpp 1.9.5 at O0 and O2; SET
# `acceptance` (never tuned on) is Box2D 2.4.1 at O2; SET `holdout` (read once) is LevelDB 1.23 at O2.
# For each build it writes
#   NAME.debug.elf  with DWARF (the truth source)
#   NAME.elf        the stripped twin (what is decompiled)
#   NAME.own.txt    the addresses of the functions the project's own objects define (libc++ and musl excluded,
#                   and `std::` template instances the project's objects emit)
# Usage: tools/cpp-dev/build.sh SOURCES_DIR OUT_DIR [RAMPAGE_EVAL] [dev|acceptance|holdout]
#   SOURCES_DIR holds the release tarballs under the names target/flywheel/sources uses:
#   tinyxml2-10.0.0-10.0.0.tar.gz, jsoncpp-1.9.5-1.9.5.tar.gz (dev); box2d-2.4.1-v2.4.1.tar.gz (acceptance);
#   leveldb-1.23-1.23.tar.gz (holdout). Needs zig 0.17.x, nm, python3.
set -euo pipefail
export LC_ALL=C
sources=$(cd "$1" && pwd)
out=$2
eval_bin=${3:-target/release/rampage-eval}
set_name=${4:-dev}
mkdir -p "$out"
out=$(cd "$out" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
printf 'int main() { return 0; }\n' > "$work/main.cpp"
build() { # NAME DIR "OPT..." "CFLAG..." SOURCES...
    local name=$1 dir=$2 opts=$3 cflags=$4; shift 4
    local arch opt triple
    for arch in x86_64 aarch64; do
        triple=$arch-linux-musl
        for opt in $opts; do
            local base=$out/$name-$arch-$opt objs=() names=$work/$name-$arch-$opt.names
            : > "$names"
            for src in "$@"; do
                local obj
                obj=$work/$name-$arch-$opt-$(echo "$src" | tr / _).o
                # shellcheck disable=SC2086 # cflags is a word list
                (cd "$work/$dir" && zig c++ -target "$triple" "-$opt" -g -std=c++17 $cflags -c "$src" -o "$obj")
                objs+=("$obj")
                nm --defined-only "$obj" | awk '$2 ~ /^[TtWw]$/ {print $3}' >> "$names"
            done
            zig c++ -target "$triple" -static -g -Wl,--no-gc-sections "${objs[@]}" "$work/main.cpp" -o "$base.debug.elf"
            "$eval_bin" strip "$base.debug.elf" "$base.elf"
            nm --defined-only "$base.debug.elf" | python3 -I -c '
import sys
own = {line.strip() for line in open(sys.argv[1]) if line.strip()}
# libc++ (std::__1) and other std:: instances the project objects emit are library code.
library = ("_ZNSt", "_ZNKSt", "_ZSt", "_ZThn", "_ZTv")
addresses = set()
for line in sys.stdin:
    parts = line.split()
    if len(parts) == 3 and parts[1] in "TtWw" and parts[2] in own and not parts[2].startswith(library):
        addresses.add(int(parts[0], 16))
with open(sys.argv[2], "w") as out:
    out.writelines(f"{address:#x}\n" for address in sorted(addresses))
print(f"{sys.argv[2]}: {len(addresses)} functions")
' "$names" "$base.own.txt"
        done
    done
}
case $set_name in
dev)
    tar -xzf "$sources/tinyxml2-10.0.0-10.0.0.tar.gz" -C "$work"
    tar -xzf "$sources/jsoncpp-1.9.5-1.9.5.tar.gz" -C "$work"
    build tinyxml2 tinyxml2-10.0.0 "O0 O2" "-I." tinyxml2.cpp
    build jsoncpp jsoncpp-1.9.5 "O0 O2" "-Iinclude -Isrc/lib_json" src/lib_json/json_reader.cpp \
        src/lib_json/json_value.cpp src/lib_json/json_writer.cpp
    ;;
acceptance)
    tar -xzf "$sources/box2d-2.4.1-v2.4.1.tar.gz" -C "$work"
    box2d_sources=()
    for src in "$work"/box2d-2.4.1/src/*/*.cpp; do
        box2d_sources+=("${src#"$work/box2d-2.4.1/"}")
    done
    build box2d box2d-2.4.1 O2 "-Iinclude -Isrc" "${box2d_sources[@]}"
    ;;
holdout)
    tar -xzf "$sources/leveldb-1.23-1.23.tar.gz" -C "$work"
    printf '#define HAVE_FDATASYNC 1\n#define HAVE_FULLFSYNC 0\n#define HAVE_O_CLOEXEC 1\n#define HAVE_CRC32C 0\n#define HAVE_SNAPPY 0\n#define HAVE_ZSTD 0\n' \
        > "$work/leveldb-1.23/port/port_config.h"
    leveldb_sources=()
    for src in "$work"/leveldb-1.23/{db,table,util}/*.cc "$work"/leveldb-1.23/helpers/memenv/memenv.cc; do
        case $src in *_test.cc | *_bench.cc | */env_windows.cc | */testutil.cc | */leveldbutil.cc) continue ;; esac
        leveldb_sources+=("${src#"$work/leveldb-1.23/"}")
    done
    build leveldb leveldb-1.23 O2 "-I. -Iinclude -DLEVELDB_PLATFORM_POSIX=1 -DLEVELDB_IS_BIG_ENDIAN=0" \
        "${leveldb_sources[@]}"
    ;;
*)
    echo "unknown set $set_name: dev, acceptance or holdout" >&2
    exit 2
    ;;
esac
