#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Builds the Swift metadata corpus (docs/plans/2026-12-05-swift-metadata.md) into target/swift-corpus: release
# sources fetched by URL and SHA-256, `swift build -c release` for arm64 and x86_64 (dependencies link statically),
# each executable with a stripped twin and its truth (every symbol, mangled and as `swift-demangle --simplified`
# prints it). SET `dev` is swift-argument-parser 1.5.0's math, repeat and roll; `acceptance` is tools/swift-corpus/
# yamlcheck over Yams 5.1.3 and swift-collections 1.1.4. Outputs stay local.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
out="$root/target/swift-corpus"
set_name="${1:-dev}"
sources="$out/sources"
mkdir -p "$sources"

fetch() {
    local repository="$1" tag="$2" digest="$3" name
    name="$(basename "$repository")-$tag"
    if [ ! -d "$sources/$name" ]; then
        curl -sSL -A "corpus-fetch/1" -o "$sources/$name.tar.gz" \
            "https://github.com/$repository/archive/refs/tags/$tag.tar.gz"
        echo "$digest  $sources/$name.tar.gz" | shasum -a 256 -c - >/dev/null
        tar xzf "$sources/$name.tar.gz" -C "$sources"
    fi
}

# Copies PRODUCT of PACKAGE for ARCH into the set, strips a twin and writes the truth.
collect() {
    local package="$1" product="$2" arch="$3" bin target
    bin="$(cd "$package" && swift build -c release --triple "$arch-apple-macosx" --product "$product" --show-bin-path)"
    target="$out/$set_name/$product-$arch"
    cp "$bin/$product" "$target"
    cp "$target" "$target.stripped"
    strip "$target.stripped"
    nm "$target" | awk '{ print $NF }' | grep -E '^_?\$s' | sort -u > "$target.mangled"
    xcrun swift-demangle --compact --simplified < "$target.mangled" > "$target.simplified"
    paste "$target.mangled" "$target.simplified" > "$target.truth.tsv"
    rm "$target.mangled" "$target.simplified"
    echo "$target"
}

mkdir -p "$out/$set_name"
case "$set_name" in
dev)
    fetch apple/swift-argument-parser 1.5.0 946a4cf7bdd2e4f0f8b82864c56332238ba3f0a929c6d1a15f55affdb10634e6
    package="$sources/swift-argument-parser-1.5.0"
    for arch in arm64 x86_64; do
        for product in math repeat roll; do
            (cd "$package" && swift build -c release --triple "$arch-apple-macosx" --product "$product" >/dev/null)
            collect "$package" "$product" "$arch"
        done
    done
    ;;
acceptance)
    fetch jpsim/Yams 5.1.3 d0f8eced7ef3462945bde1fe0e37288b7df6a50ca854df53b3aff43ce4d38e39
    fetch apple/swift-collections 1.1.4 41f15c8768f726c0cd4f4b0c63eea7b241c11260b82c33f0b1f4bb8737cabe43
    rm -rf "$out/yamlcheck" && cp -R "$here/yamlcheck" "$out/yamlcheck"
    for arch in arm64 x86_64; do
        (cd "$out/yamlcheck" && swift build -c release --triple "$arch-apple-macosx" --product yamlcheck >/dev/null)
        collect "$out/yamlcheck" yamlcheck "$arch"
    done
    ;;
*)
    echo "unknown set $set_name" >&2
    exit 2
    ;;
esac
