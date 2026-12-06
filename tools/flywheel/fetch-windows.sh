#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Fetches the MSVC CRT and Windows SDK sysroots of the flywheel's Windows corpus (tools/flywheel/corpus-windows.json;
# docs/flywheel.md, "Windows corpus") with xwin, under Microsoft's licence, which the maintainer has accepted.
#
# Per CRT version of the recipe and the SDK paired with it, `xwin download` fills the SDK's download cache
# (OUT/cache/<sdk>/, shared by every CRT paired with that SDK, so SDK packages are downloaded once), every
# downloaded file is checked against its SHA-256 in tools/flywheel/windows-packages.json, and `xwin splat` writes
# the sysroot to OUT/<crt>-<sdk>/. A file whose digest differs, or a pinned file missing, stops the fetch before
# anything is splatted. The VS channel manifest is pinned by SHA-256 too and passed to xwin with --manifest, so a
# newer manifest is never used silently; Microsoft replaces it over time, and a new pin changes the corpus version.
#
# OUT/<crt>-<sdk>/.complete marks a finished splat (with the manifest digest); build-windows.sh refuses a sysroot
# without it. A sysroot already fetched is not splatted again, but its downloads are checked against the pins again.
# The unpacked packages (OUT/cache/<sdk>/unpack) are deleted after each splat to save disk.
#
# Nothing fetched here is committed: it all lives under target/.
#
# Requires: bash 4 or later, xwin (the version the recipe pins), curl, python3.
#
# Usage: tools/flywheel/fetch-windows.sh [--out DIR] [--only CRT_VERSION] [--record-pins]
#   --record-pins  writes the digests of the files downloaded into windows-packages.json instead of checking them
#                  (for a new recipe; review the diff before committing it)
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
out="$repo/target/flywheel/xwin"
only=""
record=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        --out) out=$2; shift 2 ;;
        --only) only=$2; shift 2 ;;
        --record-pins) record=true; shift ;;
        -h | --help) sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

recipe="$here/corpus-windows.json"
field() {
    python3 -I -c "import json, sys; print(json.load(open(sys.argv[1]))['xwin'][sys.argv[2]])" "$recipe" "$1"
}
pins="$here/$(field packages_file)"
wanted_xwin=$(field version)
command -v xwin >/dev/null || { echo "xwin not found; install xwin $wanted_xwin (cargo install xwin --version $wanted_xwin)" >&2; exit 1; }
have_xwin=$(xwin --version | awk '{print $2}')
if [[ "$have_xwin" != "$wanted_xwin" ]]; then
    echo "xwin $have_xwin, but the recipe pins $wanted_xwin (cargo install xwin --version $wanted_xwin)" >&2
    exit 1
fi

mkdir -p "$out/cache"
manifest="$out/cache/manifest_$(field manifest_version).json"
if [[ ! -f "$manifest" ]]; then
    echo "fetching the VS channel manifest"
    curl -fsSL -o "$manifest.partial" "$(field manifest_url)"
    mv "$manifest.partial" "$manifest"
fi
actual=$(shasum -a 256 "$manifest" | cut -d' ' -f1)
if [[ "$actual" != "$(field manifest_sha256)" ]]; then
    echo "$manifest: SHA-256 $actual, but corpus-windows.json pins $(field manifest_sha256) (Microsoft replaces the" \
        "channel manifest over time: update the pin and the package pins, which changes the corpus version)" >&2
    exit 1
fi

# check_pins SDK CRT: every file the pair downloaded matches its pin (or, with --record-pins, is recorded).
check_pins() {
    python3 -I - "$pins" "$out/cache/$1/dl" "$1" "$2" "$record" <<'PYTHON'
import hashlib, json, pathlib, sys

pins_path, dl, sdk, crt, record = sys.argv[1:]
pins_path, dl = pathlib.Path(pins_path), pathlib.Path(dl)
pins = json.loads(pins_path.read_text()) if pins_path.is_file() else {"packages": {}}
packages = pins.setdefault("packages", {})
# The pair's files: the SDK's packages and this CRT version's; another CRT's packages in the shared cache are
# checked when that CRT is fetched.
def ours(relative):
    name = relative.split("/")[-1]
    return not name.startswith("Microsoft.VC.") or f"Microsoft.VC.{crt}." in name
files = {f"{sdk}/{path.relative_to(dl).as_posix()}": path for path in sorted(dl.rglob("*")) if path.is_file()}
files = {key: path for key, path in files.items() if ours(key.split("/", 1)[1])}
digests = {key: hashlib.sha256(path.read_bytes()).hexdigest() for key, path in files.items()}
if record == "true":
    packages.update(digests)
    pins_path.write_text(json.dumps(pins, indent=1, sort_keys=True) + "\n")
    print(f"recorded {len(digests)} package digests for {crt}-{sdk}")
    sys.exit(0)
wanted = {key: value for key, value in packages.items() if key.startswith(sdk + "/") and ours(key.split("/", 1)[1])}
differing = sorted(key for key in digests if key in wanted and wanted[key] != digests[key])
unpinned = sorted(set(digests) - set(wanted))
missing = sorted(set(wanted) - set(digests))
if differing or unpinned or missing:
    print(f"{crt}-{sdk}: {len(differing)} downloads differ from {pins_path.name}, {len(unpinned)} are not pinned, "
          f"{len(missing)} pinned are missing; first: {(differing + unpinned + missing)[:5]}", file=sys.stderr)
    # A download cut short leaves a file that differs from its pin; xwin keeps it and will not fetch it again.
    for key in differing:
        print(f"  differs: {files[key]} (if its download was interrupted, delete this file and fetch again)",
              file=sys.stderr)
    sys.exit(1)
print(f"{crt}-{sdk}: {len(digests)} downloads match their pins")
PYTHON
}

mapfile -t pairs < <(python3 -I -c "
import json, sys
recipe = json.load(open(sys.argv[1]))
for library in recipe['libraries']:
    if library['name'] == 'msvc-crt':
        for version in library['versions']:
            print(version['version'] + ' ' + version['sdk'])
" "$recipe")
for pair in "${pairs[@]}"; do
    read -r crt sdk <<<"$pair"
    [[ -z "$only" || "$only" == "$crt" ]] || continue
    sysroot="$out/$crt-$sdk"
    cache="$out/cache/$sdk"
    # A fetched sysroot is checked again: its downloads must still match the pins.
    if [[ -f "$sysroot/.complete" && "$record" != true ]]; then
        check_pins "$sdk" "$crt"
        echo "$crt-$sdk: already fetched"
        continue
    fi
    xwin_args=(--accept-license --manifest "$manifest" --arch "$(field arch)" --variant "$(field variant)"
        --crt-version "$crt" --sdk-version "$sdk" --cache-dir "$cache")
    echo "$crt-$sdk: downloading"
    xwin "${xwin_args[@]}" download
    check_pins "$sdk" "$crt"
    echo "$crt-$sdk: splatting into $sysroot"
    rm -rf "$sysroot"
    xwin "${xwin_args[@]}" splat --output "$sysroot"
    rm -rf "$cache/unpack"
    for required in crt/lib/x86/libcmt.lib crt/lib/x86_64/libcmt.lib sdk/lib/ucrt/x86/libucrt.lib \
        sdk/lib/ucrt/x86_64/libucrt.lib crt/include/vcruntime.h sdk/include/ucrt/stdio.h; do
        [[ -f "$sysroot/$required" ]] || { echo "$sysroot: no $required after splatting" >&2; exit 1; }
    done
    printf "crt %s\nsdk %s\nmanifest %s\n" "$crt" "$sdk" "$actual" >"$sysroot/.complete"
    echo "$crt-$sdk: done"
done
