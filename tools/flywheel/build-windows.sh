#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Builds the flywheel's Windows library-identification corpus (docs/flywheel.md, "Windows corpus") from the recipe
# tools/flywheel/corpus-windows.json, against the CRT and SDK sysroots tools/flywheel/fetch-windows.sh fetched.
#
# The target library is the MSVC runtime. Programs are compiled with clang-cl and linked with lld-link against one
# CRT version (and the UCRT of the SDK paired with it), per architecture (x86, x64), runtime (/MT static, /MD) and
# optimisation (/Od, /O2). CRT versions are split into train, held-out and final in the recipe, and so are
# programs: training binaries link the owned training drivers (the recipe's `drivers`), held-out and final binaries
# other programs (`heldout_programs`: owned held-out drivers, and programs of the `program` libraries, compiled
# against the binary's CRT, whose functions are listed as the program's own). Negatives (a library no other split
# links, and owned programs) are linked the same way against a training CRT; no CRT name may land on their own
# code.
#
# Each link gives one image: twin/<id>.exe with twin/<id>.pdb beside it (where the truth comes from, GUID and age
# checked), and the same image as bin/<id>.exe with no PDB beside it (what is evaluated). obj/<id>.obj is the
# driver's object (the program's own functions). lib/<crt>-<sdk>-<arch>-<runtime>.names.json lists, per origin
# (`msvc-crt`, `ucrt`), the functions the CRT archives define (llvm-nm, import members left out) and the archives'
# file names (a static function the PDB names only undecorated takes the origin of its archive); for negatives,
# lib/<library>-<version>-<arch>-<runtime>-<opt>.names.json lists the negative library's own functions. Every
# binary records the versions of the runtimes it links (`runtime_versions`: the UCRT's SDK beside the CRT).
# lib/archives/<version>/<arch>/ holds a clone of every runtime archive of the training versions, which the
# manifest lists in arm_archives with its SHA-256: the deterministic arm's second body source.
#
# Output: OUT/<version>/ with bin/, twin/, obj/, lib/ and manifest.json (the schema build-corpus.sh writes, plus
# twin_pdb, library_names, program_group, runtime_versions and arm_archives), where <version> is "libid-" and the first 12 hex digits of a SHA-256 over this
# script, the recipe, the package pins, the driver sources and the toolchain versions. The same inputs give the
# same version.
#
# Reproducibility: tools/flywheel/expected-digests-windows.json records the stripped binaries' SHA-256 of a
# reference build (`--record-digests` writes it); every other build compares against it and fails, writing no
# manifest, when a binary's digest differs from the recorded one or either side lacks a binary the other has.
#
# Everything built here links Microsoft's runtime: it lives under target/ and is never committed. A sysroot that
# is missing, was not completely fetched or was fetched from another channel manifest than the recipe's pins
# stops the build with the command to run.
#
# Requires: bash 4 or later (mapfile), Homebrew LLVM (clang-cl, lld-link, llvm-nm), curl, python3, and the
# sysroots of fetch-windows.sh.
#
# Usage: tools/flywheel/build-windows.sh [--out DIR] [--xwin DIR] [--source-cache DIR] [--jobs N] [--record-digests]
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
out="$repo/target/flywheel/corpus"
xwin_dir="$repo/target/flywheel/xwin"
cache="$repo/target/flywheel/sources"
jobs=2
record_digests=false
llvm=${FLYWHEEL_LLVM:-/opt/homebrew/opt/llvm/bin}
clang_cl="$llvm/clang-cl"
llvm_nm="$llvm/llvm-nm"
lld_link=${FLYWHEEL_LLD_LINK:-/opt/homebrew/bin/lld-link}

usage() {
    sed -n '2,35p' "$0" | sed 's/^# \{0,1\}//' >&2
    exit 2
}
while [[ $# -gt 0 ]]; do
    case "$1" in
        --out) out=$2; shift 2 ;;
        --xwin) xwin_dir=$2; shift 2 ;;
        --source-cache) cache=$2; shift 2 ;;
        --jobs) jobs=$2; shift 2 ;;
        --record-digests) record_digests=true; shift ;;
        -h | --help) usage ;;
        *) echo "unknown argument: $1" >&2; usage ;;
    esac
done
for tool in "$clang_cl" "$llvm_nm" "$lld_link"; do
    [[ -x "$tool" ]] || { echo "$tool not found (brew install llvm lld)" >&2; exit 1; }
done

recipe="$here/corpus-windows.json"
pins="$here/$(python3 -I -c "import json, sys; print(json.load(open(sys.argv[1]))['xwin']['packages_file'])" "$recipe")"
expected="$here/expected-digests-windows.json"
[[ -f "$pins" ]] || { echo "$pins is missing; run tools/flywheel/fetch-windows.sh --record-pins" >&2; exit 1; }

# One query of the recipe: python3 prints the requested fields, separated by |, one record per line.
query() {
    python3 -I -c "
import json, sys
recipe = json.load(open(sys.argv[1]))
what = sys.argv[2]
libraries = {library['name']: library for library in recipe['libraries']}
crt = libraries['msvc-crt']
if what == 'crts':
    for version in crt['versions']:
        print('|'.join([version['version'], version['sdk'], version['split']]))
elif what == 'negative-crt':
    sdk = {version['version']: version['sdk'] for version in crt['versions']}[recipe['negative_crt']]
    print(recipe['negative_crt'] + '|' + sdk)
elif what == 'drivers':
    print('\n'.join(crt['drivers']))
elif what == 'heldout-programs':
    for program in crt['heldout_programs']:
        print(program['driver'] + '|' + program.get('library', ''))
elif what in ('negatives', 'sourced', 'library'):
    # negatives: the negative libraries; sourced: every library built from sources here (negatives and the held-out
    # programs' libraries); library NAME: that library alone.
    only = sys.argv[3] if what == 'library' else None
    for library in recipe['libraries']:
        if what == 'negatives' and library['role'] != 'negative':
            continue
        if what == 'sourced' and library['role'] not in ('negative', 'program'):
            continue
        if what == 'library' and library['name'] != only:
            continue
        for version in library['versions']:
            print('|'.join([library['name'], version['version'], version.get('url', ''), version.get('sha256', ''),
                            version.get('root', ''), ' '.join(library['include']), ' '.join(library['defines']),
                            ' '.join(library['sources']), ' '.join(library.get('drivers', []))]))
elif what == 'archives':
    runtime, lib = sys.argv[3], sys.argv[4]
    for library in recipe['libraries']:
        for archive in library.get('archives', {}).get(runtime, []):
            print(library['name'] + '|' + archive.replace('{lib}', lib))
elif what == 'arches':
    for arch in recipe['arches']:
        print('|'.join([arch['name'], arch['target'], arch['machine'], arch['lib']]))
elif what == 'runtimes':
    print('\n'.join(recipe['runtimes']))
elif what == 'optimizations':
    print('\n'.join(recipe['optimizations']))
else:
    sys.exit(f'unknown recipe query {what}')
" "$recipe" "$@"
}

# records NAME QUERY...: the query's records, one per line, into the array NAME. A failing query stops the build
# (or the cell it runs in), which a process substitution would not.
# shellcheck disable=SC2034 # `into` names the caller's array.
records() {
    local -n into=$1
    shift
    local text
    text=$(query "$@") || { echo "recipe query failed: $*" >&2; exit 1; }
    into=()
    if [[ -n "$text" ]]; then
        mapfile -t into <<<"$text"
    fi
}

clang_version=$("$clang_cl" --version | head -n 1)
lld_version=$("$lld_link" --version | head -n 1)
nm_version=$("$llvm_nm" --version | grep -i version | head -n 1)

version_input() {
    cat "$0" "$recipe" "$pins"
    local listed
    listed=$(
        query drivers
        query heldout-programs | cut -d'|' -f1
        query negatives | cut -d'|' -f9 | tr ' ' '\n'
    ) || { echo "recipe query failed" >&2; exit 1; }
    printf '%s\n' "$listed" | LC_ALL=C sort -u | while read -r driver; do
        [[ -n "$driver" ]] || continue
        printf '%s\n' "$driver"
        cat "$here/drivers/$driver"
    done
    printf 'clang-cl %s\nlld-link %s\nllvm-nm %s\n' "$clang_version" "$lld_version" "$nm_version"
}
version="libid-$(version_input | shasum -a 256 | cut -c1-12)"
root="$out/$version"
work="$root/.work"
if [[ -f "$root/manifest.json" ]]; then
    echo "corpus $version is already built: $root"
    exit 0
fi

# The recipe's lists, filled by `records`.
declare -a crts=() sourced=() negatives=() drivers=() heldout_programs=() arches=() runtimes=() optimizations=() \
    archive_records=()
records crts crts
negative_crt=$(query negative-crt)
manifest_sha=$(python3 -I -c "import json, sys; print(json.load(open(sys.argv[1]))['xwin']['manifest_sha256'])" \
    "$recipe")
# Every sysroot must be complete, and fetched from the recipe's pinned channel manifest, before anything is built.
for record in "${crts[@]}"; do
    IFS="|" read -r crt sdk _split <<<"$record"
    if [[ ! -f "$xwin_dir/$crt-$sdk/.complete" ]]; then
        echo "$xwin_dir/$crt-$sdk is missing or incomplete; run: tools/flywheel/fetch-windows.sh --out $xwin_dir" \
            "--only $crt" >&2
        exit 1
    fi
    fetched_sha=$(sed -n 's/^manifest //p' "$xwin_dir/$crt-$sdk/.complete")
    if [[ "$fetched_sha" != "$manifest_sha" ]]; then
        echo "$xwin_dir/$crt-$sdk was fetched from channel manifest '${fetched_sha:-unknown}', not the recipe's" \
            "$manifest_sha; delete it and run: tools/flywheel/fetch-windows.sh --out $xwin_dir --only $crt" >&2
        exit 1
    fi
done

rm -rf "$root"
mkdir -p "$root/bin" "$root/twin" "$root/obj" "$root/lib" "$work/src" "$work/rows" "$work/xwin" "$cache"
# Inputs are reached through links under the corpus root, so every path a compile or link records is relative.
ln -s "$here/drivers" "$work/drivers"
for record in "${crts[@]}"; do
    IFS="|" read -r crt sdk _split <<<"$record"
    ln -s "$xwin_dir/$crt-$sdk" "$work/xwin/$crt-$sdk"
done
echo "building corpus $version into $root ($clang_version; $lld_version; jobs $jobs)"

# Fetch and check every source archive (negatives and the held-out programs' libraries), then extract it.
records negatives negatives
records sourced sourced
for record in "${sourced[@]}"; do
    IFS="|" read -r name library_version url sha256 source_root _rest <<<"$record"
    [[ -n "$url" ]] || continue
    archive="$cache/$name-$library_version-$(basename "$url")"
    if [[ ! -f "$archive" ]]; then
        echo "fetching $url"
        curl -fsSL -o "$archive.partial" "$url"
        mv "$archive.partial" "$archive"
    fi
    actual=$(shasum -a 256 "$archive" | cut -d' ' -f1)
    if [[ "$actual" != "$sha256" ]]; then
        echo "$archive: SHA-256 $actual, but corpus-windows.json pins $sha256" >&2
        exit 1
    fi
    tar -xzf "$archive" -C "$work/src"
    [[ -d "$work/src/$source_root" ]] || { echo "$archive has no $source_root/" >&2; exit 1; }
done

# defined_functions ARCHIVE_OR_OBJECT...: the code symbols each defines, one per line. Members named after a DLL are
# import stubs: an import library defines no code of its own.
defined_functions() {
    "$llvm_nm" --defined-only "$@" | awk '
        /:$/ { member = $0; imports = (member ~ /\.(dll|DLL|Dll):$/); next }
        !imports && NF >= 3 && ($2 == "T" || $2 == "t") { print $3 }' | LC_ALL=C sort -u
}

# library_names CRT SDK ARCH LIB RUNTIME: lib/<crt>-<sdk>-<arch>-<runtime>.names.json, per origin.
library_names() {
    local crt=$1 sdk=$2 arch=$3 lib=$4 runtime=$5
    local sysroot="$xwin_dir/$crt-$sdk" file="$root/lib/$crt-$sdk-$arch-$runtime.names.json"
    local listing="$work/names-$crt-$arch-$runtime"
    mkdir -p "$listing"
    local origins=() archives
    records archives archives "$runtime" "$lib"
    for record in "${archives[@]}"; do
        IFS="|" read -r origin archive <<<"$record"
        [[ -f "$sysroot/$archive" ]] || { echo "$sysroot: no $archive" >&2; return 1; }
        defined_functions "$sysroot/$archive" >>"$listing/$origin"
        basename "$archive" >>"$listing/$origin.archives"
        [[ " ${origins[*]} " == *" $origin "* ]] || origins+=("$origin")
    done
    python3 -I - "$file" "$listing" "${origins[@]}" <<'PYTHON'
import json, pathlib, sys
file, listing, origins = sys.argv[1], pathlib.Path(sys.argv[2]), sys.argv[3:]
entries = [{"origin": origin, "archives": (listing / f"{origin}.archives").read_text().split(),
            "names": sorted(set((listing / origin).read_text().split()))} for origin in origins]
pathlib.Path(file).write_text(json.dumps(entries, indent=0) + "\n")
PYTHON
}

# link_binary ID SYSROOT TARGET MACHINE LIB RUNTIME OPT SOURCE EXTRA_OBJECTS...: compiles SOURCE into obj/ID.obj and
# links twin/ID.exe and its PDB, then copies the image to bin/ID.exe.
link_binary() {
    local id=$1 sysroot=$2 target=$3 machine=$4 lib=$5 runtime=$6 opt=$7 source=$8
    shift 8
    local std=/std:c11
    [[ "$source" == *.cpp ]] && std=/std:c++17
    compile "$sysroot" "$target" "$runtime" "$opt" "$source" "obj/$id.obj" "$std" "${include_flags[@]}"
    (
        cd "$root"
        "$lld_link" "obj/$id.obj" "$@" "/out:twin/$id.exe" "/pdb:twin/$id.pdb" /pdbaltpath:%_PDB% /debug \
            /pdbsourcepath:/flywheel /opt:ref /opt:icf /Brepro /timestamp:0 /incremental:no /subsystem:console \
            "/machine:$machine" \
            "/libpath:$sysroot/crt/lib/$lib" "/libpath:$sysroot/sdk/lib/ucrt/$lib" "/libpath:$sysroot/sdk/lib/um/$lib" \
            >"$work/link-$id.log" 2>&1
    ) || { grep -v 'LNK4099\|failed to load reference' "$work/link-$id.log" >&2; return 1; }
    cp "$root/twin/$id.exe" "$root/bin/$id.exe"
}

# compile SYSROOT TARGET RUNTIME OPT SOURCE OBJECT FLAGS...: every path relative to the corpus root, where it runs,
# so no local directory reaches the objects, the PDB or (through the PDB's hash in /Brepro's identity) the image.
compile() {
    local sysroot=$1 target=$2 runtime=$3 opt=$4 source=$5 object=$6
    shift 6
    (
        cd "$root"
        "$clang_cl" --target="$target" /c "/$opt" "/$runtime" /EHsc /Brepro /Z7 -w -gno-codeview-command-line \
            -fdebug-compilation-dir=/flywheel -Xclang "-object-file-name=/flywheel/$object" \
            /imsvc "$sysroot/crt/include" /imsvc "$sysroot/sdk/include/ucrt" /imsvc "$sysroot/sdk/include/um" \
            /imsvc "$sysroot/sdk/include/shared" "$@" "/Fo:$object" -- "$source"
    )
}

# row ID KEY=VALUE...: one binary's manifest fields, one per line (values may hold any character but a newline).
row() {
    local id=$1
    shift
    local field
    for field in "$@"; do
        [[ "$field" != *$'\n'* ]] || { echo "row $id: a field holds a newline" >&2; return 1; }
    done
    printf '%s\n' "id=$id" "$@" >"$work/rows/$id.row"
}

# compile_library LIBRARY_RECORD SYSROOT TARGET RUNTIME OPT TAG: compiles a library's sources into
# .work/TAG/ against SYSROOT and writes lib/TAG.names.json (its functions, origin the library's name). Sets the
# caller's include_flags (the library's include directories and defines, for its drivers), library_objects and
# library_names_file (empty for a library without sources).
compile_library() {
    local name library_version _url _sha256 source_root include defines sources _drivers
    IFS="|" read -r name library_version _url _sha256 source_root include defines sources _drivers <<<"$1"
    local sysroot=$2 target=$3 runtime=$4 opt=$5 tag=$6
    local objects=".work/$tag"
    mkdir -p "$root/$objects"
    include_flags=()
    for directory in $include; do include_flags+=("/I.work/src/$source_root/$directory"); done
    for define in $defines; do include_flags+=("/D$define"); done
    library_objects=()
    for source in $sources; do
        local object
        object="$objects/$(basename "$source" .c).obj"
        compile "$sysroot" "$target" "$runtime" "$opt" ".work/src/$source_root/$source" "$object" /std:c11 \
            "${include_flags[@]}"
        library_objects+=("$object")
    done
    library_names_file=""
    if [[ ${#library_objects[@]} -gt 0 ]]; then
        library_names_file="lib/$tag.names.json"
        (cd "$root" && defined_functions "${library_objects[@]}") | python3 -I -c "
import json, sys
print(json.dumps([{'origin': sys.argv[1], 'names': sorted(set(sys.stdin.read().split()))}], indent=0))" "$name" \
            >"$root/$library_names_file"
    fi
}

# build_crt_cell CRT SDK SPLIT ARCH TARGET MACHINE LIB RUNTIME OPT: every program of the split against one CRT
# configuration: the training drivers for a training CRT, the held-out programs for a held-out or final one. A
# held-out program with a library links it, compiled against the same CRT, and its functions are the program's.
build_crt_cell() {
    local crt=$1 sdk=$2 split=$3 arch=$4 target=$5 machine=$6 lib=$7 runtime=$8 opt=$9
    local sysroot=".work/xwin/$crt-$sdk" names="lib/$crt-$sdk-$arch-$runtime.names.json"
    local programs=()
    if [[ "$split" == train ]]; then
        for driver in "${drivers[@]}"; do programs+=("$driver|"); done
    else
        programs=("${heldout_programs[@]}")
    fi
    for record in "${programs[@]}"; do
        local driver library program
        IFS="|" read -r driver library <<<"$record"
        program=$(basename "${driver%.*}")
        local id="msvc-crt-$crt-$program-$arch-$runtime-$opt"
        local include_flags=() library_objects=() library_names_file="" owner=msvc-crt group=owned
        if [[ -n "$library" ]]; then
            local library_record
            library_record=$(query library "$library") || return 1
            [[ -n "$library_record" ]] || { echo "the recipe has no library $library" >&2; return 1; }
            compile_library "$library_record" "$sysroot" "$target" "$runtime" "$opt" \
                "msvc-crt-$crt-$library-$arch-$runtime-$opt"
            owner=$library
            group=$library
        fi
        link_binary "$id" "$sysroot" "$target" "$machine" "$lib" "$runtime" "$opt" ".work/drivers/$driver" \
            "${library_objects[@]}"
        row "$id" "program=$owner/$program" library=msvc-crt "library_version=$crt" "split=$split" "arch=$arch" \
            "compiler=clang-cl-$runtime" "opt=$opt" "library_names=$names" "program_names=$library_names_file" \
            "program_group=$group" "runtime=ucrt=$sdk"
    done
    echo "  built msvc-crt $crt-$sdk $arch-$runtime-$opt ($split)"
}

# build_negative_cell NEGATIVE_RECORD ARCH TARGET MACHINE LIB RUNTIME OPT: a negative library and its drivers,
# against the negative CRT.
build_negative_cell() {
    local name library_version _url _sha256 _source_root _include _defines _sources negative_drivers
    IFS="|" read -r name library_version _url _sha256 _source_root _include _defines _sources negative_drivers <<<"$1"
    local arch=$2 target=$3 machine=$4 lib=$5 runtime=$6 opt=$7
    local crt sdk
    IFS="|" read -r crt sdk <<<"$negative_crt"
    local sysroot=".work/xwin/$crt-$sdk" tag="$name-$library_version-$arch-$runtime-$opt"
    local include_flags=() library_objects=() library_names_file=""
    compile_library "$1" "$sysroot" "$target" "$runtime" "$opt" "$tag"
    local names=$library_names_file
    for driver in $negative_drivers; do
        local program
        program=$(basename "${driver%.*}")
        local id="$name-$library_version-$program-$arch-$runtime-$opt"
        link_binary "$id" "$sysroot" "$target" "$machine" "$lib" "$runtime" "$opt" ".work/drivers/$driver" \
            "${library_objects[@]}"
        row "$id" "program=$name/$program" "library=$name" "library_version=$library_version" split=negative \
            "arch=$arch" "compiler=clang-cl-$runtime" "opt=$opt" "library_names=$names" "runtime=msvc-crt=$crt" \
            "runtime=ucrt=$sdk"
    done
    echo "  built negative $tag"
}

records drivers drivers
records heldout_programs heldout-programs
records arches arches
records runtimes runtimes
records optimizations optimizations

# The CRT's function names per configuration, before any cell needs them.
for record in "${crts[@]}"; do
    IFS="|" read -r crt sdk _split <<<"$record"
    for arch_record in "${arches[@]}"; do
        IFS="|" read -r arch _target _machine lib <<<"$arch_record"
        for runtime in "${runtimes[@]}"; do
            library_names "$crt" "$sdk" "$arch" "$lib" "$runtime"
        done
    done
done

# The training versions' runtime archives, cloned (copy-on-write where the file system allows) into lib/archives/ for
# the deterministic arm: one copy per (version, arch, file), the UCRT once per SDK. A UCRT archive another CRT
# version's sysroot already gave must be byte-identical to it. The list is tab-separated, one archive per line.
: >"$work/arm-archives"
for record in "${crts[@]}"; do
    IFS="|" read -r crt sdk split <<<"$record"
    [[ "$split" == train ]] || continue
    for arch_record in "${arches[@]}"; do
        IFS="|" read -r arch _target _machine lib <<<"$arch_record"
        for runtime in "${runtimes[@]}"; do
            records archive_records archives "$runtime" "$lib"
            for archive_record in "${archive_records[@]}"; do
                IFS="|" read -r origin archive <<<"$archive_record"
                archive_version=$crt
                [[ "$origin" == msvc-crt ]] || archive_version=$sdk
                source_archive="$xwin_dir/$crt-$sdk/$archive"
                destination="lib/archives/$archive_version/$arch/$(basename "$archive")"
                if [[ -f "$root/$destination" ]]; then
                    cmp -s "$source_archive" "$root/$destination" || {
                        echo "$source_archive differs from the $destination another sysroot of $origin" \
                            "$archive_version gave" >&2
                        exit 1
                    }
                    continue
                fi
                mkdir -p "$(dirname "$root/$destination")"
                cp -c "$source_archive" "$root/$destination" 2>/dev/null || cp "$source_archive" "$root/$destination"
                printf '%s\t%s\t%s\t%s\n' "$destination" "$arch" "$origin" "$archive_version" >>"$work/arm-archives"
            done
        done
    done
done

wait_for_slot() {
    while [[ $(jobs -rp | wc -l) -ge $jobs ]]; do
        sleep 0.2
    done
}
pids=()
for arch_record in "${arches[@]}"; do
    IFS="|" read -r arch target machine lib <<<"$arch_record"
    for runtime in "${runtimes[@]}"; do
        for opt in "${optimizations[@]}"; do
            for record in "${crts[@]}"; do
                IFS="|" read -r crt sdk split <<<"$record"
                wait_for_slot
                build_crt_cell "$crt" "$sdk" "$split" "$arch" "$target" "$machine" "$lib" "$runtime" "$opt" \
                    </dev/null &
                pids+=("$!")
            done
            for record in "${negatives[@]}"; do
                wait_for_slot
                build_negative_cell "$record" "$arch" "$target" "$machine" "$lib" "$runtime" "$opt" </dev/null &
                pids+=("$!")
            done
        done
    done
done
failed=0
for pid in "${pids[@]}"; do
    wait "$pid" || failed=$((failed + 1))
done
if [[ $failed -gt 0 ]]; then
    echo "$failed cells failed; no manifest written" >&2
    exit 1
fi
built=$(find "$work/rows" -name '*.row' | wc -l | tr -d ' ')
echo "$built binaries built in ${SECONDS}s"

python3 -I - "$root" "$version" "$recipe" "$clang_version" "$lld_version" "$nm_version" "$expected" "$record_digests" <<'PYTHON'
import hashlib, json, pathlib, sys

root, corpus_version, recipe_path, clang_version, lld_version, nm_version, expected_path, record = sys.argv[1:]
root = pathlib.Path(root)
recipe = json.loads(pathlib.Path(recipe_path).read_text())

def digest(path):
    return hashlib.sha256((root / path).read_bytes()).hexdigest()

binaries = []
for row in sorted((root / ".work" / "rows").glob("*.row")):
    fields, runtime_versions = {}, {}
    for line in row.read_text().split("\n"):
        if not line:
            continue
        key, _, value = line.partition("=")
        if key == "runtime":
            origin, _, runtime_version = value.partition("=")
            runtime_versions[origin] = runtime_version
        else:
            fields[key] = value
    identifier, program, library, library_version, split, arch, compiler, opt = (
        fields[key] for key in ("id", "program", "library", "library_version", "split", "arch", "compiler", "opt"))
    names = fields.get("library_names", "")
    program_library = fields.get("program_names", "")
    entry = {
        "id": identifier,
        "program": program,
        "library": library,
        "library_version": library_version,
        "split": split,
        "arch": arch,
        "compiler": compiler,
        "opt": opt,
        "stripped": f"bin/{identifier}.exe",
        "twin": f"twin/{identifier}.exe",
        "program_object": f"obj/{identifier}.obj",
        "twin_pdb": f"twin/{identifier}.pdb",
    }
    if fields.get("program_group"):
        entry["program_group"] = fields["program_group"]
    if runtime_versions:
        entry["runtime_versions"] = runtime_versions
    if names:
        entry["library_names"] = names
    if program_library:
        # A held-out program's library (zlib, ...): its functions are the program's own, never truth.
        entry["program_names"] = sorted({name for origin in json.loads((root / program_library).read_text())
                                         for name in origin["names"]})
    for key in ("stripped", "twin", "program_object", "twin_pdb", "library_names"):
        if key in entry:
            entry[key + "_sha256"] = digest(entry[key])
    binaries.append(entry)
manifest = {
    "schema_version": 2,
    "family": recipe["family"],
    "name": recipe["name"],
    "version": corpus_version,
    "toolchains": {"clang-cl": clang_version, "lld-link": lld_version, "llvm-nm": nm_version,
                   "xwin": recipe["xwin"]["version"]},
    "libraries": [
        {"name": library["name"], "license": library["license"], "role": library["role"],
         "versions": [{key: value for key, value in entry.items() if key != "root"} for entry in library["versions"]]}
        for library in recipe["libraries"]
    ],
    "split": recipe["split"],
    "binaries": binaries,
    "arm_archives": [
        {"path": path, "sha256": digest(path), "arch": arch, "origin": origin, "library_version": archive_version}
        for path, arch, origin, archive_version in (line.split("\t") for line in
                                            (root / ".work" / "arm-archives").read_text().split("\n") if line)
    ],
}
digests = {entry["id"]: entry["stripped_sha256"] for entry in binaries}
expected_path = pathlib.Path(expected_path)
if record == "true":
    expected_path.write_text(json.dumps({"corpus_version": corpus_version, "stripped_sha256": digests}, indent=1,
                                        sort_keys=True) + "\n")
    print(f"recorded {len(digests)} expected digests in {expected_path}")
else:
    # No manifest unless every binary is the reference build's: a corpus without one is not used, and rebuilds.
    if not expected_path.is_file():
        sys.exit(f"REPRODUCIBILITY: {expected_path} is missing; record it with --record-digests")
    reference = json.loads(expected_path.read_text())
    wanted = reference.get("stripped_sha256", {})
    differing = sorted(key for key in digests if key in wanted and wanted[key] != digests[key])
    missing = sorted(set(wanted) - set(digests))
    unrecorded = sorted(set(digests) - set(wanted))
    if differing or missing or unrecorded:
        sys.exit(f"REPRODUCIBILITY: against {expected_path.name} (recorded for {reference.get('corpus_version')}), "
                 f"{len(differing)} binaries differ, {len(missing)} were not built, {len(unrecorded)} are not "
                 f"recorded; first: {(differing + missing + unrecorded)[:5]}. No manifest written; if the change is "
                 f"intended, rebuild with --record-digests")
    print(f"reproducibility: all {len(wanted)} recorded digests match")

(root / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
print(f"{len(binaries)} binaries; manifest {root / 'manifest.json'}")
PYTHON
