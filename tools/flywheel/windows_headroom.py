#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Windows corpus headroom (docs/plans/2026-12-06-windows-corpus.md, slice 0).

usage: windows_headroom.py RAMPAGE OUT   (OUT: tools/flywheel/windows-headroom.sh's output directory)

Per build configuration: the runtime functions linked into each driver (PDB public symbols flagged as functions,
minus the names the driver's own object defines), and how many of them rampage names on the stripped copy
(`function list`, then `function identify` over the starts it left unnamed): correctly (the PDB's name, or the same C name without x86 decoration), wrongly (another name that
is not `sub_`), or not at all. Then, per CRT version and arch, how many functions the runtime archives define:
the most rows built from them could cover.

Needs llvm-pdbutil and llvm-nm on PATH (Homebrew's llvm).
"""

import json
import re
import struct
import subprocess
import sys
from collections import Counter
from pathlib import Path

ARCHIVES = ["libcmt.lib", "libvcruntime.lib", "libcpmt.lib", "msvcrt.lib", "msvcprt.lib", "vcruntime.lib"]
UCRT = ["libucrt.lib"]


def run(*args):
    return subprocess.run(args, capture_output=True, text=True, check=True).stdout


def section_addresses(exe):
    data = Path(exe).read_bytes()
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    sections, optional_size = struct.unpack_from("<HxxxxxxxxxxxxH", data, pe + 6)
    magic = struct.unpack_from("<H", data, pe + 24)[0]
    base = struct.unpack_from("<Q" if magic == 0x20B else "<I", data, pe + 24 + (24 if magic == 0x20B else 28))[0]
    table = pe + 24 + optional_size
    return {index + 1: base + struct.unpack_from("<I", data, table + 40 * index + 12)[0] for index in range(sections)}


def pdb_functions(pdb, exe):
    sections = section_addresses(exe)
    functions = {}
    name = None
    for line in run("llvm-pdbutil", "dump", "--publics", pdb).splitlines():
        found = re.search(r"S_PUB32 \[size = \d+\] `(.*)`", line)
        if found:
            name = found.group(1)
            continue
        found = re.search(r"flags = ([^,]*), addr = (\d+):(\d+)", line)
        if found and name is not None and "function" in found.group(1) and int(found.group(2)) in sections:
            address = sections[int(found.group(2))] + int(found.group(3))
            functions.setdefault(address, []).append(name)
        name = None
    return functions


def defined(path):
    names = set()
    for line in run("llvm-nm", "--defined-only", path).splitlines():
        parts = line.split()
        if len(parts) >= 3:
            names.add(parts[2])
    return names


def demangled(names):
    """llvm-undname's spelling of each MSVC C++ name, as rampage prints them."""
    mangled = sorted({name for name in names if name.startswith("?")})
    if not mangled:
        return {}
    out = subprocess.run(["llvm-undname"], input="\n".join(mangled) + "\n", capture_output=True, text=True).stdout
    spelled = {}
    lines = [line for line in out.splitlines() if line.strip()]
    # llvm-undname echoes each input line, then prints its demangling.
    for index in range(0, len(lines) - 1, 2):
        spelled[lines[index].strip()] = lines[index + 1].strip()
    return spelled


def normal(text):
    for word in ["public:", "private:", "protected:", "virtual", "static", "__thiscall", "__cdecl", "__stdcall",
                 "__fastcall", "__vectorcall", "__ptr64", "struct", "class", "enum", "union"]:
        text = re.sub(r"(?<![A-Za-z0-9_])" + re.escape(word) + r"(?![A-Za-z0-9_])", "", text)
        text = text.replace("unsigned __int64", "uint64_t").replace("__int64", "int64_t")
    # One space where a space separates two words (the return type from the name); none around punctuation.
    text = re.sub(r"\s+", " ", text).strip()
    return re.sub(r"\s*([,<>()*&:\[\]])\s*", r"\1", text)


def same_cxx(got, demangled_truth):
    """rampage's demangled spelling against llvm-undname's for one C++ truth name: equal once both are
    normalised, or equal after undname's return type, which ends at a space."""
    ours, theirs = normal(got), normal(demangled_truth)
    return bool(ours) and (ours == theirs or theirs.endswith(" " + ours))


def plain(name):
    """The C name an x86 decoration spells: `_strlen` and `@f@8` and `_f@4` read as `strlen` and `f`."""
    if name.startswith("?"):
        return name
    name = re.sub(r"@\d+$", "", name)
    return name[1:] if name[:1] in "_@" else name


def score(rampage, configuration):
    counts = Counter()
    wrong = []
    for exe in sorted(configuration.glob("*.exe")):
        program = defined(exe.with_suffix(".obj"))
        truth = {address: names for address, names in pdb_functions(exe.with_suffix(".pdb"), exe).items()
                 if not program.intersection(names)}
        spelled = demangled(name for names in truth.values() for name in names)
        listed = json.loads(run(rampage, "--json", "function", "list", str(configuration / "stripped" / exe.name)))
        named = {int(row["address"], 16): row["name"] for row in listed}
        # Signature names come from identification (bundled databases, then any RAMPAGE_PACKS), over unnamed starts.
        identified = json.loads(run(rampage, "--json", "function", "identify", str(configuration / "stripped" / exe.name)))
        for match in identified.get("matches", []):
            address = int(match["address"], 16)
            if named.get(address, "sub_").startswith("sub_"):
                named[address] = match["name"]
        x86 = configuration.name.startswith("x86")
        for address, names in truth.items():
            got = named.get(address)
            # Exact names; on x86 also C names without their decoration (x64 C names have none).
            accepted = set(names) | ({plain(name) for name in names} if x86 else set())
            mangled = [spelled[name] for name in names if name in spelled]
            counts["runtime functions"] += 1
            if got is None:
                counts["not discovered"] += 1
            elif (got in accepted or (x86 and plain(got) in accepted)
                  or any(same_cxx(got, form) for form in mangled)):
                counts["named correctly"] += 1
            elif got.startswith("sub_"):
                counts["unnamed"] += 1
            else:
                counts["named wrongly"] += 1
                wrong.append((exe.name, hex(address), names[0], got))
    return counts, wrong


def archive_counts(sysroot, arch):
    libarch = {"x86": "x86", "x64": "x86_64"}[arch]
    counts = {}
    for name in ARCHIVES:
        path = sysroot / "crt" / "lib" / libarch / name
        if path.exists():
            counts[name] = sum(1 for line in run("llvm-nm", "--defined-only", str(path)).splitlines()
                               if re.match(r"^[0-9a-f]+ T ", line))
    for name in UCRT:
        path = sysroot / "sdk" / "lib" / "ucrt" / libarch / name
        if path.exists():
            counts[name] = sum(1 for line in run("llvm-nm", "--defined-only", str(path)).splitlines()
                               if re.match(r"^[0-9a-f]+ T ", line))
    return counts


def main():
    rampage, out = sys.argv[1], Path(sys.argv[2])
    root = Path(__file__).resolve().parents[2]
    report = {}
    for crt in sorted(path for path in out.iterdir() if path.is_dir()):
        for configuration in sorted(path for path in crt.iterdir() if path.is_dir()):
            counts, wrong = score(rampage, configuration)
            key = f"{crt.name}/{configuration.name}"
            report[key] = dict(counts)
            print(key, json.dumps(dict(counts)))
            for row in wrong[:10]:
                print("   wrong:", *row)
        for arch in ["x86", "x64"]:
            counts = archive_counts(root / "target" / "flywheel" / "xwin" / crt.name, arch)
            report[f"{crt.name}/{arch} archives"] = counts
            print(f"{crt.name}/{arch} archives", json.dumps(counts))
    (out / "report.json").write_text(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()
