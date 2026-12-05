#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Swift metadata headroom (docs/plans/2026-12-05-swift-metadata.md, slice 0).

usage: headroom.py RAMPAGE BINARY...   (BINARY: the unstripped executable; BINARY.stripped and BINARY.truth.tsv
beside it, as tools/swift-corpus/build.sh writes them)

Per binary: the own Swift functions (defined text symbols of the unstripped build) by what in a stripped binary
could name them (a class vtable entry: a method descriptor `<impl>Tq` exists; a protocol witness `...TW` in a
witness table; a type metadata accessor `...Ma` in a type descriptor; nothing else), the Swift imports a stripped
build calls by mangled name, and how many of each rampage names today (`function list` on the stripped build:
a name other than `sub_<address>` at a truth address).
"""

import json
import subprocess
import sys
from collections import Counter


def nm(path, *flags):
    out = subprocess.run(["nm", *flags, path], capture_output=True, text=True, check=True).stdout
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 3:
            yield int(parts[0], 16), parts[1], parts[2]
        elif len(parts) == 2:
            yield None, parts[0], parts[1]
        elif len(parts) == 1:
            yield None, "U", parts[0]


def main():
    rampage, binaries = sys.argv[1], sys.argv[2:]
    total = Counter()
    for binary in binaries:
        symbols = list(nm(binary))
        names = {name for _, _, name in symbols}
        own = {address: name for address, kind, name in symbols if kind in "tT" and name.lstrip("_").startswith("$s")}
        counts = Counter()
        for address, name in own.items():
            if name + "Tq" in names:
                counts["class vtable method"] += 1
            elif name.endswith("TW"):
                counts["protocol witness"] += 1
            elif name.endswith("Ma"):
                counts["type metadata accessor"] += 1
            else:
                counts["no metadata"] += 1
        imports = [name for _, kind, name in nm(binary + ".stripped", "-u") if name.lstrip("_").startswith("$s")]
        listed = json.loads(subprocess.run([rampage, "--json", "function", "list", binary + ".stripped"],
                                           capture_output=True, text=True, check=True).stdout)
        named = {int(row["address"], 16) for row in listed
                 if not str(row.get("name", "")).startswith("sub_")}
        counts["own swift functions"] = len(own)
        counts["... named by rampage today"] = len(named & set(own))
        counts["swift imports (mangled)"] = len(imports)
        counts["functions rampage lists"] = len(listed)
        print(binary.rsplit("/", 1)[-1], json.dumps(dict(counts)))
        total.update(counts)
    print("total", json.dumps(dict(total)))


if __name__ == "__main__":
    main()
