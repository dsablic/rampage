#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Select PE+PDB pairs from the Assemblage Windows PE archive (Windows corpus slice 4, source A).

The archive (Hugging Face changliu8541/Assemblage_PE, `binaries.tar.xz`, which is zstd despite its name) holds
about 91k PEs and, elsewhere in the archive, the PDBs link.exe wrote, named
`<build>_<arch>_<mode>_<toolset>_<opt>_<stem>.pdb`. A PE names no build, so a PE and its PDB are paired by the
GUID of the PE's CodeView record and of the PDB's information stream. They are far apart in the archive, so the
selection reads it twice:

    # The dataset revision slice 4 read (2024-10-23); `main` may move.
    URL=https://huggingface.co/datasets/changliu8541/Assemblage_PE/resolve/19a8f947f5a04d03edea78e61790226b55f92ac2/binaries.tar.xz
    curl -sL $URL | zstd -dc | python3 -I assemblage_select.py index OUT/index.jsonl
    python3 -I assemblage_select.py select OUT/index.jsonl OUT/selection.jsonl [--release 10 --debug 2]
    curl -sL $URL | zstd -dc | python3 -I assemblage_select.py extract OUT/selection.jsonl OUT/pairs

`index` records every PE's and every project PDB's identity (the compiler's own `vc14x.pdb` are skipped);
`select` keeps paired PEs up to a quota per bucket (arch, build mode, toolset, optimisation), in GUID order
(arbitrary but fixed), of bounded size and one build per project; `extract` writes the selected members to `OUT/pairs/<bucket>/<guid>/`. Nothing in the
archive is executed or extracted by tar: members are read as bytes and written under names made here. Run with
`python3 -I`.
"""

import argparse
import hashlib
import json
import re
import struct
import sys
import tarfile
from collections import defaultdict
from pathlib import Path

PDB_NAME = re.compile(r"^([0-9a-f]{32})_(x64|x86|Win32)_(Debug|Release)_(v14[0-3])_(O[a-z0-9]+)_(.+)\.pdb$")
MSF = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"
MACHINES = {0x14C: "x86", 0x8664: "x64"}


def has_clr_header(data):
    """Whether a PE has a CLR (.NET) header: data directory 14 is set."""
    try:
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        optional = pe + 24
        magic = struct.unpack_from("<H", data, optional)[0]
        directories = optional + (112 if magic == 0x20B else 96)
        rva, size = struct.unpack_from("<II", data, directories + 14 * 8)
        return rva != 0 and size != 0
    except struct.error:
        return False


def pe_identity(data):
    """(guid hex, age, machine) of a PE's CodeView RSDS record, or None."""
    try:
        if data[:2] != b"MZ":
            return None
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\0\0":
            return None
        machine, sections = struct.unpack_from("<HH", data, pe + 4)
        optional_size = struct.unpack_from("<H", data, pe + 20)[0]
        optional = pe + 24
        magic = struct.unpack_from("<H", data, optional)[0]
        directories = optional + (112 if magic == 0x20B else 96)
        debug_rva, debug_size = struct.unpack_from("<II", data, directories + 6 * 8)
        offset = None
        for index in range(sections):
            header = optional + optional_size + 40 * index
            virtual_size, address, raw_size, raw = struct.unpack_from("<IIII", data, header + 8)
            if address <= debug_rva < address + max(virtual_size, raw_size):
                offset = debug_rva - address + raw
        if offset is None:
            return None
        for index in range(debug_size // 28):
            kind, _, _, pointer = struct.unpack_from("<12xIIII", data, offset + 28 * index)
            if kind == 2 and data[pointer:pointer + 4] == b"RSDS":
                age = struct.unpack_from("<I", data, pointer + 20)[0]
                return data[pointer + 4:pointer + 20].hex(), age, machine
    except struct.error:
        return None
    return None


def pdb_identity(data):
    """(guid hex, age) of a PDB's information stream (stream 1), or None."""
    try:
        if not data.startswith(MSF):
            return None
        block, _, _, directory_size, _, block_map = struct.unpack_from("<IIIIII", data, 32)
        if block not in (512, 1024, 2048, 4096) or directory_size > len(data):
            return None
        count = (directory_size + block - 1) // block
        blocks = struct.unpack_from(f"<{count}I", data, block_map * block)
        directory = b"".join(data[b * block:(b + 1) * block] for b in blocks)[:directory_size]
        streams = struct.unpack_from("<I", directory, 0)[0]
        sizes = struct.unpack_from(f"<{streams}I", directory, 4)
        position = 4 + 4 * streams
        stream_blocks = []
        for size in sizes[:2]:
            used = 0 if size == 0xFFFFFFFF else (size + block - 1) // block
            stream_blocks.append(struct.unpack_from(f"<{used}I", directory, position))
            position += 4 * used
        info = b"".join(data[b * block:(b + 1) * block] for b in stream_blocks[1])
        _, _, age = struct.unpack_from("<III", info, 0)
        return info[12:28].hex(), age
    except struct.error:
        return None


def members(stream):
    """Every regular member of a tar stream, with a reader for its bytes; a truncated stream ends the walk."""
    try:
        with tarfile.open(fileobj=stream, mode="r|") as archive:
            for member in archive:
                if member.isfile():
                    yield member, lambda member=member: archive.extractfile(member).read()
                # A streamed archive still lists every member it has read: drop them to keep memory flat.
                archive.members = []
    except (tarfile.ReadError, EOFError) as error:
        print(f"stream ended early: {error}", file=sys.stderr)


def index(args):
    seen = 0
    with args.out.open("w") as out:
        for member, read in members(sys.stdin.buffer):
            seen += 1
            if seen % 10000 == 0:
                print(f"{seen} members", file=sys.stderr, flush=True)
            name = member.name.rsplit("/", 1)[-1]
            lower = name.lower()
            record = None
            if lower.endswith(".pdb"):
                found = PDB_NAME.match(name)
                if found and not re.fullmatch(r"vc14\d", found.group(6)) and member.size <= args.max_pdb:
                    identity = pdb_identity(read())
                    if identity:
                        arch = "x86" if found.group(2) in ("x86", "Win32") else "x64"
                        record = {"kind": "pdb", "guid": identity[0], "age": identity[1], "arch": arch,
                                  "mode": found.group(3), "toolset": found.group(4), "opt": found.group(5),
                                  "project": found.group(6)}
            elif lower.endswith((".exe", ".dll")) and member.size <= args.max_pe:
                data = read()
                identity = pe_identity(data)
                if identity:
                    record = {"kind": "pe", "guid": identity[0], "age": identity[1],
                              "machine": MACHINES.get(identity[2], hex(identity[2])), "clr": has_clr_header(data)}
            if record:
                record.update(member=member.name, size=member.size)
                out.write(json.dumps(record) + "\n")
    print(f"done: {seen} members", file=sys.stderr)


def select(args):
    pes, pdbs = defaultdict(list), defaultdict(list)
    for line in args.index.open():
        record = json.loads(line)
        (pes if record["kind"] == "pe" else pdbs)[record["guid"]].append(record)
    pairs = []
    for guid, found in pdbs.items():
        # One PE and one PDB per GUID: a GUID seen twice is a duplicate build, kept once.
        if guid in pes:
            pdb, pe = found[0], pes[guid][0]
            if pe["machine"] == pdb["arch"] and pe["age"] == pdb["age"]:
                pairs.append((pe, pdb))
    buckets = defaultdict(list)
    for pe, pdb in pairs:
        buckets[(pdb["arch"], pdb["mode"], pdb["toolset"], pdb["opt"])].append((pe, pdb))
    projects = set()
    chosen = []
    for key in sorted(buckets):
        quota = args.release if key[1] == "Release" else args.debug
        taken = 0
        for pe, pdb in sorted(buckets[key], key=lambda pair: pair[0]["guid"]):
            if taken >= quota or not args.min_pe <= pe["size"] <= args.max_pe or pdb["size"] > args.max_pdb:
                continue
            # Managed (.NET) images hold no native runtime; an index made before `clr` was recorded keeps them.
            if pe.get("clr"):
                continue
            # Spread over projects: one build of a project per selection.
            if pdb["project"] in projects:
                continue
            projects.add(pdb["project"])
            chosen.append({"bucket": "_".join(key), "guid": pe["guid"], "arch": pdb["arch"], "mode": pdb["mode"],
                           "toolset": pdb["toolset"], "opt": pdb["opt"], "project": pdb["project"],
                           "pe_member": pe["member"], "pdb_member": pdb["member"], "pe_size": pe["size"],
                           "pdb_size": pdb["size"]})
            taken += 1
    with args.out.open("w") as out:
        for record in chosen:
            out.write(json.dumps(record) + "\n")
    counts = {"_".join(key): len(found) for key, found in sorted(buckets.items())}
    print(f"{len(pes)} PE identities, {len(pdbs)} PDB identities, {len(pairs)} pairs; {len(chosen)} chosen",
          file=sys.stderr)
    print(json.dumps(counts, indent=1), file=sys.stderr)


def safe_stem(member):
    return re.sub(r"[^A-Za-z0-9._+-]", "_", Path(member).stem)[:60] or "binary"


def extract(args):
    wanted = {}
    for line in args.selection.open():
        record = json.loads(line)
        directory = Path(record["bucket"]) / record["guid"]
        stem = safe_stem(record["pe_member"])
        suffix = Path(record["pe_member"]).suffix.lower()
        wanted[record["pe_member"]] = (directory / f"{stem}{suffix}", record["pe_size"])
        wanted[record["pdb_member"]] = (directory / f"{stem}.pdb", record["pdb_size"])
    written = 0
    digests = {}
    for member, read in members(sys.stdin.buffer):
        target, size = wanted.get(member.name, (None, None))
        if target is None or str(target) in digests:
            continue
        if member.size != size:
            print(f"{member.name}: {member.size} bytes, the index recorded {size}; skipped", file=sys.stderr)
            continue
        data = read()
        path = args.out / target
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        digests[str(target)] = hashlib.sha256(data).hexdigest()
        written += 1
        if written == len(wanted):
            break
    (args.out / "digests.json").write_text(json.dumps(digests, indent=1, sort_keys=True))
    print(f"{written} of {len(wanted)} members written", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("index", help="record PE and PDB identities from a tar stream on stdin")
    command.add_argument("out", type=Path)
    command.add_argument("--max-pe", type=int, default=2_000_000, help="largest PE read, in bytes")
    command.add_argument("--max-pdb", type=int, default=16_000_000, help="largest PDB read, in bytes")
    command = commands.add_parser("select", help="choose pairs per bucket from an index")
    command.add_argument("index", type=Path)
    command.add_argument("out", type=Path)
    command.add_argument("--release", type=int, default=10, help="pairs per Release bucket (arch, toolset, opt)")
    command.add_argument("--debug", type=int, default=2, help="pairs per Debug bucket (arch, toolset, opt)")
    command.add_argument("--min-pe", type=int, default=8192, help="smallest PE chosen, in bytes")
    command.add_argument("--max-pe", type=int, default=1_000_000, help="largest PE chosen, in bytes")
    command.add_argument("--max-pdb", type=int, default=12_000_000, help="largest PDB chosen, in bytes")
    command = commands.add_parser("extract", help="write the selected members from a tar stream on stdin")
    command.add_argument("selection", type=Path)
    command.add_argument("out", type=Path)
    args = parser.parse_args()
    try:
        {"index": index, "select": select, "extract": extract}[args.command](args)
    except (tarfile.ReadError, EOFError) as error:
        sys.exit(f"stream ended early: {error}")


if __name__ == "__main__":
    main()
