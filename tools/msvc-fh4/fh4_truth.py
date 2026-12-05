#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Independent __CxxFrameHandler4 decoder: the truth for docs/plans/2026-12-05-msvc-fh4.md.

usage: fh4_truth.py IMAGE.exe FH4=0x... GS_EH4=0x...

Written from the format description in the plan, separately from rampage's reader, so the two can be compared.
Prints JSON: every x64 unwind range whose language handler is one of the named addresses, with its FuncInfo4
decoded (unwind actions with the state each goes to, try blocks with their catches, the IP-to-state map), plus
structural checks; a summary goes to stderr. Exits non-zero when a table does not decode.
"""

import json
import struct
import sys
from collections import Counter

UNWIND_TYPES = ["none", "destructor", "destructor_via_pointer", "funclet"]


class Image:
    def __init__(self, data):
        self.data = data
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        sections = struct.unpack_from("<H", data, pe + 6)[0]
        optional = pe + 24
        optional_size = struct.unpack_from("<H", data, pe + 20)[0]
        self.base = struct.unpack_from("<Q", data, optional + 24)[0]
        self.exceptions = struct.unpack_from("<II", data, optional + 112 + 3 * 8)
        self.sections = []
        for index in range(sections):
            at = optional + optional_size + index * 40
            virtual_size, address, raw_size, raw = struct.unpack_from("<IIII", data, at + 8)
            self.sections.append((address, max(virtual_size, raw_size), raw))

    def offset(self, rva):
        for address, size, raw in self.sections:
            if address <= rva < address + size:
                return raw + rva - address
        raise ValueError(f"RVA {rva:#x} is not mapped")

    def u8(self, rva):
        return self.data[self.offset(rva)]

    def u32(self, rva):
        return struct.unpack_from("<I", self.data, self.offset(rva))[0]

    def i32(self, rva):
        return struct.unpack_from("<i", self.data, self.offset(rva))[0]

    def compressed(self, rva):
        """A compressed unsigned integer at RVA and the RVA after it."""
        first = self.u8(rva)
        for length, mask, tag in ((1, 1, 0), (2, 3, 1), (3, 7, 3), (4, 15, 7)):
            if first & mask == tag:
                start = self.offset(rva)
                return int.from_bytes(self.data[start : start + length], "little") >> length, rva + length
        return self.u32(rva + 1), rva + 5

    def cstring(self, rva):
        start = self.offset(rva)
        return self.data[start : self.data.index(b"\0", start)].decode("latin-1")


def unwind_map(image, rva):
    count, at = image.compressed(rva)
    starts, entries = [], []
    for state in range(count):
        starts.append(at)
        packed, at = image.compressed(at)
        kind, back = packed & 3, packed >> 2
        entry = {"state": state, "type": UNWIND_TYPES[kind], "target": starts[-1] - back}
        if kind:
            entry["action"] = image.base + image.u32(at) if image.i32(at) else None
            at += 4
        if kind in (1, 2):
            entry["object"], at = image.compressed(at)
        entries.append(entry)
    first = starts[0] if starts else at
    for entry in entries:
        target = entry.pop("target")
        if target < first:
            entry["to_state"] = -1
        elif target in starts:
            entry["to_state"] = starts.index(target)
        else:
            raise ValueError(f"unwind entry {entry['state']} goes to no entry")
    return entries


def handlers(image, rva):
    count, at = image.compressed(rva)
    out = []
    for _ in range(count):
        header = image.u8(at)
        at += 1
        catch = {"adjectives": 0, "type": None}
        if header & 1:
            catch["adjectives"], at = image.compressed(at)
        if header & 2:
            descriptor = image.i32(at)
            at += 4
            if descriptor:
                catch["type"] = image.cstring(descriptor + 16)
        if header & 4:
            catch["catch_object"], at = image.compressed(at)
        catch["funclet"] = image.base + image.u32(at)
        at += 4
        continuations = []
        for _ in range((header >> 4) & 3):
            if header & 8:
                continuations.append(image.base + image.u32(at))
                at += 4
            else:
                value, at = image.compressed(at)
                continuations.append(value)
        catch["continuations"] = continuations
        out.append(catch)
    return out


def try_map(image, rva):
    count, at = image.compressed(rva)
    blocks = []
    for _ in range(count):
        low, at = image.compressed(at)
        high, at = image.compressed(at)
        catch_high, at = image.compressed(at)
        array = image.i32(at)
        at += 4
        blocks.append({"try_low": low, "try_high": high, "catch_high": catch_high, "catches": handlers(image, array)})
    return blocks


def ip_map(image, rva, start):
    count, at = image.compressed(rva)
    entries, ip = [], start
    for _ in range(count):
        delta, at = image.compressed(at)
        state, at = image.compressed(at)
        ip += delta
        entries.append([image.base + ip, state - 1])
    return entries


def func_info(image, rva, start):
    header = image.u8(rva)
    at = rva + 1
    table = {"header": header, "catch": bool(header & 1), "separated": bool(header & 2)}
    if header & 4:
        _, at = image.compressed(at)
    if header & 8:
        table["unwind_map"] = image.base + image.u32(at)
        at += 4
    if header & 16:
        table["try_map"] = image.base + image.u32(at)
        at += 4
    ip_rva = image.i32(at)
    at += 4
    if header & 1:
        table["frame"], _ = image.compressed(at)
    if header & 2:
        count, seg = image.compressed(ip_rva)
        ip_rva = 0
        for _ in range(count):
            segment, map_rva = image.i32(seg), image.i32(seg + 4)
            seg += 8
            if segment == start:
                ip_rva = map_rva
    table["unwind"] = unwind_map(image, table["unwind_map"] - image.base) if "unwind_map" in table else []
    table["try_blocks"] = try_map(image, table["try_map"] - image.base) if "try_map" in table else []
    table["ip_to_state"] = ip_map(image, ip_rva, start) if ip_rva else []
    return table


def main():
    image = Image(open(sys.argv[1], "rb").read())
    names = {int(value, 16) - image.base: name for name, value in (arg.split("=") for arg in sys.argv[2:])}
    directory, size = image.exceptions
    starts, ranges = set(), []
    for index in range(size // 12):
        begin, end, unwind = struct.unpack_from("<III", image.data, image.offset(directory) + index * 12)
        if begin == 0:
            continue
        starts.add(begin)
        if unwind & 1:
            continue
        flags = image.u8(unwind) >> 3
        if flags & 4 or flags & 3 == 0:
            continue
        codes = (image.u8(unwind + 2) + 1) // 2 * 4
        handler = image.u32(unwind + 4 + codes)
        if handler in names:
            ranges.append((begin, end, names[handler], image.u32(unwind + 8 + codes)))
    out, stats = [], Counter()
    for begin, end, handler, table_rva in ranges:
        table = func_info(image, table_rva, begin)
        table.update({"start": image.base + begin, "end": image.base + end, "handler": handler,
                      "table": image.base + table_rva})
        stats["ranges " + handler] += 1
        stats["ip entries outside their range"] += sum(
            not image.base + begin <= ip < image.base + end for ip, _ in table["ip_to_state"])
        for block in table["try_blocks"]:
            for catch in block["catches"]:
                stats["catches"] += 1
                stats["typed catches"] += catch["type"] is not None
                stats["catch funclets not at a function start"] += catch["funclet"] - image.base not in starts
        for entry in table["unwind"]:
            stats["unwind " + entry["type"]] += 1
            if entry["type"] == "funclet" and entry.get("action") is not None:
                stats["cleanup funclets not at a function start"] += entry["action"] - image.base not in starts
        out.append(table)
    json.dump({"image": sys.argv[1].rsplit("/", 1)[-1], "ranges": out}, sys.stdout, indent=1)
    print(json.dumps(dict(sorted(stats.items()))), file=sys.stderr)


if __name__ == "__main__":
    main()
