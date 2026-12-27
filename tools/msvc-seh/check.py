#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Checks rampage's scope tables and ARM64 unwind ranges against sources that do not go through its reader.

usage: check.py x86 IMAGE.exe IMAGE.pdb DUMP.json LIB...
       check.py unwind IMAGE.exe IMAGE.pdb DUMP.json

DUMP.json is what `cargo run --release -p rampage-eval --example msvc_exceptions_dump -- IMAGE.exe` prints. The PDB
gives the public names. llvm-pdbutil and llvm-readobj come from $LLVM_BIN, else from PATH. The images hold Microsoft
runtime code, so they are built locally (as tools/msvc-fh4/build.sh does, with ARM64 and x86 libraries) and never
committed.

x86: the object files of the static runtime (LIB...) hold each function's table under the symbol
`__sehtable$FUNCTION`, with relocations to the filters and handlers. Every such function linked into the image must be
reported once, with the same levels, kinds, filters and handlers (as offsets from the function), and nothing else.

unwind (ARM64): llvm-readobj lists every unwind range with its handler and the first word of the handler's data. Every
range of `__C_specific_handler` must have its scope table read, as decoded here; every one of `__CxxFrameHandler3` and
`__GSHandlerCheck_EH` must belong to a reported function or be one of its funclets, unless its table is empty (a
`noexcept` function's); the ranges of any other handler
must be exactly those counted as undecoded; and every entry that is no fragment must be a function start.
"""

import json
import os
import re
import struct
import subprocess
import sys
from collections import Counter, defaultdict

LLVM = os.environ.get("LLVM_BIN", "")


class Image:
    def __init__(self, path):
        with open(path, "rb") as file:
            self.data = data = file.read()
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        count, optional_size = struct.unpack_from("<H", data, pe + 6)[0], struct.unpack_from("<H", data, pe + 20)[0]
        wide = struct.unpack_from("<H", data, pe + 24)[0] == 0x20B
        self.base = struct.unpack_from("<Q", data, pe + 48)[0] if wide else struct.unpack_from("<I", data, pe + 52)[0]
        self.sections = []
        for index in range(count):
            at = pe + 24 + optional_size + index * 40
            size, address, raw_size, raw = struct.unpack_from("<IIII", data, at + 8)
            self.sections.append((self.base + address, max(size, raw_size), raw))

    def u32(self, va):
        for address, size, raw in self.sections:
            if address <= va < address + size:
                return struct.unpack_from("<I", self.data, raw + va - address)[0]
        raise ValueError(f"{va:#x} is not mapped")


def publics(image, pdb):
    """(address, name, is a function) of the PDB's public symbols, in address order."""
    text = subprocess.run([os.path.join(LLVM, "llvm-pdbutil"), "dump", "--publics", pdb], capture_output=True, text=True, check=True)
    found = re.findall(r"S_PUB32 \[.*?\] `(.*)`\n\s+flags = (.*), addr = (\d+):(\d+)", text.stdout)
    return sorted(
        (image.sections[int(section) - 1][0] + int(offset), name, "function" in flags)
        for name, flags, section, offset in found
        if int(section)
    )


def objects(library):
    """The COFF members of an archive."""
    with open(library, "rb") as file:
        data = file.read()
    at = 8
    while at + 60 <= len(data):
        size = int(data[at + 48 : at + 58])
        member = data[at + 60 : at + 60 + size]
        if member[:2] == b"\x4c\x01":
            yield member
        at += 60 + size + size % 2


def object_tables(member):
    """(function name, records) of each `__sehtable$` symbol of an object; a record is (enclosing, filter, handler),
    code as (symbol's section, offset in it) and the function as its own (section, offset)."""
    sections, symbol_at, symbol_count = (
        struct.unpack_from("<H", member, 2)[0],
        struct.unpack_from("<I", member, 8)[0],
        struct.unpack_from("<I", member, 12)[0],
    )
    strings = symbol_at + symbol_count * 18
    symbols, index = {}, 0
    while index < symbol_count:
        raw = member[symbol_at + index * 18 : symbol_at + index * 18 + 18]
        if raw[:4] == b"\0\0\0\0":
            start = strings + struct.unpack_from("<I", raw, 4)[0]
            name = member[start : member.index(b"\0", start)]
        else:
            name = raw[:8].rstrip(b"\0")
        value, section = struct.unpack_from("<Ih", raw, 8)
        symbols[index] = (name.decode("latin-1"), value, section)
        index += 1 + raw[17]
    by_name = {name: (section, value) for name, value, section in symbols.values() if section > 0}
    for name, value, section in symbols.values():
        if not name.startswith("__sehtable$") or section <= 0:
            continue
        header = 20 + struct.unpack_from("<H", member, 16)[0] + (section - 1) * 40
        size, raw, relocations = struct.unpack_from("<III", member, header + 16)
        count = struct.unpack_from("<H", member, header + 32)[0]
        assert section <= sections
        targets = {}
        for number in range(count):
            where, symbol, _ = struct.unpack_from("<IIH", member, relocations + number * 10)
            addend = struct.unpack_from("<I", member, raw + where)[0]
            targets[where] = (symbols[symbol][2], symbols[symbol][1] + addend)
        # The table ends where the next symbol of its section starts.
        end = min([other for _, other, at in symbols.values() if at == section and other > value] + [size])
        words = struct.unpack_from(f"<{(end - value) // 4}i", member, raw + value)
        first, outside = (4, -2) if words[0] == -2 or words[0] % 4 == 0 else (0, -1)
        records = []
        for at in range(first, len(words) - 2, 3):
            enclosing = None if words[at] == outside else words[at]
            offset = value + at * 4
            records.append((enclosing, targets.get(offset + 4), targets.get(offset + 8)))
        function = by_name.get(name[len("__sehtable$") :])
        if function:
            yield name[len("__sehtable$") :], function, records


def shape(records):
    offsets = [offset for record in records for offset in record[1:] if isinstance(offset, int)]
    base = min(offsets, default=0)
    move = lambda offset: offset - base if isinstance(offset, int) else offset
    return tuple((enclosing, move(filt), move(handler)) for enclosing, filt, handler in records)


def check_x86(image, names, dump, libraries):
    expected = defaultdict(set)
    for library in libraries:
        for member in objects(library):
            for name, (section, start), records in object_tables(member):
                code = lambda at: None if at is None else (at[1] - start if at[0] == section else "elsewhere")
                rows = ((enclosing, code(filt), code(handler)) for enclosing, filt, handler in records)
                expected[name].add(tuple(rows))
    functions = [(address, name) for address, name, function in names if function]
    starts = {name: address for address, name in functions}
    linked = {name for name in expected if name in starts}
    # A `static` function has no public name, so its registration falls to the public before it: its table must then
    # equal one of the objects' tables with every offset moved by the same distance.
    shapes = {shape(records) for tables in expected.values() for records in tables}
    seen, wrong, unnamed = Counter(), [], 0
    for entry in dump["exceptions"]["functions"]:
        if not entry["kind"].startswith("except_handler"):
            continue
        for registration in entry["registrations"]:
            at = int(registration, 16)
            start, name = max(pair for pair in functions if pair[0] <= at)
            found = []
            for scope in entry["scopes"]:
                target = scope["funclet"] if scope["kind"] == "finally" else scope["target"]
                filt = None if scope["kind"] == "finally" else int(scope["funclet"], 16) - start
                found.append((scope.get("enclosing"), filt, int(target, 16) - start))
            if tuple(found) in expected.get(name, ()):
                seen[name] += 1
            elif shape(found) in shapes:
                unnamed += 1
            else:
                wrong.append((name, found))
    missing = sorted(linked - set(seen))
    repeated = [name for name, count in seen.items() if count > 1]
    print(json.dumps({"linked": len(linked), "reported": sum(seen.values()),
                      "static_functions": unnamed, "wrong": wrong[:5],
                      "wrong_total": len(wrong), "missing": missing[:10], "missing_total": len(missing),
                      "repeated": repeated, "undecoded": dump["exceptions"]["undecoded_handlers"]}, indent=1))
    return not (wrong or missing or repeated)


def check_unwind(image, names, dump, path):
    text = subprocess.run([os.path.join(LLVM, "llvm-readobj"), "--unwind", path], capture_output=True, text=True, check=True).stdout
    handlers = defaultdict(list)
    entries = text.split("  RuntimeFunction {")[1:]
    starts = {int(start, 16) for start in dump["function_starts"]}
    not_starts = []
    for entry in entries:
        start = int(re.search(r"Function: .*?\(?(0x[0-9A-F]+)\)?", entry).group(1), 16)
        first_code = re.search(r"Prologue \[\n\s+0x([0-9a-f]+)", entry)
        fragment = "Fragment: Yes" in entry or (first_code and first_code.group(1) == "e5")
        if start not in starts and not fragment:
            not_starts.append(hex(start))
        routine = re.search(r"Routine: .*?\(?(0x[0-9A-F]+)\)?\n\s+Parameter: (0x[0-9A-F]+|\d+)", entry)
        if routine:
            record = int(re.search(r"ExceptionRecord: .*?\(?(0x[0-9A-F]+)\)?", entry).group(1), 16)
            handlers[int(routine.group(1), 16)].append((start, record, int(routine.group(2), 0)))
    named = {address: name for address, name, _ in names}
    functions = dump["exceptions"]["functions"]
    scoped = {int(entry["function"], 16): entry for entry in functions if entry["kind"] == "c_specific_handler"}
    frames = [entry for entry in functions if entry["kind"] == "cxx_frame_handler3"]
    owned = {int(entry["function"], 16) for entry in frames}
    for entry in frames:
        owned |= {int(action["action"], 16) for action in entry["unwind"] if action["action"]}
        owned |= {int(catch["handler"], 16) for block in entry["try_blocks"] for catch in block["catches"]}
    wrong, others, tables, empty, count = [], 0, 0, 0, Counter()
    for handler, ranges in handlers.items():
        name = named.get(handler, hex(handler))
        count[name] += len(ranges)
        for start, record, parameter in ranges:
            if name == "__C_specific_handler":
                entry = scoped.pop(start, None)
                at = int(entry["table"], 16) if entry else record
                words = [image.u32(at + 4 + 4 * index) for index in range(4 * parameter)] if entry else []
                want = [tuple(words[index : index + 4]) for index in range(0, len(words), 4)]
                rva = lambda value: int(value, 16) - image.base if value else None
                have = [(rva(scope["start"]), rva(scope["end"]), rva(scope["funclet"]) or 1, rva(scope["target"]) or 0)
                        for scope in entry["scopes"]] if entry else None
                tables += have == want
                if have != want or not entry or image.u32(at) != parameter:
                    wrong.append((name, hex(start), have, want))
            elif name in ("__CxxFrameHandler3", "__GSHandlerCheck_EH"):
                info = image.base + parameter
                if image.u32(info + 4) == image.u32(info + 12) == 0:
                    empty += 1
                elif start not in owned:
                    wrong.append((name, hex(start)))
            else:
                others += 1
    undecoded = dump["exceptions"]["undecoded_handlers"]
    print(json.dumps({"entries": len(entries), "handlers": count, "scope_tables_equal": tables,
                      "scope_tables_of_other_handlers": len(scoped), "cxx_functions": len(frames),
                      "noexcept_ranges": empty,
                      "wrong": wrong[:5], "wrong_total": len(wrong), "other_ranges": others, "undecoded": undecoded,
                      "not_starts": not_starts[:5], "not_starts_total": len(not_starts)}, indent=1))
    return not (wrong or scoped or not_starts) and others == undecoded


def main():
    mode, path, pdb, dump_path, *libraries = sys.argv[1:]
    image = Image(path)
    names = publics(image, pdb)
    with open(dump_path) as file:
        dump = json.load(file)
    good = check_x86(image, names, dump, libraries) if mode == "x86" else check_unwind(image, names, dump, path)
    sys.exit(0 if good else 1)


main()
