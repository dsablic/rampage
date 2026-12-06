#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Score rampage's MSVC runtime names on PE+PDB pairs built by Microsoft's toolchain (Windows corpus slice 4).

usage: msvc_acceptance.py RAMPAGE_EVAL DIR [--meta FILE.jsonl] [--out REPORT.json] [--markdown FILE] [--jobs N]

DIR holds PE files (`.exe`, `.dll`), each with its PDB beside it under the same stem. For each pair,
`rampage-eval pe-names PE PDB` analyses the PE without its PDB, names its functions from the bundled databases only
(no packs), and prints the PDB's functions (GUID and age checked) beside those names. This script classifies and
counts them:

- **Names compare as the flywheel's PDB truth does** (`rampage_api::flywheel::pdb_record_truth` and
  `TruthFunction::is_named`): a name is correct when it equals the function's canonical name or any other public
  name at its address (x86 C names undecorated, C++ names decorated). Not `windows_headroom.py`'s demangled
  comparison. A name where the PDB has no function is correct only when it equals a code label (`S_LABEL32`) there.
- **Runtime functions** are those the PDB says were linked from a runtime archive: `libcmt`, `libvcruntime`,
  `libcpmt`, `msvcrt`, `vcruntime`, `msvcprt` (origin `msvc-crt`) and `libucrt`, `ucrt` (origin `ucrt`).
  Placement is by the procedure records' modules, or by the linker's section contribution for a function only
  public records name. Counted apart: the debug archives (`debug-crt`), the Concurrency Runtime (`libconcrt`,
  `concrt`; no row was built from it), and import thunks (a public in a module named after a DLL).
- **Precision** counts every name identification gives: correct names anywhere (the bundled databases also name
  open-source library code a program links), against wrong names at PDB functions and names where the PDB has no
  function. **Recall** is over runtime functions (release CRT; the other origins apart).
- **Runtime** per binary: `clr` for a .NET image; `/MD` (`/MDd` with a debug runtime DLL) when it imports
  `vcruntime140*.dll`, `msvcp140*.dll`, `ucrtbase*.dll` or `api-ms-win-crt-*`; otherwise `/MT` (`/MTd` when most
  runtime functions came from debug archives), or `none` when the PDB places no function in any runtime archive.

`--meta` gives slice fields per PE (JSON lines with `pe`, the path relative to DIR, and fields such as `toolset`,
`opt`, `mode`); `arch` and `runtime` are always derived. Stdlib only; run with `python3 -I`.
"""

import argparse
import json
import re
import subprocess
import sys
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

RELEASE_ARCHIVES = {
    "libcmt.lib": "msvc-crt", "libvcruntime.lib": "msvc-crt", "libcpmt.lib": "msvc-crt", "msvcrt.lib": "msvc-crt",
    "vcruntime.lib": "msvc-crt", "msvcprt.lib": "msvc-crt", "libucrt.lib": "ucrt", "ucrt.lib": "ucrt",
}
DEBUG_ARCHIVES = {
    "libcmtd.lib", "libvcruntimed.lib", "libcpmtd.lib", "msvcrtd.lib", "vcruntimed.lib", "msvcprtd.lib",
    "libucrtd.lib", "ucrtd.lib", "libconcrtd.lib", "concrtd.lib",
}
CONCRT_ARCHIVES = {"libconcrt.lib", "concrt.lib"}
DYNAMIC = ("vcruntime140", "msvcp140", "ucrtbase", "api-ms-win-crt-")
DEBUG_DLLS = ("vcruntime140d.dll", "vcruntime140_1d.dll", "msvcp140d.dll", "ucrtbased.dll")
SLICES = ["arch", "runtime", "toolset", "ucrt", "opt", "mode", "program", "set"]
SHORT = 32


def classify(function):
    """`runtime`, `concrt`, `debug-crt`, `import` or `other` for one PDB function, with its runtime origin."""
    objects = set(function["objects"])
    if not function["procedure"] and any(module.lower().endswith(".dll") for module in function["modules"]):
        return "import", None
    release = sorted(RELEASE_ARCHIVES[name] for name in objects if name in RELEASE_ARCHIVES)
    if release:
        return "runtime", release[0]
    if objects & CONCRT_ARCHIVES:
        return "concrt", None
    if objects & DEBUG_ARCHIVES:
        return "debug-crt", None
    return "other", None


def runtime_of(dlls, kinds, clr=False):
    if clr:
        return "clr"
    if any(dll.startswith(DYNAMIC) for dll in dlls):
        return "/MDd" if any(dll in DEBUG_DLLS for dll in dlls) else "/MD"
    if kinds["runtime"] + kinds["debug-crt"] + kinds["concrt"] == 0:
        return "none"
    return "/MTd" if kinds["debug-crt"] > kinds["runtime"] else "/MT"


def score(rampage_eval, pe, pdb, timeout):
    try:
        done = subprocess.run([rampage_eval, "pe-names", str(pe), str(pdb)], capture_output=True, text=True,
                              timeout=timeout)
    except subprocess.TimeoutExpired:
        return None, f"timed out after {timeout} s"
    if done.returncode != 0:
        return None, (done.stderr.strip().splitlines() or ["failed"])[-1]
    return json.loads(done.stdout), None


def version_spelling(name):
    """A decorated C++ name with the spellings that changed between STL versions made equal: `_Narrow_char_traits`
    and `char_traits`, `wchar_t` (`_W`) and `unsigned short` (`G`) as a character type, `const` pointer parameters
    (`Q`) and plain ones (`P`), and the `&` ref-qualifier (`G` after the access code)."""
    name = name.replace("?$_Narrow_char_traits@DH@", "?$char_traits@D@").replace("?$_WChar_traits@_W@", "?$char_traits@_W@")
    name = re.sub(r"Q(E?)G(B?A)", r"Q\1\2", name)
    name = re.sub(r"(?<=[@A-Z0-9])Q(E?[ABCD])", r"P\1", name)
    return name.replace("_W", "G")


def version_alias(truth, got):
    """Whether `got` is `truth` under another STL version's spelling (see `version_spelling`)."""
    return bool(truth and got and truth.startswith("?") and got.startswith("?") and truth != got
                and version_spelling(truth) == version_spelling(got))


def cause(row):
    """A first label for one false name; the plan's slice 4 section reads them."""
    objects = set(row["objects"])
    runtime_code = bool(objects & (set(RELEASE_ARCHIVES) | DEBUG_ARCHIVES | CONCRT_ARCHIVES))
    if row["kind"] == "no function":
        if row.get("labels"):
            return "no PDB function there: a label names it otherwise"
        if (row.get("module") or "").lower() == "* linker *":
            return "no PDB function there: linker / incremental thunk"
        return "no PDB function there: runtime code" if runtime_code else "no PDB function there: other code"
    if version_alias(row["truth"], row["got"]):
        return "version alias: the same body under another STL version's name"
    if row["kind"] == "concrt":
        return "ConcRT code (no rows built from it), another name"
    size = row["size"] if row["size"] is not None else row.get("discovered_size")
    if size is not None and size < SHORT:
        return "body under 32 bytes (below the rows' minimum)"
    if row["kind"] == "runtime":
        return "runtime function, another runtime name"
    truth = row["truth"] or ""
    if "@std@@" in truth or truth.startswith(("std::", "`std::")) or "@Concurrency@@" in truth:
        return "STL code in the program, another STL name"
    return "program code, a runtime or library name"


def summarise(name, report, meta):
    kinds = Counter()
    counts = Counter()
    false_names = []
    for function in report["functions"]:
        kind, origin = classify(function)
        kinds[kind] += 1
        got = function["got"]
        if kind in ("runtime", "debug-crt", "concrt"):
            counts[f"{kind} functions"] += 1
            counts[f"{kind} correct"] += function["correct"]
            if not function["discovered"]:
                counts[f"{kind} not discovered"] += 1
        if kind == "runtime":
            counts[f"{origin} functions"] += 1
            counts[f"{origin} correct"] += function["correct"]
        if kind == "import":
            counts["import thunks"] += 1
        if got is None:
            continue
        if function["correct"]:
            counts["correct"] += 1
            if kind != "runtime":
                counts[f"correct on {kind}"] += 1
        else:
            counts["wrong"] += 1
            counts[f"wrong on {kind}"] += 1
            row = {"binary": name, "address": function["address"], "truth": function["name"],
                   "aliases": function["aliases"], "got": got, "kind": kind, "size": function["size"],
                   "discovered_size": function.get("discovered_size"), "objects": function["objects"]}
            false_names.append({**row, "cause": cause(row)})
    for row in report["spurious"]:
        if row.get("correct"):
            counts["correct"] += 1
            counts["correct at labels"] += 1
            continue
        counts["spurious"] += 1
        objects = [row["object"]] if row.get("object") else []
        false = {"binary": name, "address": row["address"], "truth": None, "got": row["name"],
                 "kind": "no function", "size": None, "objects": objects, "module": row.get("module"),
                 "labels": row.get("labels", [])}
        false_names.append({**false, "cause": cause(false)})
    fields = {"arch": report["arch"], "runtime": runtime_of(report["dlls"], kinds, report.get("clr", False))}
    fields.update({key: value for key, value in meta.items() if key in SLICES and key not in fields})
    return {"binary": name, **fields, "counts": dict(counts), "discovered": report["discovered"],
            "warnings": report["warnings"]}, false_names


def ratio(numerator, denominator):
    return round(numerator / denominator, 4) if denominator else None


def metrics(counts):
    named = counts["correct"] + counts["wrong"] + counts["spurious"]
    return {
        "binaries": counts["binaries"],
        "names": named,
        "correct": counts["correct"],
        "false": counts["wrong"] + counts["spurious"],
        "precision": ratio(counts["correct"], named),
        "runtime functions": counts["runtime functions"],
        "runtime correct": counts["runtime correct"],
        "runtime recall": ratio(counts["runtime correct"], counts["runtime functions"]),
        "msvc-crt recall": ratio(counts["msvc-crt correct"], counts["msvc-crt functions"]),
        "ucrt recall": ratio(counts["ucrt correct"], counts["ucrt functions"]),
        "runtime not discovered": counts["runtime not discovered"],
        "concrt functions": counts["concrt functions"],
        "concrt recall": ratio(counts["concrt correct"], counts["concrt functions"]),
        "debug-crt functions": counts["debug-crt functions"],
        "debug-crt correct": counts["debug-crt correct"],
        "correct elsewhere": counts["correct on other"] + counts["correct on import"] + counts["correct at labels"],
        "correct at labels": counts["correct at labels"],
        "wrong on runtime": counts["wrong on runtime"],
        "wrong on concrt": counts["wrong on concrt"],
        "wrong on other": counts["wrong on other"] + counts["wrong on import"] + counts["wrong on debug-crt"],
        "spurious": counts["spurious"],
    }


def aggregate(rows):
    slices = defaultdict(Counter)
    for row in rows:
        keys = ["all"] + [f"{field}:{row[field]}" for field in SLICES if field in row]
        if "arch" in row and "runtime" in row:
            keys.append(f"arch+runtime:{row['arch']} {row['runtime']}")
        for key in keys:
            slices[key].update(row["counts"])
            slices[key]["binaries"] += 1
    return {key: metrics(counts) for key, counts in sorted(slices.items(), key=lambda item: (item[0] != "all",
                                                                                            item[0]))}


def markdown(summary, false_names, failures):
    lines = ["| Slice | Binaries | Names | False | Precision | Runtime functions | Runtime recall | msvc-crt | ucrt "
             "| ConcRT functions | ConcRT recall |",
             "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"]
    for key, row in summary.items():
        cells = [key, row["binaries"], row["names"], row["false"], row["precision"], row["runtime functions"],
                 row["runtime recall"], row["msvc-crt recall"], row["ucrt recall"], row["concrt functions"],
                 row["concrt recall"]]
        lines.append("| " + " | ".join("–" if cell is None else str(cell) for cell in cells) + " |")
    if false_names:
        lines += ["", "| False names by cause | Count |", "| --- | ---: |"]
        lines += [f"| {label} | {count} |" for label, count in Counter(row["cause"] for row in false_names).most_common()]
        lines += ["", f"False names ({len(false_names)}):", "", "| Binary | Address | Truth | Got | Cause |",
                  "| --- | --- | --- | --- | --- |"]
        def cell(text):
            return str(text).replace("|", "\\|").replace("`", "'")

        for row in false_names[:200]:
            lines.append(f"| {cell(row['binary'])} | {row['address']} | `{cell(row['truth'])}` | `{cell(row['got'])}` "
                         f"| {row['cause']} |")
        if len(false_names) > 200:
            lines.append(f"\n{len(false_names) - 200} more in the JSON report.")
    if failures:
        lines += ["", f"Not scored ({len(failures)}):", ""] + [f"- {name}: {error}" for name, error in failures]
    return "\n".join(lines) + "\n"


def pairs(directory):
    for pe in sorted(path for path in directory.rglob("*") if path.suffix.lower() in (".exe", ".dll")):
        pdb = pe.with_suffix(".pdb")
        if pdb.is_file():
            yield pe, pdb


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("rampage_eval")
    parser.add_argument("directory", type=Path)
    parser.add_argument("--meta", type=Path, help="JSON lines: {\"pe\": path relative to DIR, slice fields...}")
    parser.add_argument("--out", type=Path, help="write the full report (per binary, slices, false names) here")
    parser.add_argument("--markdown", type=Path, help="append the summary table and false names here")
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--timeout", type=int, default=900, help="seconds per binary")
    args = parser.parse_args()
    meta = {}
    if args.meta:
        for line in args.meta.open():
            record = json.loads(line)
            meta[record["pe"]] = record
    found = list(pairs(args.directory))
    if not found:
        sys.exit(f"no PE with a PDB beside it under {args.directory}")

    def one(pair):
        pe, pdb = pair
        name = str(pe.relative_to(args.directory))
        report, error = score(args.rampage_eval, pe, pdb, args.timeout)
        return name, report, error

    rows, false_names, failures = [], [], []
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for index, (name, report, error) in enumerate(pool.map(one, found), 1):
            if report is None:
                failures.append((name, error))
                print(f"[{index}/{len(found)}] {name}: not scored: {error}", file=sys.stderr, flush=True)
                continue
            row, false = summarise(name, report, meta.get(name, {}))
            rows.append(row)
            false_names += false
            counts = row["counts"]
            print(f"[{index}/{len(found)}] {name}: {row['arch']} {row['runtime']} runtime "
                  f"{counts.get('runtime correct', 0)}/{counts.get('runtime functions', 0)}, "
                  f"false {counts.get('wrong', 0) + counts.get('spurious', 0)}", file=sys.stderr, flush=True)
    summary = aggregate(rows)
    causes = Counter(row["cause"] for row in false_names)
    pairs_seen = Counter(f"{row['kind']}: {row['truth']} -> {row['got']}" for row in false_names)
    report = {"summary": summary, "false_name_causes": causes.most_common(), "false_names": false_names,
              "false_name_counts": pairs_seen.most_common(),
              "binaries": rows, "not_scored": [{"binary": name, "error": error} for name, error in failures]}
    if args.out:
        args.out.write_text(json.dumps(report, indent=1))
    text = markdown(summary, false_names, failures)
    if args.markdown:
        with args.markdown.open("a") as out:
            out.write(text)
    print(text)


if __name__ == "__main__":
    main()
