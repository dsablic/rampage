# Accuracy benchmarks

rampage's analysis is measured against Ghidra as a reference. Ghidra's output is a reference, not ground truth:
a matching function start does not establish a matching CFG, types or decompilation, and either tool can be
wrong. The point is to catch regressions and large gaps in rampage's own analysis.
The results below are recorded measurements, not a fresh run of the current working tree. Implementation
descriptions may cover improvements made after a measurement; they do not imply that the benchmark was rerun.

## Benchmark reports

Reports by area, newest first. Each is a recorded measurement with its own limits. Report file names keep the
internal milestone numbers they were recorded under.

| Report | Contents |
| --- | --- |
| [Arguments and results against debug info](benchmarks/arguments-2026-12-23.md) | How often the C drops or invents a parameter or argument, or shows `void` for a value, on 18 builds for six processors: 2,112 of 2,390 functions have the right parameters and 2,439 of 2,860 calls the right arguments. |
| [Suite v4 with radare2's MCP server (Haiku)](benchmarks/r2mcp-haiku-2026-11-21.md) | One `claude-haiku-5-5` pass of suite v4 through r2mcp 1.9.0 (radare2 6.2.6, r2ghidra), beside rampage 1.10.0's: 10/20 against 17/20 strict, most of r2mcp's misses being tools its default set leaves out. |
| [Flywheel headroom](benchmarks/flywheel-headroom-2026-11-21.md) | What library identification, embedded library identification and parameter type classes still miss, how much of it is reachable, and how much a trivial baseline or one-feature miner takes; picks libid for the unattended code loop. |
| [Acceptance pass on independently built inputs](benchmarks/acceptance-2026-11-20.md) | The 2026-11-20 acceptance set: OpenWrt, MicroPython ESP32/ESP8266, Debian zlib for mipsel and an F-Droid APK pair through the MCP tools, plus eight Haiku tasks; 17 of 20 checks pass after the fixes it led to. |
| [Head-to-head suite v3: rampage vs REA](benchmarks/agent-h2h-v3-2026-11-14.md) | 21 tasks (calling conventions, Go, MSVC C++, semantics, switch tables, SQLite symbols, typing) × 3 through `claude-sonnet-5-5`, on the 1.0.0 feature set. |
| [Head-to-head agent runs: rampage vs REA](benchmarks/agent-h2h-2026-11-05.md) | 20 canonical tasks × 3 through `claude-sonnet-5-5`. |
| [Head-to-head suite v2: rampage vs REA](benchmarks/agent-h2h-v2-2026-11-05.md) | 15 harder tasks (C++, typing, investigation, 50 MB scale, raw firmware, diffing) × 3 through `claude-sonnet-5-5`. |
| [Debugger acceptance](benchmarks/phase9-debugger.md) | GDB stub, debugserver and Windows acceptance. |
| [Format tools and findings ledger](benchmarks/rea-formats-ledger.md) | Acceptance tests for the format tools and the findings ledger. |
| [Raw processor profiles](benchmarks/phase4-1.md) | Sleigh processor roster as Raw Projects and the explicit-window checkpoint. |
| [Search, patching and views](benchmarks/phase3.md) | Search, patch/export round trip and compact views. |
| [Library identification](benchmarks/phase2.md) | Library corpus delivery, recall and fuzzy candidates. |
| [Interactive typing](benchmarks/phase1.md) | The interactive typing loop: local variables, types, data and operand typing, frames and propagation. |
| [Scorecard pilot and raw-window acceptance](benchmarks/phase0-pilot.md) | Scorecard pilot runs and the raw-window workflow check before the accepted baseline. |

## Parity scorecard: the accepted baseline

**Run:** 2026-10-17 07:44:31 UTC. **Collector commit:** `65a7e99`. The
[machine-readable publication](benchmarks/phase0-2026-10-17.json) binds the private full report and evaluator
SHA-256 `7248d6e31c3394fb44ffcafc1181a67114822637247ce82c793866ee99deacc4`. The report retains
`worktree_dirty=true`: collector sources were committed; documentation and local untracked files were present.

| Metric | Baseline |
| --- | --- |
| Required corpus | 12 verified compiler/target profiles plus pinned Lua; 13 scored artifacts, 29 metric slices |
| Function starts vs retained symbol/DWARF truth | 5346 matched, 0 missed, 234 extra candidates |
| Lua CFG agreement vs Ghidra 12.1.4 | 890 common functions; raw edge precision 0.9834, recall 0.9849 |
| Lua chain-normalized CFG | 17183 shared edges; precision 0.9974, recall 1.0 |
| Lua call graph / call-site pairs | 2890 / 4373 shared; one rampage-only item in each metric |
| Matched-twin library naming, Lua plus linked runtime | 849/892 names, 0 wrong/spurious; recall 0.9518 |
| Argument counts across five compiler builds | 180 correct, 15 wrong out of 195 functions |
| Eligible void/value-return agreement | 164 correct, 6 missed; precision 1.0, recall 0.9647 |
| Parameter type classes | 224 correct, 108 wrong, 13 missed, 13 extra; precision/recall 0.6493 |
| Decompiler health | 247/247 exact-entry C returns across 13 targets; 14 warning-bearing, 0 API errors |
| Decompiler timing | 9.45 s summed call timings; individual measurements retained in JSON |
| Fixed-model analysis contracts | 17/17 matched on the canonical task set written by the rampage project |
| Three capability probes, reported separately | 1 match, 1 unknown, 1 control-format failure |
| Actual MCP/model activity | 38 MCP tool calls, 49 model turns; 0 tool errors or model-transport errors |
| Reported provider usage | 286183 input, 4347 output, 1555 reasoning tokens; cache read/write both 0 |
| Task / end-to-end wall time | 208.045 s / 224.913 s |
| Ghidra MCP task comparison | Unavailable in configured project; rampage-only task baseline |
| Baseline evidence completeness | 22/22 required checks met |

The fixed model was `github-copilot/gpt-6.1-sol`, variant `default`, through an explicitly labeled OpenCode
JSON-intent adapter that rampage no longer ships. These task results are not comparable with the
[head-to-head agent runs](benchmarks/agent-h2h-2026-11-05.md) (other model, client and prompts). Host tools were
disabled; all analysis used MCP against copied fixtures. Contract
matches are not claims of general reverse-engineering parity. The unknown capability probe reflects limited
visibility of write-tool definitions; the other failed probe mixed answer and unsupported-control fields.

The corpus includes genuine GCC 16.2.0 `-O0/-O2` freestanding x64 ELF, Clang x64 ELF, AArch64 ELF/Mach-O,
x64 PE, Thumb ELF, MIPS32 BE ELF, C++ virtuals/exceptions, Go, Rust and Lua. C++/Rust debug-file UUIDs and
retained code ranges match their twins. Extra candidates are relative to partial metadata truth, not confirmed
false functions. Go runtime metadata remains present; matched-twin naming is not cross-build recognition.
Health sampling is address-sorted, not random, and timings mix initialization and cache states.

The committed collector does not depend on a SIGCHLD handler in the CLI wait helper and passes a
CLI-wait-to-MCP-decompile regression test. A collection affected by that SIGCHLD interaction is discarded; the
table is a full rerun with unchanged task definitions and fixtures, not selective retries or regrading. Totals
exclude setup probes. No analyzed target was executed. The raw-firmware acceptance window also validates through
MCP: 218 bytes, 84 instruction rows, no unconsumed bytes. Its mapping is an analyst assertion, with no new
memory-map claim.

## Function discovery vs Ghidra

`tools/benchmark.sh` runs Ghidra headless to list function starts, builds a reference in rampage's format
(matching the image SHA-256 and architecture), and runs the accepted legacy `rampage compare` route against it.
The canonical route is `rampage function compare`.

```
tools/benchmark.sh target/debug/rampage "$(brew --prefix ghidra)/libexec" \
  tests/fixtures/bin/hello-x64.elf x86_64  tests/fixtures/bin/hello-arm64.elf aarch64
```

`recall` is matched/reference starts; `precision` is matched/rampage starts. Extra starts count against
precision, including thunks excluded from the reference. Empty denominators are reported as `null`/`N/A`, not
zero. The reference records the installed Ghidra version. These policies must match before comparisons across
versions or corpora are interpreted.

### Earlier function-start measurements (Ghidra 12.1.4, fixtures in `tests/fixtures/bin`)

Measured at `a74b679`, with the ARM/Thumb counts from `b4c5b3f`; the rows are not one synchronized run of a
single build. Discovery changes after these commits are reflected in the separately recorded CFG/call benchmark
below, so the counts and misses in this table must not be read as current limitations.

| binary            | arch     | ghidra | rampage | matched | recall |
|-------------------|----------|-------:|--------:|--------:|-------:|
| hello-x64.elf     | x86_64   |     41 |      41 |      41 | 100.0% |
| hello-x64-dyn.elf | x86_64   |      6 |       6 |       5 |  83.3% |
| hello-x64.exe     | x86_64   |    497 |     525 |     497 | 100.0% |
| hello-arm64.elf   | aarch64  |      6 |       8 |       5 |  83.3% |
| hello-arm.elf     | arm      |      4 |       8 |       4 | 100.0% |
| hello-thumb.elf   | arm      |     44 |      43 |      43 |  97.7% |
| hello-mips.elf    | mips     |      3 |       5 |       3 | 100.0% |
| hello-ppc.elf     | powerpc  |     42 |      42 |      42 | 100.0% |
| hello-riscv64.elf | riscv64  |      8 |       8 |       8 | 100.0% |

The larger PE sample matched every Ghidra function in these measurements. The 83–98% cases are small fixtures
where a single miss is a large percentage; startup/stub entries were among the misses in this measurement. The
CFG table below records all six Ghidra starts matched for both hello-x64-dyn.elf and hello-arm64.elf. Discovery
agreement remains separate from the embedded decompiler's integration accuracy.

## Basic blocks, CFG edges and call edges vs Ghidra

`tools/cfg-benchmark.py` compares, on the functions both tools find (same entry address), each function's
basic-block starts, its intra-function successor edges and its call edges. Ghidra is the reference here, not ground
truth: "precision" is the share of rampage's items Ghidra also has, "recall" the share of Ghidra's items rampage
also has, and the analysis below shows disagreements where rampage is right and Ghidra is not.

```
tools/cfg-benchmark.py target/release/rampage "$(brew --prefix ghidra)/libexec" \
  tests/fixtures/bin/hello-x64.elf tests/fixtures/bin/hello-x64.exe --out cfg-report
```

- Ghidra side: headless auto-analysis, then `tools/ghidra_cfg_export.java` writes each non-thunk function's
  `BasicBlockModel` blocks, successors that stay inside the function body, and call references.
- rampage side: `rampage export-cfg FILE` (hidden subcommand) writes the same `function_graph` blocks and edges and
  `rampage function xrefs FILE --from ADDRESS` references the MCP tools return, without the 60k-character
  tool-output bound.
- Normalisation: a rampage jump to another function's entry counts as a call, because Ghidra records tail calls as
  call references. Ghidra `COMPUTED_CALL*` targets (every computed-call reference kind) count only when rampage
  found the same call; the rest are listed in their own column. These targets come from memory reads, and some are
  garbage (see below).
- Totals pool items per function, keyed by (function entry, address), so a block or edge that two functions share
  counts in each of them.
- `block J` is the Jaccard index of all block starts. `chain J` and `chain edge` merge straight-line chains, where a
  block is its predecessor's only successor, on both sides before comparing. This removes Ghidra's extra splits at
  labelled instructions.
- `--out DIR` writes each fixture's full report, named after the fixture plus a digest of its path. It lists, per
  function, blocks, edges and calls found by only one tool. The ten worst functions per fixture also go to stderr.
  `--ghidra-cache DIR` reuses Ghidra exports, keyed by image SHA-256, Ghidra version and a digest of the export
  script. When the export is missing or truncated, the script exits with the end of Ghidra's output and logs.
- `python3 -m unittest tools.test_cfg_benchmark` tests the comparison and caching logic without Ghidra.

### Results

Ghidra 12.1.4 (headless, default analysers, OpenJDK 21.0.12.1) on macOS 27.0.1 arm64. Ghidra's analysis takes
4–23 s per fixture, about 2.5 min for all 18 fixtures, so all of them are covered. The base run used rampage 0.1.0
at `207c45c`. Every later measurement reuses the same cached Ghidra exports and re-measures only the rampage side:

- `af40350` (regenerated signature databases): same numbers.
- x86 switch tables resolved: hello-x64.exe, eval-ref-x86_64, musl-static-x86_64 and hello-go-x64 re-measured; the
  other x86-64 rows are unchanged.
- get-PC, import-thunk and undecodable-start handling: hello-x64.exe, ARM, Thumb, MIPS, PPC and RISC-V re-measured.
- noreturn analysis: only the hello-x64.exe and hello-go-x64 rows change.
- `7c03e5c` (switch resolution forgets facts at joins ahead of the comparison and rejects 16-bit `movsxd` and
  non-contiguous masks): every row re-measured, none changes.
- `41e1224` (noreturn handling of conditional calls and returns, resumable traps, incremental inference,
  case-sensitive names, more get-PC idioms): every row re-measured, none changes.
- the address a load reads is not a code pointer: only hello-arm.elf (10 to 8 rampage functions) and
  hello-thumb.elf (44 to 43) change.
- noreturn inference through mutual tail calls: no row changes.
- switches whose facts are set up in an earlier block, measured against `77d6709` and recorded in `b01f074`: only
  hello-x64.exe, eval-ref-x86_64 and musl-static-x86_64 change; every other fixture's functions, blocks and switches
  are identical.

The tables below reflect `b01f074`. They do not cover later changes, including inverse/scheduled AArch64 guards
or nonconstant native SSA spill recovery.

Function and block agreement:

| binary | funcs G/R/both | same blocks | block J | chain J |
|---|---|--:|--:|--:|
| hello-x64.elf | 41/41/41 | 41/41 | 100.0% | 100.0% |
| hello-x64-dyn.elf | 6/7/6 | 6/6 | 100.0% | 100.0% |
| hello-x64.exe | 497/537/497 | 463/497 | 99.4% | 100.0% |
| hello-x64.macho | 2/3/2 | 2/2 | 100.0% | 100.0% |
| hello-arm64.elf | 6/9/6 | 6/6 | 100.0% | 100.0% |
| hello-arm64.macho | 2/3/2 | 2/2 | 100.0% | 100.0% |
| hello-arm.elf | 4/8/4 | 4/4 | 100.0% | 100.0% |
| hello-thumb.elf | 44/43/43 | 36/43 | 96.3% | 97.9% |
| hello-mips.elf | 3/3/3 | 2/3 | 80.0% | 100.0% |
| hello-mipsel.elf | 3/3/3 | 2/3 | 80.0% | 100.0% |
| hello-ppc.elf | 42/42/42 | 42/42 | 100.0% | 100.0% |
| hello-ppc64le.elf | 7/7/4 | 4/4 | 100.0% | 100.0% |
| hello-riscv64.elf | 8/9/8 | 5/8 | 57.9% | 100.0% |
| eval-ref-x86_64.elf | 176/176/176 | 172/176 | 99.9% | 100.0% |
| eval-ref-aarch64.elf | 194/195/194 | 189/194 | 99.8% | 100.0% |
| musl-static-x86_64.elf | 67/67/67 | 67/67 | 100.0% | 100.0% |
| musl-static-aarch64.elf | 82/83/82 | 79/82 | 99.7% | 100.0% |
| hello-go-x64.elf | 1358/1806/1357 | 1321/1357 | 98.6% | 98.8% |

CFG edge agreement:

| binary | edge P / R | chain edge P / R |
|---|--:|--:|
| hello-x64.elf | 100.0% / 100.0% | 100.0% / 100.0% |
| hello-x64-dyn.elf | 100.0% / 100.0% | 100.0% / 100.0% |
| hello-x64.exe | 97.9% / 97.5% | 100.0% / 100.0% |
| hello-x64.macho | N/A / N/A | N/A / N/A |
| hello-arm64.elf | 100.0% / 100.0% | 100.0% / 100.0% |
| hello-arm64.macho | N/A / N/A | N/A / N/A |
| hello-arm.elf | N/A / N/A | N/A / N/A |
| hello-thumb.elf | 95.9% / 94.9% | 97.8% / 99.6% |
| hello-mips.elf | 50.0% / 33.3% | 100.0% / 100.0% |
| hello-mipsel.elf | 50.0% / 33.3% | 100.0% / 100.0% |
| hello-ppc.elf | 100.0% / 100.0% | 100.0% / 100.0% |
| hello-ppc64le.elf | N/A / N/A | N/A / N/A |
| hello-riscv64.elf | 0.0% / 0.0% | 100.0% / 100.0% |
| eval-ref-x86_64.elf | 99.0% / 99.0% | 100.0% / 100.0% |
| eval-ref-aarch64.elf | 98.5% / 98.4% | 100.0% / 100.0% |
| musl-static-x86_64.elf | 100.0% / 100.0% | 100.0% / 100.0% |
| musl-static-aarch64.elf | 98.1% / 97.9% | 100.0% / 100.0% |
| hello-go-x64.elf | 99.3% / 96.9% | 100.0% / 97.7% |

Call agreement:

| binary | call P / R | callgraph P / R | G-only computed calls |
|---|--:|--:|--:|
| hello-x64.elf | 100.0% / 100.0% | 100.0% / 100.0% | 0 |
| hello-x64-dyn.elf | 100.0% / 100.0% | 100.0% / 100.0% | 1 |
| hello-x64.exe | 100.0% / 100.0% | 100.0% / 100.0% | 1 |
| hello-x64.macho | 100.0% / 100.0% | 100.0% / 100.0% | 0 |
| hello-arm64.elf | 100.0% / 100.0% | 100.0% / 100.0% | 1 |
| hello-arm64.macho | 100.0% / 100.0% | 100.0% / 100.0% | 0 |
| hello-arm.elf | 100.0% / 100.0% | 100.0% / 100.0% | 0 |
| hello-thumb.elf | 100.0% / 100.0% | 100.0% / 100.0% | 2 |
| hello-mips.elf | N/A / N/A | N/A / N/A | 2 |
| hello-mipsel.elf | N/A / N/A | N/A / N/A | 2 |
| hello-ppc.elf | 100.0% / 100.0% | 100.0% / 100.0% | 3 |
| hello-ppc64le.elf | N/A / N/A | N/A / N/A | 0 |
| hello-riscv64.elf | 100.0% / 100.0% | 100.0% / 100.0% | 3 |
| eval-ref-x86_64.elf | 100.0% / 100.0% | 100.0% / 100.0% | 1 |
| eval-ref-aarch64.elf | 99.8% / 100.0% | 99.7% / 100.0% | 2 |
| musl-static-x86_64.elf | 100.0% / 100.0% | 100.0% / 100.0% | 0 |
| musl-static-aarch64.elf | 99.5% / 100.0% | 99.1% / 100.0% | 1 |
| hello-go-x64.elf | 99.7% / 97.9% | 99.5% / 98.5% | 57 |

`N/A` means an empty denominator: the shared functions are single-block, or have no calls. The MIPS, RISC-V and
small Mach-O/ARM fixtures share only 2–8 functions, so their percentages move a lot with a single decision.

### Main disagreement classes

These come from inspecting the per-function reports (`--out`) and the disassembly at the listed addresses.

- **x86-64 jump tables (resolved in the measured cases).** The index needs an unsigned bound,
  from a `cmp` directly followed by `ja`/`jae` or from an
  `and r, mask`, covering the whole register (a 32-bit write or `mov e, e` zero-extends it). No branch may join
  the straight-line run that proves the bound, the zero extension and the table base, and the table must be
  read-only data. This covers absolute
  `jmp [rax*8+0x1001a68]` (eval-ref-x86_64 `0x100e148`) and relative
  `lea rcx,[table]; movsxd rax,[rcx+rax*4]; add rax,rcx; jmp rax` (hello-x64.exe `0x1400170f4`, bounded by
  `and eax, 3`). Resolving these cuts Ghidra-only blocks from 239 to 44 in hello-x64.exe, 328 to 8 in eval-ref-x86_64, 82 to 4 in
  musl-static-x86_64 and 1245 to 330 in Go. Most of what remains is the jump itself: as on AArch64, Ghidra starts a
  block at its `switchD` label, which also accounts for the lower raw edge precision.

  Switches whose facts are set up in an earlier block are resolved by carrying the decoder's register facts across
  the function's blocks: a must-dataflow whose facts at a block's start are only those that hold at the end of every
  edge into it, with nothing known at the entry or where a branch from another function lands. It also tracks
  register copies, so `printf_core`'s bound on `r12d` holds for `r13`, the copy it jumps through
  (eval-ref-x86_64 `0x1008e60`, musl-static-x86_64 `0x1003d75`), and keeps the registers every x86 calling convention
  preserves across calls, so hello-x64.exe `0x140001aca` finds the table base loaded into `r15` before its loop. A
  bound holds only on the fall-through of the `ja` that proved it, and two paths keep a bound only from the same
  comparison. A table found this way adds case edges that may join the paths it was proven on, so discovery explores
  the function again assuming it and drops it for good unless the larger graph still proves the same table. This
  cuts Ghidra-only blocks from 44 to 34 in hello-x64.exe, 8 to 4 in eval-ref-x86_64 and 4 to 0 in
  musl-static-x86_64; chain Jaccard and chain edges agree completely on all three, and no other fixture changes.
  hello-x64.exe discovery takes about 24 ms instead of 18 (the extra exploration), hello-go-x64 57 instead of 53. The
  same dataflow carries AArch64 facts. PIC i386 tables (`call __x86.get_pc_thunk.bx` or `call 1f; 1: pop ebx`,
  `add ebx, GOT`, `mov eax, [ebx + eax*4 + off]; add eax, ebx; jmp eax`) are recognized too, but no benchmark
  fixture exercises them and they have no compiled acceptance fixture.
- **AArch64 jump tables (resolved in the measured cases).** The recorded fixtures use an unsigned bound from
  `cmp` followed by `b.hi`/`b.hs` and read-only table data. The straight-line recognizer forgets facts at joins;
  cross-block recovery retains only facts agreed on by every incoming path and revalidates added case edges.
  That covers the compact
  `adr; ldrb/ldrh; add x, x, w, lsl #2; br` tables (musl-static-aarch64 `0x10149dc`, eval-ref-aarch64 `0x10184a0`)
  and `ldrsw` with an unrelated `movk` scheduled in between (eval-ref-aarch64 `0x102386c`). Each case gets a
  `switch` edge from the dispatch block. The remaining Ghidra-only blocks (3 in musl-static-aarch64, 6 in
  eval-ref-aarch64) are all the `br` itself: Ghidra starts a block at its `switchD` label, so its case edges leave
  from there, while rampage's leave from the block that ends in the `br`. Chain Jaccard and chain edges, which
  merge that split, agree completely.
- **Noreturn calls (terminal in rampage; Ghidra retains some fall-throughs).** rampage ends a block at a call that never
  returns: one in its curated list (`exit`, `abort`, `__stack_chk_fail`, `_CxxThrowException`, Rust
  `core::panicking::*`, Go `runtime.throw`/`runtime.gopanic`/`runtime.panic*`, ...), called directly, through a
  PLT/IAT stub or through an import slot, or one inferred because every path through it ends in such a call or a
  trap. Compared with falling through after every call, this cuts Go's rampage-only edges from 1536 to 206 (edge
  precision 95.3% to 99.3%) and removes hello-x64.exe's 7 fall-throughs after `exit`, `abort` and the MinGW error
  reporter `0x140001d20` (`0x1400013f7`, `0x1400013fc`, `0x140001cdd`). Go edge recall drops from 98.0% to 96.9%:
  330 edges Ghidra keeps after calls that never return, such as `runtime.gopanic`, `runtime.panicshift`,
  `runtime.panicunsafeslicelen` and the dead code after `runtime.fatalthrow` in `runtime.fatal` (`0x444054`).
  Ghidra lists most of these callees as non-returning itself but does not end every such block. Go's
  `runtime.mcall` and `runtime.morestack*` end every path in a trap or a noreturn call yet resume their caller
  through a saved context, so they are never inferred noreturn. A conditional call (`blne abort`, Thumb `it ne;
  bl`) never ends its block, and a conditional return or register jump (`bxeq lr`, `popne {r7, pc}`, PowerPC
  `beqlr`) counts as a way out, so neither makes its function look noreturn. Only traps that cannot resume (`ud2`,
  `udf`, AArch64 `brk #1`/`#0x3e8`, RISC-V `unimp`, SPARC `illtrap`, PowerPC `trap`) count as evidence; debugger
  and semihosting traps (`bkpt`, `hlt`, other `brk`s, MIPS `break`, RISC-V `ebreak`) fall through. Inference
  re-explores only the callers of newly inferred functions, so hello-go-arm64 discovery takes 48 ms instead of
  150 ms (hello-go-x64: 41 instead of 70 ms) with the same CFGs. `function_graph` and `export-cfg` mark each such
  call `listed` or `inferred`. Functions that only tail-call each other are inferred together, by a greatest
  fixpoint over the tail-call graph, when some path among them ends in such a call or trap; a tail-call cycle with
  no such path is an infinite loop, which Ghidra calls non-returning but rampage leaves unknown for lack of
  evidence, unless the code of a caller ends at its call.
- **Get-PC idioms (resolved).** A call whose target is the instruction after it (after the delay slot on MIPS and
  SPARC) reads the PC only when the code there takes the return address: `bal 1f; nop; 1: ... addu $gp, $gp, $ra`
  (hello-mips/mipsel `__start`), `bl 1f; 1: mflr r30`, `bl 1f; 1: mov r0, lr` (ARM, Thumb, AArch64),
  `call 1f; 1: pop ebx` or `mov ebx, [esp]`, a MIPS delay slot or `$ra`-based load. rampage treats those as plain flow
  and every other call to the next instruction as a call, so `bl _Exit` (hello-thumb `0x20800`) and `bl _start_c`
  (hello-ppc `0x2078c`) keep their call edges. Ghidra instead treats MIPS `bal 1f` as a branch and starts a block
  at `0x203fc`. That is the remaining MIPS block and edge difference; chain Jaccard and chain edges agree.
- **Literal pools (resolved).** Every decoder says whether an instruction loads from or stores to its data
  reference or only forms it (`lea`, `adr`, ADRP plus ADD, the MIPS, RISC-V, PowerPC and SPARC address pairs,
  s390x `larl`). Memory read or written is a data reference and never a code pointer, even in a literal pool
  inside code; a formed address into code may be one, as may the word an ARM or AArch64 PC-relative literal load
  reads from read-only memory (`ldr r0, =func`). An address a function forms and also loads from is data, as
  `_start`'s `adr r3` to its own pool shows. hello-arm.elf `sub_20338` and `sub_2033c` (`_start`'s literals, which
  happen to decode) are not functions, nor is one former rampage-only start in hello-thumb.elf.
- **Tail jumps to import thunks (resolved).** PE `jmp [slot]` thunks that follow padding or another thunk are
  functions, so `jmp 0x140028d50` (`fflush`) at hello-x64.exe `0x140001447` is a tail call rather than a block of
  its only caller. ELF PLT and Mach-O stubs are functions as well. Unreferenced thunks are listed too, which raises
  rampage's hello-x64.exe function count; Ghidra's export leaves thunks out.
- **Ghidra's label splits (not a CFG difference).** `BasicBlockModel` starts a block at every labelled
  instruction. On RISC-V the `.Lpcrel_hi*` local symbols split straight-line code, so raw block Jaccard is 57.9% and
  chain Jaccard is 100%.
- **Ghidra-side disagreements where rampage is right.**
  - Go ABI0 wrappers (`runtime.schedinit` at `0x480660` jumps to `0x448860`): Ghidra has no function at the
    pclntab-listed target, so it folds the whole target body into the wrapper. These 19 functions account for
    311 Ghidra-only blocks.
  - musl-static-aarch64 `0x1012690`: `adr x3, 0x1012694; ...; br x3` is a tail call that rampage resolves and
    Ghidra does not.
  - Ghidra `COMPUTED_CALL` targets read through unrelocated memory, for example `0x10102464c457f`, which is the ELF
    header bytes, on hello-arm64 and eval-ref-aarch64.
  - On Thumb, Ghidra leaves the reachable `udf` trap block out after `bgt` (hello-thumb `0x204fa`, `0x207aa`);
    rampage keeps it.

### Analysis cases outside these measurements

rampage also accepts inverse AArch64 `b.ls`/`b.lo` bounds on the taken edge and scheduled immediate comparisons
across audited NZCV/index-preserving instructions and agreeing joins. Native SSA locates the actual
flag-consuming branch to recover the default. These cases have bounded regression coverage, but the recorded
benchmark fixtures do not exercise them, and no measurements are claimed for them.

Acceptance does not yet cover `BC.cond` or other comparison forms, broader compiled scheduling cases or a
compiled PIC i386 table fixture. See [Deep ARM64 analysis](arm64-development.md) for the proof boundaries.

## Decompilation

rampage uses Ghidra's decompiler engine, but identical engines do not guarantee identical results. Memory mappings,
processor context, compiler specifications, relocation handling, symbols/types and analysis options all affect output.
Differential decompilation must compare equivalent inputs and settings rather than assuming agreement.

Remaining metrics include success/warning coverage, inferred signatures, typed calls, recovered strings and switch
targets, and time/memory use. Function-start recall alone does not establish decompiler accuracy or tool parity.

`tools/decompile-benchmark.sh RAMPAGE GHIDRA IMAGE FUNCTION` runs a bounded single-function reference probe and
reports image identity, engine/compiler selection, normalized text equality and warning lines in emitted C.
It explicitly reports that mappings, types and options are not matched; equality is diagnostic rather than a
semantic score. On `hello-x64-dyn.elf`/`main`, Ghidra 12.1.4 produced 77 bytes and rampage produced 79 bytes, both
without emitted warning lines. The differing display names/signatures require matched-setting comparison before
an accuracy conclusion is drawn.

The versioned integration corpus runs with
`python3 tools/decompiler_corpus.py target/debug/rampage --manifest tests/data/decompiler-corpus.json --isolated`.
Its four controlled cases passed 15 selected assertions (x64/ARM64 greeting calls, BE8 instructions and Windows
x64 arguments). That pass is bounded integration coverage, not a general decompilation accuracy percentage, and it is a
recorded result, not a rerun against the current tree. See the
[corpus runner reference](decompiler-corpus.md) for identity scope, assertion denominators and resource limits.

### Arguments and results against debug info

`rampage-eval arguments` decompiles stripped programs and compares the C with what their debug info declares. It takes
the rampage binary to measure, so two builds can be compared, and runs in about a minute:

```sh
cargo build --release -p rampage-cli -p rampage-worker -p rampage-eval
target/release/rampage-eval arguments --rampage target/release/rampage --json new.json \
    --baseline docs/benchmarks/arguments-2026-12-23.json
```

It prints a table per processor and optimisation level, what could not be scored and why, and the worst cases with the C
line and the declared prototype or source call. `--baseline` adds how each build's right, wrong, halved and unjudged
counts changed and the new cases, wrong values first; it warns when the baseline was measured on another corpus.
`--build arm-hard-O2` measures one build, and `--trace FILE` writes every judgement, right ones included. The report
names the binary, the `rampage-worker` beside it, which holds the decompiler (`RAMPAGE_WORKER` is ignored), and the
corpus by SHA-256. The command fails when any function gives no usable C.

| Compared | With |
| --- | --- |
| A function's parameters: right, missing, invented, halved | The registers and stack words the calling convention gives the declared ones |
| `void` or a value, both mistakes apart; a 64-bit result shown in one register is counted, not a mistake | The declared result |
| Each direct call's arguments: right, missing, invented, halved | The callee's prototype |
| A variadic call's extra arguments | The types of the arguments in the source |
| The value shown for a constant argument: right, wrong, not judged | The literal in the source, in that argument's own register or stack word |

A wrong value is listed before every other mistake: a parameter or a leftover register where the program passes `0.25`
reads as a fact, which a missing argument does not. Integer, float and double literals are compared, with their sign and
conversions; strings and addresses are not. The C as printed is judged, and the engine's own list only gives a rounded
float its exact bits. Any spelling of the constant is right: its bit pattern, a cast, a double in two halves, a local
the C assigns it once and always before the call, or a read-only variable that holds it. What the C does not make plain
is not judged, by reason; most often it is unknown which register a shown argument is in, because the call leaves
another out.

**Other values are not compared**, with one exception: an argument shown as a register the C never sets (`in_`,
`extraout_`, `unaff_`, or a parameter the caller does not have) is a wrong value, unless the callee never reads it. That
includes a register that does hold the right value where the C does not say so, such as the result of a call shown as
`void`. So a call counted as right has the right arguments in number and place, and may still name the wrong variable.

Counted apart, not as mistakes: a parameter the function never reads, a wide value shown in register-sized pieces, the
registers a variadic function saves. A wide argument shown by half is never right. Not compared: types and widths,
names, and the order of parameters where integers and floats use separate registers (the C may list `f0` before `x0`).
Where the engine gives no storage for a call's arguments, a leftover register among them or the callee's shown prototype
says where they are; failing that they are compared by count and size, and an absent argument is then put down to a
parameter the callee never reads, if there is one. A double that could be two pieces, or one half beside another
register, is then not scored.

The corpus (`tests/fixtures/arguments`) is C and C++ written for this, built by clang for x86-64, AArch64, hard-float Arm,
soft-float and hard-float Cortex-M and big-endian MIPS32 at `-O0`, `-O2` and `-Os`. `tests/fixtures/build-argument-shapes.sh`
rebuilds it and the truth files. GCC's code is not covered, and the shapes are picked to be hard, so the
rates say how two versions compare, not how often ordinary programs go wrong.

The test suite runs four of the builds and fails when a function gives no C, a constant argument has a wrong value, more
parameters or arguments are invented or missing or more leftovers passed than in the baseline, or fewer are scored or shown right
(`GATES` in `crates/rampage-eval/tests/arguments.rs`: move a number when the decompiler improves). The other numbers are
printed, not gated. A second test alters the C and checks that this gate fails. The [2026-12-23
baseline](benchmarks/arguments-2026-12-23.md) has the numbers and the main causes.

## Earlier measurements

These are recorded measurements and are not rerun for each release.

- **Decoder comparisons.** Words sampled across every encoding: A32 matched `llvm-mc` on 97.95%, 16-bit Thumb on
  100% and 32-bit Thumb on 97.49%. AArch64 matched every instruction sampled from Chrome's arm64 code and 99.85%
  of sampled words across encodings. These are sampled output comparisons, not proof of exhaustive instruction
  coverage or semantic correctness.
- **Library identification.** Cross-program library-ID recall was 0.92 (x86-64) and 0.82 (AArch64), at precision
  1.00, on the evaluated samples; it is not expected accuracy on arbitrary inputs. The bundled corpus's recall on
  matched library versions is below the project's 80% target; the [signature corpus](signature-corpus.md) records
  each profile.
- **Discovery speed.** On a stripped Chrome framework on an M1 Max, discovery found 176,480 functions and 14.5
  million instructions in the x86_64 slice in about 1.2 s, and 186,252 functions and 13.8 million instructions in
  the arm64 slice in about 1.4 s. Repeated MCP queries reuse session analysis, and cached queries took
  milliseconds. Timings depend on the binary, machine, build and query, and are not latency guarantees.
- **Parity scorecard.** The [parity scorecard](parity-scorecard.md) combines static evaluations, fixed-model MCP
  task outcomes, reported token usage and timing, and checks that the baseline is complete. Its source-built
  workloads include a pinned Lua interpreter and C++ (with exceptions), Go and Rust programs written by the
  rampage project; format builds without verified function truth stay unscored rather than counting as
  coverage. A measured baseline does not establish IDA or Ghidra parity, and task failures stay visible rather
  than counting as missing measurements.
