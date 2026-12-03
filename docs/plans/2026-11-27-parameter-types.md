# Parameter types: measured headroom and slice plan (queue item 6)

Status: measured on `main` at 5a28782 (1.20.0 changes included), 2026-11-27. Slice 0 done 2026-11-27, slice 1
2026-12-02, the library route and slice 2 2026-12-03 (see the result sections; stated targets of slices 1 and 2
missed).

## Confirmed numbers

Same method as `docs/benchmarks/flywheel-headroom-2026-11-21.md` section (c): `rampage-eval type-truth` for DWARF truth,
the `types` family with the `classes` metric (every truth function decompiled in the stripped build, each declared
parameter position scored by class), `types_headroom` for the miss classes. Dev set: LZ4 1.10.0 and cJSON 1.7.18, static
against Zig's musl, `zig cc -g`, x86-64 and AArch64, O0 and O2, truth restricted to the functions the library's own
objects define. Rebuilt with `tools/types-dev/build.sh`; truth is committed under `tests/fixtures/types-dev/`.

| | 2026-11-21 | now (5a28782) |
| --- | ---: | ---: |
| Declared positions | 3,221 | 2,915 |
| Functions | 1,207 | 1,079 |
| Correct | 1,450 (45.0%) | 1,360 (46.7%) |
| Misses | 1,771 | 1,555 |
| `dead` (parameter never read) | 27 | 27 |
| `register_class` | 121 | 116 |
| `ambiguous` | 1,623 | 1,412 |
| Spurious extra positions | 1 | 1 |

The two sets are not identical: the original lost its build scripts and sources list, and this rebuild has 306 fewer
positions (the 1,207 vs 1,079 functions are the difference; the likely cause is which library sources and static
helpers were counted). The rate moved from 45.0% to 46.7%, which is within what the set difference explains, so the
honest reading is **no measurable change in parameter-type recovery between the two dates**. The shape is the same.

The committed probe fixtures (`eval-types-{x86_64,aarch64}.elf`) also reproduce exactly: 43 and 42 correct of 69.

## Breakdown (dev, 1,555 misses)

| Class | Positions | Share of misses |
| --- | ---: | ---: |
| `pointer` recovered as `int64` | 667 | 43% |
| `struct_pointer` recovered as `int64` | 503 | 32% |
| `struct_pointer` recovered as `pointer` | 214 | 14% |
| Position missing (`int32`/`pointer`/`struct_pointer`/`int64` -> none, in `register_class`) | 102 | 7% |
| Parameter never read (`dead`) | 27 | 2% |
| `float64` -> `int64`; `struct_pointer` -> `float64` | 14 | 1% |
| Width and the rest (`int32`<->`int64`, struct vs pointer) | 28 | 2% |

So pointers recovered as 8-byte integers are 1,170 of 1,555 (75%); the old report said 1,350 of 1,771 (76%).
Signedness is not a class in this metric (no signed/unsigned miss exists); narrow-integer width errors are 13
positions here. By architecture: x86-64 has 699 `ambiguous` and 71 `register_class`, AArch64 713 and 45. By opt level the
O0 builds hold most of the ambiguous misses (cJSON O0 is 152 of 199 positions) because O0 spills every argument to
the stack and the decompiler types the spill slot, not the use.

By cause: `dead` is 27 (no callee evidence, only call sites could type it). Of the `register_class` positions 102 are
"fewer parameters recovered than declared", mostly wrappers that forward their register arguments to a callee
(`LZ4_compress_destSize_extState` #1 to #5 are never read before the tail call). The rest of the misses are
`ambiguous`: the callee has evidence a better analysis could use.

## Examples and the evidence they hold

Raw spellings: the recovered type is Ghidra's `int8` (an 8-byte integer) or `xunknown8`, not a pointer.

- `cJSON_GetNumberValue #0` (`struct_pointer`, recovered `int64`): the body loads `[p+0x14]` (type) and `[p+0x18]`
  (`valuedouble`). A base register used only as `[base + constant]` loads and stores, with constants that differ,
  is a struct pointer.
- `cJSON_GetStringValue #0`, `cJSON_Delete #0` (`struct_pointer`, `int64` or `pointer`): same shape; `cJSON_Delete` loops
  `item = item->next` (load at one offset feeds the same register), the classic list-walk evidence.
- `cJSON_AddItemToObject #1`, `cJSON_HasObjectItem #1` (`pointer`, `int64`): the parameter is passed to `cJSON_strdup`,
  `strlen`, `strcmp`-like callees; a callee whose own parameter is a known pointer (a library signature, or a
  recovered pointer in an earlier pass) types the argument.
- `LZ4_compress_destSize #0 #1 #2` (`pointer`, `int64`): passed straight into `LZ4_compress_destSize_extState` and the
  stream internals, which dereference them; evidence comes from the callee, found by interprocedural propagation.
- `LZ4_resetStream_fast #0`, `LZ4_freeStream #0`, `LZ4_loadDict #0` (`struct_pointer`, `int64`): `LZ4_freeStream` passes the
  argument to `free` (a known imported pointer) and compares it with null; `LZ4_resetStream_fast` stores fields at offsets
  from it.
- `LZ4_compress_destSize_extState #1` to `#5` (missed): not read here; only the callee reads them. Recoverable only by
  adopting the callee's signature through the tail call.
- `struct_pointer` -> `pointer` (214, for example the `cJSON *` parameters decompiled as `int8 *`): the pointee is
  accessed at several distinct offsets of different widths; a layout-shaped pointee (`xunknown8 *` with field accesses)
  says struct.

## Where parameter types come from today

- Recovered natively: the Ghidra decompiler's own prototype; the eval reads it through
  `decompiled_signature_batch` / `decompiled_signatures` and scores it with `score_types`
  (`crates/rampage-eval/src/types.rs`). This plan first said the eval bypassed the API path; it does not (see "Slice 0
  result"): it calls `rampage_api::Project::decompile`, the MCP tool's own call, on a bare project.
- Library prototypes: `import_prototype` (`crates/rampage-api/src/import_types.rs`), applied as
  `WorkerOperation::RuntimePrototype` (for functions named by a symbol, export, stub or thunk, a relocatable object's
  function externs, or an import slot) while setting up the decompile (`crates/rampage-api/src/decompile/symbols.rs`, the
  operations built around lines 33 to 135).
- Hints: `TypeHint::Parameter` (`crates/rampage-decompiler/src/type_hints.rs`, `Decompiler::set_type_hints`), produced by
  explicit-source propagation in `crates/rampage-api/src/propagation.rs` (`seed_function`, `hint_operations`,
  `call_context`; limits 32 functions and 256 edges) and applied through `WorkerOperation::TypeHints`.
- User and imported types: `annotations.rs` type hints, `debug_type_import.rs` signature entries.

Today nothing derives a pointer or struct-pointer parameter type from the callee's own use of the register, and nothing
derives a type from callers. A fix touches `type_hints.rs` and `propagation.rs` first, then the eval entry.

## Slice plan

Slice 0 (prerequisite, small). The eval must go through the API path (propagation and hints) before interprocedural slices
can be measured: today `decompiled_signature_batch` bypasses them. Add an eval mode that opens an ordinary project and
reads signatures after the same decompile the product does. Target: the 1,360 correct figure reproduces unchanged through
the API path (no regression, no gain), and the harness takes the acceptance input below.

Slice 1. Pointer evidence inside one function: a parameter whose register is dereferenced (`[reg+disp]` loads and stores,
pointer arithmetic, passed to a known pointer parameter of an imported or library-identified callee) becomes a pointer; with
two or more distinct displacements, or a list-walk load, a struct pointer. Emit it as a derived `TypeHint::Parameter`, never
an analyst lock. Target on the dev set: recover at least 600 of the 1,170 pointer-as-`int64` positions (correct 1,360 ->
1,960 or more, 67%) with fewer than 50 correct positions broken.

Slice 2. Interprocedural: callee-only evidence (tail-call and forwarding wrappers: adopt the callee's parameter types by
position) and caller evidence for `dead` positions (types of the values callers pass). Target: of the 102 missing and 27
dead positions, recover at least 60 with no new spurious positions (spurious stays at 1), and `struct_pointer` -> `pointer`
(214) cut by a third.

Slice 3 (only if 1 and 2 move the dev set): width and float register classes (`float64` -> `int64`, the 28 width errors),
verified on the same set. Skip if the gain is under 20 positions.

Rule for done: a slice counts as done only after a run on the acceptance input below, with the same targets scaled by its
position count, and no regression of the dev correct figure.

## Slice 0 result (2026-11-27)

What was built. `rampage-eval run` (types family) and `types_headroom` take `--path api|raw`. `api` (now the default)
opens the target as the MCP server does (`Session::open`: the annotation sidecar, packs) and makes the `decompile`
tool's call, `Project::decompile`, in process. Neither path reads or writes the persistent analysis store, so a score
is never of stored decompilations; `rampage-eval run` records the path as `signature_path` in its output. `raw` is a bare `Project::new` with the same call: the path of
every earlier number. `types_headroom` also writes every scored position (`positions`) so two runs can be diffed.
`tools/types-dev/build.sh SOURCES OUT EVAL acceptance` builds the acceptance input; its truth is committed beside the dev
truth (`tests/fixtures/types-dev/{zstd,inih,tinyexpr}-*-O2.truth.json`). The dev truth rebuilt byte-identical.
`types_classes_count_on_both_signature_paths` (crates/rampage-eval/tests/cli.rs) pins the probe fixtures at 85 of 138
on both paths (about 7 s).

| | raw | api |
| --- | ---: | ---: |
| Dev: correct / positions | 1,360 / 2,915 (46.7%) | 1,360 / 2,915 |
| Dev: ambiguous, register_class, dead, spurious | 1,412, 116, 27, 1 | same |
| Acceptance: correct / positions | 1,968 / 3,474 (56.6%) | 1,968 / 3,474 |
| Acceptance: ambiguous, register_class, dead, spurious | 1,273, 163, 70, 80 | same |
| Probe fixtures | 85 / 138 | 85 / 138 |

Acceptance by binary (correct / positions): zstd x86-64 959 / 1,708, zstd AArch64 933 / 1,628, inih 5 / 13 on each,
tinyexpr x86-64 32 / 56, tinyexpr AArch64 34 / 56. Its misses have the dev shape: pointers as 8-byte integers 929
(`pointer` 357 + 22 dead, `struct_pointer` 546 + 4 dead), `struct_pointer` -> `pointer` 273 (+7 dead), missing positions
160, dead 70.

Differences between the paths: none. Every one of the 2,915 dev and 3,474 acceptance positions has the same class and
the same raw spelling on both (measured with `RAMPAGE_ANALYSIS_CACHE=off`, so neither run read the other's stored
decompilations; the eval now never uses the store). The reason is structural, not a coincidence of these binaries:

- The plan's premise was wrong. `decompiled_signature_batch` already called `rampage_api::Project::decompile`, which builds
  the symbol plan (`RuntimePrototype` operations, specialised by `import_prototype`) and runs `propagation::lazy_context`.
  The MCP tool makes the same call; the only difference was the project's construction, and on a fresh binary with no
  sidecar that construction changes nothing the decompiler reads (packs feed identification, YARA and capa, not the
  decompile).
- Library prototypes fire 0 times. `symbols::plan` gives a function a `RuntimePrototype` only from a symbol, an export,
  a stub or thunk, a relocatable object's function extern, or an import slot. A stripped static musl executable has
  none of them, so `strlen`, `memcpy`, `free` and
  the rest are decompiled as `FUN_...` with recovered signatures.
- Propagation fires 0 times. `lazy_context` returns at once when the annotations hold no signatures, local types,
  globals, data types or type hints, which is the state of every eval target.

So no position is fixed or broken by prototypes or propagation today, on either set.

What changes for slices 1 and 2:

- The raw path stops being a frozen baseline once slice 1 lands: both paths run `Project::decompile`, so a derived
  hint added there changes `raw` too. Slice 1 must put derived parameter hints behind a project switch that the raw path
  turns off (or record that `raw` numbers are reproducible only at a revision). The API path is what slices 1 and 2
  are measured on.
- "Passed to a known pointer parameter of an imported or library-identified callee" (slice 1) has no evidence source in
  the dev or acceptance set as things stand: no callee has a prototype. The bundled signatures do identify the libc
  callees (in cJSON x86-64 O2, 149 libc and runtime functions including `malloc`, `free`, `realloc`, `memcpy`, `memset`,
  `strlen`, `strcmp`, `strncmp`, `memchr`), but identification only names them (`apply_signatures` writes names) and
  `symbols::plan` never turns an identified name into a prototype. Either slice 1 adds that (identified library callee
  -> `import_prototype`, then a pointer argument types the caller's parameter), which needs identification to run at
  decompile time, or that evidence is dropped and the slice relies on dereferences alone. The 600-of-1,170 target stays;
  how much of it the callee route can carry is unmeasured.
- The bundled signatures also identify the dev libraries' own functions (60 cJSON and 91 LZ4 functions in their x86-64 O2
  builds; the flywheel corpus holds these libraries), and the flywheel sources hold zstd 1.5.2 and 1.5.4. Any slice that
  uses identification must report results with and without it, or the score measures the corpus rather than the analysis.
- Acceptance targets, the dev targets scaled by position count (3,474 / 2,915 = 1.19) or by the same rates. Slice 1:
  recover at least 477 of the 929 pointer-as-integer positions (the dev rate, 600 of 1,170), correct 1,968 -> 2,445 or
  more (70%), fewer than 60 correct positions broken. Slice 2: of the 160 missing and 70 dead positions recover at least
  107 (dev: 60 of 129), spurious stays at 80, `struct_pointer` -> `pointer` 273 -> 182 or fewer.
- Time. The dev set took 68 minutes per path here (two paths in parallel on a loaded machine): LZ4 O0 31 minutes on
  x86-64 and 37 on AArch64, everything else under 10 seconds per binary. The O0 AArch64 build is as slow as x86-64, not
  the "mostly x86-64" the reproduce note said. The acceptance set takes 35 seconds per path.

## Slice 1 result (2026-12-02)

What was built. The native decompiler types an unlocked recovered parameter from its own function's use of it
(`parameterUse` and `derivedParameterType`, `crates/rampage-decompiler/src/type_hints.hh`), through the existing
inference-hint hook in `ActionInferTypes::buildLocaltypes`, so it costs no second decompile and is never a lock:
analyst types, hints and prototypes win. The value is followed through copies, casts, joins, `INDIRECT` and adds of a
constant to loads and stores:

- read or written at offset 0 only, indexed as well, walked through a loop (one join reached at two offsets) or only
  bytewise at several offsets: a plain pointer (`xunknownN *`);
- accessed at a constant offset beyond its first byte and never indexed: a pointer to a structure synthesized from
  the accesses, `astruct_<entry>_<register>` with fields `field_0x<offset>` (a type store entry, new public
  `TypeFactory::assignFixedFields` in the vendored `type.hh`); a single wide field at offset 0 stays a plain pointer;
- only called: `code *`.

An add of two variables is no evidence (in `dst + dstSize` either may be the base); `PTRADD`/`PTRSUB` name their
base. Callees analysed as another decompilation's context derive nothing, so a structure's name never depends on
decompile order. A function whose recoverable decompilation fails with the evidence (Ghidra's "Unable to find unique
hash for varnode", seen once, LZ4 `XXH32` on AArch64) is decompiled again without it. Switch:
`Project::set_parameter_evidence` (on by default; `WorkerOperation::ParameterEvidence`, in the decompile cache key when
off); the eval's `raw` path turns it off, so `raw` still reproduces every earlier number. `DECOMPILE_CACHE_VERSION` 4.

The library-callee route of the slice (identified `strlen`, `memcpy`, `free` given prototypes so a pointer argument
types the caller's parameter) is not built: it needs identification at decompile time and with/without-identification
reporting, and is the next step.

| Set | raw (evidence off) | api (slice 1) | fixed | broken | target |
| --- | ---: | ---: | ---: | ---: | --- |
| Dev, LZ4 + cJSON, 2,915 positions | 1,360 (46.7%) | 1,750 (60.0%) | 396 | 6 | 1,960, < 50 broken: **missed** |
| Acceptance, zstd + inih + tinyexpr, 3,474 | 1,968 (56.6%) | 2,406 (69.3%) | 563 | 125 | 2,445, < 60 broken: **missed** |
| Holdout, zlib 1.3.1 + Lua 5.4.6, 2,673 | 758 (28.4%) | 1,673 (62.6%) | 928 | 13 | (added this slice) |
| Probe fixtures, 138 | 85 | 91 | 8 | 2 | |

Positions are keyed by binary, function address and index; `dead`, `register_class` and spurious counts are unchanged
on every set (6 holdout functions do not decompile on either path).

Honest reading. The slice moves every set a long way, and on input it never saw (the holdout) more than doubles the
correct share with 13 positions broken, but it misses both stated targets. On dev the 600-position target assumed the
callee route as well; what is left is mostly parameters with no dereference in their own body. Dev misses after the
slice (1,165): `pointer` recovered as an integer 621 and `struct_pointer` as an integer 232 (forwarded to a callee or
only compared: slice 2's callee evidence, or the library route), `struct_pointer` as a plain pointer 139 (buffers and
loop-walked bases), missing positions 126, `pointer` as `astruct *` 8, `struct` (by value) as `astruct *` 7.

The acceptance input is no longer clean for this slice. Its first run (2,380, 249 broken) was read: 125 of the breaks
were `size_t` lengths typed `xunknown1 *` through `dst + dstSize`, a bug fixed by inspection (an add of two variables is
no evidence), after which it was run twice more (2,405, then 2,406 after review fixes). The remaining 125 breaks are
`int *`/`uint4 *` arrays read at constant indices (`p[0]`, `p[1]`), recovered as structures: the accesses cannot tell
an array from a structure of equal-width fields. A rule taking one sub-pointer width at multiples of itself as an array
was tried on dev only and rejected (fast dev subset 962 -> 912, probes 91 -> 89: `struct { int x, y; }` reads the same).
The holdout set was built after that to measure on untouched input once; it was run twice, before and after the review
fixes, with the same result.

Time. Unchanged within noise (LZ4 O0 x86-64 21 minutes on a loaded machine).

Next. The library route (identified names to prototypes, reported with and without identification), then slice 2
(callee and caller evidence), which targets the 853 pointer-as-integer misses directly. Telling arrays from structures
needs evidence across functions (a caller passing `&local_struct`, or a stride used with a variable index elsewhere).

## Library route and slice 2 result (2026-12-03)

What was built.

- Library route. `identify_functions` with `apply` records the matched library function beside each name it applies
  (annotation field `identity`, one undoable batch; a function an earlier apply named gains it on the next apply).
  `symbols::plan` gives a function with no loader name a `RuntimePrototype` of its identity while its name still is
  that identity (or `identity@N`). An analyst's name gives none (the 2026-10-11 rule stands). The eval's new
  `--path identified` applies the bundled identification to a copy of the binary first.
- Slice 2. With parameter evidence on, every target gets `CalleeInference { prototypes: true }` (until now Cortex-M
  only): each direct callee's parameters are locked, leaves first, as its own decompilation recovers them, now with
  the types slice 1 derives. A callee entered by a tail call (`foreign`) and one with analyst local edits are
  derivable (the edits stay in its own decompilation, and it synthesizes no structure during derivation). A lock is
  refused for: a type-hinted callee (hints reach callers only through an unlocked prototype); an empty function (only
  a return, no parameters); a variadic-looking one (two or more parameters only saved to its stack frame); a float,
  vector or wider-than-pointer parameter (callee returns are never locked, so a float return reads as a parameter);
  and storage that would move when the types are laid out again (an AArch64 `x8` result pointer). The evidence-off
  retry resets every derived verdict on both sides. A pointer read only by a 16-byte vector copy is typed as pointing
  at an unknown byte (lock sanitising, and vendored `typeop.cc` `propagateToPointer`), not at `xunknown1 [16]`.
  `DECOMPILE_CACHE_VERSION` 5.

What failed first, and was fixed by inspection of dev and acceptance output: the `xunknown1 [16]` pointers (29 dev
breaks), the AArch64 `x8` relayout (`ZSTD_decompressBound` 2 -> 3 parameters), float returns read as float
parameters (Lua `luaV_objlen`, holdout spurious 312 -> 321), and `sprintf` locked with 8 parameters once `vsnprintf`
had a library prototype (dev identified spurious 1 -> 25). The holdout was read for the float case, so it is no
longer untouched for this slice.

| Set | raw | slice 1 | slice 2 | slice 2, identified | slice 1 -> 2 fixed / broken |
| --- | ---: | ---: | ---: | ---: | --- |
| Dev, 2,915 positions | 1,364 | 1,750 | 1,908 (65.5%) | 1,917 (65.8%) | 158 / 0 |
| Acceptance, 3,474 | 1,967 | 2,406 | 2,510 (72.3%) | 2,510 | 127 / 23 |
| Holdout, 2,673 | 758 | 1,673 | 2,035 (76.1%) | 2,060 | 362 / 0 |

The raw column is this revision's (evidence off): the vendored `typeop.cc` change is not behind the switch, so raw
moved by 4 on dev (1,360 -> 1,364, all in the fast subset: 639 -> 643) and by -1 on acceptance (1,968 -> 1,967: three `struct_pointer`
positions recovered as `xunknown1 [16] *` were counted right by the classifier and are now `uint8 *`).
Identification adds 9 on dev (none broken), 25 on holdout and nothing on acceptance (one fixed, one broken); without it nothing
changes, since a stripped binary has no identities.

Targets (slice 2): of the missing and dead positions, recover at least 60 on dev (107 on acceptance) with spurious
unchanged, and cut `struct_pointer` -> `pointer` by a third (dev 214 -> 143, acceptance 273 -> 182).

| | dev | acceptance | holdout |
| --- | --- | --- | --- |
| Missing / dead positions recovered | 10 (116 -> 106 missing, 27 dead): **missed** | 42 (163 -> 135, 70 -> 59): **missed** | 2 |
| Spurious positions | 1 -> 1: met | 80 -> 79: met | 312 -> 312 |
| `struct_pointer` -> `pointer` | 214 -> 166 (slice 1: 139): **missed** | 273 -> 200: **missed** | 349 -> 51 |

Honest reading. Slice 2 adds more correct positions than its target assumed would come from the missing ones, and
breaks none on dev or holdout, but both stated targets are missed. Missing positions barely move: a forwarding
wrapper keeps its arguments only when its whole callee chain is derivable. Traced once on LZ4 x86-64 O2 (before tail
calls were allowed), refusals were 63 tail calls (now derivable) and 26 callees reaching an indirect call or jump
(switch tables included) or a system call; the reasons after this slice were not re-traced. Dead positions (a parameter nobody reads) need caller evidence, which was
not built. `struct_pointer` -> `pointer` rose from slice 1 on dev because positions that were integers became
pointers without a structure (a callee's plain-pointer lock wins over nothing), not because structures were lost.

Remaining misses (dev, api): `pointer` as an integer 485, `struct_pointer` as an integer 197, `struct_pointer` as a
plain pointer 166, missing 106, dead 27.

Time and memory. The types eval decompiles every function of a binary in one in-process engine; on the LZ4 O0 builds
one process grows to 15-31 GB (raw too, so not this slice), and six at once on a 32 GB machine thrashed swap for over
an hour. Two at a time take about 30 minutes each. The quick sets (fast dev, acceptance, holdout) take under a minute.

Next. Derivable callees through switch tables (the jump table is recovered in the callee's own decompilation, so the
`BRANCHIND` refusal is stricter than it needs to be) and through calls to library-identified leaves such as `free`;
caller evidence for dead positions; the eval's memory growth on large O0 inputs.

## Acceptance input (not built from)

Nothing in this plan was derived from zstd, inih or tinyexpr. Use **zstd 1.5.5** (`lib/common`, `lib/compress`,
`lib/decompress`; about 10 times the functions of cJSON, `ZSTD_DISABLE_ASM`), x86-64 and AArch64 at O2, plus **inih r58** and
**tinyexpr 1.1.1** at O2 as small extras, built with the same recipe as `tools/types-dev/build.sh` (all three tarballs are in
`target/flywheel/sources`; the script needs a source list and include path per library, a ten-line extension). LZ4 and cJSON
are the dev set only; do not tune on the acceptance set. If a real DWARF-carrying binary is preferred, any Homebrew library
built with `-g` works the same way through `type-truth`.

## Reproduce

```sh
cargo build --release -p rampage-eval --bin rampage-eval --example types_headroom
tools/types-dev/build.sh target/flywheel/sources OUT_DIR      # about 15 s; truth equals tests/fixtures/types-dev/*.truth.json
tools/types-dev/build.sh target/flywheel/sources ACC_DIR target/release/rampage-eval acceptance   # about 30 s
target/release/examples/types_headroom [--path raw|api] out.json dev:OUT_DIR/lz4-x86_64-O2.debug.elf:OUT_DIR/lz4-x86_64-O2.elf:OUT_DIR/lz4-x86_64-O2.truth.json ...
```

`--path` defaults to `api`. The decompile of the eight dev binaries takes about an hour, almost all of it the two LZ4 O0
builds; the six acceptance binaries take under a minute. The eval never reads or writes the persistent analysis
store, so two runs of the same build each decompile afresh.
