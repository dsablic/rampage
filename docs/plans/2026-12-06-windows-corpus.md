# Windows corpus for the flywheel (track 7, first half)

Agreed 2026-12-06. Queue item 7 of [the roadmap refresh](2026-11-20-roadmap-refresh.md): the flywheel's Windows
corpus, then a Windows host build (its own design, after this one lands).

## Goal

Name MSVC runtime functions in stripped PE binaries the way IDA's FLIRT does, gated on held-out ground truth.
Today's bundled databases come from ELF libraries; slice 0 measures how little they name on a PE.

## Decisions

- **Rows ship in the bundled databases.** A row is a SHA-256 of a masked function body and a public function
  name; no Microsoft code bytes are stored. Ghidra ships the same kind of data in its Visual Studio FID
  databases. NOTICE says the rows are derived from Microsoft's libraries. (Maintainer, 2026-12-06.)
- **Inputs stay local.** The CRT and SDK come from `xwin` under Microsoft's licence, which the maintainer has
  accepted. Nothing from them is committed, and neither is any binary linked against them. The recipe pins
  package ids and download digests only.
- **Approach C: rows from the `.lib` archives, gated on linked PEs.** Rows from linked drivers alone would cover
  only the CRT functions the drivers call. Rows from the archives alone would be unmeasured. So the arm takes
  bodies from the training CRT archives, and the gate measures them on linked PEs built against other CRT
  versions.
- **Out of scope:** STL templates instantiated in user code (clang-cl's code differs from cl's), ATL and MFC,
  ARM64.

## Versions and splits

The VS 2022 package manifest holds 16 CRT versions for x86 and x64, from 14.29.16.11 to 14.44.17.14. Draft
split, fixed in slice 1 after slice 0's counts:

| Split | CRT versions |
| --- | --- |
| train | 14.29, 14.32, 14.36, 14.40 |
| heldout | 14.30, 14.34, 14.38, 14.42 |
| final | 14.43, 14.44 |

The UCRT comes from the Windows SDK; each CRT version is paired with an SDK in the recipe.

## Components

1. **Recipe** `tools/flywheel/corpus-windows.json`: CRT/SDK pairs and their split; `xwin` fetches each pair
   into `target/flywheel/xwin/<crt>-<sdk>/`. Package ids and the SHA-256 of each downloaded package are pinned.
2. **Build** `tools/flywheel/build-windows.sh`: per arch (x86, x64), CRT version and runtime (`/MT` static;
   `/MD`, which still links `msvcrt.lib`'s static startup code), owned drivers compiled with clang-cl at `/Od`
   and `/O2` and linked with lld-link `/DEBUG /Brepro`. Output in the ELF corpus's layout (`bin/`, `obj/`,
   `lib/`, `manifest.json`).
   - Drivers: owned C and C++ programs that use the CRT widely (stdio, strings, math, locale, time, threads,
     exceptions, iostreams, containers).
   - Negatives: zlib, LZ4 and the existing negative programs as PEs. No CRT row may name their code.
3. **Stripped and twin.** One link gives the twin (PE and `<name>.pdb` beside it, which `Binary::open` reads);
   the stripped copy is the same PE with its CodeView record cleared and no PDB. `rampage-eval strip` learns PE.
4. **Truth.** `derive_truth` is unchanged once the twin reads its PDB. Origin `crt` for names from the CRT
   archives' members, program for names from the driver's object. Names as the PDB spells them.
5. **Arm from `.lib`.** The deterministic arm reads COFF archive members of the training CRT versions as a
   second body source, masked by scheme 2 and passed through the same rules (ambiguity, collisions with training
   and negative code).
6. **Bundle** into `corpus-x86` and `corpus-x86_64`, with the NOTICE line.
7. **Acceptance.** Binaries built by Microsoft's compiler with public PDBs on Microsoft's symbol server, fetched
   locally and scored on CRT names. This is the run on an input the corpus was not built from.

## Slices

- **0. Headroom** (measurement only): fetch two CRT versions, build a first set of drivers, score the bundled
  databases against PDB truth; count the CRT functions the drivers link and the functions the archives hold.
- **1. Corpus build:** recipe, build script, PE stripping, manifest entries, reproducibility digests. Tests use
  an owned PE+PDB fixture with no CRT.
- **2. Arm from `.lib`:** archive members as a body source. Tests use owned `.lib` fixtures.
- **3. Gate, final read, bundle:** held-out gate, one ledgered final read, bundling, NOTICE and docs.
- **4. Acceptance** on Microsoft-built binaries.

## Slice 0: headroom (done 2026-12-06)

`tools/flywheel/windows-headroom.sh` built the five owned drivers in `tools/flywheel/drivers/windows/` against CRT
14.29.16.11 and 14.44.17.14 (SDK 10.0.26100), per arch, runtime and optimisation, with lld-link `/DEBUG
/OPT:REF,ICF`; `tools/flywheel/windows_headroom.py` scored `function list` plus `function identify` on the
stripped copies against the PDB's function publics (any ICF alias counts; C++ names compared after demangling).
Runtime functions are summed over the five drivers. (Rescored 2026-12-06 after review with a stricter comparison: demangled C++ names must be equal or differ only by the return type, and C names are undecorated only on x86; every figure below came out unchanged.)

| CRT 14.44, x64 `/MT` `/O2` (2,702 runtime functions) | Named correctly | Named wrongly | Unnamed | Not discovered |
| --- | --- | --- | --- | --- |
| Bundled databases | 6 | 5 | 2,661 | 30 |
| Rows from the 14.29 archives (another version) | 1,433 (53%) | 32 | 1,207 | 30 |
| Rows from the 14.44 archives (the same version) | 1,727 (64%) | 22 | 923 | 30 |

x86 `/MT` is alike (14.29 rows: 1,452 of 3,249; same version: 1,701) except that 647 runtime functions are not
discovered at all. `/MD` binaries hold about 470 runtime functions, half of them import thunks the import table
already names (244 to 250 named by the bundled databases; 296 to 334 with rows).

The archives define per arch: `libcmt` 1,118, `libvcruntime` 800, `libcpmt` 9,037, `libucrt` 6,695, and for
`/MD` `msvcrt` 1,118, `msvcprt` 3,098, `vcruntime` 430 (14.44 x64; 14.29 within 5%). Rows were built with
`rampage function build-signatures` on each archive, one database per archive, in 0.1 to 2 s each.

What it says:

- **The headroom is large and mostly cheap.** Rows straight from another version's archives take x64 static CRT
  naming from 0.2% to 53%; the same version's rows reach 64%. The train/held-out split by version measures
  exactly the gap between those two figures; adding training versions should close part of it.
- **Wrong names, 22 to 32 per configuration,** are mostly three kinds:
  - `mainCRTStartup` reported as `entry` (the entry point's name wins over a signature);
  - bodies identical between archives (`bad_alloc` and `bad_exception` constructors, `__vcrt_initialize` and
    `__scrt_dllmain_crt_thread_attach`): each archive was a separate database, so no build saw both names and
    marked the body ambiguous. One database per arch over all archives and versions fixes this in the arm;
  - thin wrappers named after the API they call (`__getpid` as `GetCurrentProcessId`), an existing naming
    rule for thunks.
  A few are genuine collisions (`_ui64toa_s` named as `FH4::DecompFuncInfo`), which the gate's negative and
  training checks are for.
- **About 900 runtime functions stay unnamed even with the same version's rows.** Slice 2 classifies them (too
  short for a row, folded, link-time code that no archive holds, ambiguous) before choosing what to do.
- **x86 discovery misses 20% of the static runtime** (647 of 3,249), none on x64, which has unwind data. A
  follow-up for discovery, recorded and not scheduled.

## Slice 1: corpus build (done 2026-12-06)

Built as designed, with these changes from the components above.

- **Fetching.** `tools/flywheel/fetch-windows.sh` runs `xwin download`, checks every download against
  `tools/flywheel/windows-packages.json` (164 files: package ids and SHA-256 values), then runs `xwin splat` into
  `target/flywheel/xwin/<crt>-<sdk>/`. The VS channel manifest is pinned by SHA-256 and passed with
  `--manifest`. There is one download cache per SDK: `ucrt.msi` has the same name in every SDK, so a single
  shared cache would mix the SDKs. 14.29 works with manifest 17. The fetch takes a few minutes and about 12 GB
  (sysroots and caches).
- **Build.** `tools/flywheel/build-windows.sh` produces 480 binaries in about 2 minutes: 160 training, 160
  held-out, 80 final and 80 negative. zlib 1.3.1 and LZ4 1.10.0 built with clang-cl without changes and are
  negatives, together with inih, tinyexpr and the owned programs. A rebuild in another directory gives the same
  images, PDBs and objects. That required running every compile and link on paths relative to the corpus root:
  through `/Brepro`, the PDB's hash (with its module paths) is part of the image's identity. A build whose
  digests differ from `expected-digests-windows.json`, or whose sysroots came from another channel manifest,
  fails without writing a manifest.
- **Stripped and twin.** The stripped binary is the same image without a PDB beside it. The CodeView record is
  not cleared, and `rampage-eval strip` did not learn PE: rampage opens a PDB only when one is named to it.
- **Truth.** It comes from the PDB through `rampage_loaders::pdb::matched_function_records`, after the GUID and
  age are checked. Every procedure and public name at an address is kept, folded aliases included. The name rule
  is in [the flywheel guide](../flywheel.md#windows-corpus): x86 C names undecorated, C++ names decorated, the
  canonical alias chosen as for ELF. Origins are `msvc-crt` and `ucrt`, taken from the archive a procedure's
  module was linked from, else from the archives' names. A function the driver and a runtime archive both define
  (an inline header function, or one folded with a runtime function) is `runtime` under the runtime's names. ELF truth, corpus identities and cache keys are unchanged.

**Measured** (`libid-f89080be2d47`, rebuilt after the review with the same 480 binaries; gated scope: the CRT and UCRT functions, every false name):

| Split | State | TP | FP | FN | Precision | Recall |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| train | bundled | 0 | 0 | 62,138 | – | 0.0000 |
| train | bundled + arm | 16,086 | 9 | 46,052 | 0.9994 | 0.2589 |
| heldout | bundled | 0 | 0 | 62,072 | – | 0.0000 |
| heldout | bundled + arm | 15,241 | 12 | 46,831 | 0.9992 | 0.2455 |
| heldout, novel | bundled + arm | 448 | 0 | 13,611 | 1.0000 | 0.0319 |
| heldout, recognised | bundled + arm | 14,793 | 11 | 33,220 | 0.9993 | 0.3081 |
| negative | both | 0 | 0 | 4,236 | – | – |

- The bundled databases name nothing on these binaries: no correct names and no wrong ones.
- The review's truth changes leave the gated figures as they were. Taking the origin from the archive first moves
  184 functions per split from `msvc-crt` to `ucrt` (names both define, linked from `libucrt`). Functions the
  drivers and the runtime both define, inline header functions (`??1exception@std@@UAE@XZ`,
  `__local_stdio_printf_options`) and ICF folds, are now `runtime` truth instead of the program's: `runtime`
  grows from 4,170 to 10,609 functions in training, 4,154 to 10,584 held out and 22,335 to 22,399 in the
  negatives. None of them is gated.
- The arm has 2,291 rows from 5,254 distinct training bodies. Bodies were dropped because they had no discovered
  function (7,867 truth functions) or were below the confidence gate (4,672), and 1,186 bodies collided.
- **Held-out overlap: 48,013 of 49,557 held-out library bodies (96.9%) also occur in training.** This is above
  `refuse_heldout_overlap` (95%), so a corpus server refuses this corpus. Most CRT and UCRT functions are
  byte-identical between these versions once masked.
- **The arm names no CRT function in the negative binaries,** although they link training CRT 14.40, whose bodies
  are identical up to relocations: 0 correct names among their 22,335 `runtime` functions. The rows' fixed bytes
  encode layout that the training and held-out programs share, since they are the same drivers:
  - x64 jump tables and other `__ImageBase`-relative operands carry an RVA as a 32-bit displacement
    (`mov r9d, [r10+r8*4+0x2e000]`), which scheme 2 does not mask;
  - relocated fields whose bytes happen to be zero stay fixed in exact-tier rows (`e8 .. .. 00 00`);
  - x86 jump tables inside a function body are data, so their absolute addresses are not masked either.

  Held-out binaries are the same five drivers, so their layouts often match training's byte for byte. The
  held-out recall of 24.6% therefore overstates how the rows transfer to other programs. (Checked on
  `zlib-1.3.1-z1` against `msvc-crt-14.42.17.12-w2_strings_math`, x64 and x86 `/MT` `/O2`.)

What it means for slice 2 and the gate:

- Rows built from x86 COFF objects are named through `undecorated_linkage_name(name, true)`, as truth is: an
  object's symbol table decorates static C functions (`_lib_hidden`) as well as global ones. The signature builder
  does this since the slice 1 review, before aliases are ranked (tested on the fixture's `peprog-x86.obj` against
  its PDB truth). Static C++ functions are still open: their archive symbols are decorated, while truth names them
  by procedure name, so the `.lib` arm has to map one to the other first.

- Hold out programs as well as versions. One way is drivers that only the held-out and final splits link.
  Another is to score the negatives' CRT functions.
- Mask PE x64 image-base-relative displacements, and wildcard whole relocated fields in exact rows. Both are
  masking changes that the arm and the bundled builds would share.
- The overlap refusal has to be resolved before a corpus server can serve this corpus. Either raise the
  threshold for this recipe on the record, or score novelty as well as recognition.

The final split was not read.

## Slice 2: arm from `.lib` and held-out programs (done 2026-12-06)

**Archives as a body source.** The corpus manifest lists the training CRT and UCRT archives (`arm_archives`:
path, SHA-256, arch, origin and CRT version), and the build copies them to `lib/archives/<version>/<arch>/`. The
arm reads every member through `rampage_api::signatures::library_bodies`. Each defined function becomes one body
over its symbol size and one over its discovered extent, and every byte a relocation patches is a wildcard. The
arm's rules apply across binaries and archives together:
- a body with two names is ambiguous;
- a row that matches another name, or code that is not truth, in any training or negative binary is dropped.

`--source binaries|archives|both` selects the source; the default is `both` when the corpus lists archives.
Only a non-binary source enters the arm's cache key. ELF corpora have no archives, so their arm is unchanged.

**Static C++ names.** An object's symbol table names a static C++ function by a decorated name with a per-build
hash (`?hidden_scale@?A0x1b2c3d4e@@YAHH@Z`), while PDB truth names it by its procedure name. The signature builder
now reads the object's CodeView procedure records (`S_LPROC32`, `S_LPROC32_ID`) and names such a function by its
procedure name, whitespace written `_`. This is the spelling truth uses, and it is stable across builds. A test
checks that the fixture archive's static function (`` `anonymous_namespace'::hidden_scale ``) and every other
truth function are found under the truth name, on both arches. This also changes `function build-signatures`.

**Held-out programs.** Training binaries link the drivers `w1` to `w5`. Held-out and final binaries link
different programs:
- three new owned drivers: `h1_records.c`, `h2_numeric.c` and `h3_text.cpp`;
- zlib, LZ4, inih and tinyexpr programs (`z1`, `l1`, `inih1`, `expr1`).

The library code in those programs is program truth (`program_names` in the manifest), and their CRT functions
are gated. The negatives stay as they were, built against training CRT 14.40.
- **The negatives' CRT functions.** Their own code is not truth; their CRT functions are `runtime` truth and are
  scored as an `origin:` slice.
- **The corpus.** It is now `libid-0f5ebed3d2a7` with 576 binaries: 160 training, 224 held-out, 112 final and
  80 negative, plus 50 archives. A rebuild in another directory matched all 576 recorded digests.

**A collision bug, fixed.** The collision rule treated every function in a negative binary as non-truth,
including the negatives' training-version CRT functions. So every row that matched its own name there was
dropped. That rule, not the layout in the rows, caused most of what slice 1 reported:
- the negatives' 0 correct names;
- the low recall.

With the fix, a negative's `runtime` functions keep their truth name in the collision check. On the ELF
corpus the arm's rows are unchanged: no row matched a same-named runtime function in a negative
(1,016,118 candidate pairs checked on `libid-00da6363626a`). The masking changes proposed after slice 1 were not
needed for this and were not made.

**Overlap.** 47,357 of 51,696 held-out bodies (91.6%) also occur in training. This is below
`refuse_heldout_overlap` (95%) and above the 50% warning. The recipe keeps the default thresholds.

**Measured** (`libid-0f5ebed3d2a7`; train, held-out and negative only; gated scope as in slice 1):

| Split | Slice | State | TP | FP | FN | Precision | Recall |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| train | all | bundled | 0 | 0 | 62,138 | – | 0.0000 |
| train | all | + binary arm | 35,950 | 8 | 26,188 | 0.9998 | 0.5786 |
| train | all | + archive arm | 30,280 | 8 | 31,858 | 0.9997 | 0.4873 |
| train | all | + both | 35,900 | 8 | 26,238 | 0.9998 | 0.5777 |
| heldout | all | bundled | 0 | 0 | 68,680 | – | 0.0000 |
| heldout | all | + binary arm | 36,123 | 84 | 32,557 | 0.9977 | 0.5260 |
| heldout | all | + archive arm | 31,554 | 8 | 37,126 | 0.9997 | 0.4594 |
| heldout | all | + both | 36,263 | 60 | 32,417 | 0.9983 | 0.5280 |
| heldout | x86 | + binary arm | 16,712 | 37 | 20,341 | 0.9978 | 0.4510 |
| heldout | x86 | + archive arm | 14,926 | 0 | 22,127 | 1.0000 | 0.4028 |
| heldout | x86 | + both | 16,758 | 29 | 20,295 | 0.9983 | 0.4523 |
| heldout | x64 | + binary arm | 19,411 | 47 | 12,216 | 0.9976 | 0.6137 |
| heldout | x64 | + archive arm | 16,628 | 8 | 14,999 | 0.9995 | 0.5258 |
| heldout | x64 | + both | 19,505 | 31 | 12,122 | 0.9984 | 0.6167 |
| heldout | msvc-crt | + binary arm | 7,613 | 1 | 9,999 | 0.9999 | 0.4323 |
| heldout | msvc-crt | + archive arm | 6,354 | 0 | 11,258 | 1.0000 | 0.3608 |
| heldout | msvc-crt | + both | 7,633 | 1 | 9,979 | 0.9999 | 0.4334 |
| heldout | ucrt | + binary arm | 28,510 | 83 | 22,558 | 0.9971 | 0.5583 |
| heldout | ucrt | + archive arm | 25,200 | 8 | 25,868 | 0.9997 | 0.4935 |
| heldout | ucrt | + both | 28,630 | 59 | 22,438 | 0.9979 | 0.5606 |
| heldout | novel | + binary arm | 2,591 | 18 | 18,732 | 0.9931 | 0.1215 |
| heldout | novel | + archive arm | 2,400 | 0 | 18,923 | 1.0000 | 0.1126 |
| heldout | novel | + both | 2,751 | 2 | 18,572 | 0.9993 | 0.1290 |
| negative | all | every state | 0 | 0 (binary arm: 4) | 4,236 | – | – |
| negative | runtime | + binary arm | 10,451 | 4 | 11,948 | 0.9996 | 0.4666 |
| negative | runtime | + archive arm | 9,208 | 0 | 13,191 | 1.0000 | 0.4111 |
| negative | runtime | + both | 10,485 | 0 | 11,914 | 1.0000 | 0.4681 |

Bundled alone names nothing in any slice. The per-arch and per-origin rows for train follow held-out within a
few points (train x86 0.52, x64 0.65 with the binary arm). The table has 2,438 rows with the binary arm, 8,228
with the archive arm and 8,998 with both.

The archive arm read 141,794 bodies in 15,218 groups. It dropped:

| Dropped | Groups |
| --- | ---: |
| too short | 3,686 |
| too long | 236 |
| ambiguous | 2,639 |
| colliding | 112 |
| refused by the schema | 274 |

It generated in about 61 s.

**Gates against bundled:**
- The fast gate's `train_fp_increase` fails for all three sources, because of the 8 `atan` names below.
- `negative_matches` fails only for the binary arm.
- The held-out gate passes for all three.

**Held-out residue under the archive arm** (37,118 unnamed CRT and UCRT functions; by origin in the report's
`heldout_residue`):

| Class | Functions | What it is |
| --- | ---: | --- |
| too short (function) | 13,999 | below the 32-byte minimum: `mainCRTStartup` (224), `__acrt_initialize`, thunks |
| not discovered | 11,731 | no discovered function at the truth address (slice 0 saw this on x86 only) |
| archive: ambiguous | 7,273 | one body, several names: `_RTC_Initialize`/`_RTC_Terminate`, `__acrt_update_locale_info`/`..._multibyte_info`, `_msize`/`_msize_base`; 8 groups are one name with two origins |
| present: length differs | 1,574 | the archive body and the linked function differ in length |
| archive: refused | 920 | the schema refuses the row, mostly lambda instances of `__crt_seh_guarded_call` |
| too long | 560 | above 2,080 bytes |
| archive: too short | 498 | the archive body is below the minimum |
| absent, no archive | 244 | link-time or SDK code no training archive holds: `_filter_x86_sse2_floating_point_exception` (112), `__acrt_LCMapStringA_stat`, the `_l_helper` functions |
| archive: colliding | 236 | the row matched other code |
| present, bytes differ | 71 | same length, differing bytes: 1–2 bytes 2, 3–8 61, 9–32 5, 33+ 3 |
| absent, in own archives | 12 | defined only in the held-out version's archives |

Under `both` the residue is 32,357: ambiguous falls to 3,986, and same-length bodies that differ by 1–2 bytes
rise to 560 (binary rows cover them with operand masks).

**False names by cause** (held-out, `both` unless stated):

- **`_handle_nan` named `atan`** (x64, 8 per split, train included, every source). This is not a row match: the
  bodies differ in 310 bytes. The call-graph propagation of the bundled databases names it, seeded by a name
  the arm gives. It is also why `train_fp_increase` fails.
- **Sibling template instances** (52 under `both`, from binary rows only):
  - the `output_processor<..., string_output_adapter>` methods named as their `stream_output_adapter` siblings
    (4 per arch);
  - `__vcrt_uninitialize_locks` named `__acrt_uninitialize_locks`;
  - `__acrt_lowio_unlock_fh` named `..._lock_fh`.

  These bodies differed in training and coincide in held-out versions. Archive rows give none of them.
- **`strtoul` named `strtoull`:** binary arm only.
- **`mainCRTStartup` → `entry`.** No source names `mainCRTStartup`: it is too short for a row. `entry` is the
  loader's name for the entry point, and the gate does not score loader names, so it counts as unnamed (FN), not
  as a false name.
- **`__getpid` → `GetCurrentProcessId`.** No arm names `_getpid` (8 held-out functions, all unnamed), and no
  `GetCurrentProcessId` false name occurs in any split. The thunk-naming rule from slice 0 does not show up here.

**Decisions:**
- **Static C++ naming:** use the CodeView procedure name, because it matches truth by construction and is stable
  across builds.
- **Program split:** training links `w1`–`w5`; held-out and final link `h1`–`h3` and the library programs.
- **Overlap:** keep the default thresholds.
- **Default source:** `both`. It has the best recall (0.5280 held out, 0.1290 on novel bodies), and its false
  names come from binary rows and call-graph propagation. The archive arm alone has 8 false names instead of
  60, at 0.4594 recall. Slice 3 chooses what to bundle.

Open:
- call-graph propagation that names `_handle_nan` `atan`;
- binary rows that join sibling template instances;
- x86 discovery (11,731 functions);
- `__crt_seh_guarded_call` lambda rows that the schema refuses;
- one name with two origins counted as ambiguous (8 groups).

The final split was not read.

## Success criteria

- No name on negative binaries; precision of at least 99% on the held-out and final splits.
- Final-split recall recorded against the bundled databases' figure from slice 0 (no target before slice 0).
- Precision of at least 99% on the acceptance binaries.

## Errors

A pinned download whose digest differs stops the build. A missing `xwin` cache is an error that names the command
to run. A PDB that does not match its PE is refused by the existing GUID and age check.
