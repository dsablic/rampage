# Windows corpus for the flywheel (track 7, first half)

Agreed 2026-12-06. Queue item 7 of [the roadmap refresh](2026-11-20-roadmap-refresh.md): the flywheel's Windows
corpus, then a Windows host build (its own design, after this one lands).

## Goal

Name MSVC runtime functions in stripped PE binaries the way IDA's FLIRT does, gated on held-out ground truth.
Today's bundled databases come from ELF libraries; slice 0 measures how little they name on a PE.

## Decisions

- **Rows ship in the bundled databases.** A row is a SHA-256 of a masked function body and a function name from
  the libraries' symbol tables and debug records (external and static symbols, and procedure names); no Microsoft
  code bytes are stored. Ghidra ships the same kind of data in its Visual Studio FID databases. NOTICE says the
  rows are derived from Microsoft's libraries as distributed by Microsoft. (Maintainer, 2026-12-06; the names
  wording settled after the slice 3 review, option (a).)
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

## Slice 2: arm from `.lib` and held-out programs (done 2026-12-06, review fixes applied)

**Archives as a body source.** The corpus manifest lists the training CRT and UCRT archives (`arm_archives`:
path, SHA-256, arch, origin and version). The version is the CRT's, or the SDK's for the UCRT. The build copies the
archives to `lib/archives/<version>/<arch>/`. A UCRT archive that several CRT sysroots of one SDK give is copied
once, and the build fails if those copies differ.

The arm reads every member through `rampage_api::signatures::library_bodies`. Each defined function becomes one body
over its symbol size and one over its discovered extent, and every byte a relocation patches is a wildcard. The
arm's rules apply across binaries and archives together:
- a body with two names is ambiguous;
- a row that matches another name, or code that is not truth, in any training or negative binary is dropped.

The two sources mask differently: binary bodies by scheme 2, archive bodies by their relocations. So the same
function from both usually forms two exact groups, which meet only where their widened patterns agree. Ambiguity
between the sources is seen there. Two exact groups that never merge are not ambiguous against each other, but a
row from either that matches a training function of another name is still dropped by the collision check.

`--source binaries|archives|both` selects the source; the default is `both` when the corpus lists archives.
Only a non-binary source enters the arm's cache key. ELF corpora have no archives.

**Archive versions are checked per origin.** Every binary records the versions of the runtimes it links besides
its library (`runtime_versions`: the UCRT's SDK). The corpus refuses an archive whose origin and version a held-out
or final binary links. It also refuses an archive of an origin some held-out or final binary records no version
for. Before the review the check compared every archive with the held-out CRT versions only, so it could not see a
UCRT archive of a held-out SDK. A test covers that case.

**Static C++ names.** An object's symbol table names a local C++ function by a decorated name with a per-build hash
(`?hidden_scale@?A0x1b2c3d4e@@YAHH@Z`), while PDB truth names it by its procedure name.
- The signature builder reads the object's CodeView procedure records (`S_LPROC32`, `S_LPROC32_ID` and their `_DPC`
  forms). It names every local C++ function by its procedure name, with whitespace written `_`. That covers plain
  `static` functions and anonymous-namespace ones, so overloads share one name.
- This is the spelling truth uses, and it is stable across builds.
- It applies to a `.lib`'s members and to a single `.obj` alike (`function build-signatures` and MCP
  `build_signatures`), and so does x86 undecoration. Before the review a single `.obj` got neither.
- An object without CodeView keeps the decorated names.
- Tests cover:
  - the fixture archive's anonymous-namespace function, which gets a hash entry and a pattern row;
  - every truth function, found under its truth name on both arches;
  - the same member as a single `.obj`;
  - an archive built without CodeView;
  - malformed CodeView, which ends the read without a panic.

**Held-out programs.** Training binaries link the drivers `w1` to `w5`. Held-out and final binaries link
different programs:
- three new owned drivers: `h1_records.c`, `h2_numeric.c` and `h3_text.cpp`;
- zlib, LZ4, inih and tinyexpr programs (`z1`, `l1`, `inih1`, `expr1`), whose library code is the program's own
  (`program_names`).

Each binary's `program_group` (`owned`, or the library) is a `program_group:` slice.

**Negatives no longer share code with the held-out split** (review fix). Slice 2 first kept zlib, LZ4, inih and
tinyexpr as negatives while they were also held-out and final programs. The arm's collision check reads the
negatives, so it dropped rows that would have named exactly the library code the held-out split then checks, which
biased held-out precision upward.
- Those four libraries are now `program` libraries: held-out and final only.
- The negatives are cJSON 1.7.15 (four programs; no other split links it) and the two owned programs. They are
  built against training CRT 14.40.
- The negatives' own code is not truth; their CRT functions are `runtime` truth, scored as `origin:runtime`.

The corpus is now `libid-132d1366522a`: 544 binaries (160 training, 224 held-out, 112 final, 48 negative) plus 50
archives. The reproducibility rebuild in another directory was run on `libid-30aafdac64bc` and matched all 544
recorded digests. That corpus differs from this one only in the recipe's overlap threshold, and its 544 binaries
are byte-identical to these.

**A collision bug, fixed.** The collision rule treated every function in a negative binary as non-truth,
including the negatives' training-version CRT functions. So every row that matched its own name there was
dropped. That rule, not the layout in the rows, caused most of what slice 1 reported: the negatives' 0 correct
names, and the low recall.
- With the fix, a negative's `runtime` functions keep their truth name in the collision check.
- A unit test covers three cases: a negative `runtime` function with the row's name is admitted, one with another
  name collides, and negative library code collides.
- On the ELF corpus build `libid-00da6363626a` the arm's rows are unchanged. No row matched a same-named runtime
  function in a negative (1,016,118 candidate pairs checked).
- The masking changes proposed after slice 1 were not needed for this and were not made.

**Overlap and novelty follow the arm's sources** (review fix). Before the review both compared held-out bodies with
the training binaries only. They now compare with the arm's sources: the binaries' masked bodies, the training
archives' relocation-exact bodies (one matching the held-out bytes), or both. The source is set per run with
`--source` and defaults to the corpus's default source.

| Compared with | Held-out bodies held in training |
| --- | ---: |
| training binaries | 47,357 of 51,696 (91.6%) |
| training archives | 48,679 (94.2%) |
| binaries and archives (the default) | 50,533 (97.8%) |

The default is above the 95% refusal threshold, so a corpus server would refuse this corpus. **Decision on the
record:** the recipe sets `refuse_heldout_overlap` to 0.99, with `refuse_heldout_overlap_reason` in the manifest:
- The runtime changes little between CRT versions.
- The held-out split still varies programs and layout.
- Every report splits novel from recognised bodies, so recognition is never read as generalisation.

The corpus now refuses any threshold above the default without a reason, and a server prints the reason when it
opens such a corpus. The warning above 50% stays.

**Measured** (`libid-132d1366522a`; train, held-out and negative only; gated scope as in slice 1). Novelty is
against each run's own sources, so the novel slice's size differs between rows.

| Split | Slice | State | TP | FP | FN | Precision | Recall |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| train | all | bundled | 0 | 0 | 62,138 | – | 0.0000 |
| train | all | + binary arm | 36,122 | 8 | 26,016 | 0.9998 | 0.5813 |
| train | all | + archive arm | 30,336 | 8 | 31,802 | 0.9997 | 0.4882 |
| train | all | + both | 36,064 | 8 | 26,074 | 0.9998 | 0.5804 |
| heldout | all | bundled | 0 | 0 | 68,680 | – | 0.0000 |
| heldout | all | + binary arm | 36,331 | 156 | 32,349 | 0.9957 | 0.5290 |
| heldout | all | + archive arm | 31,614 | 20 | 37,066 | 0.9994 | 0.4603 |
| heldout | all | + both | 36,471 | 104 | 32,209 | 0.9972 | 0.5310 |
| heldout | x86 | + binary arm | 16,759 | 61 | 20,294 | 0.9964 | 0.4523 |
| heldout | x86 | + archive arm | 14,926 | 0 | 22,127 | 1.0000 | 0.4028 |
| heldout | x86 | + both | 16,805 | 37 | 20,248 | 0.9978 | 0.4535 |
| heldout | x64 | + binary arm | 19,572 | 95 | 12,055 | 0.9952 | 0.6188 |
| heldout | x64 | + archive arm | 16,688 | 20 | 14,939 | 0.9988 | 0.5276 |
| heldout | x64 | + both | 19,666 | 67 | 11,961 | 0.9966 | 0.6218 |
| heldout | msvc-crt | + binary arm | 7,614 | 1 | 9,998 | 0.9999 | 0.4323 |
| heldout | msvc-crt | + archive arm | 6,354 | 0 | 11,258 | 1.0000 | 0.3608 |
| heldout | msvc-crt | + both | 7,634 | 1 | 9,978 | 0.9999 | 0.4335 |
| heldout | ucrt | + binary arm | 28,717 | 155 | 22,351 | 0.9946 | 0.5623 |
| heldout | ucrt | + archive arm | 25,260 | 20 | 25,808 | 0.9992 | 0.4946 |
| heldout | ucrt | + both | 28,837 | 103 | 22,231 | 0.9964 | 0.5647 |
| heldout | owned `h1`–`h3` | + binary arm | 19,561 | 75 | 15,405 | 0.9962 | 0.5594 |
| heldout | owned `h1`–`h3` | + archive arm | 16,852 | 8 | 18,114 | 0.9995 | 0.4820 |
| heldout | owned `h1`–`h3` | + both | 19,637 | 59 | 15,329 | 0.9970 | 0.5616 |
| heldout | zlib `z1` | + binary arm | 4,094 | 40 | 4,156 | 0.9903 | 0.4962 |
| heldout | zlib `z1` | + archive arm | 3,586 | 12 | 4,664 | 0.9967 | 0.4347 |
| heldout | zlib `z1` | + both | 4,090 | 40 | 4,160 | 0.9903 | 0.4958 |
| heldout | LZ4 `l1` | + binary arm | 4,129 | 8 | 4,315 | 0.9981 | 0.4890 |
| heldout | LZ4 `l1` | + archive arm | 3,644 | 0 | 4,800 | 1.0000 | 0.4315 |
| heldout | LZ4 `l1` | + both | 4,157 | 4 | 4,287 | 0.9990 | 0.4923 |
| heldout | inih `inih1` | + binary arm | 4,241 | 1 | 4,143 | 0.9998 | 0.5058 |
| heldout | inih `inih1` | + archive arm | 3,688 | 0 | 4,696 | 1.0000 | 0.4399 |
| heldout | inih `inih1` | + both | 4,241 | 1 | 4,143 | 0.9998 | 0.5058 |
| heldout | tinyexpr `expr1` | + binary arm | 4,306 | 32 | 4,330 | 0.9926 | 0.4986 |
| heldout | tinyexpr `expr1` | + archive arm | 3,844 | 0 | 4,792 | 1.0000 | 0.4451 |
| heldout | tinyexpr `expr1` | + both | 4,346 | 0 | 4,290 | 1.0000 | 0.5032 |
| heldout | novel | + binary arm (vs binaries) | 2,603 | 59 | 18,720 | 0.9778 | 0.1221 |
| heldout | novel | + archive arm (vs archives) | 0 | 0 | 20,001 | – | 0.0000 |
| heldout | novel | + both (vs both) | 263 | 0 | 17,884 | 1.0000 | 0.0145 |
| heldout | recognised | + both (vs both) | 36,208 | 104 | 14,325 | 0.9971 | 0.7165 |
| negative | all (cJSON code) | bundled | 96 | 0 | 3,312 | 1.0000 | – |
| negative | all (cJSON code) | + every arm | 104 | 0 | 3,304 | 1.0000 | – |
| negative | runtime | + binary arm | 6,812 | 0 | 7,355 | 1.0000 | 0.4808 |
| negative | runtime | + archive arm | 5,948 | 0 | 8,219 | 1.0000 | 0.4198 |
| negative | runtime | + both | 6,830 | 0 | 7,337 | 1.0000 | 0.4821 |

- On every held-out program group, bundled alone names nothing.
- The negatives' "TP" are cJSON names: the bundled databases hold cJSON, and the negative scope counts them as
  correct, not as CRT names. No arm puts a CRT name on negative code.
- The table has 2,445 rows with the binary arm, 8,230 with the archive arm and 9,007 with both.

The archive arm read 141,794 bodies in 15,218 groups. It dropped:

| Dropped | Groups |
| --- | ---: |
| too short | 3,686 |
| too long | 236 |
| ambiguous | 2,639 |
| colliding | 110 |
| refused by the schema | 274 |

It generated in about 60 to 85 s.

**Gates against bundled:**
- The fast gate's `train_fp_increase` fails for all three sources, because of the 8 `atan` names below.
- `negative_matches` now passes for all three: no negative shares code with the held-out programs any more.
- The held-out gate passes for all three.

**Held-out residue under the archive arm** (37,046 unnamed CRT and UCRT functions; by origin in the report's
`heldout_residue`):

| Class | Functions | What it is |
| --- | ---: | --- |
| too short (function) | 13,999 | below the 32-byte minimum: `mainCRTStartup` (224), `__acrt_initialize`, thunks |
| not discovered | 11,731 | no discovered function at the truth address (slice 0 saw this on x86 only) |
| archive: ambiguous | 7,273 | one body, several names: `_RTC_Initialize`/`_RTC_Terminate`, `__acrt_update_locale_info`/`..._multibyte_info`, `__acrt_lowio_lock_fh`/`unlock_fh`; 8 groups are one name with two origins |
| present: length differs | 1,574 | the archive body and the linked function differ in length |
| archive: refused | 920 | the schema refuses the row, mostly lambda instances of `__crt_seh_guarded_call` |
| too long | 560 | above 2,080 bytes |
| archive: too short | 498 | the archive body is below the minimum |
| absent, no archive | 232 | link-time or SDK code no training archive holds: `_filter_x86_sse2_floating_point_exception` (112), `__acrt_LCMapStringA_stat`, the `_l_helper` functions, `close` |
| archive: colliding | 176 | the row matched other code |
| present, bytes differ | 71 | same length, differing bytes: 1–2 bytes 2, 3–8 61, 9–32 5, 33+ 3 |
| absent, in own archives | 12 | defined only in the held-out version's archives |

Under `both` the residue is 32,105:
- ambiguous falls to 3,751;
- same-length bodies that differ by 1–2 bytes rise to 578, which binary rows cover with operand masks.

**False names by cause** (held-out; 156 with the binary arm, 20 with the archive arm, 104 with both):

| Cause | Binary arm | Archive arm | Both |
| --- | ---: | ---: | ---: |
| oldnames alias at the same address (`write` → `_write`, `close`, `open`, `read`) | 32 | 12 | 32 |
| call graph: `_handle_nan` named `atan` (x64) | 16 | 8 | 8 |
| sibling template or wide/narrow instance from binary rows | 68 | 0 | 64 |
| near-identical body from a widened binary row (`isxdigit` → `isalpha`, `strtoul` → `strtoull`) | 40 | 0 | 0 |

- **Aliases.** All on `z1`: zlib's gz functions call the POSIX names. `write` and `_write` are two
  public names of one address, and the canonical name chosen for truth is `write`. A row from the training
  archives names `_write`, the only name training ever saw, and scoring accepts only the canonical name. This is
  the scoring rule for folded aliases, not code misidentified. While zlib was a negative, the collision check
  dropped these rows, because they also matched the negatives' copies.
- **`_handle_nan` named `atan`** (x64, 8 per split, train included). This is not a row match: the bodies differ in
  310 bytes. The bundled databases' call-graph propagation names it, seeded by a name the arm gives. It is why
  `train_fp_increase` fails.
- **Sibling instances**, from binary rows only:
  - the `output_processor<..., string_output_adapter>` methods named as their `stream_output_adapter` siblings;
  - `__stdio_common_vfwprintf`, `_wopen` and `common_open<wchar_t>` named as their narrow siblings;
  - `__vcrt_uninitialize_locks` named `__acrt_uninitialize_locks`.

  These bodies differed in training and coincide in held-out versions. `h3_text` (wide text) draws most of them
  (50 under `both`).
- **`mainCRTStartup` → `entry`.** No source names `mainCRTStartup`: it is too short for a row. `entry` is the
  loader's name for the entry point, and the gate does not score loader names, so it counts as unnamed (FN), not
  as a false name.
- **`__getpid` → `GetCurrentProcessId`.** No arm names `_getpid` (8 held-out functions, all unnamed), and no
  `GetCurrentProcessId` false name occurs in any split.

**Decisions:**
- **Static C++ naming:** use the CodeView procedure name, because it matches truth by construction and is stable
  across builds.
- **Program split:** training links `w1`–`w5`; held-out and final link `h1`–`h3` and the `program` libraries'
  programs; negatives are cJSON and owned programs, linked by no other split.
- **Overlap:** refuse above 99% for this recipe, with the reason recorded in the manifest (above).
- **Default source: `both` for measurement; the trade-off, corrected.** Before the review the plan cited a
  novel-body recall of 0.1290 for `both`. That figure compared novelty with the training binaries only. Against
  the arm's own sources, `both` names 263 novel bodies (0.0145), and the archive arm by construction none: a body
  an archive row matches is a body that archive holds. Held-out gains are recognition either way. The choice is:
  - **archives only:** recall 0.4603, 20 false names (12 of them the alias artefact, 8 call graph);
  - **both:** recall 0.5310 (+4,857 correct names), 104 false names (64 sibling instances from binary rows).

  Slice 3 chooses what to bundle.
- **For slice 3, from the review: what may be bundled.** Arm rows store PAT pattern text: the hex bytes of
  Microsoft's CRT and UCRT code. The plan's decision is that bundled rows are hashes and names only. Slice 3 must
  bundle hashed rows only, or stop and ask before shipping anything else. This slice does not change that
  decision.

Open:
- the alias scoring artefact (`write`/`_write`): accept any public name of the address, or rank the
  underscore name first for the UCRT's POSIX aliases;
- call-graph propagation that names `_handle_nan` `atan`;
- binary rows that join sibling template and wide/narrow instances;
- x86 discovery (11,731 functions);
- `__crt_seh_guarded_call` lambda rows that the schema refuses;
- one name with two origins counted as ambiguous (8 groups).

The final split was not read.

## Slice 3: hashed rows, final read, bundle (done 2026-12-06)

**Hashed rows.** The decision stands: bundled rows are SHA-256 keys and names. The pattern arm's rows hold the
CRT's bytes, so none of them ship. A new hashed arm (`rampage_api::flywheel::hash_arm`) builds one scheme-2 database
per arch instead:
- **Archives.** Each training archive member function, over its symbol size and over its discovered extent, hashed
  twice: as the object is loaded (what `function build-signatures` records), and with every relocated field zero
  and an empty mask context. Scheme 2 zeroes the fields it masks, so a linked copy hashes like the zeroed object
  exactly where scheme 2 masks every relocated field.
- **Binaries.** Each training binary's CRT and UCRT truth function, with a callee key from the truth names of
  what it calls.
- **Rules.** One database over every source and version, so a hash seen with two names is ambiguous and falls back
  to callee keys, as `build-signatures` does for colliding bodies. Then every answer the database alone gives a
  training or negative function that is not one of its truth names (or the program's or a negative's own code) is
  withheld, until none is left (one round, then a clean check). Exact (scheme 1) answers are dropped: no bundled database ships them.

What ships per key is a hash and a name, a callee key and a name, or a bare hash that must not answer. Nothing
else in the bundled formats changed: the call graph, the fuzzy data and the PAT namespace are as they were.

**Does an object body hash like its linked copy?** For the training binaries' discovered CRT and UCRT functions
that pass the confidence gate (each occurrence counted):

| Arch | Functions | Same hash, same name: as loaded | zeroed | either | Only another name | Absent |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| x86 | 24,873 | 23,010 | 23,434 | 23,434 (94.2%) | 200 | 1,239 |
| x64 | 24,726 | 22,373 | 22,397 | 22,397 (90.6%) | 8 | 2,321 |

The rest never match: x64 image-relative jump-table displacements, extents that differ, x86 jump tables inside a
body. That costs recall, never precision.

**Choosing the source** (train, held-out and negatives only; `rampage-eval bundle --hash-arm --hash-source S
--patch-only`). Bundled alone names nothing on these binaries, so each "after" figure is the rows' own. The PAT
arm's figures are slice 2's, under slice 2's scoring.

| Rows | Keys | Train TP / FP | Held-out precision | Held-out recall | Held-out false names | Negative false names | Negative CRT recall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| PAT arm, archives | 8,230 rows | 30,336 / 8 | 0.9994 | 0.4603 | 20 | 0 | 0.4198 |
| PAT arm, both | 9,007 rows | 36,064 / 8 | 0.9972 | 0.5310 | 104 | 0 | 0.4821 |
| hashed, archives | 17,992 | 35,989 / 0 | 1.0000 | 0.5515 | 0 | 0 | 0.5098 |
| hashed, binaries | 3,690 | 43,942 / 0 | 0.9987 | 0.6341 | 58 | 0 | 0.5860 |
| **hashed, both** | **19,335** | **41,648 / 0** | **1.0000** | **0.6111** | **0** | **0** | **0.5640** |

Held-out recall of the hashed rows by slice:

| Slice | archives | binaries | both |
| --- | ---: | ---: | ---: |
| x86 | 0.4965 | 0.5676 (22 false) | 0.5435 |
| x64 | 0.6160 | 0.7120 (36 false) | 0.6902 |
| `msvc-crt` | 0.4670 | 0.5684 (2 false) | 0.5353 |
| `ucrt` | 0.5807 | 0.6568 (56 false) | 0.6372 |
| owned `h1`–`h3` | 0.5707 | 0.6647 (46 false) | 0.6351 |
| zlib `z1` | 0.5314 | 0.6070 (8 false) | 0.5876 |
| LZ4 `l1` | 0.5251 | 0.5941 (4 false) | 0.5785 |
| inih `inih1` | 0.5344 | 0.6081 | 0.5899 |
| tinyexpr `expr1` | 0.5354 | 0.6003 | 0.5887 |
| novel bodies | 0 | 276 names | 276 names |

**Chosen: `both`.** It meets the criteria: no name on the negatives, held-out precision 1.0000, and no false name
anywhere in train, held-out or negatives. The binary source alone reaches 1,580 more held-out names, but for 58
false names, and its 3,690 keys cover only what the five training drivers link. The archives add the runtime no
driver links. `both` loses some of the binary rows' names to ambiguity between the sources (an archive name and a
truth alias for one body), and no false name comes with them. The hashed rows beat the PAT arm on every figure:
hashing the zeroed object matches the linked copy wherever scheme 2 masks its relocations, while a PAT row from the
archive kept every byte the relocations did not patch.

**The alias artefact was a scoring bug, fixed.** `write` and `_write` are two public names of one address in the
PDB (the UCRT defines `_write`; `write` is its oldnames alias). A row naming `_write` named the function correctly.
PDB truth now keeps the address's other public names (`TruthFunction::aliases`), and a name equal to any of them
scores correct; ELF truth has none, so ELF scoring is unchanged (`pdb-truth-v3`). The other side of it: names
identical-code folding put at one address count too (`__acrt_initialize` and `__vcrt_initialize`, stubs folded
into one). Under slice 2's canonical-only rule at most 150 of the 41,970 held-out names of `both` would have
scored wrong (96 of them that folded stub; `close`, `write`, `open`, `read` 48), so held-out precision would still
be at least 0.9964.

**`atan`.** No hashed row seeds it: training false names are 0 for every source, so the bundle gate's
`train_fp_increase` passes. The call-graph naming stays a follow-up for the PAT arm.

**Final read** (#1 in the corpus's ledger, through `rampage-eval bundle --hashes-from ... --final-reason`, after
the gate passed; read once, nothing tuned after it):

| Slice | TP | FP | FN | Precision | Recall |
| --- | ---: | ---: | ---: | ---: | ---: |
| all | 20,326 | 2 | 13,956 | 0.9999 | 0.5929 |
| x86 | 9,841 | 2 | 8,627 | 0.9998 | 0.5329 |
| x64 | 10,485 | 0 | 5,329 | 1.0000 | 0.6630 |
| `msvc-crt` | 4,069 | 2 | 4,689 | 0.9995 | 0.4646 |
| `ucrt` | 16,257 | 0 | 9,267 | 1.0000 | 0.6369 |
| owned `h1`–`h3` | 10,662 | 2 | 6,726 | 0.9998 | 0.6132 |
| zlib, LZ4, inih, tinyexpr | 2,372–2,488 each | 0 | | 1.0000 | 0.5645–0.5750 |
| novel bodies | 119 | 0 | 9,602 | 1.0000 | 0.0122 |

Bundled alone names none of these functions (slice 0's figure on 14.44 was 6 of 2,702 on x64 drivers; here 0).
The criteria hold: precision 0.9999 on the final split, 1.0000 held out, no name on the negatives. The 2 false names
are not identified: a final read reports no cases.

**Bundled** as `hashes-44f447dedfe8` (`rampage-eval bundle --hashes-from`, the same rows the source comparison
measured): 10,448 x86 and 8,887 x64 keys, none of which the bundled databases held. On the x86_64 ELF corpus
`libid-00da6363626a` the same rows change nothing on any split (train, negative and held-out: +0 names, +0 false
names). Sizes: `corpus-x86.json.gz` 132,968 to 663,776 bytes, `corpus-x86_64.json.gz` 1,731,221 to 2,218,864
(+1.0 MB compiled in); `libid.json` (not compiled in) grows by 2.5 MB.

**Spot check outside the corpus.** An owned C++ x64 program (containers, strings, iostreams, `std::sort`,
`printf`/`fopen`), built with flags no corpus build uses (`clang-cl /O1 /GS- /MT`, `lld-link /opt:ref /opt:icf`)
against the held-out CRT 14.42.17.12 with SDK 10.0.22621, then stripped. Truth is every function of the PDB outside the
program's object: publics whose name a runtime archive defines, and procedure records of runtime modules (static
functions have no public). Of 773 runtime functions the bundled databases name 546, all correct: precision 1.0000,
recall 0.7063. The binary and its PDB are not kept.

### Review (2026-12-06)

**Decided: every name the libraries give, option (a)** (maintainer, 2026-12-06). The bundled rows
(`hashes-44f447dedfe8`) stay as they are, and the decision above and both notices now say "function names from the
libraries' symbol tables and debug records". Why: like the external names, these names are data, not Microsoft code,
so the decision's constraint (no code bytes) holds either way; option (b) would give up a fifth of the held-out
names (recall 0.6111 to 0.4822) for no gain in precision, and would spend a second final read. Option (b) is not
taken; its numbers and the `--hash-names external` switch stay documented below.

The decision said "a public function name", and NOTICE said "the public names". About a quarter of the names the
bundled rows carry are not public: the review counted, of 5,560 x86 names, 3,965 external symbols, 229 static or local only and 1,366 with no symbol at all (procedure names from CodeView
records or the training PDBs); of 5,025 x64 names, 3,819, 145 and 1,061. The hashed arm now has a switch,
`--hash-names all|external`: `external` keeps only answers whose name some training archive of the same
architecture defines in its archive symbol index (x86 names undecorated), dropping the others after ambiguity is
decided over every name and before withholding. The bundled data is unchanged (all names). The two options, measured
on train, held-out and negatives only (`bundle --hash-arm --hash-source both --hash-names external --patch-only`,
label `s3r-hash-external`; the final split was not read):

| | (a) all names: bundled now | (b) external names only |
| --- | ---: | ---: |
| Keys (x86 / x64) | 19,335 (10,448 / 8,887) | 16,081 (8,932 / 7,149) |
| Names carried (x86 / x64) | 5,560 / 5,025 | 4,373 / 3,819 |
| Answers dropped as not external (x86 / x64) | – | 1,512 / 1,723 |
| Train TP / FP | 41,648 / 0 | 33,354 / 0 |
| Held-out precision / recall / false names | 1.0000 / 0.6111 / 0 | 1.0000 / 0.4822 / 0 |
| Held-out recall x86 / x64 | 0.5435 / 0.6902 | 0.4285 / 0.5452 |
| Held-out recall `msvc-crt` / `ucrt` | 0.5353 / 0.6372 | 0.5234 / 0.4680 |
| Held-out recall `/MT` / `/MD` | 0.6297 / 0.3836 | 0.4923 / 0.3589 |
| Held-out recall owned / zlib / LZ4 / inih / tinyexpr | 0.6351 / 0.5876 / 0.5785 / 0.5899 / 0.5887 | 0.4944 / 0.4693 / 0.4625 / 0.4719 / 0.4748 |
| Held-out novel bodies named | 276 | 180 |
| Negatives: false names / runtime recall | 0 / 0.5640 | 0 / 0.4615 |
| Final split | read #1: precision 0.9999, recall 0.5929 | not read; needs read #2 |

Truth is the same for both (every runtime function, static ones included), so (b) loses the static functions it can
no longer name: 21% of the held-out names, mostly UCRT internals (`common_fsopen<char>`, `translate_text_mode_nolock`,
lambdas). Precision is unchanged. The x64 external count matches the review's; on x86 the switch keeps 4,373 names
against the review's 3,965, which suggests the two count x86 decorated names (`_f`, `_f@4`) differently; not
resolved here.

- **(a) Accept internal names. Taken.** Static symbols and debug-record procedure names ship as they do now. Reword the
  decision ("a SHA-256 of a masked function body and a function name from the libraries' symbol tables and debug
  records") and both notices. Nothing else changes; read #1 stands. NOTICE draft:

  > MSVC runtime identification rows. The bundled signature databases (crates/rampage-signatures/data/
  > corpus-x86.json.gz and corpus-x86_64.json.gz) hold SHA-256 hashes of masked function bodies and the names of
  > those functions as the libraries' symbol tables and debug records give them (external and static symbols, and
  > procedure names), derived from Microsoft's Visual C++ runtime libraries and the Universal CRT (Windows SDK) as
  > distributed by Microsoft, which include some third-party code (for example Boost.Math and Intel's math
  > library). No Microsoft code is included: no function bytes or patterns, only the hashes, the names and, for
  > disambiguation, hashes keyed on the names of the functions a body calls. Provenance is recorded in
  > crates/rampage-signatures/data/flywheel/libid.json.

- **(b) External names only. Not taken**; the switch stays for a later corpus. Keep the decision's wording;
  ship only names the archives export. Rebuild and make a second ledgered final read, recorded as read #2 of this
  corpus for this change:

  ```sh
  rampage-eval bundle --remove hashes-44f447dedfe8 --corpus target/flywheel/corpus/libid-132d1366522a
  # commit the removal, then:
  rampage-eval bundle --hashes-from target/flywheel/bundle/s3r-hash-external/hash-entry.json \
      --corpus target/flywheel/corpus/libid-132d1366522a \
      --final-reason "Windows corpus slice 3: hashed MSVC runtime rows, external names only (read #2)"
  ```

  The removal first: replacing the bundled entry directly is gated against the all-names rows and fails on the
  names it gives up. (`--hash-arm --hash-names external` in place of `--hashes-from` regenerates the same rows.)
  NOTICE draft:

  > MSVC runtime identification rows. The bundled signature databases (crates/rampage-signatures/data/
  > corpus-x86.json.gz and corpus-x86_64.json.gz) hold SHA-256 hashes of masked function bodies and the public
  > names of those functions (the external symbols the libraries define), derived from Microsoft's Visual C++
  > runtime libraries and the Universal CRT (Windows SDK) as distributed by Microsoft, which include some
  > third-party code (for example Boost.Math and Intel's math library). No Microsoft code is included: no function
  > bytes or patterns, only the hashes, the names and, for disambiguation, hashes keyed on the names of the
  > functions a body calls. Provenance is recorded in crates/rampage-signatures/data/flywheel/libid.json.

**i386 ELF.** The x86 database grew five-fold and the ELF corpus has no x86 binaries, so the 15 i386 cases of the
signature corpus were rebuilt (`tools/signature-corpus.py` for zlib, LZ4, Lua, SQLite, zstd, libpng and mbedTLS at
O1 and O2 with Zig 0.17.0, and `tools/signature_runtime.py` for the Zig compiler runtime) and scored with
`rampage-eval run --family libid` against full twin truth, with the i386 database before and after the hashed rows:
4,845 correct names both times, no wrong or spurious name, and no name lost or gained in any case.

**PAT answers.** A bundled database gives a PAT row's name only when its hash namespaces know nothing of the body,
so a new key for a body a PAT row names would hide that answer: "no existing answer changes" held for the hash
namespaces only. The hashed arm now leaves out every key of a body a bundled PAT row names (`--hash-arm` passes the
bundled databases' PAT rows). On this corpus no body is: regenerating the arm with the check gives the bundled rows
exactly (the same id, `hashes-44f447dedfe8`).

**Other fixes.** The PAT profile `flywheel-libid-x86_64` listed the Windows corpus; each profile now lists only the
corpora of its own entries, each hash profile names its own target (`x86-pc-windows-msvc`), and `bundle
--refresh-index` rewrote both indexes (no row changed). The withholding check runs once more after the last round.
New tests: a fixture member's zeroed hash equals the linked function's, withholding takes out exactly a planted
row that names other code, external names drop the static C++ function, PAT-named bodies get no key, and the
indexes' profiles are current.

Open:
- the 2 final-split false names (x86 `msvc-crt`, owned programs), unread by design;
- x86 discovery and the 40% of held-out runtime functions no row names (slice 2's residue classes);
- the binary source's 58 held-out false names, unclassified (that source is not shipped);
- `/MD` binaries: held-out recall 0.38, against 0.63 for `/MT`;
- call-graph name relations for the MSVC runtime (allowed by the decision, not built);
- the PAT arm's `atan` call-graph name, sibling instances and lambda rows (the PAT arm does not ship).

## Success criteria

- No name on negative binaries; precision of at least 99% on the held-out and final splits.
- Final-split recall recorded against the bundled databases' figure from slice 0 (no target before slice 0).
- Precision of at least 99% on the acceptance binaries.

## Errors

A pinned download whose digest differs stops the build. A missing `xwin` cache is an error that names the command
to run. A PDB that does not match its PE is refused by the existing GUID and age check.
