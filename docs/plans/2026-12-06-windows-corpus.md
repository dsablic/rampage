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
- **5. False names on Microsoft-built binaries:** rules for the hashed rows, with Assemblage as the development set.
- **6. Source B's failure classes:** rules for them, the UCRT gap, and a fresh holdout (source C).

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
- **x86 discovery misses 20% of the static runtime** (647 of 3,249), none on x64, which has unwind data (225 of 5,608
  since 2026-12-27, when discovery began to follow the relocated words of 32-bit programs). A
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

## Slice 4: acceptance on Microsoft-built binaries (2026-12-06)

Two sources, both agreed by the maintainer: A, a subset of the Assemblage dataset, measured here; and B, a
manually dispatched GitHub Actions job that builds pinned programs with VS 2022's cl.exe and link.exe. B is added
but has not run (a dispatch needs the workflow on the default branch).

**Scoring, shared by A and B.**
- `rampage-eval pe-names PE PDB` analyses the PE without its PDB, with the bundled databases only (no packs), as
  the flywheel's baseline does. It prints every function the PDB names (GUID and age checked) beside the name
  identification gave it.
- `tools/flywheel/msvc_acceptance.py` (stdlib) runs it over a directory of PE+PDB pairs and reports per binary and
  per slice.
- Names compare by the engine's rule, not `windows_headroom.py`'s demangled one: correct is the canonical name or
  any other public name of the address, in PDB truth's spelling (`rampage_api::flywheel::pdb_record_truth`, split out
  of the engine for this).
- Runtime functions are those the PDB places in a runtime archive: `libcmt`, `libvcruntime`, `libcpmt`, `msvcrt`,
  `vcruntime`, `msvcprt` and `libucrt`, `ucrt`. Placement comes from the procedure records' modules, or for a
  function only publics name, from the linker's section contribution.
- Contributions, module names and code labels come from a separate reader,
  `rampage_loaders::pdb::matched_function_records_and_placement`. Only `pe-names` calls it, so the corpus' and the
  engine's truth never read them. It is best effort: a damaged or unknown contribution substream gives no
  contributions and never fails the records. Entries and names are capped (400,000 contributions, 512-byte names),
  and contributions are sorted once and looked up by binary search.
- The Concurrency Runtime (`libconcrt`, `concrt`) is counted apart as `concrt`: no rows were built from it. The `d`
  archives are counted apart as debug CRT, and import thunks (a public in a module named after a DLL) are left
  out.
- The runtime is read from the image:
  - a CLR header means `clr`;
  - `vcruntime140*`, `msvcp140*`, `ucrtbase*` or `api-ms-win-crt-*` among the imports mean `/MD`, and their `d`
    forms `/MDd`;
  - no runtime, ConcRT or debug CRT function means `none`;
  - anything else is `/MT`, or `/MTd` when debug CRT functions outnumber release ones.
- Precision counts every name identification gives: correct names anywhere, against wrong names at PDB functions
  and names where the PDB has no function. A name where the PDB has no function counts as correct when an
  `S_LABEL32` code label there gives it. Exception funclets (`_ehhandler$…`, `_unwindfunclet$…`) are labels,
  not functions. The comparison drops the label's `$N` funclet index and, on x86, the C leading underscore.

### A: Assemblage (Hugging Face `changliu8541/Assemblage_PE`)

**What the dataset is.** The repository holds `binaries.tar.xz` (33.8 GB) and `winpe.sqlite.tar.xz` (9.3 GB);
there is no `binaries.csv`, `functions.csv` or `winpe_pdbs` file. Both archives are zstd, not xz, despite the
name. The SQLite unpacks to 102.7 GB, more than this disk could hold, so only its head was read:
- its schema: `binaries`, `functions` (name, hash, source text, source file), `rvas`, `lines` and `pdbs`
  (PDB path per binary);
- function rows for the static runtime (`__scrt_common_main_seh`, `__acrt_*`, sources such as
  `vctools\crt\vcstartup\src\startup\exe_common.inl`).

So its truth does cover CRT functions, at least those with line records.

**Licence and terms.** The dataset card gives the licence as `other`. Its README says the Assemblage code is MIT,
and that each binary carries the licence of the repository it was built from ("please obey the original
repository's license"); the project's documentation says only binaries from licensed repositories are released. The
card says nothing about research use of the dataset as a whole or about redistribution. So this slice keeps every
byte local, publishes only counts and function names, and leaves the terms as an open item in `todo.md` for the
maintainer to confirm. Read at revision `19a8f947f5a04d03edea78e61790226b55f92ac2`.

**The PDBs ship in `binaries.tar.xz` itself**, named `<build>_<arch>_<mode>_<toolset>_<opt>_<project>.pdb`, beside
the compiler's own `vc14x.pdb`. A PE names no build, so a PE is paired with its PDB by the CodeView GUID and age.
Truth here is each PDB, read the way the corpus reads its twins, which is fuller than the SQLite: it also has
functions only public records name.

**Selection.** `tools/flywheel/assemblage_select.py` reads the archive twice, about 10 minutes each at 70 MB/s:
- `index` records the identity of every PE and project PDB: 256,064 members, 81,209 PEs up to 2 MB, 91,570
  PDBs, 79,597 pairs;
- `select` keeps up to 15 Release and 4 Debug pairs per (arch, mode, toolset, optimisation) bucket, in GUID order,
  with PEs from 8 KB to 1 MB and one build per project;
- `extract` writes the 590 chosen members (497 MB).

The buckets are what the dataset holds. Release x86 has only v140 O1/O2, v141 O2/Od, v142 O2 and v143 Ox. "O3" is
the dataset's label (cl has no `/O3`). Debug has 6 buckets.

The subset: 295 pairs, 271 Release and 24 Debug, 201 x64 and 94 x86. Nothing was executed. Every read went
through rampage, llvm tools and `python3 -I`. The data lives under `target/acceptance/assemblage/` and is not
committed.

**Linkage.** Assemblage built with the projects' defaults, so `/MD` dominates. Of the 294 binaries scored:
- 254 are `/MD` and 13 `/MT`.
- 25 are `/MDd`, against 24 Debug builds: one build labelled Release (`x64_Release_v141_Od/.../8BitAssembler`)
  links the debug runtime DLLs.
- One is a .NET image (`CodePack.exe`, `clr`). The index predates the selector's CLR check, which now skips such
  images.
- One links no runtime at all (`CrFileVerInfoW3_x64.dll`, `none`).

One PDB is refused by rampage's PDB reader ("empty or oversized function name";
`x64_Release_v143_O1/.../Unlock`) and not scored.

**Measured** (bundled databases at `hashes-44f447dedfe8`). Recall is over release-CRT runtime functions; ConcRT has
its own columns; `–` means there are none. The figures were recounted after the review (ConcRT, funclet labels,
version aliases).

| Slice | Binaries | Names | False | Precision | Runtime functions | Runtime recall | `msvc-crt` | `ucrt` | ConcRT functions | ConcRT recall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| all | 294 | 10,321 | 743 | **0.9280** | 29,222 | **0.3081** | 0.2849 | 0.3601 | 2,004 | 0.0005 |
| x86 `/MT` | 7 | 2,603 | 121 | 0.9535 | 9,999 | 0.2386 | 0.1515 | 0.2915 | 2,004 | 0.0005 |
| x64 `/MT` | 6 | 2,083 | 80 | 0.9616 | 4,557 | 0.4213 | 0.2756 | 0.5121 | 0 | – |
| x86 `/MD` | 82 | 1,110 | 90 | 0.9189 | 4,838 | 0.1953 | 0.1953 | – | 0 | – |
| x64 `/MD` | 172 | 4,407 | 445 | 0.8990 | 9,828 | 0.3819 | 0.3819 | – | 0 | – |
| `/MDd` (x86 4, x64 21) | 25 | 118 | 7 | 0.9407 | 0 | – | – | – | 0 | – |
| `clr`, `none` | 2 | 0 | 0 | – | 0 | – | – | – | 0 | – |
| `/MT` | 13 | 4,686 | 201 | 0.9571 | 14,556 | 0.2958 | 0.1908 | 0.3601 | 2,004 | 0.0005 |
| `/MD` | 254 | 5,517 | 535 | 0.9030 | 14,666 | 0.3203 | 0.3203 | – | 0 | – |
| v140 (VS 2015) | 50 | 2,676 | 161 | 0.9398 | 7,250 | 0.3327 | 0.1305 | 0.6546 | 2,004 | 0.0005 |
| v141 (VS 2017) | 98 | 2,952 | 346 | 0.8828 | 7,859 | 0.3179 | 0.2204 | 0.6770 | 0 | – |
| v142 (VS 2019) | 79 | 2,419 | 117 | 0.9516 | 4,941 | 0.4242 | 0.4619 | 0.1411 | 0 | – |
| v143 (VS 2022) | 67 | 2,274 | 119 | 0.9477 | 9,172 | 0.2178 | 0.3455 | 0.0511 | 0 | – |
| Od | 54 | 1,242 | 20 | 0.9839 | 3,155 | 0.3597 | 0.3094 | 0.7282 | 0 | – |
| O1 | 67 | 3,492 | 438 | 0.8746 | 7,433 | 0.3776 | 0.2940 | 0.5421 | 1,015 | 0.0010 |
| O2 | 95 | 3,061 | 177 | 0.9422 | 7,851 | 0.3459 | 0.2699 | 0.6208 | 989 | 0 |
| "O3" | 44 | 1,163 | 12 | 0.9897 | 3,138 | 0.3668 | 0.4074 | 0.1244 | 0 | – |
| Ox | 34 | 1,363 | 96 | 0.9296 | 7,645 | 0.1563 | 0.1889 | 0.1266 | 0 | – |
| Release | 270 | 10,208 | 738 | 0.9277 | 29,222 | 0.3081 | 0.2849 | 0.3601 | 2,004 | 0.0005 |
| Debug | 24 | 113 | 5 | 0.9558 | 0 | – | – | – | 0 | – |

- Of the 29,222 runtime functions, 7,054 (24%) are not discovered.
- The debug CRT has 2,985 functions, of which 110 were named correctly; no rows were built from it.
- **ConcRT** (`libconcrt`, the Concurrency Runtime the STL's `<future>` and `<thread>` pull in at VS 2015) is in two
  x86 v140 `/MT` binaries, `asynCmd` and `Decypher`: 2,004 functions, 1 named correctly. The rows do not cover
  it: none were built from `libconcrt`.
- 463 correct names fall outside the runtime:
  - the bundled databases' open-source libraries;
  - STL code the programs instantiate;
  - 10 exception funclets that a PDB code label names.
- At runtime functions alone, precision is 9,004 / (9,004 + 125) = 0.9863.
- With 13 `/MT` binaries, the per-toolset `ucrt` figures rest on one or two binaries each, so read them as
  anecdotes.
- **`/MT` recall is set by one binary.** `RayTracer.exe` (x86, v143, Ox) holds 4,790 of the 14,556 `/MT` runtime
  functions. Discovery finds only 1,359 of them, so its recall is 0.063. The other 12 `/MT` binaries have 9,766
  runtime functions at recall 0.41.

**False names by cause** (743 in 134 of the 294 binaries). The labels come from `msvc_acceptance.py`, tested in this
order, and were checked by hand on examples:

| Cause | Count | What it is |
| --- | ---: | --- |
| Body under 32 bytes | 450 | 281 are 18-byte `sub rsp,28h; call X; add rax,N; add rsp,28h; ret` bodies: STL accessors (`_Vector_alloc::_Myend`, `_Mylast`, `deque::_Map`) built at `/O1`, `/O2` or `/Ox` that call a getter they did not inline. Masked, they equal the UCRT's per-thread accessors `__fpecode`, `__pxcptinfoptrs` and `__current_exception` (`call __acrt_getptd; add rax,N`). The rest are other short template bodies named as another instance (`std::min<unsigned __int64>`, `_Tree_iterator` members). 431 of the 450 are program code. A PDB without a size falls back to the discovered extent (9 cases). |
| A runtime function under another runtime name | 94 | 43 are `__scrt_is_managed_app` named `is_managed_app`: VS 2015's startup code names it differently from 14.29+, so the body is right and the name is another version's. Others: `__CxxCallCatchBlock` and the `TypeMatchHelper`/`_GetEstablisherFrame` family against 14.29's `__FrameHandler3::` members; wide/narrow `output_processor` instances; `__crt_seh_guarded_call` lambdas (per-build hashes in the names); `_msize_base` → `_msize`. |
| Version alias | 59 | The same STL body under another STL version's spelling of the same function, such as `_Narrow_char_traits<char,int>::eq_int_type` for `char_traits<char>::eq_int_type`, or `const` and `__ptr64` qualifier changes. 47 are program code and 12 runtime. Arguably right, but counted as false. |
| No PDB function; a code label names another function | 39 | `_ehhandler$…` and `_unwindfunclet$…` names on exception-handler stubs (`mov eax, table; jmp __CxxFrameHandler3`) where the PDB's label names another function's handler, such as `_ehhandler$?getDecoratedName@UnDecorator@@…` on `__ehhandler$_wmain`. |
| STL code in the program under another STL name | 35 | Identical template bodies across STL instances, such as `_Tree_val::_Rrotate` named as another `_Tree_val` member, or `basic_filebuf<wchar_t>` as `basic_filebuf<char>`. |
| ConcRT code under another name | 32 | 20 are `bad_function_call`'s constructor, and the rest `GetNextAsyncId`, `_freea_crt` and `regex_error` members, on ConcRT functions in the two v140 binaries. No rows cover ConcRT. |
| Program code under a runtime or library name | 28 | `destroy_fls` on Dear ImGui's `IM_DELETE<T>` instances (14), STL scalar deleting destructors, and `longjmp` on stb_truetype. |
| No PDB function there, in runtime code | 4 | `notify_debugger` and its filter funclet ``notify_debugger'::`1'::filt$0`` in `msvcrtd` code where the PDB lists no function. They are probably right but cannot be checked. |
| No PDB function there, in other code | 2 | `basic_stringbuf` dtor funclets in program code with no label. |

No false name fell in a `* Linker *` contribution (incremental-link thunks); the scorer labels those apart if any
appear.

**What it says.**
- **Precision is 0.9280, below the 99% criterion.** Most false names are on program code, not the runtime.
- The corpus never saw code like that. Its held-out programs are C and owned C++ built by clang-cl. Assemblage's
  programs are C++ built by cl, with STL accessors that `/O1`/`/O2` leave as calls.
- The rows hash bodies under the PAT arm's 32-byte minimum, and an 18-byte accessor body is not unique.
- Runtime recall is 0.31, against the corpus' final read of 0.59 (`/MT` 0.61, `/MD` 0.33). `/MD` (0.32) is about
  what the corpus measured. `/MT` (0.30) is lower because of one binary: x86 discovery misses 72% of
  `RayTracer.exe`'s runtime. Without it, `/MT` recall is 0.41, still below the corpus. Those binaries are VS 2015 to
  2019 builds (CRT 14.0 to 14.2x, older than the rows' 14.29+), and ConcRT, which no row covers, sits in two of them.

### B: the GitHub Actions job

`.github/workflows/msvc-acceptance.yml`:
- `workflow_dispatch` only.
- A `windows-2022` matrix job (x86, x64) sets up VS 2022 with `ilammy/msvc-dev-cmd` (pinned by SHA). It runs
  `tools/flywheel/msvc-acceptance-build.ps1`, which builds the programs `tools/flywheel/msvc-acceptance.json` pins
  (URL and SHA-256), compiled with cl.exe and linked with link.exe at `/MT` and `/MD`, `/O2` and `/O1`, with
  `/Zi /DEBUG:FULL /OPT:REF /OPT:ICF`. The programs are the SQLite 3.47.2 amalgamation shell, Lua 5.4.7, and
  tinyxml2 10.0.0's `xmltest` for C++. None of them is in the Windows corpus. tinyxml2's 10.0.0 release has no
  assets, so its tag archive is pinned by digest.
- An `ubuntu-24.04` job with no `needs` builds `rampage-eval` (release) in parallel with the Windows builds and
  uploads it as an artifact.
- The binaries go to an `ubuntu-24.04` scoring job as artifacts with `retention-days: 1`. That job only downloads
  the scorer and the binaries and runs `msvc_acceptance.py`, so the binaries are deleted minutes after upload rather
  than after a 40-minute cargo build. It writes the table and the false names to the job summary, and the JSON
  report as the `msvc-acceptance-results` artifact (numbers and names only).
- A last job (`if: always()`, `actions: write`) tries to delete every `msvc-binaries-*` artifact of the run through
  the API, lists them again, and fails if any remain.
- While the binaries exist, anyone who can read the repository's Actions artifacts can download them. Encrypting
  them would need a secret, which is the maintainer's call; none was added.
- The workflow file says why: the repository is public, and nothing built against Microsoft's runtime is
  published.

To run it after merge, use `gh workflow run msvc-acceptance.yml --ref main`, then `gh run watch`. The figures are
in the run's summary. The YAML passes actionlint. The build script has not run anywhere yet, so its first run may
need fixes.

To score any local PE+PDB directory:

```sh
cargo build --release -p rampage-eval
python3 -I tools/flywheel/msvc_acceptance.py target/release/rampage-eval DIR [--meta meta.jsonl] --out report.json
```

### Verdict

The corpus half of track 7 meets its corpus criteria: held-out and final precision of at least 99%, no name on the
negatives. It does **not** meet the acceptance criterion. On 294 Microsoft-built binaries precision is 0.9280
(0.9863 at runtime functions), and runtime recall is 0.31. As agreed, the rows were not tuned in this slice. What
would address the causes, for a later slice:
- Bodies under 32 bytes need a callee key, or no row. The 18-byte accessors differ only in what they call
  (`__acrt_getptd` against a program's getter). The exception-handler stubs differ only in their table address.
- STL version aliases (59) could count as right if the maintainer accepts another STL version's spelling.
- ConcRT rows, if VS 2015-era `<future>`/`<thread>` programs matter.
- Program-side STL code built by cl in the negatives, so collisions with it are withheld, such as Assemblage-like
  C++ built with real cl, kept local.
- Names that changed between CRT versions (`__scrt_is_managed_app`, the FH3 functions), as aliases if the
  maintainer accepts that a body right under an older name is right.
- Source B's first run, for figures on current VS 2022 builds of known programs.

## Slice 5: false names on Microsoft-built binaries (2026-12-06)

Goal: precision of at least 0.99 on the Assemblage subset (slice 4: 0.9280, 743 false names in 10,321), with rules
that hold in general rather than for these binaries. Assemblage was the development set for this slice, so its
figures below are no longer a holdout. The GitHub Actions job (source B) stays the untouched holdout; it was not
dispatched. The corpus's final split was not read again.

### Per-row analysis

`rampage-eval pe-names --explain` prints, for each name given, the path that gave it (masked hash, callee key or
call graph), its key, the hashed body's length and how many of its branches leave it. `bundle --hash-provenance`
writes every body the hashed arm hashed before its rules (architecture, hash, callee key, name, source archive or
binary, CRT version, origin, length). Joining the two gives each false name its row.

- **Lookup path:** 706 of the 743 came from a masked-hash entry, 36 from a callee key, 1 from the call graph.
- **Version agreement:** 265 came from keys seen in one training version only. It is not a usable rule: the UCRT
  rows come from one SDK, so every UCRT key is seen in "one version".
- **Short bodies:** 450 were on bodies under 32 bytes. 281 are the 18-byte STL accessors of slice 4
  (`sub rsp,28h; call X; add rax,N; add rsp,28h; ret`). Masked, they equal `__fpecode`, `__pxcptinfoptrs` and
  `__current_exception`, which call `__acrt_getptd`; the accessors call a getter of their own. Only the callee
  tells them apart. The archive rows had no callee key for these bodies: their callees are extern symbols with no
  body in the member, and the key named only callees defined in the same object. Callee keys now also name extern
  targets.
- **Linkage:** 303 false names were UCRT-only names (`libucrt.lib` defines them, `msvcrt.lib` does not) on `/MD`
  images, which import `ucrtbase` or `api-ms-win-crt-*` and so cannot hold that code; 1 such name was correct. The
  same holds for `libvcruntime`/`vcruntime140` and `libcpmt`/`msvcp140`. Over all three, the linkage rule alone
  removes 525 false names and 261 correct ones, none of them on runtime functions: the 261 are STL header
  instances in program code that `libcpmt` also holds, named right by chance.
- **Funclets:** exception funclets and handler stubs (`_ehhandler$`, `_unwindfunclet$`, `catch$`, `::dtor$N`)
  differ only in the address of their table. Any name on one is a guess.
- **Header code:** `libcpmt` and `msvcprt` hold STL template instances (COMDAT select-any, which is how cl emits
  header code). A program that instantiates the same template gets the same body, so the name is the program's as
  often as the runtime's. The 35 "STL code in the program" and most of the 59 version aliases of slice 4 are such
  rows.
- **`is_managed_app`** is not a rename: the UCRT's static `is_managed_app` is byte-identical to VS 2015's
  `__scrt_is_managed_app`, while 14.29+ startup code has a different body. 38 of the 43 were on `/MD` images and
  fall to the linkage rule.

### Rules

Applied in `generate_hash_arm` (`crates/rampage-api/src/flywheel/hash_arm.rs`) in this order:

1. **Short bodies answer by callee key.** A body under 20 bytes that branches to another function answers only
   through its callee key; its masked hash becomes a tombstone. Short leaf bodies keep answering by hash.
2. **Funclet names are never given.**
3. **Header code in `std` is dropped:** names of select-any COMDAT functions in namespace `std` (decorated
   `@std@@`, or a procedure name starting `std::`).
4. **Linkage.** Per DLL, the names of the hashed bodies of its static library that the static-under-`/MD`
   counterpart lacks: `libucrt` less `msvcrt` for `ucrtbase` and `api-ms-win-crt-*`, `libvcruntime` less
   `vcruntime` for `vcruntime140`, `libcpmt` less `msvcprt` for `msvcp140`. The names come from the bodies the arm
   hashed (each archive member's names), not from the archives' whole symbol tables. Header code is left out (see
   the review). The rows then list the keys of their own answers under those names (`dll_keys`), and in an image
   that imports the DLL such a key is a collision. As first built, the rule was a list of names applied to every
   answer after identification; the review below replaced that.

Then the existing withholding runs, now with the linkage rule applied, so it withholds only answers that would
really be given.

**Trade-off curve** (Assemblage through `pe-names --hash-entry`, which swaps in a candidate entry and runs without
the call graph; corpus figures from `bundle --hash-arm --patch-only`). Every variant has rules 2 to 4, and none
gives a false name on the corpus's training, held-out or negative splits.

| Short-body rule | Assemblage precision | Runtime recall | Held-out recall |
| --- | ---: | ---: | ---: |
| none | 0.9891 (96 false) | 0.2940 | 0.5908 |
| **under 20 bytes, with a callee (chosen)** | **0.9913 (76 false)** | **0.2925** | **0.5902** |
| under 24 bytes, with a callee | 0.9912 | 0.2869 | 0.5892 |
| under 32 bytes, with a callee | 0.9922 | 0.2766 | 0.5804 |
| under 20 bytes, all | 0.9922 | 0.2786 | 0.5781 |
| under 24 bytes, all | 0.9932 | 0.2712 | 0.5689 |

**The threshold was chosen on Assemblage**, the development set, and the curve does not settle it. Rules 2 to 4
alone give 0.9891. The differences between thresholds are within noise: 20 bytes gives 0.9913 and 24 bytes 0.9912,
a single name apart. 20 bytes was taken because it covers the 18-byte accessors with the least recall loss; a
higher threshold, or one that also applies to leaf bodies, buys at most 0.002 of precision for up to 2.1 points of
runtime recall and 2.1 points of held-out recall. Only the Microsoft-compiler workflow (source B), which these
rules have not seen, can confirm the threshold. With the call graph, the chosen rule gave 0.9918, and 0.9914 after
the review's change to the linkage lists (the official score below).

### Corpus gate

`bundle --hash-arm --hash-source both --replace hashes-44f447dedfe8 --accept-loss "<reason>"` replaced slice 3's
rows with **`hashes-1a62258774fa`** (10,995 x86 and 9,171 x64 keys; slice 3: 10,448 and 8,887) in one change, gated
against the bundle that still held the old rows:

| Split | Change against slice 3's rows | After |
| --- | --- | --- |
| held out | −1,437 names, +0 false | recall 0.5902 (slice 3: 0.6111), precision 1.0000 |
| held out, novel bodies | −2 | |
| training | −1,961, +0 false | |
| negatives (own code) | +0 | |
| final split | not read | (slice 3's read #1: precision 0.9999, recall 0.5929) |

The change failed three loss rules (`train_slice_regression`, `heldout_f1_gain`, `heldout_slice_regression`) and
passed every false-positive rule. The loss was accepted, and the entry records the reason, the rules and the
held-out change (`accepted_loss`, `replaced: hashes-44f447dedfe8`). The reason given: the rules cost held-out recall
with no false name gained or lost on the corpus, for precision on Microsoft-built programs.

Held-out recall by linkage is 0.6079 (`/MT`) and 0.3728 (`/MD`; slice 3: 0.38); x86 0.5248, x64 0.6668. It fell
2.1 points overall, about what the rules take from the training runtime (header code, funclets, short bodies with
a callee). The final split was not re-read: the procedure did not need it, and the ledger holds one read. By the
held-out loss, final recall would be near 0.57; that is an estimate, not a reading.

Rule hits in the arm: short bodies 84 x86 and 47 x64; funclet answers 157 and 200; header answers 1,476 and 1,366;
withheld 59 and 48. Linkage names per DLL (UCRT, vcruntime, msvcp), header code left out: 2,529/263/1,556 x86 and
2,326/290/770 x64; the keys of the shipped answers under them: 2,408/394/565 and 2,034/544/536.

The same rows change nothing on the x86_64 ELF corpus `libid-00da6363626a` (`bundle --remove hashes-1a62258774fa
--patch-only`: +0 on every split) or on the 14 i386 library cases of the signature corpus (4,804 correct names with the database before any hashed rows and with these, no wrong or spurious name; the Zig runtime case was not rebuilt). The x86
database is 805 KB (664 KB before this slice), the x64 one 2,334 KB (2,219 KB).

### Assemblage after

Bundled databases at `hashes-1a62258774fa`, `msvc_acceptance.py` unchanged:

| Slice | Names | False | Precision before | Precision after | Runtime recall before | Runtime recall after |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| all | 8,722 | 75 | 0.9280 | **0.9914** | 0.3081 | **0.2925** |
| `/MT` | 4,184 | 59 | 0.9571 | 0.9859 | 0.2958 | 0.2828 |
| `/MD` | 4,455 | 14 | 0.9030 | 0.9969 | 0.3203 | 0.3021 |
| `/MDd` | 83 | 2 | 0.9407 | 0.9759 | – | – |
| x86 | 3,214 | 41 | | 0.9872 | | 0.2128 |
| x64 | 5,508 | 34 | | 0.9938 | | 0.3747 |

- Runtime recall by origin: `msvc-crt` 0.2849 to 0.2657, `ucrt` 0.3601 to 0.3524, ConcRT 0.0005 to 0.
- At runtime functions alone, precision is 8,547 / (8,547 + 43) = 0.9950 (before 0.9863).
- 457 fewer runtime functions are named (9,004 to 8,547): 163 funclets, 145 header code in `std`, about 118 short
  bodies whose callee key does not match, and 37 others now withheld or ambiguous; 7 gained.
- Names outside the runtime fell from 463 to 20: the 463 were mostly STL instances in program code, right by
  chance.

**False names by cause** (labels from `msvc_acceptance.py`):

| Cause | Before | After | What remains |
| --- | ---: | ---: | --- |
| Body under 32 bytes | 450 | 28 | 9 UCRT `try_get_*` stubs (26 bytes, one per API, the same but for the import they load) in two x86 `/MT` binaries; 9 short program accessors under a `msvcprt` local name (`_Transcode_result::_Value`, `_Whitespace_bitmap_t::_Test`); 4 program bodies of 8 to 11 bytes under header-inline UCRT names on `/MD` images (see M2 below); 6 singles. |
| A runtime function under another runtime name | 94 | 33 | `__crt_seh_guarded_call` lambdas, whose names carry per-build hashes (14); FH3 helpers under their 14.29+ names on VS 2015 code (`__TypeMatch`, `__CxxCallCatchBlock`, `_GetEstablisherFrame` and others: 9); `is_managed_app` on `/MT` (6); 4 singles. |
| Version alias | 59 | 0 | |
| A code label names another function | 39 | 0 | |
| STL code in the program, another STL name | 35 | 2 | |
| ConcRT code under another name | 32 | 10 | |
| Program code under a runtime or library name | 28 | 0 | |
| No PDB function there | 6 | 2 | `notify_debugger` in `msvcrtd` code, probably right. |
| **All** | **743** | **75** | |

### Review (2026-12-06)

A fresh-context review found nothing critical; these were fixed.

- **The linkage lists applied to every row (I1).** They were name lists consulted after identification, so they
  also held back other entries' answers of the same names. On x86_64, 174 names of musl, Zig compiler-rt, Rust and
  windows-gnu rows were in the UCRT list (`fma`, `pow`, `printf`, `abort`, `strerror`, the complex functions) and
  10 in the vcruntime list (`cnd_*`, `mtx_*`, `thrd_*`). Zig 0.14+ and MSYS2 UCRT64 images import
  `api-ms-win-crt-*` or `ucrtbase` yet link that code statically. The lists now hold the keys of the hashed
  rows' own answers (`DllKeys`, `dll_keys`), per entry, so removing an entry takes out only its own keys.
  Windows-gnu signature-corpus cases (x86_64, Zig 0.17.0, zlib, LZ4, Lua, SQLite, zstd and libpng at O1 and O2;
  mbedTLS fails to link for this target, as before), scored with `pe-names` against their PDBs, which import
  `api-ms-win-crt-*`: 528 names, 496 correct, 32 false with the name lists, and the same with the key lists. These
  libraries' names do not overlap the lists, so the cases show no loss either way; the risk was for libc names in
  such images.
- **Two naming paths skipped the rule (I2)**, fuzzy matching's exact evidence (also its callee names) and plugin
  triage, and **the drop came after identification (I3)**, so a dropped name could still key its callers. The
  image's imports now travel in its `MaskContext` (`MaskContext::from_binary` reads them), and a listed key is a
  collision during lookup. Every path that identifies an image therefore applies the rule, a held-back name never
  enters the names callee keys are built from, and the withholding check sees what identification gives. A test
  covers the fuzzy path. This replaces the separate helper the review suggested: there is no caller left to route.
- **Call-graph propagation (M6).** A held-back answer never seeds propagation. Refusing held-back names inside
  propagation was tried and dropped: it cost a correct `strlen` on both zlib windows-gnu cases. The graph's names
  come from its own training corpus, so a name it offers is never only the MSVC rows', and refusing it by name is
  the same mistake as I1.
- **Remove-then-add skipped the regression check (I4).** `bundle --replace <id>` now swaps a hashed arm in one
  change gated against the bundle that still holds it. A loss fails, unless `--accept-loss "<reason>"` accepts the
  failed loss rules, which never covers a false-positive rule; the reason, rules and held-out change are recorded in
  the entry. A hashed arm already bundled must be named. The bundle was redone this way, and the remove and add
  commits were replaced by one, so the history never lacks MSVC rows.
- **M1**: the threshold paragraph above now says it was chosen on Assemblage and that the curve's differences are
  noise.
- **M2**: header code is left out of the linkage lists. Header-inline UCRT functions (`printf`, `fprintf`,
  `swprintf`, `_vfprintf_l`) are compiled into `/MD` programs. With them out, Assemblage gains 11 correct names
  and 4 false ones: program bodies of 8 to 11 bytes under such names (`??2@YAPAXIPAX@Z`, placement `new`, on
  stb_image's `resample_row_1`). Precision 0.9918 to 0.9914.
- **M3**: `in_std` matches a `std` scope anywhere in a decorated name, template arguments included. The docs say so.
- **M4**: decorated x64 funclets (`?dtor$0@?0??f@@YAXXZ@4HA`, `?catch$N@`, `?fin$N@`, `?filt$N@`) are funclets.
- **M5**: falls out of I1 (per-entry keys).
- **M7**: the lists come from the names of the bodies the arm hashed, not from the archives' whole symbol tables.
- **M8**: the development-set caveat is in docs/signature-corpus.md; the CHANGELOG's "never given" now holds on
  every naming path.
- **M9**: delay-loaded runtime DLLs are not seen (the import list holds only the regular import table); in
  known-limits.

### Verdict

Precision on the Assemblage subset is 0.9914, above the 0.99 target, at runtime recall 0.2925 (0.3081 before) and
corpus held-out recall 0.5902 (0.6111). The rules were developed on Assemblage, so that figure is optimistic; source
B is the clean check, and the only one that can confirm the short-body threshold. Open:
- FH3 and `is_managed_app` on VS 2015 code: aliases, if the maintainer accepts a newer CRT's name for the same body.
- `__crt_seh_guarded_call` lambdas carry per-build hashes in their names, so any such name is wrong on another
  build. They could be dropped like funclets.
- `try_get_*` stubs differ only in the import they load. A callee key would need import names, which keys do not
  carry yet; that might also recover some of the 118 short bodies lost.
- Short program bodies under header-inline UCRT names on `/MD` images (4 here, after M2).
- ConcRT has no rows.
- The final split's recall for these rows is unread.
- Delay-loaded runtime DLLs are not seen.
- The Zig runtime i386 case was not rebuilt.

### Source B, first run (2026-12-06): fails

The first run of `msvc-acceptance.yml` (run 47698988867, main at 8247442a, bundle `hashes-1a62258774fa`) built
lua, sqlite3 and tinyxml2's xmltest with MSVC 14.44.35207, for x86 and x64, `/MT` and `/MD`, at `/O1` and `/O2`.
That is 24 binaries. The binaries artifact was deleted; only the results artifact and the scorer remain.

| Slice | Names | False | Precision | Runtime recall |
| --- | ---: | ---: | ---: | ---: |
| all | 1,759 | 50 | **0.9716** | 0.1519 |
| x86 `/MT` | 822 | 0 | 1.0 | 0.1444 |
| x86 `/MD` | 112 | 0 | 1.0 | 0.3137 |
| x64 `/MT` | 716 | 49 | 0.9316 | 0.1364 |
| x64 `/MD` | 109 | 1 | 0.9908 | 0.3506 |

Recall by origin: `msvc-crt` 0.416, `ucrt` 0.0717.

False names, by kind:
- 42 are `__crt_seh_guarded_call<…>::operator()` lambdas on x64 `/MT`: 7 distinct instances, 6 binaries each. The
  name carries per-build lambda hashes, so a row's name is a different instance's name. This class was already
  listed as open in the slice 5 verdict (14 of the 71 on Assemblage). It was not fixed before this run.
- 6 are UCRT `__acrt_getptd` named `__vcrt_getptd` (25 bytes, x64 `/MT`).
- 2 are tinyxml2's `XMLElement` vector deleting destructor named `basic_stringbuf`'s (52 bytes).

The criterion of 99% on the acceptance binaries fails on source B as on source A before slice 5. With the run done,
source B is no longer an untouched holdout for these programs. A fix made after it must be checked on programs
outside both sources.

## Slice 6: source B's failure classes, the UCRT gap and source C (2026-12-06)

Goal: a general rule for each of source B's three false-name classes, the cause of its UCRT recall of 0.07, and a
fresh holdout (source C) that neither the rules nor anyone has seen. The corpus's final split was not read.

### Rules

Applied in `generate_hash_arm` (`crates/rampage-api/src/flywheel/hash_arm.rs`) beside slice 5's.

1. **Names with digits the compiler makes up are never given** (`has_build_specific_part`). A lambda's closure
   type (`<lambda_` and 32 hex digits, decorated and procedure spellings alike) and an anonymous namespace's scope
   (`?A0x` and 8 hex digits) take their digits from the translation unit, which change whenever its source file
   changes. A row's name is then right on code built from the same source and wrong on code from any other version
   of it, even where the body is the same: source B's 42 `__crt_seh_guarded_call<…>::operator()` names were the
   corpus UCRT's lambdas on a newer UCRT's identical bodies. The corpus holds one UCRT build, so it cannot tell
   which names would have held on another; the rule drops them all. 167 x86 and 148 x64 answers were dropped (151 and 148 distinct names left the shipped rows).
2. **Deleting destructors answer only by callee key** (`is_deleting_destructor`: `??_G`, `??_E` and their
   procedure names, `` `scalar_deleting_destructor' `` and `` `vector_deleting_destructor' `` as the PDB spells them
   and with spaces). The body is "call the destructor, then `operator delete` with the object's size", so two
   classes of one size share it, and only the destructor it calls tells them apart: source B's tinyxml2
   `XMLElement` took `basic_stringbuf`'s name. A callee key, not a drop, so the name stays where the destructor is
   named too. A key built only from `operator delete` and the array-delete helpers (`is_delete_helper`) tells
   no class from another, so such a deleting destructor gives no answer at all (its callee key becomes a tombstone).
   10 x86 and 12 x64 masked answers became tombstones.
3. **The short-body bound is 32 bytes, not 20.** Why the collision rule missed `__acrt_getptd`/`__vcrt_getptd`:
   the rule withholds a body only where the training sources give it two names, and they never did. Every UCRT
   the corpus holds is one build (below), whose `__acrt_getptd` is a 148-byte body that allocates the per-thread
   data itself. The VC runtime's `__vcrt_getptd` is the 25-byte check-and-abort wrapper `sub rsp,28h; call
   __vcrt_getptd_noexit; test rax,rax; je; add rsp,28h; ret; call abort`; the 10.0.26100 UCRT's `__acrt_getptd`
   is the same wrapper around its own getter, so the two bodies meet only in a library the corpus lacks. What tells
   such wrappers apart is what they call, which is the short-body rule's premise, and 25 bytes is above its old
   bound. 32 bytes is the gate's default `min_pattern_bytes` (`DEFAULT_MIN_PATTERN_BYTES`, which the rule now
   shares), under which no pattern row is made for the same reason. Slice 5 measured 32 bytes on Assemblage (precision 0.9922 against 0.9913 at 20) and chose 20
   for recall, saying only source B could settle the threshold; source B's 25-byte collision does. 411 x86 and 252 x64 masked answers became tombstones
   (84 and 47 at 20 bytes).

Together the rules leave none of source B's 50 false names standing: rule 1 drops the 42 lambda names from the
rows, and the 6 `__vcrt_getptd` and 2 `??_E` names can now come only from a callee key, which would need
`__vcrt_getptd_noexit` or `basic_stringbuf`'s destructor to be named in those binaries. That is a reading of the
rules, not a run: source B's binaries were deleted with the run. A `set=B` rerun measures it, as a regression check
rather than a holdout (these rules were written from source B's failures); expect one dispatched alongside set C.

### UCRT recall on `/MT`: one UCRT build in the corpus

Source B's runner used MSVC 14.44.35207 with UCRT 10.0.26100.0 (`UCRTVersion` in the run's log). Its six x64
`/MT` binaries hold 3,883 UCRT functions, of which 270 were named, while only 109 of all their runtime functions
went undiscovered: at least 3,504 UCRT functions were **discovered but unmatched**. On x86 `/MT` (4,734 UCRT
functions, 348 named) discovery also misses 1,660 runtime functions, the known x86 gap, but most UCRT functions
there are discovered and unmatched too.

The cause is the corpus, not the runner. Every xwin sysroot's `libucrt.lib`, whatever its SDK label (10.0.19041,
10.0.22621, 10.0.26100), is the same file (x64 SHA-256 `1911eb27…`): `xwin` takes the UCRT from the VS manifest's
one `Microsoft.Windows.UniversalCRT.HeadersLibsSources.Msi`, and `windows-packages.json` pins the same `ucrt.msi`
digest for all three SDKs. Its objects were built on the Threshold branch (`d:\th.obj.amd64fre\…`), so it is the
UCRT of SDK 10.0.10240 (Windows 10 1507), the same build Assemblage's v140 and v141 programs link. So:
- the corpus's UCRT figures, training, held out and final, are all one UCRT build: its held-out `ucrt` recall is
  recognition of the training build, not transfer across SDKs;
- later UCRTs restructured much of the library: in the 10.0.22621 UCRT many functions take a cached per-thread
  data host (`__crt_cached_ptd_host`, 17 publics in one Assemblage PDB, none in the corpus's archive), and
  `_fclose_nolock`'s body is another function's. Their bodies differ from the rows' and stay unnamed.

Assemblage shows the same split by the UCRT its PDBs name:

| `/MT` binaries with UCRT code | Binaries | UCRT functions | Named correctly | Recall |
| --- | ---: | ---: | ---: | ---: |
| UCRT 10.0.10240 (`th` objects; v140, v141) | 9 | 4,475 | 2,914 | 0.651 |
| UCRT 10.0.22621 (`os` objects; v142, v143) | 4 | 4,557 | 269 | 0.059 |
| the same without `RayTracer.exe` (x86 discovery) | 3 | 1,461 | 182 | 0.125 |

(Slice 5's bundled rows; with slice 6's, 0.608 and 0.056.) The fix is to build rows from the Windows SDKs' own UCRT, which ships
inside each SDK's installer rather than as the VS manifest's standalone package. That needs a new fetch path
beside `xwin` and new pinned packages, and makes the UCRT a training version like the CRT. It is not small, so
it is recorded here and not done.

### Corpus gate

`bundle --hash-arm --hash-source both --replace hashes-1a62258774fa --accept-loss "<reason>"` replaced slice 5's
rows with **`hashes-fb6d805febaa`** (11,131 x86 and 9,247 x64 keys; slice 5: 10,995 and 9,171):

| Held out | Slice 5 (`hashes-1a62258774fa`) | Slice 6 (`hashes-fb6d805febaa`) |
| --- | ---: | ---: |
| recall, all | 0.5902 | **0.5574** |
| x86 / x64 | 0.5248 / 0.6668 | 0.4969 / 0.6284 |
| `/MT` / `/MD` | 0.6079 / 0.3728 | 0.5746 / 0.3475 |
| `msvc-crt` / `ucrt` | 0.5133 / 0.6167 | 0.4829 / 0.5832 |
| recognised / novel bodies | 0.7967 / 0.0151 | 0.7522 / 0.0151 |
| precision; false names | 1.0000; 0 | 1.0000; 0 |
| negatives: runtime recall; names on their own code | 0.5468; +0 | 0.5182; +0 |

Held out −2,248 names, training −1,970, no false name gained or lost anywhere: rules 1 and 2 together cost 1,520
held-out names (mostly UCRT lambdas, which the corpus's single UCRT build scores right) and the 32-byte bound 728
more. The loss rules failed and the loss was accepted with its reason recorded; no false-positive rule failed. The
final split was not read (slice 3's read #1 stands for the old rows).

The same rows change nothing on the x86_64 ELF corpus `libid-00da6363626a` (`bundle --remove hashes-fb6d805febaa
--patch-only`: +0 on every split).

**Review fix.** The deleting-destructor rule now also matches the PDB's own `` `scalar_deleting_destructor' ``
spelling, and a deleting destructor whose callees are only `operator delete` and the array-delete helpers gives no
answer: its callee key tells no class from another of the same size either. `bundle --hash-arm --hash-source both
--replace hashes-fb6d805febaa --accept-loss "<reason>"` replaced those rows with **`hashes-4396add61bde`** (11,132
x86 and 9,252 x64 keys; 2 x86 and 5 x64 callee keys became tombstones): held out +0 (every figure in the table
above stands), training −40, no false name gained or lost, the ELF corpus +0 on every split, and the Assemblage
figures below unchanged (7,807 names, 43 false). On the 7 x86 `/MT` Assemblage binaries, `pe-names --explain` shows
none of the 377 deleting destructors named, and no deleting-destructor name put on another function.

### Assemblage before and after

Bundled databases with the call graph, `msvc_acceptance.py` unchanged (and both runs with this branch's scorer):

| Slice | Names | False | Precision before | Precision after | Runtime recall before | Runtime recall after |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| all | 7,807 | 43 | 0.9914 | **0.9945** | 0.2925 | **0.2633** |
| `/MT` | 3,825 | 28 | 0.9859 | 0.9927 | 0.2828 | 0.2602 |
| `/MD` | 3,928 | 13 | 0.9969 | 0.9967 | 0.3021 | 0.2663 |
| `/MDd` | 54 | 2 | 0.9759 | 0.9630 | – | – |
| x86 | 2,860 | 26 | 0.9872 | 0.9909 | 0.2128 | 0.1899 |
| x64 | 4,947 | 17 | 0.9938 | 0.9966 | 0.3747 | 0.3389 |

- Recall by origin: `msvc-crt` 0.2657 to 0.2337, `ucrt` 0.3524 to 0.3294.
- 854 fewer runtime functions are named (8,547 to 7,693). Measured step by step through `pe-names --hash-entry`
  (without the call graph): rules 1 and 2 at the old 20-byte bound take 385 (mostly `__crt_seh_guarded_call`
  lambdas on the v140 and v141 programs, which link the corpus's own UCRT build, so its lambda names were right
  there; and `??_Etype_info` on 195 `/MD` images, see the verdict), and the 32-byte bound 469 more.
- 32 fewer false names (75 to 43): rule 1 removes 15 lambda names, rule 2 five deleting destructors named as
  another class's (`??_Etype_info` on `_Ref_count_base`, `regex_error`'s on a ConcRT class, `basic_stringbuf`'s on
  `wstring_convert`), and the 32-byte bound 12 short bodies. What remains: 8 program accessors under a `msvcprt`
  local name (`_Transcode_result::_Value`), `is_managed_app` and the FH3 helpers on VS 2015 code (15), ConcRT (6),
  12 singles (10 short bodies, `_Dtest`, `strpbrk`) and `notify_debugger` (2).
- Assemblage was the development set of slice 5 and is used again here, so these figures are optimistic.

### Source C

Source B has been seen, so the workflow gains a set C, which is now its default (`set` input, `C` or `B`):

| Program | Source | Pin (SHA-256) | Language |
| --- | --- | --- | --- |
| `miniz_zip` | miniz 3.0.2 release zip (`examples/example2.c` + `miniz.c`) | `ada38db0b703a56d3dd6d57bf84a9c5d664921d870d8fea4db153979fb5332c5` | C |
| `pugixml_driver` | pugixml 1.14 release tarball + an owned driver (`tools/flywheel/msvc-acceptance/pugixml_driver.cpp`: strings, vectors, maps, `std::sort`, string streams, exceptions, iostreams) | `2f10e276870c64b1db6809050a75e11a897a8d7456c4be5c6b2e35a11168a015` | C++17, STL |
| `yyjson_driver` | yyjson 0.10.0 tag archive + an owned driver (`tools/flywheel/msvc-acceptance/yyjson_driver.c`) | `0d901cb2c45c5586e3f3a4245e58c2252d6b24bf4b402723f6179523d389b165` | C |

- None is in the Windows corpus (zlib, LZ4, inih, tinyexpr, cJSON and owned drivers), in set B, or in the
  Assemblage subset: no selected project is named after them, and no string `pugixml`, `miniz`, `mz_zip`, `yyjson`
  or `xxhash` occurs in any of its PDBs. LZ4's CLI, one of the suggested candidates, is out: LZ4 is a held-out
  program library of the corpus. xxHash was left out because the bundled zstd rows hold its code.
- The drivers were syntax-checked with clang against the pinned headers; nothing downloaded was run.
- The build script takes `-Set`, unpacks a zip without a top-level directory into one (`into`), adds `includes`,
  resolves `repo:` sources against the repository, and records the UCRT version per binary; the scorer slices by
  `ucrt` and `set`.
- The safety properties are unchanged: `workflow_dispatch` only, `contents: read` (and `actions: write` only for
  the job that deletes the binaries), binaries kept a day at most and deleted by the run, only numbers and names
  published. The YAML passes actionlint. It has not been dispatched: `gh workflow run msvc-acceptance.yml --ref
  main -f set=C` after review and merge.

### Verdict

Source B's three classes have general rules, and none of them costs a false name on the corpus. They cost recall:
3.3 points held out on the corpus (0.5902 to 0.5574), and 2.9 points of runtime recall on Assemblage (0.2925 to
0.2633) for precision 0.9914 to 0.9945 there. Source B's own figure after the fix is not a holdout figure: a
`set=B` rerun is a regression check on the rules written from it, and source C is the holdout. The UCRT gap is the bigger limit: on programs built against a UCRT
newer than 10.0.10240, such as every v142 and v143 program in the Assemblage subset and all of source B, the rows
name about a tenth of the UCRT. Open:
- UCRT rows from the Windows SDKs' own UCRT (above);
- source C's first run (done 2026-12-07, below);
- `??_Etype_info` on `/MD` images: the deleting destructor calls only `operator delete`, so it gives no answer
  (deleting destructors are named only where the destructor they call is);
- the i386 signature-corpus cases were not rebuilt for these rows.

### Source C, first run, and source B rerun (2026-12-07): passes

Both runs used main at the merge of slice 6, with bundle `hashes-4396add61bde` and MSVC 14.44.35207. Each built 24
binaries: x86 and x64, `/MT` and `/MD`, `/O1` and `/O2`. In both runs the binaries artifact was deleted; only the
results and the scorer remain.

Source C (run 47715118953) is the holdout:

| Slice | Names | False | Precision | Runtime recall |
| --- | ---: | ---: | ---: | ---: |
| all | 1,465 | 2 | **0.9986** | 0.1516 |
| x86 `/MT` | 734 | 1 | 0.9986 | 0.1515 |
| x86 `/MD` | 80 | 1 | 0.9875 | 0.2607 |
| x64 `/MT` | 556 | 0 | 1.0 | 0.1319 |
| x64 `/MD` | 95 | 0 | 1.0 | 0.3220 |

Recall by origin: `msvc-crt` 0.3264, `ucrt` 0.0764. The UCRT figure is the gap described above.

The 2 false names are pugixml's x86 `xml_document` destructor (57 bytes), named as a boost `refcount_ptr`
destructor. The cause is program code given a library name.

Source B (run 47715130028) is only a regression check, because the rules were written from its first run. It
gives 1,543 names with 0 false, so precision is 1.0. Runtime recall is 0.1372 (0.1519 before the rules).

The criterion of at least 99% precision on the acceptance binaries is met on the holdout. Recall stays low, mostly
because of the UCRT gap.

## Success criteria

- No name on negative binaries; precision of at least 99% on the held-out and final splits.
- Final-split recall recorded against the bundled databases' figure from slice 0 (no target before slice 0).
- Precision of at least 99% on the acceptance binaries.

## Errors

A pinned download whose digest differs stops the build. A missing `xwin` cache is an error that names the command
to run. A PDB that does not match its PE is refused by the existing GUID and age check.

## x86 after discovery follows relocated words (2026-12-27)

Discovery of 32-bit programs now starts functions at the addresses relocated words hold (CHANGELOG). On the recipe's
x86 training and held-out splits rebuilt with LLVM 23.1.8 (`libid-54aa1739a774`, 216 binaries; the final split was
neither built nor read), held-out runtime recall is 0.6334 (0.4969 at slice 6, whose corpus had another LLVM).

The functions found now showed 25 wrong names: `undecorate_x86_coff` ran after `name_static_cpp_as_procedures` and took
the first underscore off a procedure name, which has no decoration (`_scrt_common_main_seh`). The rows were corrected
in place, since only these change: the names and callee keys of every body in the training archives were computed with
the old and the new order, and the 25 names and 10 keys that differ replaced (`hashes-69dfb9868e3f`; one key was there
already). Held out +12 right and −12 false; the only rule that failed was the least F1 gain, accepted with its reason.

The scorer still counts 132 held-out names as false where the PDB names nothing (`pre_c_initialization`,
`__scrt_common_main_seh`). The linker's map shows them right: xwin's `libcmt.lib` comes without the PDB that would name
its static functions. Truth could read them from the map.
