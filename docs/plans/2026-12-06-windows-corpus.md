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

## Success criteria

- No name on negative binaries; precision of at least 99% on the held-out and final splits.
- Final-split recall recorded against the bundled databases' figure from slice 0 (no target before slice 0).
- Precision of at least 99% on the acceptance binaries.

## Errors

A pinned download whose digest differs stops the build. A missing `xwin` cache is an error that names the command
to run. A PDB that does not match its PE is refused by the existing GUID and age check.
