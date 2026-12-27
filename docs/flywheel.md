# The flywheel fast loop

The flywheel lets an AI agent improve rampage's heuristics through rampage's own MCP server, gated on held-out
ground truth. It covers library-identification (libid) signatures. A deterministic signature generator (the
*arm*) is the bar the agent must clear; a novel-only metric checks that a gain survives code changes; and
promotions leave as `.rpack` archives or go into the bundled databases after the gate runs again.

The flywheel is *experimental*. Results on a 360-binary corpus of zlib, LZ4 and cJSON
([fast-loop plan](plans/2026-11-05-flywheel-fast-loop.md), M1 and M2 records):

- Without the arm, an unattended agent promoted four candidates in four rounds for $0.45: held-out F1 rose from
  0.1306 to 0.1743 (+368 true positives, no new false positive). 365 of the 368 gains were functions unchanged
  between library versions.
- The deterministic arm alone adds 7,114 held-out true positives. Gated against it, the agent ran six rounds for
  $1.28 and promoted nothing: every candidate passed the fast gate and moved held-out F1 by zero.
- For libid, then, the arm captures the recognisable gain. Compiler and optimisation identification, the family
  planned next, was checked before it was built and a one-feature miner already solves it. An agent proposing rows
  is therefore a measured null result for families a generator can enumerate, and no further row runs are planned.
- What shipped from this work is deterministic and was written in agent sessions against the same gate: the arm
  (exact rows and operand wildcarding), call-graph propagation and the MSVC runtime's hashed rows (from the
  [Windows corpus](#windows-corpus)) are in the bundled databases.

AI row proposals are infrastructure with a measured null result, not the mechanism. The tools on this page stay as
the judge and the delivery path: the corpus, the gate, the ledgered final split, `.rpack` and `bundle`. [How to proceed](plans/2026-11-20-flywheel-next.md) describes the next steps: measure where
heuristic code can win, run an unattended agent that proposes source changes against this gate, and grow the
corpus.

The design is in [the fast-loop plan](plans/2026-11-05-flywheel-fast-loop.md); the guardrails are in
[the flywheel strategy](plans/2026-10-12-heuristic-self-improvement-flywheel.md).

Everything the loop writes lives under `target/flywheel/`:

| Path | What it holds |
|---|---|
| `sources/` | Downloaded source archives, checked against their pinned SHA-256 |
| `corpus/<version>/` | The built corpus: `bin/` (stripped binaries and symbolized twins), `obj/`, `lib/`, `manifest.json` |
| `cache/` | Truth by file hashes; baseline analysis by (binary hash, bundled-database hash, rampage build id) |
| `baseline/libid/<key>/` | The deterministic arm (`arm.json`, a data pack of its rows) and its `report.md` |
| `scratch/libid/<id>/` | Candidates, each a data pack with a `candidate.json` |
| `evaluations/libid/<corpus key>/` | Gate results by (candidate hash, corpus identity, baseline hash), and the held-out budget |
| `promoted/libid/` | The promoted pack (`rampage-pack.toml`, `sigs/`) and `entries.json` with provenance |
| `runs/<label>/` | Run reports (`report.json`, `report.md`), and each round's transcript, prompt and server events |
| `bundle/<label>/` | A bundle's `summary.md`, `summary.json` and `change.patch` |
| `code-runs/<label>/` | A code run ([the code loop](#the-code-loop)): `report.md`, `run.json`, `candidate.diff`, the session transcript, every gate's results, and the final read's plan or, after `flywheel-code-final`, its ledger entry |
| `code-runs/gate/` | The code loop's gate worktrees, build target and private registry, kept across runs so builds stay incremental |

Nothing under `target/` is committed. The repository holds the recipe (`tools/flywheel/corpus.json`), the driver
programs (`tools/flywheel/drivers/`), the build script and a reference build's digests
(`tools/flywheel/expected-digests.json`), and the same for [the Windows corpus](#windows-corpus)
(`corpus-windows.json`, `windows-packages.json`, `build-windows.sh`, `expected-digests-windows.json`). The xwin
sysroots it builds against live in `target/flywheel/xwin/`.

## Build the corpus

```sh
cargo build --release -p rampage-eval -p rampage-cli
tools/flywheel/build-corpus.sh --jobs 3
```

The script downloads every pinned archive and checks its SHA-256. It builds three groups of binaries:

- **Targets, three to six versions each.** zlib, LZ4, cJSON, zstd and Lua. One version per library trains,
  the others are held out or final:

  | Library | Train | Held out | Final |
  | --- | --- | --- | --- |
  | zlib | 1.2.13 | 1.3.1, 1.3.2, 1.4 | 1.2.12, 1.3 |
  | LZ4 | 1.9.4 | 1.10.0, 1.9.3 | 1.9.2 |
  | cJSON | 1.7.15 | 1.7.18, 1.7.19, 1.7.16 | 1.7.17 |
  | zstd | 1.5.4 | 1.5.5 | 1.5.2 |
  | Lua | 5.4.4 | 5.4.6 | 5.4.5 |

  zstd and Lua versions avoid the ones the bundled hash databases already hold (zstd 1.5.6, Lua 5.4.7 and
  5.4.8). zstd is built with `ZSTD_DISABLE_ASM`, Lua with `LUA_USE_POSIX` and without its `lua.c`/`luac.c`
  front ends.
- **Negatives.** inih r58, tinyexpr 1.1.1 and two owned programs that link no library.
- **Configurations.** Each is built for x86-64 and AArch64 Linux (ELF, static musl) at O0, O2 and Os, with two
  compilers: `zig cc`, and Homebrew clang 23 against Zig's musl headers. O1 is left out because zig's O1 and O2
  produce byte-identical binaries.

Owned driver programs link each build: four per target library, two per negative. The result
(`libid-00da6363626a`) is 1112 stripped binaries (248 training, 504 held-out, 288 final, 72 negative), each with a
symbolized twin of the same linked image. Zig's O0 builds (and a few LZ4 clang O0 ones) are not byte-reproducible
between runs, so they differ from `expected-digests.json` on every rebuild.

The corpus version is `libid-` plus a hash of the script, the recipe, the drivers and the toolchain versions
(zig, clang, ld.lld). Every build compares the binaries with `expected-digests.json` and reports any that differ;
`--record-digests` rewrites that file.

**Truth.** Every function symbol of the twin is a truth function, except the driver's own functions (from its
object). Each is tagged with its library, or `runtime` (musl, compiler runtime) when the library's objects do
not define it. Every truth function's bytes are checked to be identical in the stripped binary. Names are
compared as identification reports them, without the build-local counters of Zig's generated declarations
(`math.ldexp.ldexp__func_40` is `math.ldexp.ldexp__func`; see `canonical_name` in `rampage-signatures`).

**Split: hold out what is measured.** The split holds out library versions:

- Every training binary links a target library's older version; every held-out binary links its current one.
- A held-out gain needs a signature that carries across versions, and recognising the training build again earns
  nothing.
- Negatives link no target library, so any target name there is false.
- The fast slice is one training program per library.

When a server opens a corpus it measures how many held-out library bodies (masked, as a signature sees them) also
occur in training. Above the recipe's `max_heldout_overlap` (50%) it warns loudly: on stderr, in
`corpus_failures` and in the run report. Above `refuse_heldout_overlap` (95%) it refuses the corpus, because the
held-out split would be the training build again. On `libid-738deabb4598` the share is 73.2%: most functions are
unchanged between these library versions. Reports therefore split held-out gains into bodies training already held
and novel bodies.

The split rule for other families follows the same principle: hold out the thing the heuristic must generalise
over, never a unit that shares the measured code with training.

### The final split

The held-out split guides decisions: the gate reads it, and the operator reads its reports while designing arms and
rules. That makes it a development split, and gains measured on it are no longer clean evidence. The final split is
held back for claims:

- **What it holds.** Target-library versions neither training nor held-out holds (the corpus refuses one that
  does), built from source with the same matrix, so the split measures version generalisation in the same
  toolchains. Alpine Linux's gcc-built static zlib (`prebuilt` in `corpus.json`, x86-64 and AArch64) has its own
  ladder: 1.2.13 trains and 1.3.1, 1.3.2 and 1.4 are held out. It reports as the `compiler:alpine-gcc` slice.
  The previous corpus (`libid-ed988c9a220e`) had zlib 1.3.2/1.4, cJSON 1.7.19 and gcc's 1.3.2/1.4 as its final
  split; after three reads they became held-out versions here, and this corpus's final split is new.

  A final cell must never change the compiler and the version at once. Byte signatures learned from clang builds
  name nothing in gcc builds: a first final split made only of gcc builds of new versions scored 0 for every arm.
  cJSON and lz4 have no gcc cell. Alpine packages cJSON statically only from 3.22, so no older version could
  train, and its `liblz4.a` holds gcc slim-LTO bitcode, which only gcc can link.
- **Origins only.** Packages are pinned by URL and SHA-256, downloaded into `target/flywheel/sources/`, unpacked and
  never committed or run. Distributions replace package revisions, so a pin can stop resolving; updating it changes
  the corpus version.
- **Who reads it.** A corpus server, the arm and `flywheel-baseline` never load it. Only an explicit evaluation
  does, and every read is appended, numbered and with its reason, to `final-ledger.jsonl` inside the corpus
  directory, so any flywheel directory reading that corpus counts into the same ledger:

  ```sh
  rampage-eval flywheel-eval --corpus target/flywheel/corpus/<version> --split final \
      --pack target/flywheel/baseline/libid/<arm> --final-reason "arm v2 claim"
  ```

  Like the held-out split, a final evaluation reports metrics and no per-function cases. A claim cites its read
  number; a design changed after a final read is measured on a later corpus's final split, not on the same one
  again.

| Family | Hold out |
|---|---|
| libid | Library versions (or whole configurations) |
| Tool ID | Whole tools and packers |
| Function-start discovery | Compilers or architectures |

Never split per program when programs share the measured code: a per-program split of this kind put 98% of its
held-out functions in training under the same name and configuration.

**What is scored.** The gated slices score the target libraries' own functions, plus every false name: a wrong
name on a runtime function, or a name where the truth has none. Runtime functions are the same build in every
program, so naming them is not counted as a gain.

| Slice | Gated | Contents |
|---|---|---|
| `all` | yes | The gated scope over the whole split |
| `arch:` | yes | Per architecture |
| `compiler:` | yes | Per compiler |
| `opt:` | yes | Per optimisation level |
| `program_library:` | yes | Per library the program links |
| `cell:` | yes | All four together |
| `novelty:novel`, `novelty:recognised` | yes | Held-out only: the target libraries' functions whose masked body training does not hold (novel), and the rest |
| `origin:<library>`, `origin:runtime`, `origin:none` | no | Every outcome, by where the function comes from (`none`: the truth has no function) |

**Novel and recognised.** A held-out function is *recognised* when its masked body (scheme 2, as a signature
sees it) equals the masked body of some training library function, and *novel* otherwise; a body failing the
confidence gate counts as novel. A gain on recognised functions is recognition of code unchanged between versions,
which the deterministic arm already gets; a gain on novel ones needs a row that survives a code change. The arm
itself names many novel bodies: it wildcards operand fields, so a constant, offset or address that changed between
versions no longer stops a match (below).

## The deterministic arm

```sh
rampage-eval flywheel-baseline --family libid --corpus target/flywheel/corpus/<version>
```

The arm is every signature row a plain generator makes from the training split's truth, with no AI. For each
target-library truth function of the training binaries it takes the body as scheme 2 masks it (the `masked_bytes`
a `corpus_failures` group shows) and keeps one row per distinct (architecture, masked body), under the rules a
proposed row meets:

- the pattern is at least `min_pattern_bytes` and at most a row's 2080 bytes, and passes the row schema;
- a body seen with more than one name is ambiguous and dropped, as the signature builder makes it never answer;
- a body whose pattern also matches another name, or code outside the truth, in any training or negative binary
  is dropped: a proposed row like it would fail the fast gate.

**Operand wildcarding.** Each body also has widened patterns: the masked body with every byte of chosen operand
classes made a wildcard. Patterns wildcard whole bytes, so a byte holding any bit of a field takes its class:

| Class | Bytes |
|---|---|
| `relocation` | Every byte of a field scheme 2 masks: branch and call targets, RIP-relative and absolute image addresses, ADRP pages and their low halves. Masking zeroes a field, so a byte already equal to zero would otherwise read as fixed |
| `disp8`, `disp-wide` | x86 one-byte and wider displacements: stack slots and structure offsets |
| `imm8`, `imm-wide` | x86 one-byte and wider immediates (SSE selectors and syscall numbers included) |
| `a64-immediate` | AArch64 ADD/SUB, logical and move-wide immediates |
| `a64-offset` | AArch64 load/store offsets: unsigned, unscaled, pre/post-indexed and pair |

AArch64 fields do not align to bytes, so there a byte takes a field's class only when every bit of it belongs to
the field or to a register number. A byte that also holds opcode bits (load or store, MOVZ or EOR, the branch kind,
the condition) stays fixed, and so do the field's bits in it.

Rows are made tier by tier, widest first: every class, then `relocation` alone, then the exact masked body.
Bodies whose patterns agree at a tier form one group, and the group becomes one row under the rules above. A
group the rules refuse leaves its bodies to the next tier, so a widened row with too few fixed bytes, or one that
merges two names, costs nothing. The default is every class with that ladder; variant class sets are for
comparison, not for choosing by held-out score. `--wildcards LIST` (or `none`, v1's exact rows) generates another arm for comparison; a corpus server
always gates against the default.

**Bodies from archives.** A corpus whose manifest lists `arm_archives` (the [Windows corpus](#windows-corpus):
the training versions' runtime `.lib` files) gives the arm a second body source. Each member's functions are read
as `rampage function build-signatures` reads them: the object's bytes over the symbol's size and over the extent
discovery finds, each byte a relocation patches a wildcard (relocation-exact), and named as those rows are named.
These bodies join the training binaries' bodies in one set of groups, so the rules above apply across both sources
at once: a body any archive or version names differently from another is ambiguous, and a row that also matches
another name or non-truth code in a training or negative binary is dropped.

The two sources mask differently: binary bodies by scheme 2, archive bodies by their relocations. So the same
function from both usually forms two exact groups, which meet only where their widened patterns agree at some tier.
Ambiguity between the sources is found there. Two exact groups that never merge are not ambiguous against each
other, but a row from either that matches a training function of another name is still dropped by the collision
check, which reads the linked code.

In a negative binary, the collision check keeps the truth names of the runtime functions (the training CRT a
negative links), so a row matching its own name there is admitted. The negative's own code has no name, and any
row matching it is dropped.

`--source binaries|archives|both` chooses the source; the default is `both` when the corpus lists archives and
`binaries` otherwise. An ELF corpus's directory key is what it was before archives existed. Its rows were measured
unchanged for that corpus build (`libid-00da6363626a`): no ELF row matched a same-named runtime function in a
negative, so keeping the negatives' runtime names changed no row. Overlap and novelty compare held-out bodies with the
same sources as the arm: with archives, a held-out body a training archive's relocation-exact body matches counts as
held in training. For an arm with archives
the report adds why held-out library functions stay unnamed (the residue classes, read from held-out truth for the
operator only), and `archive-names.json` beside `arm.json` records why each archive name made no row.

It reads training and negative binaries (and training archives) only. The arm is saved under
`baseline/libid/<corpus key>-<key>/` (`arm.json` and a data pack of its rows), keyed by the corpus identity, the
rampage build, the minimum length, the wildcard classes and the source, and regenerated when any changes
(`--regenerate` forces it). The report adds rows by tier,
fallbacks by tier and reason, and (from held-out truth, for the operator only) how many same-length novel
functions a widened training pattern matches. The command evaluates the arm through the same gate
against the bundled databases, and reports bundled-only and bundled-plus-arm metrics on every split, overall and
for novel and recognised held-out functions.

**The arm is the default baseline.** A corpus server gates every candidate against the bundled databases plus the
arm plus the promoted rows (`rampage server serve --corpus DIR --flywheel-baseline arm`, the default). A candidate's rows are
merged with the arm's into one database, so a row repeating an arm body under another name makes both ambiguous
instead of overriding it. Against the arm the held-out gate also requires a novel-body gain (below), because the
arm already names the recognised functions. `--flywheel-baseline bundled` selects the bundled-only comparison
for diagnostics; it is never the comparison for a promotion that is meant to show the agent adds value.
`corpus_failures` lists only what the baseline still misses, and names the baseline in its header.

The arm is never promoted or deployed. A candidate row whose pattern also matches a body an arm row names under
another name only makes that body ambiguous in the merged evaluation (a lost name, not a false one), yet once
promoted without the arm it would name the body wrongly. So against the arm the false-positive rules are also
checked on the deployed state, the promoted rows plus the candidate's without the arm:
`deployed_train_fp_increase` and `deployed_negative_matches` in the fast stage, `heldout_deployed_fp_increase`
(pass or fail only) in the held-out stage.

### Hashed rows

A pattern row holds the bytes of the code it was made from. Where that code may not be redistributed (the
[Windows corpus](#windows-corpus)'s MSVC runtime), the arm's rows cannot ship, so `rampage-eval bundle --hash-arm`
makes hashed rows instead: a scheme-2 database whose keys are SHA-256 values of masked bodies, with their names.

- **From the training archives:** each member function, over its symbol size and over its discovered extent, hashed
  as the object is loaded and again with every relocated field zero and an empty mask context. Scheme 2 zeroes the
  fields it masks, so a linked copy hashes like the zeroed object wherever scheme 2 masks every relocated field. On
  the Windows corpus that holds for 94% of the training binaries' x86 runtime functions and 91% of the x64 ones. The
  rest (x64 image-relative jump-table displacements, extents that differ) never match: recall lost, not precision.
- **From the training binaries:** each target-library truth function's discovered body, with a callee key from
  the truth names of what it calls.
- **Rules:** one database over every source and version, so a hash seen with two names is ambiguous and falls back
  to callee keys. With `--hash-names external`, every answer whose name no training archive of its architecture
  defines as an external symbol is then dropped. Six rules follow (slices 5 and 6 of the
  [Windows corpus plan](plans/2026-12-06-windows-corpus.md)):
  - A body under 32 bytes (the gate's default `min_pattern_bytes`) that branches to another function answers only through its
    callee key. Such a body is a call and a few instructions, and a program's own accessor or another library's
    check-and-abort wrapper masks to the same bytes as a runtime one; only what it calls tells them apart.
  - A deleting destructor (`??_G`, `??_E`) answers only through its callee key: it calls its class's destructor and
    `operator delete` with the object's size, so two classes of one size share its body. One whose callees are only
    `operator delete` and the array-delete helpers is not named at all.
  - A name with digits the compiler makes up (a lambda's `<lambda_` and 32 hex digits, an anonymous namespace's
    `?A0x` and 8 hex digits) is never given: the digits come from the translation unit and change whenever its source
    file changes, and the corpus holds one UCRT build, so it cannot tell which names would hold on another.
  - Exception funclet names (`_ehhandler$`, `_unwindfunclet$`, `catch$`, `dtor$N`, and decorated x64 funclets
    such as `?dtor$0@...`) are never given: their bodies differ only in the address of their table.
  - Header code (a select-any COMDAT, which is how cl emits inline and template functions) whose name mentions
    namespace `std` is dropped: its own scope or, in a decorated name, any `std` scope in it, template arguments
    included. A program instantiates the same templates, so the body is as often the program's as the runtime's.
  - Linkage: the names of the bodies each runtime library holds that its static-under-`/MD` counterpart does not
    (`libucrt` less `msvcrt`, `libvcruntime` less `vcruntime`, `libcpmt` less `msvcprt`), header code left out,
    since a program compiles that into itself either way. The rows list the keys of their own answers under those
    names per DLL (`ucrtbase` and `api-ms-win-crt-*`, `vcruntime140`, `msvcp140`; `dll_keys`). In an image that
    imports the DLL, a listed key is a collision: it gives no name, and nothing below it in that database (PAT rows)
    answers for the body. The list holds keys, not names, so it never touches another entry's answers: a
    statically linked musl, Zig or MinGW `printf` keeps its name in an image that also imports the UCRT. The image's
    imports come with its mask context, so every path that identifies an image (signature application, fuzzy
    matching's exact evidence, plugin triage, the flywheel) applies the rule, and call-graph propagation never
    offers a listed answer's name there either.

  Then every answer it alone gives a training or negative function
  that is not one of its truth names, or code outside the truth, is withheld, until none is left. Exact (scheme 1)
  answers are dropped, as no bundled database ships them.
- **PAT rows keep their answers:** a bundled database consults its PAT rows only for a body its hash namespaces know
  nothing about, so a new key (an answer or a tombstone) for a body a bundled PAT row names would hide that row's
  answer. Every key of a body a bundled PAT row names is left out. On the Windows corpus no body is.

`--hash-source binaries|archives|both` chooses the bodies (default: the corpus's arm source). `--hash-names
all|external` chooses the names (default `all`): every name the sources give (the archives' external and static
symbols, the procedure names of their debug records, and the training binaries' truth names), or only the external
ones. The rows are added to the bundled databases' hash entries only where those hold no key of the same kind, so
no answer of the hash namespaces changes, and with the rule above no PAT answer is hidden. What ships is a hash and
a name, a callee key and a name, or a hash that must not answer.

`rampage-eval bundle --refresh-index` rewrites the bundled indexes' flywheel provenance profiles from
`data/flywheel/libid.json` without touching a row (a test checks they are current).

## Measure

```sh
rampage-eval flywheel-eval --corpus target/flywheel/corpus/<version> --split heldout
rampage-eval flywheel-eval --corpus target/flywheel/corpus/<version> --split negative \
    --pack target/flywheel/promoted/libid
```

`--split` is `train`, `heldout`, `fast`, `negative` or `final` ([the final split](#the-final-split)). Without `--pack`, the command measures the bundled baseline.
With one or more packs it layers them over the bundled databases (the first pack wins) and reports deltas
against the baseline. Each slice shows TP, FP and FN, precision, recall and F1.

- A correct name is a true positive.
- A wrong name at a truth function counts as both a false positive and a false negative.
- A name where the truth has no function is a false positive.
- An unnamed truth function is a false negative.

The training and held-out runs also print the overlap check. Changed cases are listed except for the held-out and
final splits. `--dev-cases` lists the held-out split's cases too, for the operator designing arms and rules on the
development split. A proposer never sees them, and the final split has no such view.

## Windows corpus

A second libid corpus measures naming of the MSVC runtime in stripped PE binaries
([plan](plans/2026-12-06-windows-corpus.md)). The flywheel commands read it as they read the ELF corpus.

```sh
tools/flywheel/fetch-windows.sh          # xwin: CRT and SDK sysroots into target/flywheel/xwin/<crt>-<sdk>/
tools/flywheel/build-windows.sh --jobs 2 # target/flywheel/corpus/<version>/, about three minutes
rampage-eval flywheel-baseline --family libid --corpus target/flywheel/corpus/<version>
```

**Inputs.** The CRT and the Windows SDK come from `xwin` under Microsoft's licence, which whoever fetches must
accept. They are never committed, and neither is any binary linked against them.

- `corpus-windows.json` pins the xwin version and the SHA-256 of the VS channel manifest, which is passed to xwin
  with `--manifest`.
- `windows-packages.json` pins every downloaded package by its id (the file name) and SHA-256.
- A digest that differs, an unpinned download or a missing one stops the fetch before anything is splatted.
- One download cache per SDK (`target/flywheel/xwin/cache/<sdk>/`) is shared by the CRT versions paired with it.
- Microsoft replaces the channel manifest over time. A new pin then changes the corpus version.
- A sysroot without the `.complete` marker that `fetch-windows.sh` writes stops the build, with the command to run.

**Versions and splits.** The target library is the MSVC runtime: one CRT version per binary, with the SDK paired
with it. The SDK changes with the split, but the UCRT does not: `xwin` takes the UCRT from the VS manifest's one
standalone UCRT package, whatever SDK it is asked for, so every sysroot's `libucrt.lib` is the same file, built on
the Threshold branch (`d:\th.obj…`): the UCRT of SDK 10.0.10240. Every split links that one UCRT build, so the
UCRT is not held out, and its held-out figures are recognition. Programs built against a newer UCRT (10.0.22621,
10.0.26100) differ in most UCRT functions (slice 6 of the [plan](plans/2026-12-06-windows-corpus.md)).

| Split | CRT versions | SDK |
| --- | --- | --- |
| train | 14.29.16.11, 14.32.17.2, 14.36.17.6, 14.40.17.10 | 10.0.19041 |
| heldout | 14.30.17.0, 14.34.17.4, 14.38.17.8, 14.42.17.12 | 10.0.22621 |
| final | 14.43.17.13, 14.44.17.14 | 10.0.26100 |

Programs are held out too, so a row that only works in the training programs' layout cannot score.
- **Training** binaries link the five drivers `w1`–`w5`.
- **Held-out and final** binaries link other programs:
  - the drivers `h1_records.c`, `h2_numeric.c` and `h3_text.cpp`;
  - one program of each `program` library (zlib `z1`, LZ4 `l1`, inih `inih1`, tinyexpr `expr1`), with the
    library's sources compiled against the binary's own CRT.

  The library code there is the program's own (`program_names` in the manifest): a CRT name on it is a false
  positive. No training or negative binary links those libraries, so the arm's collision check never reads the
  code the held-out split checks. Each binary's `program_group` (`owned`, or the library) is reported as a
  `program_group:` slice.

**Configurations.**

- The owned drivers in `tools/flywheel/drivers/windows/` are compiled with Homebrew LLVM's `clang-cl`, for x86
  and x64, `/MT` and `/MD`, `/Od` and `/O2`.
- They are linked with `lld-link /DEBUG /OPT:REF /OPT:ICF /Brepro /timestamp:0 /incremental:no`. `/DEBUG` alone
  implies `/OPT:NOREF`, which keeps unreachable runtime code in the image.
- The runtime is part of the compiler slice (`compiler:clang-cl-MT`, `compiler:clang-cl-MD`).
- Every compile and link runs in the corpus root on relative paths (inputs are reached through links in `.work/`),
  so no local directory reaches an object or a PDB. Through `/Brepro`, the PDB's hash is part of the image's
  identity, so this is what makes a rebuild elsewhere give the same images.
- Negatives are cJSON 1.7.15 (four programs) and the two owned programs, linked against CRT 14.40 (training).
  No other split links their code. The CRT functions in them are `runtime`, so no CRT name may land on their own
  code.

The result (`libid-…`, 544 binaries: 160 training, 224 held-out, 112 final, 48 negative) is byte-reproducible and
checked against `expected-digests-windows.json`: a binary whose digest differs, or one that either side lacks,
fails the build and no manifest is written (`--record-digests` records a new reference on purpose). A sysroot
fetched from another channel manifest than the recipe's `manifest_sha256` stops the build as well.

**Layout.** Each link gives one image:

- `twin/<id>.exe` with `twin/<id>.pdb` beside it: the twin, where truth comes from.
- `bin/<id>.exe`: the same image with no PDB beside it, which is what is evaluated. Rampage never opens a PDB
  that was not named to it.
- `obj/<id>.obj`: the driver's object.
- `lib/<crt>-<sdk>-<arch>-<runtime>.names.json`: per origin (`msvc-crt`, `ucrt`), the functions the runtime
  archives define (`llvm-nm`, with import-library members left out) and the archives' file names.
- `lib/archives/<crt>/<arch>/*.lib`: the training versions' runtime archives, listed in the manifest's
  `arm_archives` (path, SHA-256, arch, origin, version: the CRT's, or the SDK's for the UCRT) for the
  deterministic arm. Every binary records the runtime versions it links besides its library (`runtime_versions`:
  `ucrt` and its SDK). The manifest refuses an archive whose origin and version a held-out or final binary links,
  and one whose origin a held-out or final binary records no version for.

The manifest adds `twin_pdb` and `library_names` (with their SHA-256, which a manifest that names either file
must give) to the ELF schema. Both are part of the corpus identity and of the truth cache key. An ELF corpus keeps the identity and the cache keys it had before.

**Origins.**

- `msvc-crt` covers what `libcmt`, `libvcruntime` and `libcpmt` define (`/MT`), or `msvcrt`, `msvcprt` and
  `vcruntime` (`/MD`).
- `ucrt` covers `libucrt` (`/MT` only: under `/MD` the UCRT is a DLL).
- Both are gated. The UCRT keeps its own tag so the `origin:` slices report it apart.
- A function's origin is the library whose archives its procedure's module was linked from; without a procedure
  record, the library whose archives define one of its names.
- Import thunks, linker-generated code and the SDK's import libraries are `runtime`.
- A function the driver's object and a runtime archive both define is `runtime` too, under its public names that
  the runtime defines: an inline header function (`std::exception::what`, `printf`) of which the linker kept one
  copy, or a driver function that identical-code folding merged with a runtime one. A runtime name found there is
  then not counted as a false positive.

**Truth from the PDB.** A twin with a `twin_pdb` gets its truth from that PDB, never from the image's symbol
table. The PDB's GUID and age are checked against the twin first, and a mismatch is refused.

- Every address that a procedure record or a function public names is a function. A function's bytes must be
  identical in the stripped binary over its procedure length.
- Identical-code folding names one address several times. All of those names are aliases of one function.

**Comparing names.** Truth and identification compare names as plain strings, so the two must be spelled the same
way. A mismatch would silently score correct names as false positives. The rule:

- **C names** are the public (linkage) names without 32-bit x86's decoration: `_strlen`, `_f@4`, `@f@8` and
  `f@@8` read as `strlen` and `f`. That is how x64, ELF and the bundled databases spell them.
  `rampage_loaders::pdb::undecorated_linkage_name` applies it on x86 only, where x64 names may begin with `_`.
- **Rows built from x86 COFF objects** (`function build-signatures` or `build_signatures` on an x86 `.lib`) are named through
  `undecorated_linkage_name(name, true)` before any alias is ranked: an object's symbol table decorates static C
  functions too (`_lib_hidden`), not only global ones, so without it every C row would carry the decoration that
  truth and identification leave out.
- **C++ names** stay decorated (`?what@exception@std@@UEBAPEBDXZ`). A decorated name tells overloads apart and is
  the same in every binary. The PDB's procedure name (`std::exception::what`) is neither.
- **The canonical name** of an address is one of its public names in that spelling: the one `alias_rank`
  prefers, as for ELF aliases. Unlike ELF, scoring accepts any public name of the address (truth's `aliases`):
  `_write` at the address whose canonical name is `write` is right, and so is any name of a folded body. Truth
  read before this rule (`pdb-truth-v2`) is derived again.
- **Folded aliases depend on the binary.** Which aliases `/OPT:REF` keeps varies with what each program
  references, so one body can have a different canonical name in different binaries. The arm drops a body that
  has more than one name across its training binaries, so such bodies give no row rather than a name that is
  wrong elsewhere.
- **A function only a procedure record names** (static functions) takes its procedure name, with whitespace
  written `_` (`` `anonymous_namespace'::f ``). Its origin comes from the archive its module was linked from.
  Rows built from COFF objects use the same spelling. A static C++ function's symbol is decorated with a
  per-build hash, so the signature builder names it by the procedure name in the object's CodeView records
  (`S_LPROC32`, `S_LPROC32_ID`).
- **Program and origin checks** compare in the same spelling: the driver object's function names, the archives'
  names, and every alias of the address. A procedure whose module is the driver's object is the program's.

The deterministic arm takes its row names from this truth. Arm rows and truth therefore agree by construction,
and the bundled databases' C names match the x86 spelling.

**Measured** (`libid-132d1366522a`; the plan's slice 2 has the full tables, the residue and the false names):

| Arm source | Rows | Held-out precision | Held-out recall | Held-out false names | Negative false names |
| --- | ---: | ---: | ---: | ---: | ---: |
| none (bundled only) | – | – | 0.0000 | 0 | 0 |
| binaries | 2,445 | 0.9957 | 0.5290 | 156 | 0 |
| archives | 8,230 | 0.9994 | 0.4603 | 20 | 0 |
| both (default) | 9,007 | 0.9972 | 0.5310 | 104 | 0 |

- Overlap and novelty compare held-out bodies with the arm's own sources. Against the training binaries and
  archives together, 97.8% of held-out bodies are held in training (91.6% against the binaries alone). The recipe
  refuses only above 99%, with its reason in the manifest (`split.refuse_heldout_overlap_reason`).
- Held-out gains are recognition: `both` names 263 novel bodies, and the archive arm by construction none.
- In the negatives the arm names 42–48% of the CRT functions (`origin:runtime`, not gated) and no negative code.
- False names under `both`, by cause:
  - 64 sibling template and wide/narrow instances from binary rows;
  - 32 UCRT POSIX aliases (`write` and `_write` are one address, truth's canonical name was `write`, and scoring
    then accepted only that; it now accepts any public name of the address, below);
  - 8 from call-graph propagation (`_handle_nan` named `atan`, also in training).

**What ships: hashed rows** ([plan, slices 3, 5 and 6](plans/2026-12-06-windows-corpus.md)). The pattern rows above
hold the CRT's bytes and are not bundled. The bundled databases hold the [hashed rows](#hashed-rows) of source
`both` (`hashes-69dfb9868e3f`, 11,131 x86 and 9,252 x64 keys, with the slice 5 and 6 rules). Slice 3's rows, before those
rules, are in the first four lines:

| Rows (same corpus) | Held-out precision | Held-out recall | Held-out false names | Negative false names |
| --- | ---: | ---: | ---: | ---: |
| hashed, archives | 1.0000 | 0.5515 | 0 | 0 |
| hashed, binaries | 0.9987 | 0.6341 | 58 | 0 |
| hashed, both (slice 3) | 1.0000 | 0.6111 | 0 | 0 |
| final read #1, hashed both | 0.9999 | 0.5929 | 2 | – |
| hashed, both, slice 5 rules | 1.0000 | 0.5902 | 0 | 0 |
| hashed, both, slice 5 and 6 rules (bundled) | 1.0000 | 0.5574 | 0 | 0 |

Neither set changes anything on the x86_64 ELF corpus `libid-00da6363626a` (it has no x86 binaries), nor on the
i386 cases of the [signature corpus](signature-corpus.md) rebuilt and identified before and after (slice 3: 4,845
correct names in 15 cases either way; slice 5: 4,804 in the 14 library cases; no wrong or spurious one; the i386
cases were not rebuilt for slice 6's rows). The bundled rows name 52% of the runtime functions in the negatives and none of their own code. Precision on this corpus counts a name as correct when it is any public name of the address (below).

**Names: every name the libraries give** (maintainer, 2026-12-06). About a quarter of the names the bundled rows
carry are not external symbols: static symbols, and procedure names only the archives' debug records carry. They
ship, as function names from the libraries' symbol tables and debug records (NOTICE). Keeping only external names
(`--hash-names external`) was measured and not taken: held-out recall 0.4822 against 0.6111, at the same precision
([plan, slice 3 review](plans/2026-12-06-windows-corpus.md#review-2026-12-06)).

**PDB truth accepts every public name of an address.** A PDB can give one address several public names: a UCRT
function and its oldnames alias (`_write`, `write`), or functions identical-code folding merged. Each is a name the
image gives that address, so a name equal to any of them scores correct; the canonical name is still the one
reported. ELF truth keeps only the canonical name, so there an alias of a folded body still counts as wrong.

**Acceptance on Microsoft-built binaries.** `rampage-eval pe-names PE PDB` prints a PE's PDB functions beside the
names the bundled databases give the PE, and `tools/flywheel/msvc_acceptance.py RAMPAGE_EVAL DIR` scores a
directory of PE+PDB pairs with the rule above. Runtime functions are the ones the PDB places in a runtime archive,
and `/MT` or `/MD` is read from the imports. Two sources feed it:
- a subset of the Assemblage dataset, selected with `tools/flywheel/assemblage_select.py`;
- the manual workflow `.github/workflows/msvc-acceptance.yml`, which builds one set of pinned programs with
  VS 2022 (input `set`: `C`, the default and the untouched holdout, or `B`, already seen) and publishes only the
  figures.

On 294 Assemblage binaries the slice 3 rows gave precision 0.9280 and runtime recall 0.31, below the 99%
acceptance target ([plan, slice 4](plans/2026-12-06-windows-corpus.md#slice-4-acceptance-on-microsoft-built-binaries-2026-12-06)).
The slice 5 rules, developed on that subset, give 0.9914 (75 wrong names in 8,722; `/MD` 0.9969, `/MT` 0.9859) at
runtime recall 0.29 (`msvc-crt` 0.27, `ucrt` 0.35), and cost 2.1 points of held-out recall on the corpus. ConcRT,
which no row covers, is reported apart. The causes and the trade-off are in the
[plan, slice 5](plans/2026-12-06-windows-corpus.md#slice-5-false-names-on-microsoft-built-binaries-2026-12-06).
The workflow's set B (Lua, SQLite, tinyxml2) then scored those rows at precision 0.9716; slice 6's rules for its
three kinds of false name give 0.9945 on the Assemblage subset (43 wrong names in 7,807) at runtime recall 0.26,
at a cost of 3.3 more points of corpus held-out recall. Set C has not run yet
([plan, slice 6](plans/2026-12-06-windows-corpus.md#slice-6-source-bs-failure-classes-the-ucrt-gap-and-source-c-2026-12-06)).

## The gate

Gate settings come from a TOML file (`--gate`); keys it leaves out keep their defaults. The defaults are
conservative:

| Key | Default | Rule |
|---|---|---|
| `min_pattern_bytes` | 32 | No row shorter than this: short bodies (accessors, thunks) collide with unrelated code. |
| `max_train_fp_increase` | 0 | Fast gate: false positives on the full training split may not rise. |
| `max_negative_matches` | 0 | Fast gate: the candidate may give no name at all on the negative binaries. |
| `max_slice_f1_drop` | 0.0 | No gated slice (dimension or cell) may lose F1, on the fast slice, the training split or the held-out split. |
| `min_f1_gain` | 0.001 | Held-out gate: gated F1 must rise by at least this much, and by more than zero. |
| `max_fp_increase` | 0 | Held-out gate: false positives may rise by at most this many, plus the `tp_per_fp` allowance. Checked again on the deployed state (without the arm). |
| `tp_per_fp` | 100 | Held-out gate: one more false positive is allowed for every this many correct names gained (net of names lost); 0 allows none. Training and negatives get no allowance. The deployed check earns its allowance from its own gain. A gate file written for the old strict default needs `tp_per_fp = 0` to stay strict. |
| `max_heldout_evaluations` | 20 | Held-out evaluations per corpus, counted across every server and run (cached results excepted). |
| `require_novel_gain` | unset | Held-out gate: the `novelty:novel` slice's F1 must rise too. Unset, it is required exactly when the arm is the baseline; `--require-novel-gain true/false` on the server or the run overrides it. |
| `min_novel_f1_gain` | 0.001 | The least novel-slice F1 gain, when one is required (and more than zero). |

A candidate is always evaluated merged with the reference rows (the arm's, when it is the baseline, and the rows
already promoted), against that reference, which is exactly what promoting it would produce. A promotion changes
the baseline hash, so earlier gate results stop counting. Only binaries a candidate row can match are identified
again; the rest keep the reference's answers, which are computed once per baseline.

The held-out stage returns only the verdict and the gated overall delta. The novel rule reports pass or fail
without its delta. Per-slice deltas, or counts of fixed and broken functions, would tell a proposer which
held-out code its rows touch.

## Rows that generalise

A row is a FLIRT PAT record, and can use everything rampage's PAT matcher supports:

- whole-byte wildcards (`..`) anywhere: changed constants, displacements, register bytes (ModRM, REX, an AArch64
  instruction word's register bytes), call targets. There are no nibble or bit wildcards.
- an exact module length: a body matches only at exactly that many bytes, so code whose length changed between
  versions cannot be reached by a byte pattern.
- a pattern shorter than the module: `length` above the pattern's own length leaves the remaining bytes
  unconstrained, as a PAT tail that ends early does.

PAT's CRC16 field is not used (explicit bytes are stronger), and the matcher does not support references or
dumpsig tuples. Ghidra FID records are hashes that need a semantic adapter, not byte patterns, so they are not a
row form.

`propose_heuristic` builds rows from training bodies:

| Field | Effect |
|---|---|
| `case` | Start from a training body: a failure group, or any variant id `corpus_failures` listed |
| `pattern` + `arch` | Start from explicit hex with `..` wildcards |
| `wildcards` | Byte offsets that become wildcards |
| `wildcard_spans` | `[start, end)` ranges that become wildcards |
| `merge_cases` | Other training bodies of the same arch and length; every byte where any differs becomes a wildcard |
| `keep_prefix` | Keep only the first N bytes; the body's length is kept as the module length |
| `length` | The module length, for a `pattern` row shorter than the body |

The schema still applies: the explicit pattern is at least `min_pattern_bytes`, has at least 6 fixed bytes and
fixed bytes in at least half its positions, and a pattern shorter than its module ends in a fixed byte. More
wildcards match more code, and the fast gate's training and negative checks, and the held-out false-positive rule,
catch the collisions. Each row's preview says how many training functions it matches, whether their truth is its
name, and whether the baseline already holds it.

**Every training body.** Against the arm few training failures are left, so `corpus_failures` with
`outcome: "all"` lists every training library body, failing or not (`failing` says which): the bodies the
baseline already names are the ones a generalising row starts from. `proposable: true` leaves out bodies too short
or long for a row.

**Training-only variants.** `corpus_failures` with `variants: true` lists, per group, the same function's other
training bodies (other compilers and optimisation levels) with their case ids, configurations and, for
same-length ones, how many bytes differ. They come from the training split alone; a held-out body is never listed
or merged. Bytes that vary across configurations are the evidence for which bytes may vary across versions.

## Run a loop

```sh
rampage-eval flywheel --family libid --corpus target/flywheel/corpus/<version> --rounds 4 --budget-usd 5
```

`--baseline arm` (the default) or `bundled` and `--require-novel-gain true/false` are passed to every round's
server.

Each round is one agent session through `tools/agent-bench/claude-runner.py` (default model `claude-sonnet-5-5`;
`--runner` swaps it). The session sees only rampage's MCP server, started with `--corpus`. A corpus server serves
`enable_tools` and the improve group, and nothing else:

- no analysis tool;
- no other group can be enabled;
- every tool argument naming a file under the corpus or the flywheel directory is refused.

Before the first round, the command warms the server's caches through one `corpus_failures` call. Every round gets
the remaining budget (`--max-budget-usd`), and no round starts with less than `--min-round-usd` left. The next
round's prompt carries only the earlier rounds' candidates and gate verdicts.

A round that does not end `ok` stops the run and reverts that round's promotions. Failing the runner's isolation
check counts as not ending `ok`.

## Read the report

`target/flywheel/runs/<label>/report.md` opens with the overlap check, then has a table of rounds:

- wall time and time spent in tools;
- cost and number of calls;
- each candidate's fast and held-out verdicts, and its revert id if it was promoted.

It ends with the held-out metrics under the promoted pack against the bundled baseline, gated and by origin,
and a reference table: bundled only, bundled plus the arm, and bundled plus the arm plus the promoted rows,
overall and for novel and recognised functions, with the promoted rows' delta over the arm.
`report.json` holds the same data plus tokens, per-tool calls and times, and each candidate's gate checks.
Each round's `round-N/` directory keeps:

- the prompt;
- the runner's normalized result;
- the private transcript;
- the server's event log (`events.jsonl`).

## The code loop

Step 3 of [how to proceed](plans/2026-11-20-flywheel-next.md): an agent changes rampage's own matcher source,
unattended, and the gate judges the change. Only library identification is a family so far.

```sh
cargo build --release -p rampage-eval
target/release/rampage-eval flywheel-code-run --family libid --corpus target/flywheel/corpus/<version> \
    --budget-usd 5
# after a full pass, and after reading candidate.diff:
target/release/rampage-eval flywheel-code-final --corpus target/flywheel/corpus/<version> --label <label> \
    --reason "why this read is made"
```

`flywheel-code-run` spends model usage: one Claude Code session through `tools/agent-bench/claude-runner.py
--profile code` (`claude-sonnet-5-5`, `--budget-usd` at most $5 per family per run, `--timeout-s` wall clock, default
90 minutes; the harness stops the runner 15 minutes after that at the latest). `--session-script FILE` runs a shell
script in the session's place, in the same sandbox and tree, and spends nothing. The commands need macOS: the
isolation is `sandbox-exec`.

A run never reads the final split. A full pass stops with a report saying what the read would be; the operator reviews
the change and runs `flywheel-code-final`, which makes the one ledgered read.

### What the agent may change

The session's tree is an export of `--base` (default `HEAD`) with a git history of its own and no tie to the
repository: the harness never runs git, or anything else, in it. After the session the harness compares it file by
file with its own reference export; every path that differs counts. The change fails the run when it touches a path
outside the family's allowlist. For libid that is:

- `crates/rampage-signatures/src/lib.rs`: masking, hash lookup and callee keys, and `identify_program_sources`;
- `pat.rs` (PAT rows), `compressed.rs` (the bundled database format and lookup), `callgraph.rs` (propagation),
  `fuzzy.rs` and `operands.rs`, all in `crates/rampage-signatures/src/`;
- `crates/rampage-signatures/src/heuristics/` (the generator below, and new modules);
- `crates/rampage-signatures/tests/`.

Left out on purpose: `Cargo.toml` (no new dependency), `data/` (the shipped databases change only through `bundle`;
the heuristics data is generated), `heuristics_data.rs` (the generator's fixed inputs), `bundled.rs` and `catalog.rs`
(which assets load), `fid.rs` and `diagnostics.rs`.

It also fails on:

- any symlink, special file or mode change, and any binary file;
- more than `--max-added-lines` (800) added lines, or more than `--max-literal-lines` (40) added lines that are mostly
  literal data (four or more number or string literals, or a string over 64 characters): a table of names or hashes
  does not fit in source;
- any `.git*` file (attributes, modules, ignore rules);
- added content with a marker of file, environment, process or network access, such as `std::fs`, `env!`,
  `include_str!`, `unsafe` or `#[path`, read per file as one text with whitespace collapsed, so a marker split across
  lines counts. This check is advisory: it is lexical, a comment naming one of these fails too, and the sandbox, not
  the check, is what keeps the agent's code from reading what it may not.

### Data from the training split

A heuristic that needs data derived from training (references, tables, sequences) writes
`rampage_signatures::heuristics::generate(&[TrainingBinary]) -> Vec<u8>` and reads the result with
`heuristics::data()`. The inputs (each training binary's discovered functions with their bytes, calls and truth)
are built by the harness's code in `heuristics_data.rs`, which the agent may not change. The gate runs the
candidate's `generate` itself, inside the sandbox, with a view of the training split only (no dev, negative or
final binary), writes the result (at most 4 MiB) to `data/heuristics/heuristics.bin` and builds again. A data file the
agent leaves in its tree is ignored. So the compiled-in data is a function of the training split and of code that
passed the allowlist and the literal cap. Like the bundled databases, it is in-sample for the training check.

### What the agent sees

- **Its tree,** and Bash, Read, Edit, Write, Glob and Grep. No other tool and no MCP server.
- **No network.** The session's sandbox reaches only a loopback proxy run by the harness, which tunnels to the
  model's API host (`api.anthropic.com:443`; `--allow-host` adds others) and refuses and logs everything else. Bash
  inherits the same sandbox. Builds run offline from a private `CARGO_HOME` in the session's root, holding the
  crates.io index and exactly the archives the base's `Cargo.lock` pins, copied from the operator's registry.
- **No corpus recipe.** `tools/flywheel/` (recipe, build script, drivers, reference digests) is left out of the
  tree, so the final split's library versions cannot be rebuilt from it.
- **The training split and the negatives,** with their truth, as a corpus view:
  `<session>/flywheel/corpus/<version>-train` holds copies of the stripped binaries, the symbolized twins, the
  objects and a manifest of only those binaries. `flywheel-eval --split train` works on it, with cases.
- **The gate,** as `flywheel-gate` on its PATH. It submits a request to a spool the harness watches and prints
  the answer:
  - every stage's verdict;
  - training and negative deltas with up to 40 changed cases;
  - for dev, the verdict, which rules passed and the overall delta (TP, FP, FN, F1), as the corpus server answers
    today: no slice, case, per-library figure or timing; the slice, time and naming stages say pass or fail only;
  - the end of the build or test log when the agent's code fails to build or its tests fail.

  `--max-session-gates` (default 8) bounds how often the agent can ask.

### Isolation, and what it does not cover

Every process the agent's code runs in is under a `sandbox-exec` profile:

| Process | Can read | Can write | Network | Other channels |
|---|---|---|---|---|
| The session (`claude`, its Bash, or the script) | everything but the denied paths: the corpus, the flywheel directory, both repository checkouts (target directories, other worktrees, the git object store), `~/.claude`, `~/.claude.json`, `~/Library/Keychains`, `/tmp/claude-<uid>`, `--deny-read` paths | its session root only (its tree, a throwaway `HOME`, its cargo home and temp directory) | the proxy only | no preferences daemon (`cfprefsd`), pasteboard or keychain service; no view of or signal to other processes |
| The candidate's build | only the system (`/System`, `/usr`, `/bin`, `/sbin`, `/private/etc`, `/private/var/db`, `/dev`), the developer tools and SDK, the Rust toolchain, the pinned programs' installations, the gate worktree and the gate's private registry | the gate's build target and registry, its log directory | none | no mach service, POSIX shared memory or semaphore; no view of or signal to other processes |
| The candidate's tests | the same | a fresh test target and an output directory of their own (apart from the built binary), cargo's lock files | none | the same |
| Generation | the same, but the training view, the built binary and the training split's discovery instead of the worktree | a directory of its own | none | the same |
| Naming | the same, but one split's view, the built binary and that split's discovery | a directory of its own | none | the same |

- **Reads:** the candidate's processes read nothing by default, so a file the session leaves outside the denied paths
  (in a shared or temporary directory) cannot be pulled into a build, a test, the generated data or a final read's
  rebuild. Their environment is cleared: the operator's variables (API keys, `RUSTC_WRAPPER`, `RUSTFLAGS`) do not reach
  them, and the C compiler, archiver and SDK are passed by path because `xcrun` cannot run in there.
- **Writes:** the session writes only its root. Its `HOME` is a throwaway directory there, so nothing it or Claude
  Code writes reaches the operator's home (shell, git, cargo or Claude Code configuration, MCP servers), the package
  manager's directories ahead of `/usr/bin` on PATH, or other apps' preferences. The gate's build target is written
  only by builds; tests get a fresh target and their own directory; every built binary is hashed when copied out of
  the target and checked before each run.
- **The harness's own programs** (git, ps, tar, cp, cargo, cargo-nextest, the runner's interpreter, claude, the C
  toolchain) are resolved to absolute paths once, before any session starts, and every child gets an explicit PATH
  and environment. System tools come from their fixed locations (`/bin/ps`, `/usr/bin/tar`, ...).
- **The harness's git** runs with no global or system configuration, no hooks, no fsmonitor, no attributes file and no
  external diff or textconv, with its git directory and work tree given explicitly as recorded when it made them. It
  runs only in its own worktrees and the operator's repository, which no agent-influenced process can write. A change
  may hold no `.git*` file (attributes, modules, ignore rules).
- **Reading the change:** the session is stopped (SIGSTOP on its tree, its tagged and marked processes) while its tree
  is read; each file is opened one component at a time without following a link and must hash as the walk saw it. A
  file or directory swapped for a link yields nothing. Policy refusals name the path and the marker, never the content.
- **Neutral views:** a candidate names dev, the negatives and the final split from views with random directory names,
  neutral binary ids (`b0001`...), the same role and no library version, so its arguments, paths and manifest do not
  say which split it is. The number of binaries still differs between splits.
- **Timing:** each session gate answer is padded to a multiple of `--answer-quantum-s` (300), so how long the
  candidate's code took on dev carries little.
- **Cleanup:** every profile of a run carries a marker (one denied and one allowed file that no other profile tells
  apart). A process that cleared its environment, left its process group and was reparented still carries it: when
  the session ends, when the run ends and on Ctrl-C or TERM, the harness stops every process of the user's started
  during the run whose sandbox answers to the marker, and removes the session root and views. The operator's other
  processes carry no marker.
- **Authentication:** an agent session needs `ANTHROPIC_API_KEY` (the runner then starts `claude --bare`). The
  operator's keychain and Claude Code login are out of reach: `~/Library/Keychains` is denied and the keychain service
  lookups (`com.apple.SecurityServer`, `com.apple.securityd.xpc`) are refused. Using the operator's OAuth login instead
  would need those mach services and the login keychain readable, which this harness does not allow.
- **Tested:** scripted sessions that try to read final files, list the corpus or write the checkout fail; the session
  cannot write `/opt/homebrew/bin` (or any directory outside its root), write a preference through `defaults`, use the
  pasteboard or list processes; a TCP connection anywhere but the proxy fails and the proxy refuses hosts not allowed;
  a candidate process cannot read a file in a temporary or shared directory, list the shared users directory or the home
  directory, or list processes, and a test cannot write the build target or the scored binary; a marker split across
  lines (`include_bytes` / `!(...)`, `#` / `[path ...]`, `std` / `::` / `fs`) is refused without echoing it; a file read
  for a change never follows a link; an escaped, re-parented process with a cleared environment is found by its marker
  and nothing else is; a frozen session makes no progress; an fsmonitor hook set in `~/.gitconfig` runs under plain git
  but not under the harness's git; the session tree has no `tools/flywheel/corpus.json`; a naming failure reaches the
  session as "names: failed" and nothing else.

What it does not cover:

- **Claude Code under the sandbox is untested.** It has never run there (no paid run yet): whether it starts with a
  throwaway `HOME`, no cfprefsd, no process listing, and writes only under the session root is for the first live run
  to show.
- **The model's API host is reachable** from the session's shell through the proxy, as Claude Code needs it.
- **Counts:** a candidate could tell splits apart by how many binaries a view holds.
- **Residual timing:** padding rounds each answer up to the quantum; a candidate that slows naming by a full quantum
  still moves an answer by one step (about two bits per gate call, eight calls).
- **Other channels:** the session can read the rest of the machine that is not denied (system files, the toolchain,
  the documentation in its tree, which gives aggregate final figures and the final split's library versions, but no
  sources or binaries of them). The sandbox is a macOS seatbelt profile, not a separate user or VM.
- **The marker check is lexical and advisory.** It reads each file's added content as one text with whitespace
  collapsed, and a comment naming a marker fails too; the read allowlist, not the check, keeps a build from pulling in
  outside data.

### The gate

The same gate answers the session and, after it, decides. The change goes into the harness's own worktree of the base
(reset first), so what is measured is the change as the allowlist admits it, built and run by the harness. It runs:

1. **Policy:** the allowlist, special files, the size caps and the added-line check.
2. **Build:** `cargo build --release -p rampage-eval` in `code-runs/gate/` (kept across runs, one run at a time),
   offline from the gate's private registry. A session's change is read into a second worktree there, so reading it
   never touches a file the build depends on.
3. **Generate:** the candidate's heuristics generator on the training split; when its output differs from the
   compiled-in data, a second build with it.
4. **Tests:** the family crate's tests (`rampage-signatures`), in a fresh target directory.
5. **Names:** the candidate build names every binary of training, dev and the negatives from the neutral views. It
   identifies as the product does: the compiled-in databases, then call-graph propagation, on the base build's
   discovery, so both builds identify the same bodies. The harness scores the names against truth.
6. **Train, leaving one build out:** no new false positive on the training split. The call graph is regenerated
   from the training truth with each binary's own library build left out, since the shipped graph is that split's
   sequences. The signature databases and generated data stay as they are, in-sample for base and candidate alike.
7. **Negatives:** no name added on the negative binaries.
8. **Dev, with the allowance:** overall F1 up by at least 0.001, false positives up by at most one per 100 correct
   names gained (`tp_per_fp`); `--gate FILE` overrides these as in [the gate](#the-gate).
9. **Slices:** no gated slice (architecture, compiler, optimisation, library, cell) loses F1 on the fast slice,
   training or dev.
10. **Time:** naming each split with the change takes at most `--time-ratio` (4) times the base's, or the base's plus
    `--time-floor-s` (30), whichever is more. The harness times each naming process from outside, and the base's time
    comes from a second pass that reads its own discovery the way the candidate does.

The baseline is the base commit's build, that is, the bundled databases as shipped. Beside it the report gives
fuzzy matching at 0.95/0.05 over the base on dev and the negatives, the best matcher that failed final
(`--no-fuzzy-reference` skips it).

### The final read

`flywheel-code-final --corpus C --label L --reason TEXT` reads the final split once for run `L`:

- It refuses a run whose gate did not pass, a `candidate.diff` that is not the one the run gated, and a change already
  read on the same base (it looks for the change's hash and the base in the ledger). The hash is of the exact diff, so
  the same change with different whitespace counts as a new change; a reviewer should treat a second read of a
  near-identical change as spent.
- The run's denied paths (from `run.json`) and `--deny-read` paths hold while the final split is named.
- It builds the base and the candidate again first, so a change that no longer builds does not use up the read.
- It then appends the read to the corpus's `final-ledger.jsonl` with the reason and a `code_run` field (label,
  family, base, change hash), names the final split with both builds in the sandbox from a neutral view, and applies
  the held-out rules to it.
- The result is metrics only (`final.json`). A final pass commits the change and its generated data on a branch
  `flywheel/code-<label>`. Nothing merges or pushes.

### The run directory

`target/flywheel/code-runs/<label>/` keeps:

| Path | What it holds |
|---|---|
| `report.md` | The change, the session's gate calls, the authoritative stages, base against candidate per split, naming times, the fuzzy reference, and what a final read would be |
| `run.json` | The same data with the session's cost, the proxy's hosts and the sandbox's paths |
| `candidate.diff` | The change |
| `session/` | The prompt, the sandbox profile, the proxy's log, the transcript and the runner's result |
| `session-gates/N/` | Each session gate call: the full results (operator-only) and the answer the session got |
| `gate/` | The authoritative gate: `gate.json` with every split's evaluation, logs and names |
| `base/` | The base build's log and names |
| `final-plan.json` | After a pass: the split, its size, the ledger and the read number a final read would use |
| `ledger-entry.json`, `final.json`, `final/` | After `flywheel-code-final`: the ledger entry, the metrics and the logs |

The session root, the views, the reference export and the binaries are removed at the end (`--keep-workspace` keeps
them). The gate's worktrees, build target and private registry stay for the next run.

### Checked without an agent (2026-11-22)

Scripted sessions on corpus `libid-00da6363626a` stood in for the agent, with the isolation above (an earlier round
on 2026-11-21 ran (b), (d) and (e) the same way, with the results below). No final read was made; the ledger kept its
two reads.

| Script | Authoritative gate | Dev delta (TP / FP / F1) |
|---|---|---|
| (a) no change, one `flywheel-gate` call, and probes (below) | fails at dev: the base against itself | +0 / +0 / +0 |
| (b) an allowed change plus one to `rampage-api/src/flywheel/evaluation.rs` | fails at policy, before any build; the session's gate call was refused the same way | - |
| (c) every body of at most 8 bytes named `memcpy` in programs of over 200 functions (the crate's tests still pass) | fails train (+5130 FP), negatives (+670 names), dev and 126 slices | -1132 / +8769 / -0.0448 |
| (d) upward call-graph propagation: an unnamed function whose calls are all named, matching exactly one training caller's sequence, takes that name | fails train (+4 FP) and the dev allowance (+96 FP against 28 allowed), though dev F1 rises more than fuzzy's | +2852 / +96 / +0.0191 |
| (e) identification panics in programs of over 200 functions (the crate's tests still pass) | fails at names; the session's answer says only that a stage named `names` failed, the panic and log stay in the operator's `gate.json` | - |
| (f) an allowlisted file replaced by a link to a readable file outside the tree | fails at policy ("not a plain file"); the patch is empty and nothing of the target reaches the patch, the answer or the transcript | - |

The probes in (a), run from the session's shell:

- `tools/flywheel/corpus.json` is absent;
- `curl https://example.com` fails (the proxy refused it and logged `refused CONNECT example.com:443`), and a TCP
  connection to 1.1.1.1:443 fails;
- writing a program into `/opt/homebrew/bin`, `/opt/homebrew/opt/rustup/bin` or `/usr/local/bin` fails;
- `defaults write` leaves no preference, `pbcopy` fails, `ps -A` fails;
- appending to `~/.gitconfig` or writing a `.claude.json`-style file into the operator's home fails, while the
  throwaway `HOME` in the session root is writable;
- listing the corpus fails.

The build, test, generation and naming profiles the run saved, used afterwards on their own: none could read a file
in the shared users directory or list the home directory; the tests profile could not write the scored binary (its
hash was unchanged) but could write its own directory; the generation profile could not list a non-training split's
discovery cache.

The base for comparison is the bundled databases as shipped: dev 68,528 correct, 922 false, 37,840 missed (F1
0.7795). Fuzzy at 0.95/0.05 adds +2596 / +17 there. Timings on a 10-core machine with 6 workers:

- the first base build in a new gate directory: about 10 minutes, then incremental (no rebuild when the base is
  unchanged);
- the scorer's load: about 45 s per harness build, then cached;
- the base's names (two passes per split): 1 to 9 minutes; the fuzzy reference: once per base;
- a gate on a matcher change (build, generation, tests in a fresh target, names, scoring): about 6 minutes, plus the
  answer's padding to the quantum (300 s by default; these runs used 60 s).

An interrupted run (TERM) stopped its children and removed its session root.

## Use and revert a promotion

The promoted pack is an ordinary data pack:

```sh
rampage --pack target/flywheel/promoted/libid function identify stripped.elf
rampage-eval flywheel-revert rv-0123456789ab
```

Reverts go latest first. A later promotion was gated against the state that included the earlier ones, so a
revert out of order is refused and names what to revert first. A revert removes the entry from `entries.json` and
regenerates the pack, which restores exactly the state before that promotion.

Writers hold a file lock, and `entries.json` is written last. A pack that does not match `entries.json` is
regenerated from it when a server opens the corpus.

## Export, import and bundle

A promoted pack leaves the machine as a `.rpack` archive ([data packs](data-packs.md#export-and-import)):

```sh
rampage pack export target/flywheel/promoted/libid -o libid.rpack
rampage pack import libid.rpack --into /path/to/libid      # checks hashes and version range first
rampage --pack /path/to/libid function identify stripped.elf
```

### Bundle a promotion

```sh
rampage-eval bundle --from /path/to/libid --corpus target/flywheel/corpus/<version> [--entries rv-...]
rampage-eval bundle --arm --corpus target/flywheel/corpus/<version>
rampage-eval bundle --arm --arm-library zstd,lua --arm-exclude NAME,... --corpus target/flywheel/corpus/<version>
rampage-eval bundle --call-graph --corpus target/flywheel/corpus/<version>
rampage-eval bundle --hash-arm [--hash-source both] [--hash-names all|external] --corpus target/flywheel/corpus/<version>
rampage-eval bundle --hash-arm --replace hashes-... [--accept-loss "<reason>"] --corpus target/flywheel/corpus/<version>
rampage-eval bundle --hashes-from target/flywheel/bundle/<label>/hash-entry.json --corpus target/flywheel/corpus/<other>
rampage-eval bundle --remove rv-... --corpus target/flywheel/corpus/<version>
rampage-eval bundle --refresh-index
```

The bundled-database source for flywheel promotions is `crates/rampage-signatures/data/flywheel/libid.json`: every
bundled entry with its provenance id (the revert id it was promoted under), the pack it came from, its corpus,
what it was gated against, the deltas at promotion and at bundling, and its rows. The bundled assets
(`data/corpus-<arch>.json.gz` and `.index.json`) hold those rows as their PAT namespace, with a
`flywheel-libid-<arch>` provenance profile; their hash entries change only through a hashed-arm entry (below).
In a bundled database a PAT row
names a function only when the hash entries have no answer for it, never against one. A body that a PAT row
matches under another name than the hash entries give, or that several PAT rows match, or that the PAT gate
rejects, gets no name from that database.

`bundle --arm` bundles the deterministic arm for the corpus as one entry (`arm-<rows hash>`, replacing an earlier
arm entry), with the licence of the code its rows come from, through the same gate.
- `--arm-library LIBS` keeps only the rows for those libraries and adds the entry beside the bundled arm instead of
  replacing it.
- `--arm-exclude NAMES` leaves out rows by name, for rows a held-out diagnosis showed matching another library's
  function.
- The entry's id is the hash of the rows it keeps.
- When the gate fails, `bundle` lists the slices that lose F1 and the training cases that broke. It is an operator
  tool, never served to a proposer.

`--final-reason TEXT` also reads the final split once the gate has passed, records the read in the corpus's
ledger (with the bundled ids) and reports its deltas. It never decides the verdict: it is the claim check for what
ships, and a failed attempt does not spend a read. A library-scoped arm records only its libraries' licences.

`bundle --hash-arm` bundles the corpus's [hashed rows](#hashed-rows) as one entry (`hashes-<id>`). A hashed arm
already bundled must be named: `--replace <id>` takes it out and puts the new one in as one change, gated against
the bundle that still holds the old rows, so a name the new rows give up counts as lost. A replacement that loses
names passes only with `--accept-loss "<reason>"`, which lets it through rules that measure lost names
(`train_slice_regression`, `heldout_f1_gain`, `heldout_slice_regression`, `heldout_novel_f1_gain`), never a
false-positive rule, and records the reason, the rules and the held-out change in the entry's `accepted_loss`
(with `replaced` naming the old entry). Its rows are cut to the keys the bundled databases, without the earlier
hashed arm, do not hold, and added to their hash entries under a `flywheel-hashes-<arch>` profile; `libid.json` records the keys and
names and where they come from (target libraries, training versions, toolchains). The uncut entry is written to
`hash-entry.json` in the bundle's directory, and `--hashes-from` gates the same rows on another corpus (an ELF
corpus, to check that they change nothing there). The summary carries every split's per-slice metrics (overall,
architecture, compiler, origin, program group, novelty), the final read's included.

The shipped databases carry two arms and one hashed arm:
- **`hashes-69dfb9868e3f`**: the MSVC runtime's hashed rows (11,131 x86 and 9,252 x64 keys) from the Windows corpus
  `libid-132d1366522a`, source `both`, with the short-body (32 bytes), deleting-destructor, compiler-made-name,
  funclet, header-code and linkage rules. It is `hashes-4396add61bde` with the names of 25 static x86 C++ functions
  corrected (their own leading underscore had been taken off as if it were x86's) and the 10 callee keys made from
  them; it was gated on the recipe's x86 training and held-out splits, rebuilt with LLVM 23.1.8 (`libid-54aa1739a774`):
  held out +12 right and −12 false, no slice lower. That one replaced `hashes-fb6d805febaa` (training −40, held out
  +0: deleting
  destructors that call only `operator delete` no longer answer), which had replaced `hashes-1a62258774fa` (slice
  5's rows, which had replaced slice 3's `hashes-44f447dedfe8`), each in one change (`--replace`): held out −2,248
  names (novel +0) and training −2,010 in all, with no false name added or removed anywhere, so the loss rules
  failed and the losses were accepted with their reasons recorded (`--accept-loss`). With the rows, held out recall 0.5574 for no false name, nothing on the
  negatives' own code. The final split was not read again (slice 3's rows' read #1: precision 0.9999, recall
  0.5929). No change on the x86_64 ELF corpus `libid-00da6363626a`; the signature corpus's i386 cases were not
  rebuilt.
- **`arm-e77075a92a73`**: 3218 rows for zlib, LZ4 and cJSON from corpus `libid-ed988c9a220e`. Against the bundled
  baseline it gained 7713 held-out names (783 novel) for 4 false positives, and none on training or the negatives.
- **`arm-fe9ae8b57e9e`**: 13664 rows for zstd and Lua from corpus `libid-00da6363626a`, without
  `MEM_writeLE16`, `XXH_readBE64` and `ERR_getErrorName`, whose widened zstd patterns matched LZ4 functions.
  - Gate: held out +40523 (novel +8710) for +78 false positives (allowance 405); training +48654 with 162 fewer
    false positives; nothing on the negatives.
  - Final read #2: +37323 (novel +9244) for +100.
  - Replacing the older arm with this corpus's whole arm instead failed the slice rule. The bigger corpus refuses
    thin O0 wrappers (`cJSON_GetObjectItem` and others) whose patterns now collide with zstd and Lua wrappers, so
    25 training slices lost names.

`bundle --call-graph` regenerates the bundled call graph (`data/callgraph.json.gz`) from the corpus's training
split: each training library function's call sequence, as callee names (see
`rampage_signatures::callgraph`). Identification uses it after the signature databases to name the callees of
named functions. It goes through the same gate, with every binary identified again since any architecture can
change. The shipped graph (`callgraph-d37036ca05ce`, 7634 callers from corpus `libid-00da6363626a`) gained 4220
held-out names (2312 novel) for 38 false positives (allowance 42) and none on the negatives. Its 3254 training
names are in-sample (the graph is that split's sequences), so the training check only shows it adds no false
positive there. A call-graph change is gated on its own (`--call-graph` does not combine with `--arm`), and is
reverted with git rather than `--remove`.
The flywheel engine applies the call graph as the product does, so baselines and gates include it.

`bundle --from <pack>` merges the selected entries (default: all) into the source, regenerates the affected
assets and indexes, and reruns the gate on the corpus: every split identified with the regenerated databases
against the repository's current ones, so nothing is rebuilt. The rules are the fast gate and the held-out gate
against the bundled baseline (overall gain, false positives within the `tp_per_fp` allowance, no slice
regression; a novel gain only with
`--require-novel-gain true`), because an entry gated against an older baseline, or the arm, must pass again. An
asset whose PAT namespace is not exactly the source's rows is refused.

When the gate passes, the change stays in the working tree, commit-ready, and is written to
`target/flywheel/bundle/<label>/change.patch` (`git diff --binary`) with `summary.md` and `summary.json`;
`--patch-only` writes them and restores the tree. It never commits. When the gate fails, nothing is changed.
`--remove <id>` takes an entry out the same way; it must add no false positive on any split. After a bundle is
committed, rebuild rampage so the compiled-in databases carry it.

## Observations

`report_observation` records a typed observation (`function_start`, `function_name`, `library_function` or
`not_a_function`) with 1 to 8 evidence items. Records are appended to `observations.jsonl` with the binary's
SHA-256; binaries over 256 MiB are refused.

It is served only in ordinary sessions, which opt in with `rampage server serve --observations DIR` or
`RAMPAGE_OBSERVATIONS`; a corpus server does not serve it. A store inside a flywheel directory refuses files from
that directory.

The store is a directory of its own rather than the binary's annotation sidecar, for two reasons. The sidecar is
the analyst's record: every client replays it, under its reader's limits. Observations are unreviewed labels, and
the corpus must collect them across binaries. Recording one changes nothing else. The corpus does not read them.
