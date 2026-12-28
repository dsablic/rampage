# Signature corpus reference

The built-in function databases contain hash/name data from declared open-source library builds and, on x86 and
x86-64, hashed rows of the MSVC runtime (below). They recognize compatible builds; a match does not identify a
library version, authenticate source, or establish complete SDK coverage.

## Shipped artifacts

The default databases pass gzip, index and lazy-loading tests and an independent publication audit. They do not
meet the 80% matched-version recall target. The x86-64, AArch64 and i386 counts below are revalidated; the Thumb
database is not rerun.

| Architecture | Masked signature entries | Flywheel PAT rows | Callee keys | Recorded build profiles |
| --- | ---: | ---: | ---: | ---: |
| x86-64 | 16,293 | 7,694 | 2,505 | 42 |
| AArch64 | 7,037 | 9,188 | 402 | 29 |
| i386 | 7,670 | 0 | 2,644 | 16 |
| ARM/Thumb | 2,117 | 0 | 0 | 14 |

The x86-64 and i386 counts include the MSVC runtime's hashed rows (Visual C++ CRT and Universal CRT), bundled by
`rampage-eval bundle --hash-arm` under one `flywheel-hashes-<arch>` profile each. Those profiles carry the licence
refs `LicenseRef-Microsoft-Visual-Studio AND LicenseRef-Microsoft-Windows-SDK`: the rows are SHA-256 hashes of
masked function bodies and function names, with no Microsoft code ([NOTICE](../NOTICE);
[flywheel.md](flywheel.md#hashed-rows)). The same databases list, per runtime DLL, the keys of the rows'
answers that only its static library holds, so that an image importing the DLL is not given them; answers of other
rows under the same names are untouched. The rows (`hashes-69dfb9868e3f`) name 56% of the runtime functions on the
Windows corpus's held-out split with no wrong name, and 26% on 294 Microsoft-built Assemblage binaries at precision
0.9945. That subset was the development set for the rules that keep program code from runtime names, so its figure
is optimistic; the first VS 2022 acceptance run (Lua, SQLite, tinyxml2) scored the earlier rows at precision 0.9716
and its wrong names have since been given rules, so it is no longer a clean check either. On a fresh VS 2022 set
(miniz, pugixml, yyjson) the current rows score precision 0.9986 (2 wrong names in 1,465). The UCRT rows come from
one UCRT build (SDK 10.0.10240) and name about a tenth of a newer UCRT; see the
[known limits](known-limits.md#library-identification).
The 15 i386 cases (the seven libraries at O1 and O2 through `tools/signature-corpus.py`, and the Zig compiler
runtime) were rebuilt and scored with `rampage-eval run --family libid` against full twin truth, with the i386
database before and after the first hashed rows: 4,845 correct names either way, and no wrong or spurious one. The
14 library cases give the same 4,804 correct names, and no wrong or spurious one, with the current rows.

Thumb also gets the separately built [embedded firmware set](#embedded-firmware-set) for microcontroller libraries.
Counts describe index keys, not unique recognized functions. An index's `signatures` count is the masked entries plus
the PAT rows. The PAT rows are the flywheel's deterministic arms, bundled by `rampage-eval bundle --arm` under one
`flywheel-libid-<arch>` profile each (zlib 1.2.13, LZ4 1.9.4, cJSON 1.7.15, zstd 1.5.4 and Lua 5.4.4 built with zig
cc, clang and Alpine gcc; [flywheel.md](flywheel.md#bundle-a-promotion)). The ARM profiles are Thumb builds. The
x64/AArch64 indexes include the frozen musl starter inputs; their original source archive identity is unrecorded and
explicitly unavailable. The other profiles record archive digests, compiler identity, requested optimization, license
declarations, recipe fingerprints and an aggregate measurement witness.

Each architecture has a compressed database and a small provenance index. Metadata listing does not decompress
databases. Database loading is cached separately per architecture and checks the index's digest, lengths, target,
scheme and counts. User databases and data packs retain priority over the built-in corpus.
Upstream notices are retained with source/archive and excerpt digests in the data notice index; they are textual
license declarations, not source authentication or a legal determination.

The promoted Linux profiles cover zlib, LZ4, Lua, SQLite, zstd, mbedTLS and libpng; x64/AArch64 additionally include
the reduced OpenSSL and HTTP-only curl profiles. Several libraries have second versions. x64 also includes the
validated Windows zlib/LZ4 builds and exactly nine GLOBAL functions from MinGW's `pesect.c`; this is not whole-CRT
or Windows DLL implementation coverage. The observed MinGW header identity is 15.0.0 alpha, not an attested release
commit. Broader SDK/runtime coverage is not included.

Two portable x64 profiles cover LLVM compiler-rt 22.1.8's eight original generic C units and glibc 2.40's original
`strverscmp.c` translation unit. Their source archive pins, exact compiler/header/harness identities, finite alias
configuration and dependency receipts are recorded in the
[portable supplement](benchmarks/phase2-1-portable-delivery-2026-10-18.json) and the
[`corpus-x86_64.index.json` provenance index](../crates/rampage-signatures/data/corpus-x86_64.index.json).
The portable supplement keeps all 32 earlier x64 records while adding nine and retiring 58 signature keys through
conservative source-callee-context curation. The SDK/Rust delivery keeps all 34 resulting x64 records exactly, plus
all 27 AArch64 and 14 i386 records, and adds installed musl and Zig compiler runtime on x64, Zig compiler runtime
on AArch64/i386, and Rust std/core 1.87.0 and 1.99.0 on x64. See the
[SDK/Rust delivery evidence](benchmarks/phase2-1-sdk-delivery-2026-10-18.json) for current hashes and raw/curated rows.

For installed SDK profiles, index `archive_sha256` fields identify generated native Zig-cache archives, **not
published upstream source archive pins**. Exact installed source/header inventories are retained; musl's header
reports 1.2.5, but source revisions remain unknown. Rust fields identify verified Linux-musl binary target-component
archives, not rust-src; the owned native rlib identities remain in each recipe. Compiler release strings record
1.87.0 and 1.99.0, not authenticated language-version identification from matched signatures. SDK O2 and Rust O1
are harness labels only; native runtime optimization is not inferred. Zig runtime is not the portable LLVM profile.

## Embedded firmware set

A second bundled ARM database, `data/embedded-thumb.json.gz` (5.61 MB gzip, 10.54 MB JSON; 106,449 masked entries and
8,703 callee keys over 83 recorded profiles in `embedded-thumb.index.json`), names the library code microcontroller
firmware links: newlib and newlib-nano (libc and libm), picolibc, libgcc, LLVM compiler-rt builtins, the FreeRTOS
kernel, the STM32F4 HAL/LL drivers, the Raspberry Pi Pico SDK, Nordic's nrfx drivers and NXP's MCUXpresso drivers.
Identification consults it after the ARM corpus, with source `rampage-builtin embedded`, for firmware only: a
[Cortex-M Raw project](sleigh-decoding.md#cortex-m-profile), or an ELF executable (`ET_EXEC`) with no interpreter and
no dynamic section. Linux PIE, shared and dynamically linked armhf programs never meet its names
(`rampage_signatures::firmware_like`).

| Library | Versions | Built with | Cores and options |
| --- | --- | --- | --- |
| newlib, newlib-nano, libm | 4.1.0 to 4.5.0 | prebuilt in Arm GNU Toolchain 10.3-2021.10, 11.3.rel1, 12.3.rel1, 13.3.rel1, 15.2.rel1 | Thumb multilibs v6-m, v7-m, v7e-m, v7e-m+fp hard, v7e-m+dp hard, v8-m.main+fp hard |
| picolibc, and its libgcc | 1.8.6, 1.8.10; GCC 12.2.0 | prebuilt in Zephyr SDK 0.16.8 and 0.17.4 | the same multilibs |
| picolibc, from source | 1.8.10 | GCC 12.3.1, 13.3.1, 15.2.1 | the same multilibs, as Zephyr's SDK configures it but without thread-local storage or XDR; -Os, -O2 |
| libgcc | GCC 10.3.1, 11.3.1, 12.3.1, 13.3.1, 15.2.1 | the Arm toolchains | the same multilibs |
| compiler-rt builtins | LLVM 22.1.8 | clang 22.1.8 | thumbv6m, thumbv7m, thumbv7em, thumbv7em hard float; -O2, -Os, -O3 |
| FreeRTOS kernel (with `heap_4`) | 10.6.2, 11.1.0 | the same GCC releases | ARM_CM0, ARM_CM3, ARM_CM4F, ARM_CM7 and ARM_CM33_NTZ ports; two configurations; -Os, -O2, -O3, -Og, -O0 |
| FreeRTOS kernel as CubeMX projects carry it, with the CMSIS-RTOS2 wrapper | ST's copy of 10.3.1 | the same | the same ports and levels; CubeMX's default configuration, with and without newlib re-entrancy |
| STM32F4 HAL/LL, CMSIS core | HAL 1.8.3, cmsis-device-f4 2.6.10, CMSIS 5.9.0 | the same | Cortex-M4F, STM32F407xx, every module; -Os, -O2, -O3, -Og, -O0 |
| Raspberry Pi Pico SDK | 1.5.1, 2.2.0 | the same | RP2040 (Cortex-M0+; both releases) and RP2350 (Cortex-M33, softfp; 2.2.0): the libraries a default program can link, in the SDK's default configuration; -Os, -O2, -O3, -Og, -O0 |
| Nordic nrfx | 1.8.6, 2.11.0, 3.5.0 | the same | nRF51822, nRF52832, nRF52840, nRF5340 application core (not 1.8.6) and nRF9160: every driver of the chip's template configuration, with two styles of project glue; -Os, -O2, -O3 |
| NXP MCUXpresso SDK | 2.11.0, 2.16.000 | the same | LPC845, MK64F12, MIMXRT1062, LPC55S69 (core 0): every driver the SDK lists for the chip, with its FreeRTOS and DMA layers, with assertions and with `NDEBUG`; -Os, -O2 |

It uses hash scheme 3 (`LITERAL_POOL_SCHEME`), which is scheme 2 everywhere except 32-bit ARM code. For Thumb:

- A word a PC-relative load (`LDR`, `LDR.W`, `LDRD`, `VLDR`) reads from inside the body is hashed as
  literal-pool data, not decoded as instructions, in the data byte order. Address-like words are masked: those
  below `0x4000_0000` (the Cortex-M code and SRAM regions, where pointers to globals, strings and functions move
  with layout) and those inside the image's executable ranges (flash mapped higher, as XIP, QSPI or SDRAM
  images are). An ELF's text segment and a Raw project's code region cover the same flash, so both hash alike.
  Peripheral and system addresses (fixed per device) and float constants of magnitude 2 or more or negative are
  kept; integers and smaller positive floats below the limit are masked.
- The immediates of a `MOVW`/`MOVT` pair are masked under the same rule for the value they build, and also where the
  code adds it to the PC (a distance, in position-independent code). Clang writes such a pair for every global on
  ARMv7, where GCC loads a literal: of the 414 hashable functions of a clang-built FreeRTOS and STM32 HAL program, 277
  kept their hash in another layout without this, and all do with it.
- `TBB`/`TBH` tables are hashed as data and skipped, so decoding resumes at the first case.
- BL, B.W and 16-bit B targets are recorded, so a body several functions share is told apart by its callees'
  names, as on x86 and AArch64.
- Trailing 16-bit `nop`s (whole decoded instructions, never half of a `B.W`) are ignored, and the gate needs six
  instructions (pool words not counted): short accessors such as `HAL_GetTick` mask to the same few instructions
  in every program, so they stay unnamed.
- Each function is hashed over the extents discovery finds in the reference and in a stripped copy of it
  (discovery cannot tell a call to an unnamed `abort` never returns); symbol-size hashes, which span a trailing
  pool no discovered body includes, and exact fallbacks (layout-specific, never matching another link) do not ship.
  Masked hashes two names share stay tombstones.

A32 code (2026-12-28), which databases built by users hold and the bundled set does not, is hashed the same way. As
every instruction has one length there, a pool counts wherever it lies, before the code that loads it too; one after
the last instruction is left out, since a stripped program's discovered extent often ends before it. A switch table
(`ldr pc, [pc, rN, lsl #2]`) holds addresses of the function's own code and is hashed by their distance from its
start. Of 296 newlib functions that two GCC 13.2 programs at different addresses share, a database of the one names
218 in the other (191 before, without `printf`'s, `scanf`'s and `strtod`'s large functions).

`tools/embedded-signatures/build.py` fetches the pinned archives (toolchain and source SHA-256s are in the script
and the index), links whole-archive reference ELFs per multilib (with one-instruction stubs for symbols nothing
defines, which the gate never signs) and compiles the sources; `crates/rampage-eval/examples/embedded_signatures.rs`
hashes them. Downloads and build trees stay outside the repository:

```sh
python3 -I tools/embedded-signatures/build.py fetch            # WORK defaults to /private/var/tmp/rampage-embsig-work
python3 -I tools/embedded-signatures/build.py refs             # 1,610 references from the training toolchains
python3 -I tools/embedded-signatures/build.py compiler-rt      # 12 more with clang 22.1.8 (--clang)
cargo build -p rampage-eval --example embedded_signatures --example signature_bundle_index
target/debug/examples/embedded_signatures --output WORK/db.json --gzip WORK/db.json.gz WORK/refs/*.elf
python3 -I tools/embedded-signatures/build.py profiles > WORK/profiles.json
target/debug/examples/signature_bundle_index --database WORK/db.json.gz --profiles WORK/profiles.json \
  --asset embedded-thumb.json.gz --output crates/rampage-signatures/data/embedded-thumb.index.json
python3 -I tools/embedded-signatures/build.py refs --config hooks   # 250 kernels with every hook on (WORK/refs-hooks)
cargo build --release -p rampage-eval --example embedded_call_graph --example embedded_operands
target/release/examples/embedded_call_graph \
  --output crates/rampage-signatures/data/embedded-callgraph.json.gz WORK/refs/*.elf WORK/refs-hooks/*.elf
python3 -I tools/embedded-signatures/build.py fetch --dev          # dev toolchains, 13.3, negative sources
python3 -I tools/embedded-signatures/build.py negatives            # 18 tombstone negatives (WORK/negatives)
python3 -I tools/embedded-signatures/build.py negatives --gate     # 12 held-out negatives (WORK/negatives-gate)
target/release/examples/embedded_operands build --tombstones WORK/negatives --output WORK/operands.json \
  --gzip WORK/operands.json.gz WORK/refs/*.elf WORK/refs-hooks/*.elf
python3 -I tools/embedded-signatures/build.py profiles --operands > WORK/profiles-operands.json
target/debug/examples/signature_bundle_index --database WORK/operands.json.gz \
  --profiles WORK/profiles-operands.json --asset embedded-thumb-operands.json.gz \
  --output crates/rampage-signatures/data/embedded-thumb-operands.index.json
```

**Embedded call graph.** `data/embedded-callgraph.json.gz` (191 KB gzip; 8,998 caller names, 22,903 distinct call
sequences) holds the same training references' call sequences, plus the kernels built with every application hook on
(`build.py refs --config hooks`, 250 references): each reference function's direct calls and tail jumps in call-site
order, as the callees' symbol names. Firmware that gets the embedded set propagates names with it after the
signatures, under the bundled call graph's rule (source `rampage-builtin call graph`): a named library caller whose
sequence fits training names its unnamed callees, two-sided and anchored (see the [call graph](#recognition-policy)
below). Other targets keep the host-library call graph. The build is deterministic; its `source` records the training
compilers, the references' count and a digest of their names and contents. It refuses a reference built by a held-out
toolchain (GCC 14.3, clang 23).

Override points are left out. A name that is weak with a one-instruction `bx lr` body in some reference and non-weak
in none is never a caller and is no callee name. That covers the link stubs `build.py` gives symbols nothing defines
(application hooks such as `vApplicationGetIdleTaskMemory`, linker symbols), the HAL's weak `*_MspInit` and
`*Callback` defaults, and libgcc's `__aeabi_idiv0`. An application overrides such a function with its own code, so
propagation must not name that code after the library, and neither signature set holds such a name (the CMSIS-RTOS2
wrapper has a real default for `vApplicationGetTimerTaskMemory`, which applications often copy). A stub of a routine
another reference defines (`memset` in a FreeRTOS reference) keeps the routine's name as a callee. On the held-out
fixtures this costs names the fixtures happen to take from the library unchanged: 10 on M4F (the weak HAL defaults it
links, and `__aeabi_idiv0`) and `__aeabi_idiv0` on M0. The hooks kernels exist for the same reason: an enabled hook
(`vApplicationMallocFailedHook` in `pvPortMalloc`) is one more call in a kernel function's sequence, and without a
training sequence holding it there propagation named the hook after the library function that held that position in
another configuration (`prvInsertBlockIntoFreeList`, on dev).

**Operand tier.** `data/embedded-thumb-operands.json.gz` (5.28 MB gzip, 9.93 MB JSON; 98,856 masked entries and 8,589
callee keys, `embedded-thumb-operands.index.json`) hashes the same references, and the hooks kernels, under hash
scheme 4 (`THUMB_OPERAND_SCHEME`): scheme 3 with the offset of every Thumb load and store (`LDR`/`STR` of any size
`[Rn, #imm]`, `[SP, #imm]`, `LDRD`/`STRD`, `VLDR`/`VSTR`, with `Rn` not the PC) and the stack adjustments (`ADD Rd,
SP, #imm` and `ADD`/`SUB SP, SP, #imm` in their 16-bit forms, and `ADD.W`/`SUB.W`/`ADDW`/`SUBW SP, SP, #imm`) masked,
bit by bit. Opcode bits, registers, the add/subtract bit, data immediates, shift amounts and PC-relative loads stay.
Identification consults it after the scheme-3 set, for the same firmware, with its own source (`rampage-builtin
embedded operands`, a coarser match): it names a library function whose structure offsets or stack slots follow the
kernel configuration or the compiler release while its code does not. Scheme 4 coarsens scheme 3, so a body the
scheme-3 set answers is never consulted here, and a body with no masked field (which could only repeat the scheme-3
answer) is left out. Masked hashes two names share are tombstones, and so is every hash a tombstone negative holds:
`build.py negatives` builds the flywheel corpus's LZ4, cJSON and tinyexpr for Thumb with GCC 13.2 at -Os and -O2 (no
embedded signature covers them), and their names never ship. The negative gate is held out from them: `build.py
negatives --gate` builds zlib and inih, which the tombstones never saw, with another release (GCC 12.2) at other
levels (-O1, -O3). `crates/rampage-eval/examples/ embedded_operands.rs` builds the tier and runs its gate.

Masking data immediates as well (`MOVS`/`CMP`/`ADDS` constants and Thumb-2 modified immediates) named 74 more dev
functions but failed the training gate: drivers that differ only in a register bit (`HAL_I2S_DeInit` and
`HAL_SPI_DeInit`) and -O0 one-line stores (`vTaskMissedYield` and `HAL_PWR_DisablePVD`) then share a body across
toolchains. A stricter instruction gate (8 to 12) or requiring callee keys of every calling body cost recall without
removing those collisions.

**Splits.** Training is the references above (GCC 10.3, 11.3, 12.3, 13.3, 15.2; clang 22 for compiler-rt). The final
split is the six GCC 14.3 fixtures below; it is read only to report a change, never to choose one. The dev split, the
one to iterate on, is `build.py dev`: an owned application (`tools/embedded-signatures/dev-app`), unlike the fixture's
program, built with the dev kernel configuration (unlike the training ones and the fixture's), scored against the
library functions of the same toolchain's references. Every cell keeps GCC and changes what training has not seen:

| Dev cells | Toolchain | Cores and options | What is new to training |
| --- | --- | --- | --- |
| `dev-gcc11.3-*` | xPack GCC 11.3.1 (its own newlib 4.2 build) | M4F -Os nano + HAL, M0 -O1 full, M3 -O2 nano | the build of a trained GCC release and its newlib (the release itself until 2026-12-27) |
| `dev-gcc12.2-*` | Arm GNU Toolchain 12.2.rel1 | the same, and M7 -O2 full | the GCC release (older) |
| `dev-gcc13.2-*` | Arm GNU Toolchain 13.2.rel1 | the same as 11.3, and M33 -Os nano | the GCC release |
| `dev-cube-gcc12.2-*`, `dev-cube-gcc13.2-*` | 12.2.rel1, 13.2.rel1 | M4F -Os, M33 -O2; M0 -O0, M7 -O2, all nano | the GCC release; another program (`dev-cube`, the CMSIS-RTOS2 API over ST's kernel in CubeMX's configuration) |
| `dev-pico-*` | 13.2.rel1, 12.2.rel1; 13.3.rel1 (training) | RP2040 -O3, RP2350 -Os; RP2350 -O3 | the SDK release (2.1.1); another program (`dev-pico`) |
| `dev-nrfx-*` | 12.2.rel1, 13.2.rel1; 13.3.rel1 (training) | nRF52840 and nRF51822 -Os, nRF5340 -O2; nRF52832 -O3, all nano | the nrfx release (3.9.0; 2.5.0 on nRF52832 and nRF51822) and the interrupt glue; another program (`dev-nrfx`) |
| `dev-picolibc-*` | Zephyr SDK 0.17.0 | M4F -O2 + HAL, M0 -Os, nRF5340 -Os | the picolibc release (1.8.8); its GCC (12.2.0) trains, and the 12.2.rel1 cells above are of the same series |
| `dev-picolibc-gcc13.2-*` | 13.2.rel1 | M4F -O2, M0 -Os | the picolibc release (1.8.8, compiled from source at the program's level) and the GCC release |
| `dev-mcux-*` | 12.2.rel1; 13.2.rel1 | MK22F51212 -Os; LPC55S69 -O2, LPC845 -Os, all nano | the SDK release (2.13.0), one of the chips; another program (`dev-mcux`) |
| `dev-gcc13.3-*` | Arm GNU Toolchain 13.3.rel1 (training) | M4F -O1 nano + HAL, M0 -Os full | options and kernel configuration only |

The 32 dev images hold 8,517 library functions (the 11 of the table below, 3,562). The gate is the host arms' (see the
[flywheel](flywheel.md#the-gate)): training, each GCC release left out in turn, may gain no false positive and lose F1
on no reference; dev must gain, with at most one more false positive per 100 names gained and F1 lost on no image; the
12 held-out negatives may get no name they did not have. Dev's baseline is main's identification (the scheme-3 set and
the call graph before the hooks kernels, `--baseline-call-graph`); its candidate must equal what `identify_functions`
returns with the tier and the new graph compiled in.

| Gate (operand tier and the hooks call graph together) | Correct before | Correct after | False before | False after |
| --- | ---: | ---: | ---: | ---: |
| Training, GCC 12.3 left out | 24,273 | 24,303 | 84 | 84 |
| Training, GCC 13.3 left out | 25,097 | 25,139 | 26 | 26 |
| Training, GCC 15.2 left out | 13,271 | 13,288 | 20 | 20 |
| Dev (11 images, 3,562 library functions) | 1,835 (51.5%) | 2,007 (56.3%) | 1 | 0 |
| Held-out negatives (zlib and inih, GCC 12.2 -O1/-O3; 12 references) | — | — | 6 | 6 |

The training rows score the signatures alone over the extents discovery finds in each symbolized reference (a stripped
whole-archive link reaches few of its functions), and each fold must hold on its own. The 6 false names on the
held-out negatives are the shipped databases' own (`xEventGroupSetBitsFromISR` on one inih function in each build;
zlib gets none) and unchanged. The hooks call graph alone, without the tier, gains two dev names and removes the one
false name, but loses `xTaskIncrementTick.part.0` on one image (its caller's sequence now has a hook-bearing rival),
which fails the per-image rule on its own; it ships with the tier, under which that image gains 24 names and still
loses that one.

**Older compilers, CubeMX, Cortex-M7 and M33 (2026-12-27).** GCC 10.3 and 11.3, CubeMX's configuration of ST's kernel
and the two ports joined training together. Dev, as the product identifies it (signatures, operand tier, call graph):

| Dev images | Library functions | Correct before | Correct after | False before | False after |
| --- | ---: | ---: | ---: | ---: | ---: |
| GCC 11.3 (3) | 959 | 428 | 706 | 0 | 0 |
| GCC 12.2, 13.2 and 13.3 on M0, M3 and M4F (8) | 2,603 | 1,861 | 1,848 | 0 | 0 |
| The same program on M7 and M33 (2) | 590 | 198 | 419 | 0 | 0 |
| CubeMX program (4) | 819 | 291 | 696 | 1 | 0 |
| All (17) | 4,971 | 2,778 | 3,669 | 1 | 0 |

The second row's loss (up to five names an image, such as `pvPortMalloc`) is the call graph's: another kernel release
and the M33 port's calls to `ulSetInterruptMask` give it rival sequences, and it names nothing it is unsure of.
Without the M33 kernels in the graph those images keep about three names more and the M33 ones lose 22. Each training
release left out in turn (10.3, 11.3, 12.3, 13.3, 15.2), the operand tier adds 72 to 434 names and no false one. The
held-out negatives get the six false names they had. The held-out fixtures below (final read 2) gain one name: GCC
14.3 is as far from these releases as from the others.

**Pico SDK (2026-12-28).** `build.py` compiles the SDK's libraries without its CMake, with the definitions and
generated headers that gives them. Left out are the libraries it wraps (TinyUSB, lwIP, mbedTLS, cyw43, BTstack), its
I2C slave library, and `double_v1_rom_shim.S` of 1.5.1, which is licensed only for use on a Pico or under the GPL. The
SDK replaces C library and libgcc functions with the linker's `--wrap`: training and truth give such a function the
name it replaces (`printf`, not `__wrap_printf`), the one its callers mean, in libgcc's preferred spelling. The SDK's
assembly gives its functions no size, and the signature tools take only functions a symbol table delimits, so
`build.py` first sets each one's size to end at the next function.

The SDK also has its own versions of newlib functions. Its `__assert_func` calls `printf` and `_exit`, newlib's
`fiprintf` and `abort`, and with both in the call graph neither named its callees: firmware with full newlib lost
`abort` and `_exit`. The embedded graph now discards a training sequence that a callee contradicts, as long as another
one fits (an `abort` makes two calls, `_exit` at most one). The host-library graph keeps the rule it was gated with.

| Dev images | Library functions | Correct before | Correct after | False after |
| --- | ---: | ---: | ---: | ---: |
| Pico (3), before its assembly had sizes | 748 | 179 | 530 | 0 |
| GCC 11.3 (3) | 959 | 706 | 720 | 0 |
| GCC 12.2, 13.2 and 13.3 on M0, M3 and M4F (8) | 2,603 | 1,848 | 1,888 | 0 |
| M7 and M33 (2) | 590 | 419 | 429 | 0 |
| CubeMX program (4) | 819 | 696 | 704 | 0 |

With the assembly's functions, the three Pico images have 799 library functions, of which 555 are named, none wrong.
Most of the rest are the floating-point entry points, a few instructions that jump into the boot ROM, and code below
the gate.

**nrfx (2026-12-28).** nrfx leaves interrupts, critical sections, atomics and delays to the project's `nrfx_glue.h`,
so the same driver compiles differently in every project. Training has two owned headers
(`tools/embedded-signatures/nrfx`): one in the manner of Nordic's nRF5 SDK (CMSIS's inline interrupt functions) and
one in the manner of an RTOS port (calls into the kernel); the dev program has a third. A driver's debug levels (-O0,
-Og) would add half again as many entries and are left out: Nordic's own build systems use -O3 and -Os. In the four
dev images 665 of 889 library functions are named (483 before, from newlib and libgcc), and no other dev image
changes. The evaluator counts five false names there. Four are one function under its other name: nrfx calls the
clock's interrupt handler `nrfx_clock_irq_handler` or `nrfx_power_clock_irq_handler`, depending on whether the power
driver is on too. The fifth was there before (CMSIS's `__NVIC_ClearPendingIRQ`, named after the STM32 HAL's wrapper of
it). The misses are mostly interrupt handlers, whose length depends on the instances a project enables. With each
training release left out in turn, the operand tier adds 74 to 446 names and no false one; the signatures alone give
152 false names there beside 328,661 correct ones (134 and 231,459 before nrfx). The held-out negatives get the six
they had.

**picolibc (2026-12-28).** Zephyr, and Nordic's nRF Connect SDK on top of it, link picolibc from the archives Zephyr's
SDK ships. The training set holds two SDK releases' archives, which one compiler (GCC 12.2.0) built. In the three dev
images, with the picolibc release between those two, 525 of 660 library functions are named (326 before, from
FreeRTOS, nrfx, the HAL and libgcc). The archives alone do not carry over to another compiler: the fixture below links
those of SDK 1.0.1, built with GCC 14.3, and gained one name. So `build.py` also compiles picolibc from source with
three training compilers, taking the file list and `picolibc.h` from the SDK. With the SDK's own compiler this gives
the archive's code for all but one function (`free`). It lifts picolibc built with GCC 13.2 from 278 to 337 of 432
names in two dev images, and the fixture from 83 to 100. Training picolibc also takes names away from code that is not
newlib's: without it, `printf` was the name of picolibc's `xdr_warnx`. Zephyr's own kernel and drivers are not in the
set.

**MCUXpresso (2026-12-28).** The drivers of NXP's SDK depend on the project only through assertions and the chip's
headers. In the three dev images 636 of 766 library functions are named (376 before, two of them wrong), none wrong,
among them 216 of 260 on a chip training does not have. A driver built with assertions often has its failure path
split off (`GPIO_GetInstance.part.0`). Such functions differ only in a line number, which another release's function
can share, and one was named wrongly, so no signature learns them; the call graph names them after their callers. The
M4F fixture loses `HAL_NVIC_EnableIRQ`, which is now the same code as an NXP function; no dev image loses a name. With
each training release left out in turn, the signatures and the operand tier give no more false names than the
signatures alone.

**Held-out measurement.** Arm GNU Toolchain 14.3.rel1 (GCC 14.3.1, newlib 4.5.0 as that release built it) is not used
for training. `build.py fixture` builds two owned FreeRTOS applications with it
(`tests/fixtures/firmware/embedded-libs/`): Cortex-M4F at -Os with newlib-nano, libm, libgcc soft double and the
STM32F4 HAL, and Cortex-M0 at -O1 (an optimisation level not trained either) with full newlib and soft float. Both use
a FreeRTOS configuration unlike the two training ones. A third is the Pico program of the dev split, built with this
toolchain and SDK 2.1.1 at -O2, and a fourth its nrfx program (nRF52840, nrfx 3.9.0, -O2). A fifth, the FreeRTOS
program of the dev split on Cortex-M33 at -O2, links picolibc 1.8.10 with Zephyr SDK 1.0.1 (GCC 14.3.0), which is held
out as well. A sixth is the MCUXpresso program (MK64F12, SDK 2.13.0, -O2). The committed stripped ELFs and their flash
images are scored against the library functions of the symbolized builds (`--library` the 14.3 references, `--program`
the fixture's own objects), so any name on the fixture's own code counts as spurious:

| Fixture | Library functions | Signatures and operand tier | With the call graph | Wrong or spurious | Precision | Recall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `embedded-libs-m4f` (ELF) | 158 | 94 | 106 | 0 | 100% | 67.1% (was 60.1%) |
| `embedded-libs-m4f` (Raw, vector table) | 158 | 94 | 106 | 0 | 100% | 67.1% (was 60.1%) |
| `embedded-libs-m0` (ELF) | 227 | 79 | 116 | 0 | 100% | 51.1% (was 45.4%) |
| `embedded-libs-m0` (Raw, vector table) | 227 | 79 | 116 | 0 | 100% | 51.1% (was 45.4%) |
| `embedded-libs-pico` (ELF) | 274 | 138 | 169 | 0 | 100% | 61.7% |
| `embedded-libs-nrfx` (ELF) | 220 | 108 | 131 | 0 | 100% | 59.5% |
| `embedded-libs-picolibc` (ELF) | 196 | 75 | 100 | 0 | 100% | 51.0% |
| `embedded-libs-mcux` (ELF) | 237 | 134 | 166 | 0 | 100% | 70.0% |

The operand tier and the hooks call graph were measured on these fixtures once, after both were chosen and gated on
dev (final read 1 of this split; rebuilding the tier with the split negatives and wide stack adjustments later changed
no fixture count; discovery later found two more functions of the M0 ELF through its data, and four (M4F) and three
(M0) that others only tail-call or nothing refers to, all named). Of the signature names, 10 (M4F) and 2 (M0) then
carried the tier's source. The tier names `xQueueGenericReset`, `xQueueGenericCreate`, the ARMv7-M port's three
exception handlers and `pvPortMalloc` on M4F, `vRestoreContextOfFirstTask` and `SVC_Handler` on M0, and takes over
four names the call graph gave before; the call graph change alone changes neither fixture. The gain is far below
dev's: the fixtures' misses are mostly code GCC 14.3 laid out differently (other lengths), which no operand mask
reaches. Before the call graph (2026-11-21) the signatures alone recalled 51.3% and 31.3%.

The `libid-embedded-m4f`, `libid-embedded-m0`, `libid-embedded-pico`, `libid-embedded-nrfx`, `libid-embedded-picolibc`
and `libid-embedded-mcux` slices of `tests/fixtures/data/eval-manifest.json` gate the scheme-3 database alone on the
ELF rows (92, 79, 137, 108, 68 and 134); `crates/rampage-api/tests/bundled_signatures.rs` gates identification as the
product runs it (signatures, the operand tier, then the call graph) on the ELFs, and the MCP Raw-project tests
(`crates/rampage-mcp/tests/raw_project.rs`) on the Raw rows, each requiring exactly those counts with every name
matching the truth. The fixtures also join the toolid truth as `arm-none-eabi-gcc` builds. Misses are mostly code a
different GCC generated differently (newlib's C, FreeRTOS), kernel functions whose layout depends on the FreeRTOS
configuration, bodies below the gate, functions discovery does not reach (unused weak callbacks) and collisions
without named callees (`_close_r` and friends call libnosys stubs that are all alike). With the newest toolchain held
out instead (training 12.3, 13.3 and 14.3, firmware built with 15.2) the signatures alone recall 36.7% (M4F) and 15.0%
(M0), still with no wrong or spurious name. compiler-rt built by clang 23.1.5 (held out) is recognised at 100%
precision and 65–68% recall per core. The same toolchain's own build is recognised far better: newlib and libgcc
archive code is byte-identical within a toolchain release.

Limits: four vendor libraries (STM32F4 HAL, Pico SDK, nrfx, MCUXpresso), GCC-built newlib, picolibc and FreeRTOS only
(no IAR, Keil/armcc, Zephyr kernel or other vendor SDKs), little-endian Thumb only, and FreeRTOS signatures match only
configurations whose code agrees with a trained one up to structure offsets and stack slots (the operand tier); a
configuration that changes a function's length or instructions is not reached. A firmware's own copy of a library
function with identical code is named after the library, and through the operand tier so is its own code that is
identical up to load/store offsets and stack slots (a list insertion shaped like `vListInsert` over a structure with
other field offsets, say); such names carry the source `rampage-builtin embedded operands`.

## Recognition policy

Corpus composition uses collision-safe union, not priority overlay. Full named training references supply negative
collision evidence without exporting their runtime, local or harness names. A global image-hash split rejects
training references that are also held-out targets anywhere in the aggregate.
The exact frozen musl inputs are a separately reported legacy exception: their original source-image provenance
is unavailable, so their inclusion does not earn a complete historical training-provenance attestation.

Promoted corpora withhold raw exact fallback answers. Such keys can accidentally coincide across different linked
layouts, even when their masked bodies are already ambiguous. Masked and callee-qualified answers remain available;
withholding does not affect the generic matcher, hash schemes or explicitly supplied user databases. Withholding creates
persistent tombstones for known keys. Composition that introduces new keys requires applying the curation policy again.

The shipped corpus accounts for **95 cases: 39 x64 + 27 AArch64 + 15 i386 revalidated, and 14 Thumb not rerun**.
The 81 revalidated cases have zero owned/full wrong or spurious names after reloading the exact three exports.
Raw recall gates fail in 16 x64, 13 AArch64 and five i386 cases. All four Rust
profiles are included despite low recall; the raw evidence retains std 1.87's original one-wrong result.
Generic source-reference conflict rejection and exact-fallback withholding remove unsafe answers, not per-name
blacklists or gold deletion. PE truth uses checked PDB procedure ranges, not guessed PUBLIC-name sizes.
This is bounded corpus evidence, not a universal precision guarantee.
Per-library and aggregate recall failures remain recorded. Low recall against the 80% matched-version target does
not block shipping precision-checked databases, and does not replace the precision checks for default artifacts.

Identification reports names, and the evaluator compares them, without the build-local counters Zig numbers its
generated declarations with: `math.ldexp.ldexp__func_40` and `c.stdlib.qsort__struct_61.wrap` are
`math.ldexp.ldexp__func` and `c.stdlib.qsort__struct.wrap`. Zig 0.17.0 and 0.17.1 give the same instance different
counters. Instances of one generic declaration then share a name. Applying signatures names the later instances
`name@2`, `name@3` in address order. The databases keep the spellings they were built with, since their callee keys
hash them. A callee named by a flywheel row, which is canonical, therefore does not complete a bundled callee key
built over a counted spelling. The collector's per-body diagnostics pass canonical proposals as callee labels in the
same way.

The bundled call graph (`data/callgraph.json.gz`) is separate from the signature databases. It holds training call
sequences from the flywheel corpus (callee names in call-site order, per architecture and caller) and names the
callees of functions the databases named. It is generated and gated by `rampage-eval bundle --call-graph`
([flywheel](flywheel.md#bundle-a-promotion)). Firmware that gets the embedded set uses the
[embedded call graph](#embedded-firmware-set) (`data/embedded-callgraph.json.gz`) instead, built by
`examples/embedded_call_graph.rs` from the embedded set's training references.

Strict canonical-name behavior is the default. Explicit `--producer-alias-sets` enables the revalidated aggregates'
`elf-producer-alias-sets-v3` policy: full-target grading accepts only verified exact native ELF same-range aliases;
reference admission requires a unique default-visible strong definition with only weak default-visible aliases.
Original source-canonical and selected-definition callee contexts remain separate from answer labels. Original
strict owned gold and raw proposals are preserved; the policy does not change PE/PDB alias handling, generic
matching, hash schemes or thresholds. Alias metadata is neither publisher authentication nor runtime object identity.
The strict policy's alias refusal and the v1 policy's glibc 0/1 remain frozen records; v3's actual 1/1 is separate
producer-backed evidence.

Requested O1/O2 variants can produce identical signature databases and stripped images. Those cases remain separate
measurements but do not establish independent optimizer diversity. Bare compiler flags are not evidence of a
prebuilt runtime library's optimization level.

## Producers

A user database can also be built straight from a static library: `build_signatures` with a `.a` or `.lib` as its
path adds, beside the masked hashes, PAT rows whose wildcards are the bytes the objects' relocations patch
([signatures from a library](object-files.md#signatures-from-a-library)). The bundled databases above are not
rebuilt that way yet: the corpus producers below hash linked reference programs.

`tools/signature-corpus.py` consumes an explicit offline cache of pinned source archives. It checks and extracts the
same bounded regular-file snapshot, records actual commands and artifacts, freezes evaluator/collector executables,
and never runs generated target programs. Configured host scripts run with a clean recorded environment and isolated
home directory. Supported host build tools still execute; this is not an arbitrary-source execution sandbox.

```sh
python3 tools/signature-corpus.py --list
python3 tools/signature-corpus.py \
  --only libpng-1.6.44 --target aarch64-linux-musl --optimization O1 \
  --source-cache "$SOURCE_CACHE" \
  --output-dir target/signature-corpus/libpng-aarch64 \
  --eval target/debug/rampage-eval \
  --builder target/debug/examples/signature_corpus
```

The default ownership cohort consists of externally visible strong ELF definitions or public executable COFF
definitions with checked global PDB procedure ranges. Local/hidden/weak functions are excluded before scoring.
PE production requires separate explicit identity-matched PDBs for both programs and recorded native linker replay
with GC/ICF disabled. Public PDB aliases are not a substitute for sized producer procedure records.

`tools/signature_portable.py` supplies the two finite source profiles through the pinned
[`portable-compiler-rt-fragment.json`](../tests/fixtures/signatures/portable-compiler-rt-fragment.json) and
[`portable-glibc-fragment.json`](../tests/fixtures/signatures/portable-glibc-fragment.json) recipes. Host Clang
22.1.8 compiles original C at O2 for `x86_64-unknown-linux-musl`, freestanding with no CRT; targets are never run.
LLVM's eight-unit subset is not Zig runtime or whole builtins coverage. glibc owns only strong `__strverscmp`;
the weak `strverscmp` alias is retained, not counted as a second owned function. Its finite standalone alias
configuration and exact target-header bytes are pinned, but the Zig-vendored musl header revision is unknown.
This does not establish native configured glibc, distribution libc.a or full native ABI coverage. Complete upstream
legal texts and their source/archive/copied digests are retained in the
[`notices/index.json` notice index](../crates/rampage-signatures/data/notices/index.json).

The installed-runtime producer offers a separate explicit ELF linked-artifact scope. It binds archive members and
actual kept linker-map inputs to raw names, producer ranges and instruction bytes, allowing only supported native
relocation bits to differ. Unsupported relocations, ambiguous ownership and empty truth refuse the scope. This is
not source authentication or general object/archive project loading.

Rust target components can be materialized as data under the ignored target directory without executing installers.
Their archive snapshots, expanded metadata, selected file membership and materialized file hashes are bounded and
checked; receipt file hashes alone do not establish archive membership.

SDK/Rust measured outputs use a clean recorded environment, frozen native input snapshots and explicit native
linker replay with GC/ICF disabled. Only selected component members supply owned signature inputs; unselected
archives and dependency objects do not. Rust metadata members are not native code, but their original archive
ordinals remain part of member identity. Source hashes and native snapshots do not independently reproduce a build.
Complete installed public musl/Zig, related LLVM and Rust MIT/Apache/library notices are retained byte-for-byte;
the two Rust library HTML notices preserve declared upstream trailing-whitespace exceptions without normalization.

Eight technical refusals stay quarantined in the
[SDK disposition](benchmarks/phase2-1-sdk-disposition-2026-10-18.json): AArch64 musl, x64/AArch64 libc++, libc++abi
and libunwind, and Thumb compiler runtime. Their native relocation/capture limits are not recall failures or shipped
coverage. Provisional C++ results and all raw failed attempts are kept separately; the delivery attempts no further
LLVM repairs.

The `tools/gen-signatures.sh` wrapper accepts the same corpus arguments. `ZIG`, `RAMPAGE_EVAL` and
`RAMPAGE_SIGNATURE_CORPUS` select existing producer executables; `--only`, `--target` and `--optimization` are
repeatable. A native tool build is available with:

```sh
cargo build --locked -j 2 -p rampage-eval --bin rampage-eval --example signature_corpus
tools/gen-signatures.sh --list
```

| Producer output | Contents |
| --- | --- |
| `inventory.json` | Profiles, outcomes, commands, source/tool/artifact identities and measurements |
| `builder-report.json` | Owned truth, baseline/after metrics, disagreements and the original gate result |
| `db.json`, `db.json.gz` | The same ordered database as JSON and deterministic gzip |
| `truth.json` | Original library-owned truth, not a newly filtered denominator |

The original gate requires at least 80% recall and zero wrong/spurious names. Failed gates retain their
measurements as `measured_failed` and return failure; unsupported targets are not successful coverage.

SQLite's public-domain amalgamation profile disables thread safety and extension loading. Its license-containing
source file is hashed in full; the distributed notice is a verbatim disclaimer excerpt rather than the amalgamation.
zstd extracts only declared library/license roots and does not follow unrelated test symlinks; global path, byte
and entry checks still cover the archive. mbedTLS uses its unmodified default configuration, including library
self-tests, not a claim about typical production configurations. libpng uses the unchanged prebuilt configuration
header with SIMD options disabled and a separately owned, fixed zlib dependency that is excluded from PNG truth.

## Aggregate validation

`signature_aggregate` requires hash-bound case reports and their stripped/symbolized twins. Repeated images may
share a digest, but every case and every supplied input identity remains accounted for. All named proposals are
graded against full twin truth, not only addresses owned by the library under test.

Default-corpus validation additionally supplies every original training reference and enables raw-exact withholding:

```sh
target/debug/examples/signature_aggregate \
  --database "$DATABASE" --case "$CASE_REPORT" \
  --target "$STRIPPED_TARGET" --symbolized "$SYMBOLIZED_TARGET" \
  --reference "$TRAINING_REFERENCE" --withhold-exact-fallbacks \
  --output target/candidate.json.gz --report target/candidate-report.json
```

Reports distinguish reference-conflict removals from raw exact fallback removals. Forward, reverse and rotated
input orders must produce identical compressed output. A nonzero recall-gate exit retains the artifact and all case
measurements; it does not authorize promotion when wrong/spurious proposals remain.
PE aggregate cases additionally require the actual reference image and explicit `--pdb` inputs for both paired
producer PDBs. Every nonlegacy database must be associated with a validated case; only the two exact frozen musl
digests are admitted as separately disclosed legacy inputs without original case provenance.

The builder's optional `--diagnostic-limit` (0–512, default 0) emits bounded, address-sorted symbol/discovery evidence.
It preserves actual gates, ambiguity tombstones and missing-callee evidence, counts omitted rows, and keeps supplied
reference labels separate from final target proposals. Diagnostics do not change matches or establish execution,
complete function boundaries or semantic identity. Case reports lacking the shared-validator source hash are
not accepted as current aggregate evidence.

The no-argument starter generator rebuilds musl JSON/gzip/count inputs. It does not rebuild the composed default
corpora; deliberately changing those frozen legacy inputs requires a separately reviewed baseline update.
Ordinary user/pack database inputs remain JSON. FLIRT/FIDBF import, near-miss matching and authorization to publish
signatures derived from private binaries are outside this corpus pipeline.

Generated native programs, PDBs, archives and runtime captures are evaluation inputs, not bundled outputs. Only
reviewed hash/name databases and their provenance data belong in the default signature assets. Raw attempts and
frozen baseline reports are never overwritten by a new consumer replay or acceptance decision.

Broader SDK coverage and the recall target are not claimed. User-supplied
[PAT and FunctionID inputs](signature-imports.md) and [fuzzy candidates](fuzzy-signatures.md) are documented
separately.
