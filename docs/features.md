# Feature overview

rampage provides static binary analysis through an MCP server, a CLI and a desktop UI that share one API, and
opt-in live debugging of operator-started stubs through MCP. Findings are evidence for an investigation, not proof
of behavior, recovered original source or parity with another reverse engineering tool.

This page is an overview: each area below says what rampage does and its main limits, and links to the reference
with the detail. Tool names are in the [MCP reference](mcp.md) and commands in the [CLI reference](cli-reference.md).
Areas marked *experimental* are outside the [stability policy](stability.md).

| Area | What it covers | Section |
| --- | --- | --- |
| Formats and decoding | ELF, PE, Mach-O, ESP images, raw windows, snapshots; x86, Arm, MIPS, Xtensa, Capstone and Sleigh decoders | [Formats and instruction decoding](#formats-and-instruction-decoding) |
| Analysis | Function discovery, names, CFGs, cross-references, Go and C++ metadata | [Function discovery, names and references](#function-discovery-names-and-references) |
| Decompilation and typing | Embedded Ghidra decompiler, local variables, type library, data and operand types, propagation, DWARF/PDB import | [Decompilation and persistent types](#decompilation-and-persistent-types) |
| Triage and detection | Hashes, entropy, hardening, packer/compiler detection, YARA, capa, capabilities, crypto constants | [Triage and detection](#triage-and-detection) |
| Agent ergonomics | Compact views and atomic annotation batches | [Tool views and annotation batching](#tool-views-and-annotation-batching) |
| Findings ledger | Findings, unknowns and questions with evidence, kept in the annotation log | [Investigation ledger](#investigation-ledger) |
| Build matching | One-to-one function matching with another build and annotation transfer | [Annotation transfer](#annotation-transfer) |
| Patching | Assembler subset, checked patches, export to a new file | [Checked patches and assembly](#checked-patches-and-assembly) |
| Search | Bytes, text, regex, immediates, instructions, references | [Search](#search) |
| Library identification | Bundled signatures, PAT and FunctionID inputs, fuzzy candidates | [Library identification](#library-identification) |
| Guided reports | Triage, main, network, persistence, string decoding, build diffing, crypto | [Guided reports and batch analysis](#guided-reports-and-batch-analysis) |
| File formats | ZIP inventory, Go and Rust build info, PyInstaller, WebAssembly, PE resources, .NET, Android APK/DEX | [Archive metadata](#archive-metadata) and [File formats](#file-formats) |
| Debugging | GDB remote stubs; `debugserver` and Windows stubs are *experimental* | [Debugging](#debugging) |
| Heuristic flywheel | A held-out gate and delivery path for heuristic changes (*experimental*) | [Heuristic flywheel](#heuristic-flywheel) |
| Desktop UI | Listings, graphs, decompilation and shared annotations (*experimental*) | [Desktop UI](#desktop-ui) |
| Measurements | Evaluation harness, benchmarks, crates | [Measurements and development](#measurements-and-development) |

## Formats and instruction decoding

- [Object files](object-files.md): an ELF relocatable object (x86, x86-64, AArch64, ARM/Thumb, MIPS, RISC-V), a
  COFF `.obj` (x64, x86, ARM64, Thumb-2; big objects too) or a Mach-O `MH_OBJECT` (x86-64, arm64) is laid out from
  0x10000 with its relocations applied, undefined symbols named in an `extern` segment, GOT references in a
  synthetic GOT and COFF `__imp_` pointers in a synthetic import table, so functions, xrefs (with the relocation as
  evidence), strings and decompiled C work as in a linked image. A member of a GNU or BSD `ar` library, an MSVC
  `.lib` or a Mach-O universal `.a` opens as `lib.a(member.o)`; import-library members are listed as imports. A
  whole library builds a signature database with relocation-exact patterns. Limits: one member per project;
  unsupported relocation types are reported, not applied; no 32-bit Mach-O objects.

- `list_dir` lists a folder with each entry's kind, size and sniffed format, so work can start from a directory.
  See [MCP](mcp.md). Limits: one directory per call, 1,000,000 entries read; formats come from magic bytes only.
- [File layout](file-layout.md) maps any file or range of up to 64 MiB in one call: padding and occupied
  regions with hashes, block entropy, string clusters and labelled hints, including header-checked
  compressed-component candidates, with decode arguments where a common codec reproduces the stated size (`carve`
  lists those that verify). Limits: statistics and heuristic candidates only; no format or architecture detection.
- Bounded [raw-code windows](raw-code.md#raw-code-windows) accept explicit ranges and asserted architecture/mode/order/base
  through MCP without a native executable header. Limits: little-endian x86/x64/ARM/AArch64, linear decoding
  only; no code detection, function discovery or execution.
- [Native data inspection](data-inspection.md) links bounded stored words to metadata candidates, while
  [explicit decoding](decoding.md) provides LZSS (classic 4K and every explicit variant) and LZ4-block providers,
  transient previews (`write_decoded_range` and CLI `binary decode --output` write a new file) and a bounded probe that ranks parameter sets for an
  unknown variant. Limits: pointer links are suppressed on loader warnings; decoding is not authentication or a load mapping.
- [Raw Projects](sleigh-decoding.md) open headerless images with an asserted profile and base address: fifteen
  Sleigh families, natively decoded MIPS32 and Xtensa (ESP app images by their headers), and the *experimental*
  Cortex-M profile (`ARM:LE:32:Cortex`), which decodes Thumb natively,
  decompiles, seeds from the vector table, code-pointer tables in every code region (on request, or by itself when
  discovery is sparse), code pointers in data records the code addresses (RTOS thread definitions) and the CRC
  routines `integrity_checks` infers with the code that calls them, maps up to 15 further code, data or RAM regions
  (from file ranges, decoded bytes, a slice of another region or zero fill), and reads Intel HEX and Motorola
  S-records. A compressed image opens with its decoded bytes as the code region, from the selector the decoders
  return. The reset code is followed by a bounded interpreter for the [scatter-load copies](mcp.md#scatter-load-copies)
  startup code makes, which are reported and mapped at their run addresses so discovery continues into the copied
  code; `find_main` follows the reset handler to the call that never returns, and `binary_info` names the functions
  to start reading (`raw.starting_points`). A vector table that is implausible as a whole is refused, and one the
  program builds in RAM at run time is reported as such. Code addresses with the Thumb bit set work in
  `decompile`, `disassemble`, `function_graph`, `function_summary`, `xrefs` `from` and `evaluate_function`. See
  [Raw code](raw-code.md) for the workflow, [Raw Projects in MCP](mcp.md#multiple-regions-intel-hex-and-s-records)
  for the fields and [the firmware walkthrough](firmware-walkthrough.md) for a vendor update file end to end.
  Limits: base addresses and regions are the analyst's assertion; Sleigh profiles other than MSP430 and AVR8 do not
  decompile; the reset-code follow models the integer Thumb instructions startup code uses and skips calls it
  cannot follow; code reached only through computed addresses stays undiscovered.
- [CMSIS-SVD peripheral maps](peripheral-maps.md) (`import_svd`, `peripheral_access`) name memory-mapped
  registers everywhere: decompiled C reads `TIMER0.CR = uVar1 | 0x21; /* CR: EN|MODE=Single_MATCH */`,
  disassembly, xrefs and evaluation faults say `TIMER0.CR`, and `peripheral_access` lists the functions that read
  or write each register. Limits: accesses are found only through constants a function forms itself; bit fields
  are comments, not C bit-fields.
- [A peripheral map without an SVD](raw-code.md#which-code-drives-which-peripheral) (`peripheral_map`): the
  device-space blocks firmware's loads and stores reach, with offsets, read/write, widths and functions, Cortex-M
  core blocks named, per block or per function.
- [Firmware patching round trip](firmware-patching.md) (`integrity_checks`, `export_image`): finds the CRC,
  checksum and digest fields protecting an image and the ranges they cover (bounded brute force, CRC code and
  emulation of the image's own routine), reports which no longer hold after patches, writes corrected values as
  patches in dependency order, and exports the patched image as Intel HEX, S-records, the original binary file or a
  flat binary (PE CheckSum recomputed on request). Limits: one contiguous range per check, unkeyed digests only.
- [Lock mechanisms](lock-mechanisms.md) (`lock_mechanisms`, *experimental*) explains what can make a device refuse
  a repair: signature and MAC checks, challenge-response unlocks, binding to a unique chip ID, anti-rollback
  counters, debug and readout protection, and fuse feature locks, each with what is checked, the data consulted,
  the decision site and what each path does (reset, halt, error return, a flag written). It explains and never
  suggests changes. Only the functions its evidence selects are traced, and `coverage` says how many of the
  discovered functions that was. Limits: register roles need an imported SVD map; decisions through heap data or
  indirect calls are missed.
- ELF, PE and Mach-O, including universal Mach-O binaries and explicitly selected embedded executable images.
- x86 and x86-64 use [iced-x86](https://github.com/icedland/iced).
- AArch64 and 32-bit ARM decode natively from Arm's
  [machine-readable architecture specification][arm-spec]. AArch64 includes SVE and SME; AArch32 includes A32,
  Thumb, VFP and Advanced SIMD.
- MIPS, PowerPC, RISC-V, SPARC, z/Architecture and m68k use [Capstone](https://www.capstone-engine.org), with
  supported little- and big-endian variants. MIPS and SPARC delay slots remain in their branch's block. MIPS
  position-independent code (Linux userland: routers, cameras) resolves its GOT through `$gp`, computed from `$t9`
  at each function entry or kept by GCC: calls through the GOT name their imports, GNU ld's lazy-binding
  `.MIPS.stubs` are named (the section header must be present), `lui`/`addiu` and GOT page loads give string
  references, and the decompiler gets `$t9` and `$gp` at entry, so calls read `getenv("…")`; a shared library's
  calls to its own exported functions through their global GOT entries read by the function's name. PowerPC64 code
  reaches both through r2 in the same way, and a function's second entry (ELFv2) counts as the function. So does
  SPARC code through `%l7` and m68k code through `a5` or another register that holds the offset table's address.
  MIPS16e, the compressed instruction set most OpenWrt programs are built in, is decoded natively beside MIPS32 in a
  32-bit ELF whose header marks it: odd code addresses, `jalx` and jumps through registers holding odd addresses select
  it, `EXTEND`ed and PC-relative instructions decode, `$gp` and GOT entries resolve in both modes, and `disassemble`,
  `list_functions`, `xrefs`, `decompile` (Ghidra's `ISA_MODE`) and `evaluate_function` work on it. microMIPS is not
  decoded: an ELF whose header marks it gets a `binary_info` warning and a `list_functions` note. `binary_info` gives a
  MIPS ELF's ISA revision, ABI, floating point and extensions in `mips`. MIPS operands are typed for constant search,
  and `find_main` follows glibc's and musl's `__start`. MIPS32 boot ROMs and bare-metal images open as Raw projects
  ([Raw code](raw-code.md#mips-boot-roms-and-bare-metal-mips)). Native, specification-derived decoders are the preferred
  direction where machine-readable specifications exist.
- Xtensa (*experimental*) decodes natively: the ESP32's windowed code and the ESP8266's call0 code, as ELF files
  or as [ESP app images and flash dumps](raw-code.md#esp32-and-esp8266-firmware) (`format: esp`, with the chip,
  segments, checksum, SHA-256 and `esp_app_desc` reported). `l32r` literals give string, data and call
  references, `-mlongcalls`' `l32r` + `callx` resolves to its target, discovery finds functions by their `entry`
  or stack-adjusting prologue, the decompiler folds literals with Ghidra's Xtensa model (call0 when the image says
  so), `evaluate_function` runs both ABIs (register windows and zero-overhead loops modelled), and `find_main`
  takes `app_main` from ESP-IDF's `main_task`. `carve`, `file_layout` and `list_dir` recognise app images,
  partition tables and flash dumps.
- Runtime snapshots and bundle directories use the same query surfaces. Snapshots contain validated sparse
  memory, virtual addresses, explicit seeds and provenance; missing memory is unavailable, not fabricated zeros.
  See [runtime snapshots](runtime-snapshots.md) for capture, persistence and format limits.
- Read-only stopped-session [LLDB queries](lldb-query.md) are available through an explicitly operator-started
  local Unix socket, CLI/MCP requests and a local desktop query window. They do not attach, control execution,
  evaluate expressions or write target memory; observations remain non-atomic and separate from snapshot identity.
- [Debug sessions](debug-control.md) (MCP `debug` group, only with an operator-allowed endpoint): inspection,
  snapshots, all-stop execution control and project correlation over GDB remote stubs, Apple's `debugserver` and
  Windows RSP stubs (both *experimental*; `debugserver` has passed a live run, Windows has not); writes and kill
  only behind operator flags. `debug_snapshot` with `raw: true` dumps one range (such as a microcontroller's flash)
  to a flat binary that opens as a Raw project.

Decoder accuracy against `llvm-mc` and real arm64 code is recorded in the
[benchmarks](benchmarks.md#earlier-measurements).

## Function discovery, names and references

Recursive-descent discovery builds functions, control-flow graphs and cross-references; ELF constructors and
destructors (`DT_INIT`, `DT_FINI` and the init and fini arrays) seed it too. Names come from symbols and exports,
then import stubs and thunks (`puts`, or `puts@plt` on ELF). An ELF file without section headers (OpenWrt's
`sstrip`) still has its dynamic symbols, imports and exports, read through `PT_DYNAMIC`. A bare import name resolves to its stub;
import slots such as GOT entries, Mach-O symbol pointers and the PE import address table are `__imp_<name>`.
Disassembly comments branches and data references with the name or string they target. Stripped Go function
names are recovered from the embedded pclntab, including binaries built with `-ldflags "-s -w"`. Decompiling
x86-64 and ARM64 Go (go1.18+) uses Go's register ABI with per-function argument and result prototypes derived
from that table and from how callers use results; see the
[decompiler reference](../crates/rampage-decompiler/README.md).

ARM ELF32 [EHABI unwind metadata](arm-unwind-starts.md) supplies checked discovery candidates from compact
EXIDX/extab records; discovery also starts a function at every range with an extab entry of its own (linkers
never merge those) and takes no constant pointing strictly inside one for a start. Limits: metadata is not
boundary proof; no unwinding, interior-range expansion or ARM32 exact-entry architecture expansion is implied.
Unsupported descriptors and malformed prefixes retain warnings.

On AArch64, ADRP+ADD and ADRP+LDR pairs provide data references. Known ADR/ADRP/ADD/MOV/LDR values can resolve
BR/BLR targets through readable, non-writable pointers. This does not resolve authenticated pointers or prove
that a runtime branch executes. Writable captured slots are observation evidence, not proven call edges.

Calls to documented non-returning functions (`exit`, `abort`, `__stack_chk_fail`, `ExitProcess`, C++ throw
helpers, Rust and Go panics) terminate a block without fall-through. Discovery can also infer non-returning
functions when every path ends in a qualifying call or trap. `function_graph` and the hidden `export-cfg`
command mark these calls `listed` or `inferred`; the decompiler receives the same callee information.

`function_summary` gives a brief by default (size, calls with imports marked, strings, data, constants and notable
instructions); `view=full` reports the decoded graph, paginated references and partial typed AArch64 IR, not recovered
source. Bounded register/memory SSA exposes predecessor-indexed phi nodes and 32-bit result truncation.
Unsupported instruction semantics are explicit barriers, not inferred no-ops. Partial ARM64 SSA pseudocode
also retains explicit unknowns. See the [ARM64 development track](arm64-development.md) for validation and limits.

*Experimental.* Release builds keep a [persistent analysis store](mcp.md#persistent-analysis-store): each completed
function discovery, and each decompiled function, is saved in a per-user SQLite file, keyed by every input it
reads and the rampage build, and reused when any process asks for it again; entries that fail verification are
recomputed. Annotations stay in their own log: a comment keeps every stored decompilation, any other edit makes
the binary's stored decompilations miss until each is decompiled again. `rampage server store` shows what the
store holds and `--clear` deletes it. Limits: strings, type indexes, signature matches and workflow results are
not stored.

## Decompilation and persistent types

Embedded Ghidra (Apache-2.0) produces C for the decoded architectures except s390x. The integration includes
target-sized runtime prototypes, ARM/Thumb context, BE8 and a Darwin ARM64 compiler model. Results include C,
address-linked semantic tokens, signatures, storage mappings, CFG edges and recovered calls/jump tables.
Processor specifications are embedded: relocated executables need no external Ghidra installation.
`GHIDRA_INSTALL_DIR` overrides the embedded specifications; otherwise they use a writable HOME cache.
Bundled Darwin ARM64 rules model declared narrow integer register inputs with signed/unsigned extension to 32 bits,
without assuming values for the upper 32 bits. General variadic-call recovery remains separate.

Linux system calls read as calls of the kernel's functions, `sys_write(1,"ready",5)`, on x86, x86-64, ARM, AArch64,
MIPS, PowerPC and RISC-V: with the kernel's parameters, what it may write to memory, and the registers it keeps.
`sys_call(number,…)` is one whose number the code does not fix, such as in a C library's `syscall`. On MIPS and
PowerPC `__syscall_failed()` is the flag with which the kernel says that the call before it failed. An image counts as
one for Linux by its dynamic linker, C library or ELF header, or, if static, by the calls it makes.

Decompilation runs in a supervised `rampage-worker` process when one is installed beside `rampage` (or named by
`RAMPAGE_WORKER`). **Without a worker, it runs in-process**, inside the server or CLI, without the worker's time,
memory and output limits. The MCP server warns on stderr at startup when it finds no worker, and each `decompile`
result names where it ran in `decompiler` (`supervised` or `in-process`). `rampage server serve --require-worker`
and the CLI's `decompile --isolated` refuse to decompile without the worker; batch decompilations and workflow
previews always require it. Direct library projects can opt in through `set_decompiler_worker`. Supervision is
not an OS sandbox: limit in-process decompilation to trusted inputs, and analyse hostile files in a VM or
container. Producing C or reporting no engine warnings
does not prove correct recovery. See the [decompiler reference](../crates/rampage-decompiler/README.md) for
compiler models, resource bounds, diagnostics and supported supervisor platforms, and the
[integration corpus](decompiler-corpus.md) for bounded recovery checks.

Address-bound signatures, calling conventions, type declarations and typed globals share the annotation log
and dependency-checked undo/redo. Embedded DWARF scalar/pointer signatures can be previewed and imported
without replacing analyst signatures. Named Itanium and MSVC vtables provide bounded class evidence, including
the C++ class name, not inferred object layouts. For stripped binaries, Itanium and MSVC RTTI scanning recovers
class names and base-class edges, following Mach-O chained rebases and accepting chained binds to the C++
runtime's typeinfo vtables, as arm64 images linked with the default chained fixups store them (see
[debug signature import](debug-signatures.md)). In x86, x64 and ARM64 PE images, MSVC vftables are found through the
RTTI complete object locator before slot 0 and reported with their class, subobject offset and slot targets; every slot
also seeds a function start, so virtual methods reached through no direct call are discovered. MCP serves this
evidence as `class_evidence`, and demangled names (Itanium and MSVC C++, Rust, and Swift as
`swift-demangle --simplified` prints it) with Objective-C classes, superclasses, methods and properties, and Swift
types, fields, protocol conformances and protocols (see [Swift metadata](file-formats.md#swift-metadata)), as
`language_metadata`; both are core tools, listed without enabling a group. See
[MSVC C++ metadata](file-formats.md#msvc-c-metadata). Objective-C message sends (`objc_msgSend` and its variants,
arm64 selector stubs, `objc_alloc_init`) are resolved to their selector and, where the receiver class is evident
(class references, `self`, `super`, `+alloc` results, ivars, properties, framework and local methods' results, block
captures), to the method implementations they reach, with an explicit confidence; `objc_sends` lists them and they
become call edges in `xrefs`, `function_summary` and decompiled-C comments (see
[Objective-C message sends](objc-dispatch.md)).

`evaluate_function` (core, experimental) runs a function on integer, float and buffer arguments and returns its
result: a p-code interpreter over the bundled Sleigh specifications follows calls inside the image, places
arguments and reads results by the binary's calling convention (64-bit values on 32-bit targets as register pairs,
float and double results from XMM0, ST0, s0/d0 or the soft-float core registers) and says why a run stopped,
naming the import, unmapped address or processor operation. Nothing runs natively. SSE/AVX2 vector operations are
interpreted, and `trace` returns the first and last instructions with what each wrote. Common C library imports
(memory, string, formatting and allocation functions, C++ `operator new`/`delete`, with their underscore,
fortified and MSVC names) run as built-in models. `string_decoding` with `evaluate: true` runs candidate decoders
on their blobs and reports printable output as emulation evidence. Limits: system calls, other imports, AVX-512
and x87 transcendental operations stop the run; x87 arithmetic is computed in double precision; see
[the MCP reference](mcp.md#inputs-paging-and-decompiler-tokens).

Types-group [`edit_variable`](local-variables.md) persists local/parameter names and types by native storage
identity and returns refreshed C in one call, with undo/replay. Limits: single whole register/stack mappings
and same-size retypes; unsupported storage is explicit, with no automatic cross-call propagation.

The [project type library](type-library.md) provides named declaration/header import, paged inventory, native
size/alignment/packing/field inspection and dependency-checked deletion. Existing address-bound `set_types`
annotations remain compatible. Limits: bounded type-only C, minimal explicit ABI profiles, no full preprocessor/SDK.

[Data and operand typing](data-types.md) binds native layouts, struct arrays and explicit string encodings to
data ranges, renders typed fields alongside raw backing status, and labels selected immediate enums and struct
memory offsets in disassembly. Raw instructions and file bytes remain unchanged. Limits: bounded data windows,
supported x86/x64/AArch64 operands, no automatic object-type inference or pointer traversal.

[`function_frame`](function-frame.md) exposes current native local/parameter names, types and complete storage
with actual address-space widths, plus available AArch64 stack-access/register candidates. Limits: bounded
paging and recovery evidence, separate coordinate origins, no guessed full-frame size or ABI preservation claim.

[Type propagation](type-propagation.md) derives explicit-source candidates across supported direct calls and
persists them separately from analyst types. Native inference uses unlocked hints; conflicts and unsupported
mappings remain visible. Limits: bounded scalar/pointer contexts, no forced analyst replacement or general
alias proof.

[Checked debug-type import](debug-types.md) reads bounded DWARF graphs and explicitly selected, identity-matched
PDB types into the project library, with native counterpart checks and atomic signature/proof persistence.
Limits: supported nested aggregates/arrays and scalar/pointer signatures; unknown alignments stay unknown,
unsupported bitfields/qualifiers are not projected into complete source types, and C tag names alone do not
resolve ambiguous CodeView forward identities.
The decompiler library can inspect/assert complete flat-struct layouts for x86-64 GCC before using dependent
prototypes. This read-only bridge compares native field offsets, sizes, alignment and leaf types against independent
facts; it does not import debug layouts or persist assertions across engine rebuilds. Nested aggregates and inferred
class layouts remain unsupported by this bridge.
The separate [checked DWARF layout import](debug-layout-import.md) can persist verified flat-struct pointer declarations
and dependent signatures as one non-overwriting batch, replaying assertions on reopen in native and worker engines.
Its scope is small x86-64 ELF C metadata with explicit struct alignment and verified bundled specifications;
it does not widen the scalar-only CLI/MCP importer or infer stripped-binary class layouts. Explicit reviewed
CLI/MCP and UI actions bind approval to the complete preview fingerprint before atomic application. A bounded C++
extension projects producer-described base-free, non-polymorphic records and exact mutable `this` methods; it does
not infer vptr storage, inheritance or virtual-call targets.
`get_type` reads a type straight from the binary without importing it: from embedded DWARF when the project
library has no such name, and on stripped Go binaries (go1.16 and later) from the Go runtime type descriptors,
which survive `-ldflags "-s -w"`. Each lookup reads only the requested type and what it references, and selects
a member by path or the member covering a byte offset; `list_types` lists the named Go types. See the
[MCP reference](mcp.md#inputs-paging-and-decompiler-tokens) under `get_type`.
An explicit [PDB name import API](pdb-symbols.md) matches PE/PDB GUID and age, then previews or applies names to
already-discovered unnamed entries without replacing existing labels. PDB types/layouts and undiscovered starts
are not imported; no PDB sidecar is opened automatically.

## Triage and detection

Triage reports MD5/SHA-1/SHA-256, section entropy and a file-wide entropy profile, overlays, and PE imphash
using pefile's algorithm without its ordinal-name tables. Format details include:

- PE build time, mitigations, Rich header and signing.
- ELF interpreter, needed libraries, NX/RELRO/PIE and build ID.
- Mach-O dylibs, platform, UUID, signing and encryption.

Given a file with no executable header and no format of its own (a vendor update file, say), MCP `triage` and
`triage_report` answer at container level instead of failing: the largest occupied regions, the compressed
components headers describe, `carve`'s first candidates, and ready-to-run `probe_compression` calls for each
payload. Nothing is decoded. A filesystem image, DEX file or Intel HEX or S-record file gets its own pointer to
the tool that reads it instead.

Hints identify likely packing and missing hardening. Code is also judged for encrypted or packed stretches: every code
section, every executable PE section, or the executable segments of an image without sections, in 4 KiB windows.
Adjacent windows of at least 7.6 bits per byte form a run; its edges are trimmed in 512-byte blocks below 7.0 bits,
and the block holding the entry point is cut out, since the entry runs before anything could decrypt it. A run of at
least 8 KiB of which at most 97% decodes as valid instructions (a sweep of up to 64 windows of 1 KiB with the binary's
own decoder) is reported as `likely_encrypted_or_packed` with those numbers in `triage`, `triage_report` and
`binary_info` (`encrypted_or_packed_code`). A packer's clear stub or a firmware loader beside the payload stays code.
Function discovery does not explore a judged run (it follows clear code up to it), `list_functions` names it under
`unexplored_code` with the count of metadata entry points inside it and the first 32 that `name_contains`, `from` and
`to` select (`entry_points`: address and name), and `decompile` refuses addresses in it unless given
`explore_encrypted=true`. On every fixture in the repository the highest window entropy is 6.88 bits per byte and the
lowest decoded share 99.8%; random bytes decode at about 95% on x86-64, 93% on Thumb and 40% on ARM64. Permissive
default databases are bundled; additional databases are supplied at runtime. Detection databases name likely packers,
compilers, protectors, cryptors, installers, SFX stubs, joiners, linkers and runtimes. Besides rampage's own rules,
the bundled database carries several hundred signatures converted from the [Detect It
Easy](https://github.com/horsicq/Detect-It-Easy) database (MIT, pinned commit), limited to the conditions rampage
tests exactly as DIE does (entry-point code, following relative jumps; bytes at a file offset or the overlay start;
section, library, import and export names; pointer width). Each detection lists its `sources` (`rampage`,
`detect_it_easy`) and the `versions` its rules name, and DIE-derived evidence names the DIE script and its authors.
`tools/die_signatures.py` regenerates the data and reports every script it skipped and why. User PeID `userdb.txt`
files are accepted, with warnings for malformed entries that are skipped. YARA runs through embedded yara-x, while
Mandiant capa rules use imports, exports and strings only: file-scope features, not instruction/function-level capa
analysis. Built-in [capability rules](capabilities.md) use corroborated evidence. Every hit is a triage signal, not
proof.

The corresponding MCP tools are `detect_tools`, `yara_scan`, `capa_detect` and `capabilities`. A spec-derived
constant database finds AES, DES, Blowfish, SHA/MD5, ChaCha, CRC, Deflate, Base64 and curve-parameter tables.
[Data packs](data-packs.md) extend these heuristic databases with data only.

## Tool views and annotation batching

Six structural/code/data tools share `view: full|summary|code`; metadata tools reject code view explicitly.
Reduced views retain required identity, diagnostics, source/coordinate and recovery evidence with omission
receipts; oversized output refuses rather than producing cut JSON. The atomic `batch` tool composes checked
annotation operations in one existing undo/history step. See [tool views and batches](tool-views.md).

## Investigation ledger

`record_finding` and `list_findings` keep what an agent established, what it still does not know and its open
questions, each with the tool calls that support it, a confidence and an open/resolved/rejected status. Entries
live in the annotation log, so they survive the session, replay on reopen, undo and redo like comments, and are
shared with other processes under the log's lock; ids are stable and not reused within the log. Entries made on
another build of the binary are kept and flagged. Its size limits, which keep it from crowding out other edits,
are in [MCP edits](mcp.md#edits-and-session-state).

## Annotation transfer

`transfer_annotations` matches functions one-to-one with an analyzed earlier build (exact bytes, symbols, masked
hashes, unique strings, call-graph propagation and neighbourhood, each with a confidence; ambiguity is reported,
not guessed), reports changed, added and removed functions, and previews or applies the source's names, comments,
signatures, types and globals as an undoable batch with a provenance ledger entry. See
[build matching and annotation transfer](build-diffing.md).

## Checked patches and assembly

Static ELF64 x86-64/AArch64, static ELF32 ARM (firmware) and Raw project patches use the annotation log, original identity/preimage checks,
reviewed revisions and immutable effective projects. Listing, analysis and decompilation consume the same
effective bytes. Export publishes only a new file; source files and debugger/capture memory remain unchanged.
Unsupported profiles and incompatible image-sealed metadata reject rather than weakening evidence gates.

The pure assembler supports a documented x86/x64/AArch64 subset and returns verified bytes without applying
them. See [patching/export contracts](patching.md), [assembly grammar and limits](assembly.md) and the
[firmware patching round trip](firmware-patching.md) for checksums and export in the original container.

## Search

The Core `search` tool and `binary search` CLI query mapped bytes, ASCII/Unicode UTF-16 text and regex,
structured immediates, mnemonic/operand globs, and retained references or referencing functions. Results
preserve function context, native evidence and address ordering; incomplete scans report lower-bound totals
and explicit budgets rather than complete negative answers. Exact text is matched in linear time against the
budget, so a default search covers a 50 MB image, and a stopped byte/text scan says where to resume and which
ranges it left unscanned. On 32-bit ARM and Thumb, which have no typed operands, an immediate matches where an
`ldr` loads it from a read-only literal pool or a MOVW/MOVT pair builds it (`loaded_constant`), the way firmware
holds a CRC polynomial; such a search is always a lower bound. See [search reference](search.md).

Search is static and read-only. Native preparation/scanning is bounded and cancellable after the
non-interruptible analysis/cache initialization. Unmapped overlays, virtual gaps and zero-fill are not
invented byte content. Instruction evidence uses production decoding, retained modes and bounded semantic
lookahead, not arbitrary byte sweeps.

## Library identification

Native signatures hash function bytes with position-dependent encodings masked out: relative
branch/call targets, x86 RIP-relative displacements and PC-relative encodings of fixed-width instruction sets.
Supported signature architectures are x86, x86-64, AArch64, A32/Thumb, MIPS/MIPS64 and PowerPC/PowerPC64.

Identification applies the reviewed default corpus for x86-64, AArch64, i386 and A32/Thumb without setup. Firmware (a
Cortex-M Raw project, or a statically linked Thumb ELF executable with no interpreter or dynamic section) also gets
the [embedded firmware set](signature-corpus.md#embedded-firmware-set), source `rampage-builtin embedded` (and
`rampage-builtin embedded operands` for its coarser operand tier): newlib and newlib-nano, picolibc, libgcc,
compiler-rt builtins, the FreeRTOS kernel (also as STM32CubeMX projects carry it, with the CMSIS-RTOS2 wrapper), the
STM32F4 HAL/LL, the Raspberry Pi Pico SDK, Nordic's nrfx and NXP's MCUXpresso drivers, from GCC 10 to 15 (not 14),
cores and optimisation levels. It hashes literal pools as data, masking address-like words, and leaves short accessors
unnamed. `identify_functions` takes a Cortex-M Raw project's `raw` selector, so a headerless flash image gets the same
names as its ELF. An embedded call graph built from the same references then names the callees of named library
functions (source `rampage-builtin call graph`). Limits: on owned firmware built with a held-out GCC the two name
51–70% of library functions with no wrong name; FreeRTOS matches only configurations laid out like a trained one.
Build an overlay database from a binary with named functions using `function build-signatures` (legacy `signatures`),
or from a static library (`.a`, `.lib`), which adds patterns that leave out exactly the bytes relocations patch
([signatures from a library](object-files.md#signatures-from-a-library)). A database hashes each function over both
its symbol size and discovered extent. A function cut short at an unresolved jump table can match when discovery stops
at the same place in the target.

MCP identification pages complete match/warning/candidate rows within 60000 JSON bytes, keeping whole-result match/apply
totals. Its default window is 100 rows; offsets never select which names apply. Oversized receipts refuse before
renaming, without truncating JSON strings.

Colliding masked bodies, such as `fprintf`/`sscanf`, are distinguished by named callees once those are known.
Databases retain these keys in optional `calls`/`ambiguous_calls` fields; bodies below the confidence gate do
not use them, so a thunk is not named after the function it forwards to. A database matches only the library
build it was generated from, not every version of that library. Regenerate or extend the bundled set with
`tools/gen-signatures.sh`; see [rampage-signatures](../crates/rampage-signatures).

Bundled databases use deterministic gzip and lazy per-architecture decoding; pack listing does not decode them.
The [offline corpus pipeline](signature-corpus.md) builds public-library profiles with ownership-filtered truth,
frozen tool/input receipts and collision-preserving export. Reviewed precision-safe exports are promoted explicitly;
raw recall/precision failures, unsupported profiles and unrun coverage remain visible. The default corpus does not
identify arbitrary library versions; its recall is in the [signature corpus](signature-corpus.md) reference.

[User-supplied PAT inputs](signature-imports.md) match validated byte patterns, CRC windows and tails without
converting them to native hashes. Genuine schema-6 FID databases use the separate explicitly configured trusted
Ghidra/JVM import/query API. It is static host analysis, not target execution or a sandbox for untrusted tools.

After the signature databases, a bundled call graph names the callees of functions they named, where the caller
calls them in the same position as training builds of the same library do, the callee's own calls fit training too,
and one of them is already named (source `rampage-builtin call graph` in results). Names the binary already has
(symbols, exports, the analyst's) seed it and are never handed out again. It covers the flywheel corpus's libraries (zlib, LZ4, cJSON,
zstd and Lua). Firmware that gets the embedded set uses an embedded call graph instead, built from the embedded
set's training references (newlib, libgcc, compiler-rt, FreeRTOS, STM32F4 HAL).

[Secondary fuzzy matching](fuzzy-signatures.md) compares CFG, constants and calls. API/CLI/MCP results expose
scores, provenance and confidence gates as separate suggestions; even eligible proposals do not automatically
rename functions. Exact signatures and existing analyst names retain priority.

## Guided reports and batch analysis

`triage_report`, `find_main` (a Cortex-M Raw project too), `network_surface`, `persistence_surface`,
`string_decoding` and `diff_builds` (in `core`), `find_crypto` (in the `detection` group) and `privacy_surface` (in
`carve`) compose primitives into bounded reports. Each finding retains evidence, source tool and confidence; reports
state limitations and end with concrete next tool calls.
`find_main` also shows startup: the static initializers (ELF `.init_array`, `.preinit_array` and `.ctors`, Mach-O
`__mod_init_func`) with the strings each and its callees reference, those naming device nodes, paths or URLs first,
and for each of main's calls the strings its callee reaches.
These are MCP tools or CLI workflows. A URL found on its own in a string is high confidence; one quoted in a
message is medium (a shell command's `wget`/`curl` URL is not a message), and low as a `documentation URL quoted
in a message` (docs, wiki, help, RFC and similar pages, but not file hosts such as Google Drive),
which `network_surface` lists without counting it as networking evidence of the function quoting it; so is a
protobuf type-URL prefix (`type.googleapis.com`), which names a message type.

`binary analyze` (legacy `analyze`) composes workflows and explicitly selected supervised decompilations across
supported architecture slices into one bounded report, retaining task failures and recovery diagnostics. It
does not execute suggested next steps or annotation edits. See [CLI batch analysis](cli-analysis.md).

## Archive metadata

Standalone ZIP32 directory inventory is available through API, `binary archive-inventory` and the
`archive_inventory` file tool, which also lists a static (`ar`) library's members with their index symbols and the
path that opens each ([object files](object-files.md#static-libraries)). Member references retain directory ordinals, including duplicate names; flags,
sizes, CRCs and local-header offsets remain unverified payload declarations. Metadata reads are bounded and
revalidated but not atomic, and tail search may overlap member data. No member offset is followed, and no extraction,
decompression, automatic member opening or execution occurs. See [archive inventory](archive-inventory.md).

## Firmware filesystem images

`fs_list` and `fs_extract` (MCP `carve` group) list and extract SquashFS 4.0 (all six codecs), ext2/3/4, UBI
images (each volume rebuilt from its eraseblocks), UBIFS (uncompressed, LZO, zlib or zstd data), Android sparse
images, full Android OTA payloads, cpio, tar and ZIP (APK, AAB, JAR), including images nested in one another or
embedded at an offset. Extraction treats every image as hostile: no traversal, symlinks contained and never
followed, no device nodes or setuid bits, and caps on size, file count, compression ratio and nesting. See
[firmware filesystem images](firmware-images.md).

`carve` (same group) finds where such images sit inside a larger file, along with embedded executables, compressed
streams (gzip, xz, zstd, LZMA, bzip2, LZ4 frames, lzop), JFFS2 and CramFS file systems and TRX, device-tree and FIT,
MBR and GPT, FAT and UEFI containers. Each candidate is checked against its header and, where the format has one,
its CRC or checksum. Inside an image whose contents are compressed blocks or chunks (SquashFS, UBIFS, JFFS2,
CramFS, Android sparse, OTA payload) it reports only validated executables; inside one whose files or volumes are
stored whole (ext, UBI, tar, cpio, ZIP) every validated candidate, marked with the image; and inside a TRX, device
tree, disk, FAT volume or UEFI container, which `fs_list` does not read, every candidate, marked with its
container. Each image's notes count what was left out. It extracts nothing.
See [the MCP reference](mcp.md#inputs-paging-and-decompiler-tokens) and [known limits](known-limits.md#analysis).

## Firmware version diffing

`diff_firmware` (MCP `carve` group, *experimental*) compares two versions of a device update: a vendor container
whose compressed images it decodes and opens as Cortex-M code, an ESP32/ESP8266 flash dump by partition, a
filesystem image, APK or directory by file, or two executables. Components are paired across versions (files by
path, partitions by label, streams by order and size), files are compared by SHA-256 and changed programs taken
apart in turn. For each changed code image it reports functions changed, added and removed with the
`transfer_annotations` match method and confidence, completed by pairing identical and address-normalised bodies
so that code which only moved is not reported, and the strings, version identifiers, endpoints, lock mechanisms,
integrity checks and capture sources one version has and the other lacks. A component id pages one part or diffs
one function instruction by instruction. Time, images analysed and bytes read are budgeted, and whatever a budget
leaves out is listed. Limits: between ESP32 application builds, Xtensa code that only moved is still reported as
changed; microMIPS programs compare no functions. See [firmware version diffing](firmware-diffing.md).

## Claim checking

`check_claim` (MCP core group, *experimental*) checks structured claims about a binary and answers each verified,
refuted (with a counterexample) or unknown (with what would decide it), with the evidence, the method and a
confidence: `exact`, `sampled`, `static` or `heuristic`.

- **`returns`:** one call's result, run with `evaluate_function`.
- **`computes`:** an algorithm or an integer expression, run on seeded generated inputs (empty, single-byte, the CRC
  catalogue's check string, block boundaries, long buffers, and integer edge cases) and compared with Rust reference
  implementations: parameterised CRCs of 8 to 64 bits with catalogue presets, Adler/Fletcher/FNV/djb2 and sums,
  SHA-256, SHA-1, MD5, one SHA-256 block, and byte transforms.
- **`calls`:** directly, through stubs, through callees to a depth, and one call before another on every CFG path.
- **`references`:** who references an address or a string, through pointers in data.
- **`constant`:** an immediate or loaded literal in a function's code.
- **`region`:** a stored checksum recomputed over a range, or a check `integrity_checks` found.
- **`lock`:** a lock mechanism deciding in or guarding a function.
- **`layout`:** a type's member offset and size.

Setup calls run an initialiser first. A mismatch that may come from data the program sets at run time is unknown,
never refuted. Batches of up to 32 claims are budgeted. See [checking claims](claim-checking.md).

## Endpoint inventory

`endpoint_inventory` (MCP `carve` group) lists the network endpoints a binary, an APK or DEX file, or an extracted
firmware tree names: URLs, host names checked against the Public Suffix List, IPv4 and IPv6 literals, certificate
pins and embedded PEM or DER certificates. Look-alikes (version numbers, file names, XML namespaces, netmasks,
package names) are counted as noise, and private, documentation and reserved names are labelled `local`. Findings
are grouped by registrable domain and by file, with string addresses, referencing functions and the networking APIs
they call; directory scans page under file and time budgets. `endpoint_blocklist` writes the chosen hosts as a hosts
file, dnsmasq or unbound configuration, a domain list or an IP list. See
[endpoint inventory and blocklists](endpoint-inventory.md).

## Privacy surface

`privacy_surface` (MCP `carve` group) reports what one binary, APK or DEX file can capture and where it can send it:
audio-input, camera, screen and input-device sources (by API name, by a capture-selecting constant argument or ioctl
request code at the call, and by device-path and Android class-name strings), network and file sinks with the
endpoints they name, capture-to-send call paths ranked by evidence, and what reaches each capture: program start, a
timer, a network command or user input, with `no_user_trigger` when no input or UI handling was found on the way. On
an APK the sources and sinks are the Android APIs the DEX code invokes, merged with its JNI libraries' reports; on a
directory such as an extracted firmware tree it reads one page of programs and APKs and ties a capture to the init
service, systemd unit or init script that starts it at boot. Evidence, not intent. See
[privacy surface](privacy-surface.md).

## File formats

These read embedded metadata and containers without executing, extracting or decompiling anything. The
[file formats reference](file-formats.md) has their bounds and output.

- **Toolchain build info** (`build_info`, `binary build-info`): Go build info as `go version -m` prints it, and the
  Rust dependency lists that cargo-auditable embeds. Both are self-reported by the build, not verified against
  code. See [toolchain build info](file-formats.md#toolchain-build-info).
- **PyInstaller archives and WebAssembly modules** (`pyinstaller_archive`, `wasm_module`): the CArchive cookie,
  Python version and table of contents, and a core WebAssembly module's sections, imports, exports and functions.
  See [PyInstaller and WebAssembly](file-formats.md#pyinstaller-archives-and-webassembly-modules).
- **PE resources and load config** (`pe_resources`, `pe_load_config`): resource leaves with decoded version
  resources and manifests, and the load config's security cookie, SafeSEH, CFG and CET settings checked against
  the header's mitigations. See [PE resources and load config](file-formats.md#pe-resources-and-load-config).
- **MSVC exception handling** (`exception_handlers`, experimental; validated on clang-cl output and on the static
  runtime `cl.exe` compiled for x86, x64 and ARM64): per function, try blocks with typed catch handlers and their
  funclets, destructor cleanups by state, and `__try` scopes with their filters and `__finally` blocks. It reads
  `__CxxFrameHandler3` FuncInfo, `__CxxFrameHandler4` FuncInfo4 (x64), the scope tables of `__C_specific_handler` (x64
  and ARM64) and of `_except_handler3` and `_except_handler4` (x86), and the catchable types of each `_ThrowInfo`.
  Funclets seed function starts, as the `.pdata` entries of x64 and ARM64 images do. See [MSVC C++
  metadata](file-formats.md#msvc-c-metadata).
- **Managed assemblies** (`dotnet_metadata`, `dotnet_il`): ECMA-335 metadata (types, P/Invokes, custom
  attributes, resources) and ILDasm-style CIL for one method. CIL is reported as managed code, never as native
  instructions. See [managed assemblies](file-formats.md#managed-assemblies).
- **Android APKs and DEX** (`dex_metadata`, `dex_code`, MCP `android` group): the manifest (package, SDK levels,
  permissions with protection level and privacy category, components with intent filters, exported state and
  start-at-boot receivers), native libraries with their JNI exports, DEX 035–041 classes and methods, and
  smali-style Dalvik bytecode or structured pseudocode for one method with references resolved; `native` methods
  linked to their JNI exports; the capture APIs the code invokes, linked to permissions and boot receivers; and
  strings hidden behind static decoder methods, recovered by emulating the decoder at each call site. In-house,
  without a Java toolchain. See [Android APKs and DEX](android.md).

## Debugging

The MCP `debug` group exists only on a server started with an allowed `--debug-endpoint`. It connects to a GDB
remote stub the operator started (gdbserver, QEMU, OpenOCD and similar), reads registers, memory, modules and
memory maps, writes snapshots, controls execution in all-stop mode with breakpoints and watchpoints, and binds the
session to a static project so breakpoints take function names and stops are reported in the project's terms.
Memory and register writes need `--debug-writes`, and kill needs `--debug-kill`. rampage never launches or
attaches to a process. Live acceptance has run against QEMU (Cortex-M3). Apple's `debugserver` and Windows targets
through `gdbserver.exe` or `lldb-server` are *experimental*: implemented and tested against protocol transcripts;
`debugserver` has also passed a live acceptance run on arm64 macOS, while the Windows path is not yet
live-verified. See [debug sessions](debug-control.md). The read-only [LLDB query bridge](lldb-query.md)
and [runtime snapshots](runtime-snapshots.md) are separate.

## Heuristic flywheel

*Experimental.* A server started with `--corpus` serves only the `improve` group, through which an agent proposes
library-signature rows from a training split; candidates must pass a fast gate and a held-out gate before
promotion, and promoted rows leave as `.rpack` data packs. Limits: libid is the only family, and against the
deterministic signature generator the agent has promoted no row. Row proposals are therefore infrastructure with a
measured null result, not the mechanism; the gate, the ledgered final split, `.rpack` and `bundle` stay as the judge
and delivery path. See [the flywheel](flywheel.md).

## Desktop UI

*Experimental.* An egui viewer over the same API, for a person to inspect a binary and what an agent established
about it: docked functions, strings, imports and exports, a disassembly listing with clickable references, hex,
graph, cross-references, Ghidra pseudocode, shared annotations (rename, comment, undo), project workspaces, an
assessment page (what the file is, packed code, where to start, guided reports on request, saved as Markdown or JSON),
the findings an agent recorded with their evidence, the contents of firmware images, archives and Android packages,
and an optional assistant that sends questions and tool results to Anthropic's API. It is not a type or struct
editor, a patch editor or a debugger: those stay with the agent through MCP. See the
[desktop UI reference](desktop-ui.md).

## Measurements and development

The `rampage-eval` harness scores library identification on stripped reference copies and on different programs
linking the same library, and function discovery against symbol starts, with no-wrong-name gates and committed
recall floors. The [benchmarks](benchmarks.md) hold the head-to-head agent runs, the static comparisons with
Ghidra and measurements of decoders, recall and discovery speed, each with its method and limits.

| Crate | Purpose |
| --- | --- |
| `rampage-loaders` | Memory-mapped PE/ELF/Mach-O loading and address-based reads |
| `rampage-arch` | Instruction decoding with control-flow classification |
| `rampage-analysis` | Strings, recursive-descent discovery and cross-references |
| `rampage-api` | Session/query layer shared by clients |
| `rampage-debug` | GDB remote protocol client, target descriptions and session thread for the `debug` tools |
| `rampage-mcp`, `rampage-cli`, `rampage-ui` | MCP server, CLI and desktop clients |
| `rampage-decompiler`, `rampage-worker` | Embedded native engine/specifications and supervised worker |
| `rampage-decode` | Bounded decoder providers for explicitly requested file ranges |
| `rampage-signatures` | FLIRT/Function ID-style library-function signatures |
| `rampage-detect`, `rampage-capabilities`, `rampage-constants`, `rampage-yara` | Toolchain/packer detection, capability tags, crypto-constant scanning, YARA rules |
| `rampage-agent` | Desktop assistant conversation over rampage tools |
| `rampage-eval` | Strip-and-compare evaluation of heuristics and the parity scorecard |
| `rampage-plugin`, `rampage-plugin-contract`, `rampage-plugin-worker`, `rampage-componentize` | Experimental component plugins: runtime, schema, worker and build helper |

`tools/armgen` regenerates decoder tables from an AARCHMRS release, one instruction set at a time:

```sh
cargo run --release -p armgen -- <AARCHMRS-directory> A64 crates/rampage-arch/src/a64/spec.rs
```

Test fixtures live in `tests/fixtures`; `tests/fixtures/build.sh` rebuilds them using zig and Apple clang.
`tools/install.sh [ROOT] [--ui] [--plugins]` builds the CLI/native worker, with optional UI and matching plugin worker;
see [source installation](plugins.md#source-installation) for retention, staging and partial-publication behavior.
See [extension points](plugins.md): builtin registries remain internal; the explicit experimental triage-component
host is separate, with no stable public plugin API or automatic discovery.

[arm-spec]: https://developer.arm.com/Architectures/A-Profile%20Architecture
