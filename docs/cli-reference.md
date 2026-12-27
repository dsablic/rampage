# CLI reference

The primary CLI uses noun/verb routes. Flat spellings are accepted as hidden compatibility
commands; routing does not change analysis behavior, output, annotations or MCP tool names. Use
`rampage --help`, `rampage <noun> --help` or `rampage <noun> <verb> --help` for the parser's full option list.

MCP tool names work as hidden aliases where one CLI command does the same thing: `rampage binary_info FILE` runs
`binary inspect`, `rampage list_functions FILE` runs `function list`, and so on, as listed under
[MCP tool names](#mcp-tool-names). Only the exact tool name is an alias; a dashed `binary-info` is refused with
the route named. An unknown subcommand is refused with the command meant: the CLI route of an MCP tool name, or
the nearest routes for a typo.

In the catalog, routes and compatibility spellings follow `rampage`. `FILE` is the image to open, `DIR` a
directory, and `ADDRESS` an address or supported name. Brackets describe optional arguments, not literal input.
A command's target address is `--at` throughout: `function xrefs --at` is `--to` (references to it; `--from` is the
other direction), and the findings commands take `--at` for `--address`.

## Binary queries and scans

| Primary route and operands | Compatibility spelling | Result |
| --- | --- | --- |
| `binary inspect FILE` | `info FILE` | Format, architecture, entry, segments and sections |
| `binary triage FILE` | `triage FILE` | Hashes, entropy, format details, overlay and hints |
| `binary pe-resources FILE [--type TYPE]` | — | PE resource leaves; RT_VERSION and RT_MANIFEST decoded |
| `binary pe-load-config FILE` | — | PE load config, CFG/SafeSEH tables, CET and mitigation findings |
| `binary analyze FILE` | `analyze FILE` | Bounded multi-slice workflow/decompilation report |
| `binary detect FILE [--peid userdb.txt]` | `detect` | Producing toolchain/packer evidence |
| `binary capabilities FILE` | `capabilities` | Corroborated behavior indicators, not proof |
| `binary build-info FILE [--offset N --limit N]` | — | Embedded Go build info and cargo-auditable crates; self-reported |
| `binary pyinstaller-archive FILE [--offset N --limit N]` | — | PyInstaller cookie and TOC page; no extraction |
| `binary wasm-module FILE [--list KIND --offset N]` | — | WebAssembly summary and one list page |
| `binary audit FILE [--include-discovery]` | `audit` | Bounded decode coverage and unreliable-code evidence |
| `binary peripheral-map FILE [--function AT --start A --end A --by-function --offset N --limit N]` | — | Firmware peripheral blocks the loads and stores reach, with offsets and functions ([peripheral map](raw-code.md#which-code-drives-which-peripheral)) |
| `binary carve FILE [--max-candidates N]` | `carve` | Validated embedded headers, and compressed components a header describes; nothing is extracted |
| `binary fs-list FILE [--inner ENTRY]... [--prefix P] [--offset N] [--limit N]` | `fs_list` | Entries of a filesystem image or archive, or a device tree's nodes and properties (`--image-offset`/`--image-length` place it in the file) |
| `binary fs-extract FILE --output-dir DIR [--path ENTRY]... [--inner ENTRY]... [--max-bytes N] [--max-files N] [--max-file-bytes N] [--max-ratio N]` | `fs_extract` | Write entries to a new directory within limits |
| `binary endpoints PATH [--inner ENTRY]... [--cursor C] [--max-files N] [--timeout-ms N] [--xrefs BOOL] [--decode] [--kind K]... [--limit N]` | `endpoint_inventory` | Network endpoints in a binary, directory or filesystem image ([endpoint inventory](endpoint-inventory.md)) |
| `binary lock-mechanisms FILE [--category C] [--offset N] [--limit N]` | `lock_mechanisms` | Signature, MAC, device-binding, anti-rollback, debug and feature locks; takes `--raw-json` |
| `binary integrity-checks FILE [--no-emulate]` | `integrity_checks` | CRC and checksum fields and whether they match (report only; fixing is MCP's `fix`); takes `--raw-json` |
| `binary inventory DIR` | `inventory` | Binaries in bundles/extracted packages; no execution |
| `binary archive-inventory ARCHIVE` | — | Standalone ZIP32 directory metadata, or a static (`ar`) library's members, index symbols and the path that opens each |
| `binary search FILE --query REQUEST.json` | `search FILE --query-json JSON` | Address-sorted byte/text/code/reference evidence |
| `binary list-imports FILE [--contains TEXT]` | `imports` | Imports, libraries and import slots |
| `binary list-exports FILE [--contains TEXT]` | `exports` | Exported symbols |
| `binary scan-yara FILE [--rules FILE_OR_DIR]` | `yara` | Embedded yara-x rule scan |
| `binary scan-capa FILE [--rules DIR]` | `capa` | Mandiant capa file-scope feature subset |
| `binary inspect-data FILE --at ADDRESS [--size N]` | `inspect-data` | Bounded image bytes and pointer candidates ([data inspection](data-inspection.md)) |
| `binary inspect-sleigh FILE [OPTIONS]` | `inspect-sleigh` | Raw byte windows through the bundled Sleigh IDs ([Sleigh decoding](sleigh-decoding.md)) |
| `binary inspect-raw FILE --request JSON` | `inspect-raw` | An explicitly mapped raw-code window ([raw code](raw-code.md#raw-code-windows)) |
| `binary decode FILE --codec C --offset N --length N --expected-output-size N [--output PATH]` | `decode-file` | Decoded bytes of a file range, transient or written to a new file with `--output` ([decoding](decoding.md)) |
| `binary layout FILE [--offset N --length N --block-size N]` | — | Fill/occupied regions, block entropy, string clusters, hashes and hints of any file ([file layout](file-layout.md)) |
| `binary probe-compression FILE --offset N --length N [--expected-output-size N]` | — | Ranked LZSS/LZ4-block decoder parameters for a compressed range ([decoding](decoding.md#probing-an-unknown-variant)) |
| `binary assemble FILE --at ADDRESS --source TEXT` | `assemble` | Read-only assembly proposal; nothing applied ([assembly](assembly.md)) |
| `binary patch-bytes FILE --at A --original-hex H --replacement-hex H --allow-data B --source-sha256 S --expected-revision R` | `patch-bytes` | Persist one reviewed equal-length patch ([patching](patching.md)) |
| `binary revert-patch FILE --at A --source-sha256 S --expected-revision R` | `revert-patch` | Remove one reviewed patch through annotation history |
| `binary list-patches FILE` | `list-patches` | Active patches with source/effective/revision receipts |
| `binary export-patched FILE --destination PATH --source-sha256 S --expected-revision R` | `export-patched` | Effective bytes to a new file only |

Compatibility entries showing only a command name take the same operands and flags as the primary route.
`--rules` is optional when a [data pack](data-packs.md) supplies that kind of rule. YARA `include` statements
are refused in every rule set, including user files, packs and agent-supplied rules; each file must stand alone.
`carve` accepts 1–4096 candidates. Header-estimated extents do not establish that a whole container is valid.
Inside a SquashFS, UBIFS, JFFS2, CramFS, Android sparse or OTA payload image whose validated extent fits the
file, `carve` reports only executables whose headers validate; inside such an ext, UBI, tar, cpio or ZIP image,
every candidate whose header validates. The image's notes count what was left out; `fs_list` lists its files (not yet
for JFFS2 or CramFS). Inside a TRX, device tree, MBR or GPT disk, FAT volume or UEFI volume or capsule, every
candidate is reported, marked with its container. `fs-list` lists a device tree's nodes and properties, not
partitions or volumes: TRX, MBR, GPT, FAT and UEFI are not listed. Disks are looked for only at 512-byte-aligned offsets.
`archive-inventory` has independent row/byte budgets and metadata/member references, not native-image offsets.
See [ZIP32 inventory](archive-inventory.md) for format, path, paging and output limits.
Search requests accept typed names/addresses for ranges and reference targets, not for immediate constants.
Request files require the checked Unix descriptor reader; inline JSON is available on other platforms.
See [search modes, Unicode, budgets and continuation](search.md).

See [CLI batch analysis](cli-analysis.md) for `analyze` task selection, limits, worker requirements and exit
behavior. The flat `analyze` spelling takes the same options:

```sh
rampage binary analyze module.dylib --all-architectures --workflow triage-report \
  --function exported_entry --json
```

## Functions, strings and language metadata

| Primary route and operands | Compatibility spelling | Result |
| --- | --- | --- |
| `function list FILE [--name TEXT] [--symbols-only]` | `funcs` | Recursive-descent functions, or symbols only |
| `function disassemble FILE [--at ADDRESS] [--count N]` | `disasm` | Instructions; defaults to the entry point |
| `function decompile FILE --at ADDRESS [--isolated] [--timeout-ms N] [--memory-mib N]` | `decompile` | Embedded Ghidra C and recovery diagnostics; the worker process may take 30,000 ms and 1,024 MiB unless told otherwise |
| `function decompile FILE --all [--jobs N]` | `decompile` | The C of every function in address order, or JSON rows (`address`, `name`, `code`, `recovery_status`, or `error`); N worker processes at once, by default half the processors, each within `--timeout-ms` per function and `--memory-mib` |
| `function summarize FILE --at ADDRESS` | `summarize` | Structural CFG/reference summary, not recovered source |
| `function pseudocode FILE --at ADDRESS [--structured]` | `pseudocode` | Partial ARM64 SSA with explicit unknowns |
| `function xrefs FILE --to ADDRESS` (or `--at`) or `--from ADDRESS` | `xrefs` | Code/data references; exactly one direction. A field reached through a base register shows `[read 1B at base 0x20000100+0xb, base from ADDRESS]` |
| `function identify FILE [--db DB] [--apply]` | `identify` | Native/PAT matches; optional separate fuzzy candidates |
| `function build-signatures FILE [--output DB]` | `signatures` | Named-function JSON from a binary or a static library (`.a`, `.lib`; relocation-exact patterns); separate fuzzy mode with `--fuzzy-request` |
| `function compare FILE --reference JSON` | `compare` | Versioned, image-matched function-start comparison |
| `function inspect-table FILE --at ADDRESS [--count N]` | `jump-table` | Immutable jump-table validation: an explicit ARM64 table, a resolved switch's dispatch (any architecture), or a 32-bit ARM inline dispatch |
| `function evaluate FILE --at ADDRESS [--arg VALUE]... [--return-bits N]` | | Run a function on arguments with a p-code interpreter (experimental; [details](mcp.md#inputs-paging-and-decompiler-tokens)) |
| `function graph FILE --at ADDRESS` | `graph` | Native control-flow graph, complete or as a summary projection ([tool views](tool-views.md)) |
| `function batch FILE [OPTIONS]` | `batch` | Atomic checked rename/comment/signature/type/global operations from JSON |
| `string list FILE [--min-len N] [--contains TEXT] [--kind path\|device\|url\|format]` | `strings` | ASCII and UTF-16LE strings; minimum defaults to 4; `--kind` keeps one shape, as `list_strings` `kind`. A file with no executable header (a device tree included) is read as its bytes, by file offset (at most 1000 rows; the open error and a count go to stderr; with `--json`, an object with `source: "file_bytes"` and `items` instead of the usual array) |
| `language inspect FILE` | `metadata` | Demangled symbols (C++, Rust, Swift), named RTTI/vtables and ObjC metadata |
| `language objc-sends FILE [--at ADDRESS] [--selector SEL]` | | Objective-C sends resolved to methods ([details](objc-dispatch.md)) |

Noun labels do not narrow the queries: disassembly is not function-bounded, and xrefs can name data or an
instruction. `compare` compares function starts, not decompiled semantics. The hidden `export-cfg FILE`
command is a benchmark action, not an interactive query; see [benchmarks](benchmarks.md).

`decompile --compiler ID` overrides the format-selected Ghidra compiler ID (`golang` for go1.18+ binaries). Sessions select a sibling worker
when present; `--isolated` requires supervision explicitly. See the
[decompiler reference](../crates/rampage-decompiler/README.md) for engine limits and recovery status.
`decompile --view summary|code` fits a large function by keeping fewer evidence rows, and `--view code --page N`
pages C too long for one result, as the [MCP tool](mcp.md#inputs-paging-and-decompiler-tokens) does.
`identify --no-bundled` requires a user database or a matching pack database. `build-signatures` defaults to
stdout; identification defaults to the bundled starter database. See
[library identification](features.md#library-identification).
`identify --db` accepts bounded `.pat`, native `.json`, native `.gz`, or extensionless JSON inputs.
`--fuzzy-db FILE --fuzzy-request FILE` adds read-only suggestions without increasing exact matched/applied counts;
it cannot be combined with `--no-bundled`. `build-signatures --fuzzy-request FILE` builds the separate
fuzzy format. See [signature inputs](signature-imports.md) and [fuzzy requests and limits](fuzzy-signatures.md).
FID import/query uses the explicitly configured trusted-host Rust API; the generic CLI does not launch Ghidra.
`inspect-table --relative-base ADDRESS` selects signed-relative32 rather than absolute64 entries.

## Managed code

| Primary route | Compatibility spelling |
| --- | --- |
| `managed inspect FILE [--list LIST]` | `dotnet FILE` with metadata options |
| `managed disassemble FILE --il METHOD` | `dotnet FILE --il METHOD` |

`LIST` is `types`, `pinvokes`, `attributes` or `resources`. Metadata pages default to `types`.
`--contains TEXT` filters names/targets; `--parent-token TOKEN` filters
attribute targets with `--list attributes`. `--offset N` skips list entries and `--limit N` selects the page
size (default 100). Types include fields, method/property signatures, event types, accessor tokens and IL body sizes;
P/Invokes include DLL/export bindings. Supported attribute values and bounded decoding limits are described in
[managed assemblies](file-formats.md#managed-assemblies). Accessor tokens are metadata bindings, not inferred behavior.
Verified local enum constants appear as metadata rows with field tokens, underlying integral types and exact numeric
values. Aliases are retained; numeric custom-attribute rendering is not replaced by symbolic names.

Resource output retains raw flags/offsets and reference/mapping status, not extracted payloads or validated payload
lengths. Declared/readable/retained/returned counts and truncation notes remain visible. `--parent-token` selects
attribute targets; it is not a resource-owner filter.

`METHOD` accepts a MethodDef token such as `0x0600000d` or `Namespace.Type::Name`; ambiguous overloaded names
report their tokens/signatures. IL output resolves tokens, strings, branches/switches, locals and exception
clauses. In IL mode `--offset N` counts instructions; `--at IL_0042` (also `0x42` or decimal) instead starts at
the instruction containing that IL offset. CIL is never passed to native disassembly/decompilation.

`managed inspect` rejects `--il`; `managed disassemble` requires it. Explicit `--list` conflicts with `--il`,
which also conflicts with `--contains`/`--parent-token`. IL `--at` requires `--il` and conflicts with explicit
`--offset`. The compatibility `dotnet` command retains both modes with the same option validation.

## Annotations and debug types

| Primary route and operands | Compatibility spelling |
| --- | --- |
| `annotation list FILE` | `annotations` |
| `annotation rename FILE ADDRESS NAME` or `--clear` | `rename` |
| `annotation comment FILE ADDRESS TEXT` or `--clear` | `comment` |
| `annotation apply-batch FILE entries.json` | `annotate-batch` |
| `annotation check-names FILE NAME...` | `check-names` |
| `type import-debug FILE [--apply]` | `debug-types` |
| `type import-pdb-names FILE --pdb PDB [--apply]` | — |
| `type import-debug-layouts IMAGE [--apply --review-sha256 SHA]` | — |
| `type layout IMAGE NAME [--member PATH \| --byte-offset N] [--depth D] [--offset N] [--limit N]` | — |
| `annotation record-finding FILE --kind KIND --text TEXT [--id N] [--address A] [--function A] [--evidence TOOL=DETAIL]... [--confidence C] [--status S] [--resolution TEXT]` | — |
| `annotation list-findings FILE [--kind K] [--status S] [--address A] [--function A] [--contains TEXT] [--offset N] [--limit N]` | — |
| `annotation transfer FILE --from OLD [--apply] [--min-confidence C] [--list L] [--offset N] [--limit N]` | — |

Rename/comment take positional operands, not `--at`. `--clear` replaces the new name/text operand and cannot
be combined with it. A batch is a JSON array of `{at, name?, comment?}` entries, at most 1000, applied all or
nothing as one undo step. `check-names` checks identifier validity, address-shaped names and existing use.
Debug import previews bounded embedded DWARF scalar/pointer signatures unless `--apply` is explicit; it does
not replace analyst signatures. See [debug signature import](debug-signatures.md).

PDB name import requires the explicit `--pdb` file and previews by default. `--apply` requests all eligible names
as one atomic annotation batch, not just the displayed page. Undo history is process-local and is not recovered
after the CLI exits. `--offset` (default 0) and `--limit` (default 100, range 1–1000)
select details only; byte caps can shorten them further. JSON output retains whole-operation identity, totals and
success status. Rejections return a failing exit status and, with `--json`, a bounded JSON receipt. Global image
selectors apply to `FILE`, not the PDB. See [PDB name import](pdb-symbols.md#cli).

`annotation transfer` matches `FILE`'s functions with the analyzed build `--from` and previews (or with `--apply`
writes) its annotations here; `--list` pages transfers, matches, changed, added, removed or ambiguous functions.
See [build matching and annotation transfer](build-diffing.md).

### Persistence and shared edits

Names, comments, signatures, types, globals and the investigation ledger (`annotation record-finding` and
`annotation list-findings`, the CLI forms of the [MCP ledger tools](mcp.md#edits-and-session-state)) use an
append-only JSON Lines log. Ordinary files use
`<file>.rampage`; universal slices use `<file>.<arch>.rampage`. Embedded views use
`<file>@0x<offset>[+0x<length>].rampage-image`, separate from the outer file's annotations. CLI, MCP and UI
clients opening the same view share its edits; the UI refreshes external annotations within about a second.

Each edit records its replaced value; undo is another edit. Every reader opens a log of at
most 16 MiB and 8,192 lines. A log that holds or held checked state (patches, type hints, data or operand types,
type libraries, debug types or layouts), or that a checked client writes, is read checked on every open, which
also allows at most 65,536 JSON separators and 8,192 records and 8 MiB of edit text to replay.

An edit that would take the log past a limit compacts it first: the log keeps the current value of each annotation
and the image it was made on, and the log as it was is added to the end of `<log>.history`. That file, with the log
after it, is the full history; rampage never reads it, so it can be moved or deleted. Undo still works in the
sessions that have the log open, and they pick up the new log like any other edit. An edit is refused, and the log
left as it is, when the current annotations alone would fill more than seven eighths of a limit, or when the log
holds lines of a kind this rampage does not know. Ledger writes compact the log, or are refused, earlier: at
three quarters (see [the ledger's limits](mcp.md#edits-and-session-state)).

A batch is stored under a header and
replayed only once all its edits are present. Typed edits participate in dependency-checked undo/redo.
MCP and UI provide undo/redo; the CLI has no separate undo verb. See
[MCP undo behavior](mcp.md#edits-and-session-state).

An image-identity line records SHA-256. When a binary is rebuilt/replaced, old edits still apply by address but
produce identity-mismatch warnings in binary warnings and `list_annotations`. Logs without identity lines
carry a note until the next edit. Replace an open binary by renaming a new file over it rather than truncating
in place: binaries are memory-mapped while open.

Snapshots instead use capture-identity logs, sharing edits only across equal analysis identities in the same
directory by default. Legacy unscoped snapshot logs are not automatically loaded or migrated. See
[runtime snapshots](runtime-snapshots.md) for persistence and explicit cross-directory reuse.

## Captured runtime evidence

Live read-only debugger queries use `runtime debugger query --socket PATH --request JSON` without an image
operand. They require an operator-started local endpoint in an authorized stopped LLDB session, not attachment
or execution control. See the [LLDB protocol and local transport](lldb-query.md). Execution control is in the
MCP-only [debug tools](debug-control.md).

| Primary route and operands | Compatibility spelling |
| --- | --- |
| `runtime pointer observe SNAPSHOT --at SLOT` | `observe-pointer` |
| `runtime pointer compare BEFORE --other AFTER --at SLOT --other-at SLOT` | `compare-pointers` |
| `runtime branch inspect SNAPSHOT --start ADDRESS --at BRANCH` | `observe-indirect-branch` |
| `runtime bytes compare SNAPSHOT --original FILE --module UUID --range ADDRESS:SIZE` | `compare-runtime` |
| `runtime module correlate SNAPSHOT --original FILE --module UUID --at ADDRESS` | `correlate` |

Runtime comparison/branch windows require explicit hexadecimal addresses. `--range` is repeatable. Pointer
observations do not change discovery or prove a call edge; comparison does not independently establish time
ordering or slot correspondence. Branch inspection links a captured ARM64 branch to a slot load in a bounded
window. Byte/module correlation uses an explicit UUID-matched original Mach-O, without annotation transfer.
See [runtime snapshots](runtime-snapshots.md) and the separate [read-only LLDB query bridge](lldb-query.md).

`runtime bytes compare` accepts `--original-image-offset OFFSET` and optional `--original-image-length LENGTH`
to select only the original's embedded executable view. Length requires offset; the capture stays a whole snapshot.
Global `--image-offset` and pointer-comparison peer-image options are not substitutes for these flags.

## Workflows, packs and serving

| Primary route | Compatibility spelling |
| --- | --- |
| `workflow run WORKFLOW FILE` | `report WORKFLOW FILE` |
| `pack list` / `pack check DIR` | `packs list` / `packs check DIR` |
| `pack export DIR -o FILE` / `pack import FILE [--into DIR]` / `pack diff FILE [--against DIR]` | `packs export` / `packs import` / `packs diff` |
| `server serve [--all-tools]` | `mcp [--all-tools]` |
| `server serve tools [NAME] [--group G]` | `mcp tools [NAME] [--group G]` |
| `server store [--clear]` | – |

`server serve tools` lists every MCP tool an all-groups server serves, one line each (name, group, the
description's first sentence); with `NAME`, that tool's full description and arguments (type, whether required,
description); `--group` keeps one group's tools; `--json` prints the rows, and for `NAME` the input schema.

`server store` reports the [persistent analysis store](mcp.md#persistent-analysis-store) (its file, size, bound
and entries per kind); `--clear` deletes it.

Both serving spellings take the same debug options, `--debug-endpoint`, `--debug-writes` and `--debug-kill`, with
their `RAMPAGE_DEBUG_*` variables; [debug control](debug-control.md#consent) lists what each allows.

Registered workflows are `triage-report`, `find-main`, `network-surface`, `find-crypto`, `persistence-surface`,
`privacy-surface`, `string-decoding` and `diff-builds`. Reports retain evidence, confidence, limits and suggested next tools.
Workflows take a binary: `privacy-surface` on an APK, a DEX file or a directory is MCP-only, as are the `android`
tools (`dex_metadata`, `dex_code`) and the file tools `list_dir`, `fs_list`, `fs_extract`, `endpoint_inventory` and
`endpoint_blocklist`.
`--limit N` caps findings per section (default 25, maximum 200); `--no-decompile` skips find-main's preview.
`diff-builds` requires `--other FILE`; `--other-image-offset OFFSET` and `--other-image-length N` select an
embedded second image. These second-input options are rejected for workflows that do not compare images.
See [data packs](data-packs.md), [MCP](mcp.md) and the [internal workflow registry](plugins.md).

## Global options and addresses

- `--json`: machine-readable query output. MCP serving uses its protocol, not the CLI text/JSON renderer.
- `--arch ARCH`: selects a universal Mach-O slice (of a binary or a universal static library), e.g. `x86_64`,
  `aarch64` or `arm`.
- `FILE` may name a static library member, `'lib.a(member.o)'` (quoted for the shell; `member.o#N` where names
  repeat; `--arch` picks a universal library's slice), of an `ar` archive or an MSVC `.lib`; see
  [object files](object-files.md).
- `--image-offset OFFSET`: opens an embedded ELF/PE/Mach-O in place; hex `0x...` or decimal. For a universal
  Mach-O this is the fat header's offset; use `--arch` for its slice. Offset 0 without a length opens the file itself.
- `--image-length N`: requires `--image-offset`. It selects the embedded extent; bytes after the executable's
  header-derived extent within that selection can become its overlay. Without a length, those bytes are excluded.
- `--pack DIR`: repeatable data-pack layers; directories from `RAMPAGE_PACKS` load afterward.

JSON, architecture and image options can appear before or after command names; packs can be supplied at route
levels in precedence order. Embedded-image options are rejected by `carve`, `inventory`, pack commands,
MCP serving and runtime correlation/comparison actions that do not open a single image. `function compare`
does accept an embedded view. `diff-builds` applies the global image selection to its first input only;
use its `--other-image-*` options for the second. MCP tools take `image_offset`/`image_length` per call instead.

### Raw Projects

`--raw-json JSON` or `--raw-request REQUEST` (a regular JSON file of at most 1 MiB) opens the positional file as
an ordinary Raw Project instead of admitting a native header. The `RawProjectRequest` has `profile` (a closed Raw
language ID),
`offset` and `length` (original-file bytes, 1..=131072, or up to 4 MiB for the ARM, MIPS32 and Xtensa profiles), an optional
`decode` (map a decoder's output over that range as the code region, so `length` counts encoded bytes, at most
8 MiB), `base_address`, optional `entry` and `seeds` (internal code-space BYTE addresses), and for Cortex-M an
optional `vector_table` (`true` for one at `base_address`, or its address), `pointer_tables` (`true` seeds
functions from tables of Thumb code pointers, `false` never scans, unset scans when discovery finds under one
function per 16 KiB), `scatter_load` (`false` reports the startup copies without mapping them) and `regions`
(further code, data or RAM regions of the same file, from a file range, decoded in memory, or copied `from`
another region). `writable` states whether the program writes the primary code region (a region's own `writable`
does so for a `code` region; Cortex-M only): `true` maps it `rwx` for the decompiler, so reads of its globals are
never folded into the bytes the image holds; unset, Cortex-M code mapped in SRAM is writable, as is a decoded primary
region that discovered code stores into ([writable code regions](mcp.md#writable-code-regions)). `format` `ihex` or `srec`
reads Intel HEX or S-records, whose records state every address (omit `offset`, `length` and `base_address`).
Unknown fields are rejected. The mapping is an analyst assertion; see
[Raw code](raw-code.md) for the workflow and [Sleigh decoding](sleigh-decoding.md#ordinary-raw-projects) for
profiles and limits.

```sh
raw='{"profile":"TI_MSP430:LE:16:default","offset":0,"length":30,"base_address":"0x4400","seeds":["0x4400","0x4410"]}'
rampage --json --raw-json "$raw" function list code.bin
rampage --json --raw-json "$raw" function disassemble code.bin --at 0x4400
fw='{"profile":"cortex-m3","offset":0,"length":800,"base_address":"0x8000000","vector_table":true}'
rampage --json --raw-json "$fw" function list tests/fixtures/firmware/raw-cortex-m.bin
stages='{"profile":"cortex-m3","offset":0,"length":1024,"base_address":"0x8000000","vector_table":true,
  "regions":[{"kind":"code","base_address":"0x20000000","offset":"0x400","length":128}]}'
rampage --raw-json "$stages" function decompile tests/fixtures/firmware/raw-cortex-m-stages.bin --at 0x2000002c
rampage --raw-json '{"profile":"cortex-m3","format":"srec"}' function list tests/fixtures/firmware/raw-cortex-m-stages.srec
```

The two options exclude each other, `--arch` and `--image-*`. They apply only to `binary inspect`, `binary audit`,
`binary capabilities`, `binary peripheral-map`, `binary search`, `function list`, `function disassemble`, `function graph`,
`function xrefs`, `function decompile`, `function evaluate` and `function identify` (without `--apply`); other
commands refuse them.
Raw annotations are memory-only and never written beside the source, so every annotation command is refused here:
each CLI run would discard edits and could only ever list nothing.

Native addresses accept `0x` hex, decimal, symbols/exports/import stubs or `sub_<hex>`, except explicit runtime
comparison slots/ranges and branch windows. `sub_<hex>` is how every command names code without a symbol, calls in
`function decompile` output included, so a name copied from one command's output works in another. JSON addresses are `"0x…"` strings: common consumers lose integer
precision above 2^53. Managed `--at` is an IL offset, not a native address.

## MCP tool names

Each MCP tool below is a hidden alias for its CLI route, at the top level (`rampage binary_info FILE`) or within the
route's group (`rampage binary binary_info FILE`). A route that needs flags to do what the tool does is not an
alias; an unknown-subcommand error names it with its flags instead. MCP tools not listed have no CLI command, and
the error says so. The table is kept in sync with `MCP_ROUTES` in `crates/rampage-cli/src/names.rs` by a test,
which also checks that every entry names a real route. `rampage help binary_info` shows the route's help.

| MCP tool | CLI route |
| --- | --- |
| `binary_info` | `binary inspect` |
| `triage` | `binary triage` |
| `inspect_sleigh` | `binary inspect-sleigh` |
| `patch_bytes` | `binary patch-bytes` |
| `revert_patch` | `binary revert-patch` |
| `list_patches` | `binary list-patches` |
| `export_patched` | `binary export-patched` |
| `assemble` | `binary assemble` |
| `search` | `binary search` |
| `inspect_data` | `binary inspect-data` |
| `inspect_raw_code` | `binary inspect-raw` |
| `decode_file_range` | `binary decode` |
| `write_decoded_range` | `binary decode --output <PATH>` (not an alias) |
| `file_layout` | `binary layout` |
| `probe_compression` | `binary probe-compression` |
| `pe_resources` | `binary pe-resources` |
| `pe_load_config` | `binary pe-load-config` |
| `detect_tools` | `binary detect` |
| `capabilities` | `binary capabilities` |
| `peripheral_map` | `binary peripheral-map` |
| `build_info` | `binary build-info` |
| `analysis_diagnostics` | `binary audit` |
| `carve` | `binary carve` |
| `fs_list` | `binary fs-list` |
| `fs_extract` | `binary fs-extract` |
| `endpoint_inventory` | `binary endpoints` |
| `lock_mechanisms` | `binary lock-mechanisms` |
| `integrity_checks` | `binary integrity-checks` |
| `archive_inventory` | `binary archive-inventory` |
| `pyinstaller_archive` | `binary pyinstaller-archive` |
| `wasm_module` | `binary wasm-module` |
| `list_imports` | `binary list-imports` |
| `list_exports` | `binary list-exports` |
| `yara_scan` | `binary scan-yara` |
| `capa_detect` | `binary scan-capa` |
| `list_functions` | `function list` |
| `disassemble` | `function disassemble` |
| `decompile` | `function decompile` |
| `function_summary` | `function summarize` |
| `function_graph` | `function graph` |
| `batch` | `function batch` |
| `xrefs` | `function xrefs` |
| `identify_functions` | `function identify` |
| `build_signatures` | `function build-signatures` |
| `inspect_jump_table` | `function inspect-table` |
| `evaluate_function` | `function evaluate` |
| `list_strings` | `string list` |
| `language_metadata` | `language inspect` |
| `objc_sends` | `language objc-sends` |
| `dotnet_metadata` | `managed inspect` |
| `dotnet_il` | `managed disassemble` |
| `list_annotations` | `annotation list` |
| `rename` | `annotation rename` |
| `set_comment` | `annotation comment` |
| `annotate_batch` | `annotation apply-batch` |
| `check_names` | `annotation check-names` |
| `record_finding` | `annotation record-finding` |
| `list_findings` | `annotation list-findings` |
| `transfer_annotations` | `annotation transfer` |
| `import_debug_signatures` | `type import-debug` |
| `import_debug_layouts` | `type import-debug-layouts` |
| `import_pdb_names` | `type import-pdb-names` |
| `observe_pointer` | `runtime pointer observe` |
| `compare_pointer_observations` | `runtime pointer compare` |
| `observe_indirect_branch` | `runtime branch inspect` |
| `compare_runtime_bytes` | `runtime bytes compare` |
| `query_debugger` | `runtime debugger query` |
| `list_packs` | `pack list` |
