# Stability policy

In effect since the first public release, 1.0.0-rc.1, and binding from 1.0.0.

This page says which parts of rampage you can build on across releases, which parts may change, and how changes
are announced. rampage's product is its MCP server, so the policy is written around what an agent, a client
configuration or a script depends on.

## Versioning

rampage follows [Semantic Versioning 2.0.0](https://semver.org). The whole workspace shares one version, which the
MCP server reports in its `serverInfo` and `rampage --version` prints.

- **Major** (2.0.0): may make breaking changes to the stable surface below.
- **Minor** (1.1.0): adds tools, arguments, result fields, commands, flags and formats; deprecates without removing.
- **Patch** (1.0.1): fixes bugs without changing the stable surface, except to close a security problem.

Before 1.0.0, any release could break anything. Release candidates (`1.0.0-rc.N`) are previews of the stable
surface; changes between candidates are listed in the [changelog](../CHANGELOG.md).

## Stable

These are covered by the rules in [What counts as breaking](#what-counts-as-breaking).

| Surface | What is stable |
| --- | --- |
| MCP tools | Tool names, their group, argument names and meanings, and result field names and meanings, for every tool in the groups `core`, `detection`, `types`, `runtime`, `diagnostics`, `dotnet`, `android`, `carve`, `formats` and `debug`, plus `enable_tools`. The [tool-group list](mcp.md#tool-groups) is the catalog. The `debug` group (GDB remote stubs) is stable; see the experimental paths below. |
| CLI | Command names (the noun/verb routes and the compatibility spellings), flag names and meanings, and exit status zero on success. `--json` output field names follow the same rules as MCP result fields. |
| Annotation log | The `.rampage` and `.rampage-image` sidecar logs, and the capture-identity logs kept for memory snapshots: their location, the JSON Lines record format, the image identity lines and log format 1 (see [annotation log format](#annotation-log-format)). The project type library, debug-type and debug-signature imports and the findings ledger are stored in this log and covered by it; there is no separate export format. |
| Runtime snapshots | The `rampage-snapshot-v1` format, as described in [runtime snapshots](runtime-snapshots.md#snapshot-format). A v1 reader refuses fields it does not know, so v1 never gains a field: a new field means `rampage-snapshot-v2`. |
| Pack archives | The `.rpack` format, `format_version` 1, as described in [data packs](data-packs.md#export-and-import). A reader accepts every archive of a format version it supports whose `min_rampage_version` it meets; there is no upper bound. Archives exported by 0.1.x keep loading. |
| Data packs | The `rampage-pack.toml` manifest (`format_version` 1) and the content formats it names: signature JSON (hash schemes 1 and 2), PeID `userdb.txt`, YARA, capa rules and constant tables (`format_version` 1). See [data packs](data-packs.md#format-versions). |

## Experimental

These may change or disappear in any minor release. Each is marked as experimental where it is documented.

- **The desktop UI** (`rampage-ui`): its views, keys, local manifests and window behaviour.
- **The macOS `debugserver` and Windows-target debugging paths:** implemented and tested against protocol
  transcripts; `debugserver` has passed one live acceptance run (arm64 macOS), and the Windows path has not run
  against a live target. The `debug` tools' names and arguments are stable; behaviour specific to these stubs may
  change as they are verified further.
- **Raw processor profiles beyond the reviewed ones:** the Sleigh profiles other than MSP430 (`default`) and AVR8
  (`gcc`), which have reviewed C models; the Cortex-M profile (`ARM:LE:32:Cortex`) with its `vector_table`
  and `pointer_tables` seeding, multiple `regions` and `ihex`/`srec` input; the A/R-profile profiles
  (`ARM:LE:32:v7`, `ARM:LE:32:v8T`); the MIPS32 profiles (`MIPS:BE:32:default`, `MIPS:LE:32:default`); and the
  Xtensa profile (`Xtensa:LE:32:default`) with its `esp` format. Their names, discovery behaviour and results may
  change, and so may the `raw` selector's `vector_table`, `pointer_tables`, `regions`, `writable` and `format`
  fields. The `raw` field of `binary_info` (`raw.esp` included) is
  experimental for every Raw profile, though its fields are pinned in the contract snapshots so changes are seen.
- **Xtensa analysis:** Xtensa ELF files, ESP app images and flash dumps, and what `binary_info`, `file_layout`,
  `carve` (`esp_image`, `esp_partition_table`) and `list_dir` (`esp_image`, `esp_flash`) report about them.
- **The `improve` group and the flywheel commands:** the MCP tools served with `--corpus`, the
  `--corpus`, `--flywheel-*`, `--gate`, `--require-novel-gain` and `--observations` options, the
  `report_observation` tool, and the files under `target/flywheel/`.
- **`exception_handlers`:** the MSVC C++ exception-handling tool. Its name and arguments are pinned in the
  contract snapshot, but its row shape may change.
- **`lock_mechanisms`:** the lock-mechanism explainer. Its name and arguments are pinned in the contract snapshot,
  but its categories, result fields and confidence rules may change as it is measured on more firmware.
- **`diff_firmware`:** firmware version diffing. Its name and arguments are pinned in the contract snapshot, but
  its component ids, result fields and pairing rules may change as it is used on more updates.
- **`check_claim`:** claim verification. Its name and arguments are pinned in the contract snapshot, but its claim
  kinds and fields, evidence fields and the rules that decide a verdict may change as it is used on more binaries.
- **`evaluate_function`:** the function interpreter. Its name and arguments are pinned in the contract snapshot,
  but its result fields, stop reasons and the conventions it chooses may change as it is verified on more code;
  this includes float arguments and results (`float`, `return_float`), `trace` and the library models.
- **`rampage-eval`:** the evaluation and benchmark harness, its commands and its report formats.
- **Component plugins:** the WebAssembly triage-component host (`--component`) and its WIT interface, which are
  versioned separately (`0.0.1`); see [plugins](plugins.md).
- **Local caches and UI files:** the desktop UI's project-workspace manifests, the historical function-inventory
  cache, derived analysis caches and the [persistent analysis store](mcp.md#persistent-analysis-store). They can
  be rebuilt or saved again, and a release may refuse an older one. The store's settings
  (`RAMPAGE_ANALYSIS_CACHE`, `RAMPAGE_ANALYSIS_CACHE_MAX_MB`), the `analysis_store` field of `binary_info` and the
  `rampage server store` command are experimental too.
- **The Rust crates as libraries.** rampage is used through MCP, the CLI and its file formats. The crates'
  public Rust APIs are internal and may change in any release.

## What counts as breaking

A change to the stable surface is breaking if a client written against the earlier release can fail or
misread a result. For MCP tools and CLI commands that means:

- removing or renaming a tool, command, argument, flag or result field;
- moving a tool to another group, or out of `core`;
- making an optional argument required, or narrowing what an argument accepts;
- changing a field's meaning, type or units, or the meaning of an argument;
- turning a result that was returned into an error for the same input, except where the input was outside the
  documented limits.

These are not breaking:

- adding a tool, group, command, optional argument, flag or result field (clients must ignore fields they do not
  know);
- adding a value to an open-ended string set such as an error kind, a finding category, a `file_layout` hint
  kind or a detection `sources` entry;
- changing tool descriptions, server instructions, error message text, limitations text or the order of fields;
- changing analysis results: better discovery, decompilation or names are improvements, not API changes, and so
  are changes to detections, heuristic hints (`file_layout`, `probe_compression` candidates), message-send
  resolutions and build matches;
- refusing to decompile an address that analysis judges to lie in encrypted or packed code (see
  [known limits](known-limits.md#analysis)). That judgement is an analysis result, and `explore_encrypted=true`
  (CLI `--explore-encrypted`) still decompiles there, with a warning;
- changing size caps and default page sizes, as long as paging still reports totals and omissions;
- refusing an unknown argument (the argument was never part of the surface).

For file formats:

- A 1.x release reads every file a 1.0 or later 1.x release wrote: annotation logs, snapshots, `.rpack` archives
  and data packs.
- Within a format version, a later release adds information only in ways earlier readers skip, as listed for
  each format below and in [data packs](data-packs.md#format-versions). Earlier readers warn where they can.
- A format change an older reader cannot skip gets a new version marker (`rampage-snapshot-v2`, `.rpack`
  `format_version` 2, a new signature hash scheme), and the new release keeps reading the old version.

### Annotation log format

The log is JSON Lines. Identity lines (`{"image": "<sha256>", "format": 1}`) carry the log format; a log without
one, such as every log 0.1.x wrote, is format 1.

- **Forward, within format 1:** every reader skips edits of a field it does not know (a later release's new kind
  of annotation goes in as an edit of a new field) and ignores keys it does not know on lone edits and identity
  lines. New line kinds, and new keys on batch headers and batch members, are not skipped by every reader (a
  checked read refuses them), so they need format 2.
- **Newer format:** a reader refuses a log that declares a format newer than it reads, naming it, before applying
  any edit; it appends nothing to it. Readers before 1.0 predate the marker and cannot detect a format-2 log.
- **Backward:** every 1.x release opens every format-1 log, including those 0.1.x wrote. Committed logs in
  `tests/fixtures/annotation-logs/`, written by rampage's own writers (names, comments, a batch, ledger entries,
  a type-library declaration and a data type), pin this.
- **Compaction** ([persistence](cli-reference.md#persistence-and-shared-edits)) rewrites a full log as an ordinary
  format-1 log, which every 1.x release reads. It keeps edits of unknown fields and unknown keys on lone edits as
  they are, and leaves alone a log with lines of an unknown kind. `<log>.history` is not part of the format.

## How the stable surface is checked

Snapshots under `tests/contract/` pin the stable surface, and tests compare it with the live build:

- `mcp-tools.json`: every tool's name, group and arguments (type and whether required), from `tools/list` on a
  server with every group, a debug server with `--debug-writes` and `--debug-kill`, and a corpus server (the
  `improve` tools, marked experimental).
- `mcp-results-<group>.json`, one per stable group: the result field paths every tool of the group returns on
  committed fixtures (`debug` against the scripted fake stub). Result fields are observed, not derived from types,
  so a field that a fixture does not produce is not pinned. A tool a group adds without being exercised fails the
  test. `query_debugger` runs against a scripted bridge socket, so its envelope is pinned; the fields inside
  `data` follow the bridge protocol (`rampage-lldb-query-v1`).
- `cli-commands.json`: every CLI route, the compatibility spellings included, with its flags and positionals.
  The hidden aliases that accept MCP tool names (`rampage binary_info FILE`) are a convenience, not part of this
  snapshot: an alias may be added or dropped in any release; the route it points at is what is stable.
- `cli-json.json`: the `--json` field paths of the main commands on committed fixtures.

Each difference is classified. A new tool, command, optional argument, flag or result field, or a widened argument
type, is additive: record it with `RAMPAGE_UPDATE_CONTRACT=1 cargo nextest run --workspace -E 'test(/contract/)'`
and commit the snapshot. A removed or renamed tool, command, argument, flag or field, a newly required argument, a
narrowed type or a tool moved to another group is breaking: the test fails, and the update command refuses it.
Keep the old name working as a deprecated alias, or, for a major release, record the break with
`RAMPAGE_UPDATE_CONTRACT=breaking`. Committed fixtures pin the file formats in the same way: the annotation logs
above, the `compat-v1` data pack and its 0.1.0 `.rpack` archive in `tests/fixtures/packs/`, and the
`rampage-snapshot-v1` files in `tests/data/`.

## Deprecation

- A deprecated tool, argument, command or flag keeps working for at least one minor release, and in practice until
  the next major release.
- Deprecations are listed in the [changelog](../CHANGELOG.md) under the release that made them, with the
  replacement.
- A deprecated MCP tool or argument says so in its description, so an agent sees it. A deprecated CLI command or
  flag prints a warning on stderr.
- The CLI's flat compatibility spellings (`rampage info`, `rampage mcp`, `rampage decompile` and so on) are part of
  the stable surface in 1.x. `rampage server serve` is the primary spelling of `rampage mcp`.

## Security exceptions

A patch release may narrow behaviour to close a vulnerability, for example by refusing an input that crashed a
parser or by tightening a debugger consent check, even where that changes a stable result. The changelog says so.
