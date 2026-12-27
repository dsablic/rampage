# Desktop UI reference

The desktop client is an egui app over the same API as the CLI and MCP server. It is *experimental*: its views,
keys and local files may change in any release (see the [stability policy](stability.md)).

Its role is to let a person inspect and assess a binary and follow what an agent has done; rampage's analysis
work is done through MCP. A type editor and execution control in the UI are not planned.

```sh
cargo run --release -p rampage-ui -- sample.elf
cargo run --release -p rampage-ui -- module.dylib --arch aarch64
cargo run --release -p rampage-ui -- container.bin --image-offset 0x1000 --image-length 4096 --pack example-pack
```

The file is optional; drop a file on the window to open it, an executable or [any
other](#files-that-are-not-executables). The UI also opens universal slices, [runtime snapshots](runtime-snapshots.md)
and validated embedded executable views. A sibling worker is selected when installed; see the [decompiler
reference](../crates/rampage-decompiler/README.md) for native supervision.

## Assessment

A file opens on its **Assessment** tab, one page that says what the file is and where to start:

- the format, platform and signing state, and the compiler, linker, runtime and packer signatures that match;
- code regions that read as packed or encrypted, with the measurements behind that;
- **Start here**: the candidate for `main` with its confidence and evidence, and the entry point;
- what its imports and strings suggest it can do, by area, and how many functions match library signatures, by
  signature source (no function is renamed);
- hashes, entropy and sections.

Every address leads to the listing. Each part is computed in the background and appears when it is ready.

**Guided reports** (network, persistence, privacy, cryptography and lock mechanisms) run only when clicked, because
they cost more than the rest of the page together. They are the same reports as `network_surface`,
`persistence_surface`, `privacy_surface`, `find_crypto` and `lock_mechanisms`: each finding has its confidence and
evidence, a section that is cut says how many findings it has, and the report's limits are listed under it. The page
keeps the names it was computed with: **Refresh** computes it again after renames, without the guided reports.

**Save assessment...** writes the triage report (as `workflow run triage-report` gives it), the `main` report and the
guided reports on the page to a new file: Markdown, or a JSON array of the reports for a name ending in `.json`. It
never overwrites a file. The page and the file hold text from the binary, so treat them like the binary itself.

## Files that are not executables

A file that does not open as an executable gets a page that says what it holds:

- **Android package**: the package, version and SDK levels, permissions with their protection level, components
  (exported ones and those started at boot are marked) and native libraries, which open from there.
- **Files**: the entries of a filesystem image or archive as a tree, with a path filter. An image that starts further
  into the file is found when there is one. Clicking a file opens it: an executable as a project of its own, anything
  else on a page like this one. Clicking an image inside the image (an OTA partition, a UBI volume) lists it.
- **Embedded executables and containers**: what `binary carve` finds, with a field to open an image at an offset.
- **Open as firmware**: boot images, update files, Intel HEX and S-record files, ESP images and Cortex-M code whose
  vector table tells its address open with one click, with the reason shown; for anything else choose the processor,
  the address of the first byte and optionally a range, an entry and a vector table. This is an ordinary
  [Raw project](mcp.md#raw-projects): its names and comments stay in memory.
- **Bytes**: a map of the first 64 MiB (density, padding, text, compressed or encrypted parts) with the hints and
  strings of `file_layout`.

**Contents of ...** in the toolbar leads back to the page while something out of the file is open. A file opened out of
an image is copied to rampage's private cache, as for member paths over MCP, and its annotations belong to that copy;
when several filesystems in one file hold the same path, the UI cannot tell which one is meant and says so.

## Findings

The **Findings** tab shows the ledger that agents fill with `record_finding`: what is established, what is unknown and
which questions are open, each with its confidence, function and address, the tool calls behind it and how it was
settled. Addresses lead to the listing, also those written in the evidence. The tab filters by kind and text, can leave
out resolved and rejected entries, and follows what an agent records while the file is open. It does not edit entries;
undo and redo cover them as they cover names and comments.

## Views and controls

Docked functions, strings, imports and exports lists share a disassembly listing with clickable references,
a hex view for data, a control-flow graph, cross-references and a navigation band across the image.
On an ordinary open, the Pseudocode tab loads Ghidra decompilation in the background and navigates address-linked
tokens; reported recovery issues remain visible rather than treating any rendered C as correct.

The brand context menu's **Open for exact-entry…** opens a selected source with global analysis deferred;
**Exact-entry decompilation…** opens separate controls for the current cursor. **Entry validation** defaults to
**Metadata-backed**; **Analyst-asserted** requires explicit selection. Only **Run** executes, with no containing-
function snap, navigation autorun or automatic fallback. Listing/Pseudocode context actions open controls, not a
request. **Cancel** is cooperative; native FFI can keep the App-wide exact-entry permit until it returns.
Coarse observed host phases are not percentages. See [desktop exact-entry](exact-entry-ui.md) for stale-result
guards, native warnings and host-context evidence. **Start global analysis** is a separate active-module action.

**Project workspace…** retains up to eight actual module Workspaces, including filters, navigation/history and
unsaved editors. Stable module IDs qualify addresses rather than joining by basename or virtual address.
**Save workspace…**, **Preview workspace file…** and **Open reviewed workspace** are separate explicit local
actions; Preview reads only the manifest, while reviewed Open approves listed sources and checked recognized
annotation logs. Restored modules are deferred, and any failed staged load leaves the old bank intact. Ordinary
GUI buttons run background jobs with one workspace-file execution lease until actual completion, including after
**Cancel workspace operation**, review close or bank replacement. The task strip shows backend phases, module
counts and elapsed time, not percentages. Cancellation is cooperative, not a forced syscall interruption. Save
never automatically Previews or Opens; committed or uncertain publication receipts remain visible even after a
stale/cancelled result. Small adoption metadata checks remain on the UI thread, as does annotation-refresh
polling; synchronous programmatic methods and inline `App::blocking` are separate compatibility/test paths. See
[project workspaces](project-workspaces.md) for limits, privacy, annotation-directory context and private
no-overwrite publication.

**Module references…** opens a separate window without running a query. **Apply / Refresh** explicitly queries
PE import/export declarations among the loaded modules, with source-module/hex-slot/filter fields and bounded
fixed-query **Next page** controls. Coverage, ambiguous/unresolved/unsupported rows and exhausted budgets remain
visible. **Cancel query** invalidates authority but retains its lease until the bounded metadata call returns.
**Inspect source slot** navigates raw memory; **Inspect direct target** is offered only for a unique declared direct
link, which may target data, not a function. Neither action starts global analysis or decompilation. Original-source
checks occur on explicit queries/clicks, not repaint, and results remain historical. ELF/Mach-O/snapshots, ordinal
imports and followed forwarders are unsupported. See [module references](module-references.md) for exact raw-byte
identity rules, process-local source binding and API limits; these declarations do not prove runtime flow or ABI.

When an executable embeds others or containers, Carve lists candidates from the same scan as `binary carve`. A
validated executable opens as its own project; an offset and optional length can also be entered explicitly. Carving
does not extract/decompress containers. Embedded-view annotations remain separate from the outer image and are shared
with CLI/MCP clients opening that same view; see [annotation
persistence](cli-reference.md#persistence-and-shared-edits).

| Key | Action |
| --- | --- |
| Space | Switch listing/graph |
| G | Go to address/name |
| Esc or Alt+Left | Back |
| Alt+Right | Forward |
| N | Rename |
| `;` | Comment |
| Ctrl/Cmd+Z | Undo |
| Shift+Ctrl/Cmd+Z | Redo |
| Ctrl/Cmd+D | Open the local read-only LLDB query window |

An undo blocked by another client's edit shows the conflict and offers to discard that step from undo history
without reverting its edits. It does not force an undo through the conflict. Data packs from `--pack` or
`RAMPAGE_PACKS` use CLI precedence; About lists content status and the status bar counts problems. See
[data packs](data-packs.md) and [MCP edit behavior](mcp.md#edits-and-session-state).

## Local debugger observations

The brand's context menu or Ctrl/Cmd+D opens **Read-only debugger**, the LLDB query window, even without a loaded
binary. It does not offer the MCP `debug_*` tools (execution control over GDB remote stubs, see
[debug control](debug-control.md)), which are MCP-only. Opening the
window does not connect. Enter an explicit absolute local Unix socket, then use **Connect stopped session** or
**Refresh stopped session**. The LLDB operator starts the authorized stopped-session endpoint separately.
Module/thread pages, row selection, raw registers, raw memory and UUID-qualified file-address resolution are
explicit actions, without automatic polling, stale-token refresh, retry or navigation. Pages have at most 32 rows;
the structured memory view accepts 1–4,096 bytes and exact mapping permissions.

**Advanced: raw requests and JSON responses** retains the [LLDB protocol](lldb-query.md) templates and **Query**
button. Raw templates require explicit token/placeholder replacement. Responses, paths, registers and bytes remain
local, separate from annotations and the Assistant/provider. **Clear local data** clears window inputs/results
and editor undo state when idle, not saved capture files. Runtime bytes/registers can be sensitive.

An explicit qualified resolution can offer **Go to matching static image address**. Only a separate click uses
the returned file virtual address in the already-open matching Mach-O, never a runtime load address or a reported
module pathname. Typed SDK section/mapping evidence, request/token, exact UUID, architecture/variant, address
width, byte order and readable static backing must agree; otherwise the result remains raw-only. Inputs,
templates, rejected edits, new queries and workspace replacement invalidate the action, including late results.
Source-descriptor/path metadata are checked without mapped-byte reads during painting and revalidated on clicks.

The separate **Prepare capture preview (9 queries)** action composes existing queries for one UUID-matched
ordinary x86-64 Darwin image, one selected thread and at most 4,096 bytes. Prepare semantically validates owned
snapshot bytes without writing files. **Compare prepared capture with original** compares those observations
with the same retained original, not a saved pathname. **Save prepared capture** explicitly publishes historical
data into a private directory without clobbering; staging paths are retained for operator inspection, not unsafe
automatic deletion. Uncertain publication cannot authorize Open or same-destination publication retry.
**Open saved snapshot** requires a current comparison and successful publication, rechecks source/bindings and
actual session document bytes/digest, and refuses while an annotation editor is unsaved. Save never opens itself.

ARM64 runtime DATA order remains unknown, so capture composition and the standalone exporter refuse ARM64
capture; raw inspection and loading existing manual ARM64 snapshots remain available. Matching observations
are non-atomic, not proof of authenticity, equal bytes, a current stop, flow or layout; client timeouts cannot
prove SDK work stopped. The window offers no launch, attach, resume, step, breakpoint, expression or target-write
controls. See the [debugger workspace guide](debugger-workspace.md) for the complete action sequence, source/form/
stop-epoch guards, private publication rules, API and acceptance boundary.

## Assistant and data disclosure

The Assistant tab talks to Claude about the open project. It reads functions, graphs, strings and references
through rampage tools, can save names/comments and typed annotations, and can point the listing at what it
discusses. It offers binary tools from every group, plus interactive `show_address`, but not the file tools
(`list_dir`, `carve`, `archive_inventory`, `fs_list`, `fs_extract`, `endpoint_inventory`, `endpoint_blocklist`,
`dex_metadata`, `dex_code`, `file_layout`, `decode_file_range`, `write_decoded_range`, `probe_compression`,
`inspect_data`, `inspect_raw_code`, `inspect_sleigh`, `pyinstaller_archive`, `wasm_module`, `list_packs`,
`query_debugger`), `report_observation` or the `debug` tools. Its `privacy_surface` reads the open binary, not an
APK or a directory. See the [MCP tool groups](mcp.md#tool-groups) for shared tool names.

Set `ANTHROPIC_API_KEY` through your environment to use the assistant; `RAMPAGE_MODEL` optionally selects the
model. Keep API credentials out of command-line examples, source control and shared logs. Enter submits a
question; Shift+Enter inserts a newline, and Ask also submits. Analysis and conversation run in the background.

Submitting a question sends the conversation and tool results, including code, strings and annotations the
model reads, to Anthropic's API. Use the assistant only with consent to disclose that material to this provider
and to let its tools edit shared annotations. Inspection permission alone does not imply upload permission.
There is no separate per-tool approval dialog in the desktop assistant; do not rely on one to prevent disclosure
or edits. Ordinary local analysis does not require an API key or a model connection. The assistant's analysis
tools do not execute the target or arbitrary shell commands.

## Offscreen checks and performance

`cargo test -p rampage-ui` runs offscreen rendering checks against images in
`crates/rampage-ui/tests/snapshots`. Refresh intentional snapshot changes with:

```sh
UPDATE_SNAPSHOTS=1 cargo test -p rampage-ui --test integration -- snapshots::
```

Review refreshed images rather than treating an update as a correctness check. Analysis jobs run in the background;
on the reported Chrome framework samples (about 190,000 functions and 930,000 strings), frames render in a few
milliseconds. This sample-specific result is not a frame-time guarantee. See
[reported discovery timings and benchmark limits](benchmarks.md#earlier-measurements).
