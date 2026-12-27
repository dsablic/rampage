# rampage

rampage is a reverse-engineering tool built for AI agents. Its product is an
[MCP](https://modelcontextprotocol.io) server: an agent such as Claude Code connects to it and loads, disassembles,
decompiles, searches, types and annotates binaries through tools whose results are compact, paged and
evidence-linked. A CLI and a desktop UI use the same analysis API.

It is for agents doing reverse engineering, and for the people who run them: malware and firmware analysts,
vulnerability researchers, and anyone who wants a model to answer questions about a binary without driving a
GUI disassembler through a bridge.

Why it matters:

- **Built for model context.** Every tool has a size cap, pages large results with explicit cursors and totals,
  and says what it left out. Tools are grouped, so a session starts with a short tool list and enables more on
  demand.
- **Native and self-contained.** Loaders, decoders and analysis are written in Rust. Decompilation uses Ghidra's
  decompiler, embedded with its processor specifications: no Java, no Ghidra install, no project import step.
- **Evidence over assertion.** Results carry their evidence, confidence and limitations. Annotations and an
  investigation ledger persist beside the binary and replay in every client.
- **Heuristics as data.** Library signatures, detection rules, capa and YARA rules and crypto constants are data
  packs, which can be added, exported and checked without rebuilding rampage.

rampage is Apache-2.0. The [changelog](CHANGELOG.md) describes each release and the
[stability policy](docs/stability.md) what 1.x promises. Use rampage on files and processes you own or are allowed
to inspect.

## Evidence: agent head-to-head

One model (`claude-sonnet-5-5` through Claude Code) answered the same tasks through one MCP server at a time:
rampage, or REA's MCP server (`morluto/rea` 6.8.0) over headless Ghidra 12.2. Suite v2 has 15 harder tasks
(stripped C++, typing, multi-step investigation, a 49.2 MB stripped Go binary, raw firmware, build diffing),
each run 3 times per server and scored by machine against truth derived independently of both servers.

| Suite v2 | rampage | REA (Ghidra) |
| --- | --: | --: |
| Correct, strict, all 15 tasks | 44/45 | 38/43 |
| Correct, core only (C++, typing, investigation; the fairer view) | 29/30 | 25/28 |
| Server tool calls per run, median | 3 | 6 |
| Wall time per run outside the scale tasks, median | 12.5 s | 27.0 s |
| Reported model cost over the scored runs | $3.63 | $5.57 |

On these tasks with one model, rampage is modestly ahead on accuracy and clearly ahead on tool calls, time
and tokens. The tasks were written by the rampage project and lean towards what it was built for; REA ran without
Rizin, so part of its catalog could not run; 15 tasks × 3 runs is small. REA's denominator is 43 because two of
its runs fell back to another model and are excluded. Read the [suite v2 report](docs/benchmarks/agent-h2h-v2-2026-11-05.md)
for its fairness corrections to scoring, the failure analysis and rampage's own ranked gaps. The 1.0 run of
[suite v3](docs/benchmarks/agent-h2h-v3-2026-11-14.md) (21 tasks × 3) scored rampage 57/63 and REA 61/63: both
servers were perfect outside the semantics tasks, where every miss on either side was the model's hand arithmetic,
and rampage used a median of 2 tool calls against 6, 10.7 s against 31.6 s. See the
[first head-to-head run](docs/benchmarks/agent-h2h-2026-11-05.md) for 20 simpler tasks, where both servers were
near 100%.

## Quickstart

### Build and install

Each [GitHub release](https://github.com/dsablic/rampage/releases) has prebuilt archives for macOS on Apple silicon
(`aarch64-apple-darwin`), Linux x64 (`x86_64-unknown-linux-gnu`) and Linux ARM64 (`aarch64-unknown-linux-gnu`), each
with a `.sha256` file. Download both into one
directory and run `tools/install.sh --archive rampage-<version>-<target>.tar.gz` from a checkout; it verifies the
checksum before installing. To build from source instead, you need:

- a Rust toolchain through [rustup](https://rustup.rs) (`rust-toolchain.toml` pins Rust 1.100.0, edition 2024,
  and rustup installs it on the first build);
- a C/C++ compiler and zlib development files, for the embedded decompiler:
  - macOS: the Xcode Command Line Tools (`xcode-select --install`);
  - Debian or Ubuntu: `sudo apt install build-essential zlib1g-dev clang`.

The build compiles Ghidra's C++ decompiler and takes 10 to 30 minutes; see
[getting started](docs/getting-started.md#1-build-and-install).

```sh
git clone https://github.com/dsablic/rampage.git
cd rampage
tools/install.sh            # builds and installs rampage and rampage-worker into ~/.local/bin
```

`tools/install.sh ROOT` installs into `ROOT/bin` instead, and `--ui` adds the desktop client. The rest of this
page assumes `rampage` is on `PATH`.

Keep `rampage-worker` beside `rampage`: decompilation runs in that supervised worker process, with time, memory
and output limits. **If rampage cannot find the worker, it decompiles in-process**, inside `rampage` itself. The
MCP server warns about this at startup, and each `decompile` result says which it used (`"decompiler":
"supervised"` or `"in-process"`). Add `--require-worker` to `rampage server serve` to refuse instead.

### Connect Claude Code

```sh
claude mcp add rampage -- rampage server serve
```

This registers rampage for the current directory only (Claude Code's default `local` scope). To use it in every
project, register it with user scope:

```sh
claude mcp add --scope user rampage -- rampage server serve
```

Then ask Claude about a binary, for example:

> Using rampage, look at tests/fixtures/bench-v2/bin/vault-arm64.macho. It encrypts a message with a stream
> cipher. Which function derives the cipher's key, and what constant does it XOR into each key word?

### Connect another MCP client

rampage speaks MCP over stdio. Most clients take a JSON `mcpServers` entry:

```json
{
  "mcpServers": {
    "rampage": {
      "command": "rampage",
      "args": ["server", "serve"]
    }
  }
}
```

Use the absolute path to `rampage` if the client does not inherit your `PATH`. For a client that does not refresh
its tool list when tools change, add `"--all-tools"` to `args` so every group is listed from the start.

The [getting-started tutorial](docs/getting-started.md) walks through a first investigation on a committed
fixture, tool call by tool call.

### Use the CLI

The CLI exposes the same analysis for scripts and quick looks:

```sh
rampage binary triage tests/fixtures/bin/hello-x64.elf
rampage function list tests/fixtures/bin/hello-x64.elf --name main
rampage function disassemble tests/fixtures/bin/hello-x64.elf --at main --count 20
rampage function decompile tests/fixtures/bin/hello-x64.elf --at main
rampage workflow run triage-report tests/fixtures/bin/hello-x64.elf
```

Add `--json` for machine-readable output. `rampage --help` lists every command; the
[CLI reference](docs/cli-reference.md) has the full catalog. MCP tool names work too, where one command does the
same thing (`rampage binary_info FILE` runs `binary inspect`), and a mistyped command is answered with the one
meant.

## Capabilities

Areas marked *experimental* may change in any release; see the [stability policy](docs/stability.md).

- **Analysis:** recursive-descent function discovery, control-flow graphs, cross-references, strings, imports
  and exports; stripped Go function names from the pclntab; C++ class names and base classes from RTTI and
  vtables; MSVC vftables and exception tables in PE images (`__CxxFrameHandler3`, and x64 `__CxxFrameHandler4`
  whose funclets and destructors also seed function starts), with virtual calls annotated by slot in decompiled C;
  Swift names demangled everywhere, and Mach-O Swift types, fields, conformances and protocols, with a stripped
  binary's type metadata accessors and protocol witnesses named;
  Objective-C classes, methods and properties, and message sends resolved to their selector and, where the
  receiver's class is evident, the method that runs (`objc_sends`); guided reports (`triage_report`, `find_main`,
  `network_surface`, `persistence_surface`, `string_decoding` and `diff_builds` in `core`, `find_crypto` in
  `detection`, `privacy_surface` in `carve`).
- **Build matching:** `transfer_annotations` matches functions one-to-one with an analysed earlier build, each
  match with a confidence and ambiguity reported rather than guessed, and previews or applies its names, comments,
  signatures, types and globals as an undoable batch. See [build diffing](docs/build-diffing.md).
- **Decompilation:** C from the embedded Ghidra decompiler, with address-linked tokens and recovery diagnostics,
  run in a supervised worker with time, memory and output limits when `rampage-worker` is installed, and
  in-process otherwise.
- **Typing:** rename and retype locals and parameters by storage, a project type library with C declarations and
  bundled libc/POSIX/Win32 basics, types on data and operands, stack frames, type propagation across calls, and
  checked DWARF and PDB type import. Decompiled parameters of stripped code take pointer and structure types from
  their own dereferences and from their callees' recovered prototypes, and functions named by applied library
  identification take the library's prototype ([type propagation](docs/type-propagation.md)). `recover_classes`
  groups the parameters that hold the same C++ object into one class structure, linked through RTTI vtables and
  constructors, with pointer, class-pointer and vtable-pointer fields
  ([shared class types](docs/type-propagation.md#shared-class-types)). `get_type` also reads layouts straight from a binary's DWARF, and from the
  Go runtime type descriptors of stripped Go binaries, by member path or byte offset.
- **Search and patching:** byte, text, regex, immediate, instruction and reference search (on 32-bit ARM and
  Thumb, constants loaded from literal pools or built by MOVW/MOVT, and structure fields reached through a base
  register plus an offset); an assembler for an x86/x64/AArch64 subset;
  checked byte patches kept in the annotation log and exported to a new file.
- **Formats:** ELF, PE and Mach-O (including universal binaries and embedded images), ELF, COFF and Mach-O object
  files and static library (`.a`, `.lib`) members with relocations applied ([object files](docs/object-files.md)), .NET metadata and CIL,
  [Android APKs and DEX](docs/android.md) (manifest, permissions, components, JNI libraries, Dalvik bytecode and
  pseudocode, strings hidden behind decoder methods), Go build info, cargo-auditable data, PE resources and load
  config, PyInstaller archives, WebAssembly module summaries, ZIP inventory, ESP32/ESP8266 app images and flash
  dumps, raw firmware windows, and a [file layout](docs/file-layout.md) of any file (padding, entropy, string
  clusters, hashes and labelled hints).
  `carve` finds embedded executables, compressed streams, filesystem images (UBI, UBIFS, JFFS2 and CramFS among
  them) and TRX, device-tree, MBR/GPT, FAT and UEFI containers, each checked against its header. `list_dir` lists
  a folder with each file's sniffed format, and `triage` on a file with no executable header answers with its
  layout, compressed components and carve candidates, so an agent given only a directory can start.
- **Firmware filesystem images:** `fs_list` and `fs_extract` read SquashFS, ext2/3/4, UBI volumes, UBIFS, Android
  sparse images, full Android OTA payloads, cpio, tar and ZIP (APKs included), also compressed (`.tar.gz`,
  `.tar.xz`, ...), in pure Rust, with hostile-input limits. See [firmware filesystem images](docs/firmware-images.md).
- **Processors:** x86 and x86-64; AArch64, ARM and Thumb from Arm's machine-readable specification; MIPS
  (position-independent Linux userland with GOT and `$gp` resolution, MIPS16e decoded natively beside MIPS32 as
  OpenWrt builds it, and MIPS32 boot ROMs as Raw projects),
  PowerPC, RISC-V, SPARC, s390x and m68k through Capstone; Xtensa natively (ESP32 and ESP8266: ELF files, app
  images and flash dumps, windowed and call0 code, *experimental*); fifteen more families (MSP430, AVR8, 8051, Z80,
  eBPF, LoongArch and others) as Raw Projects through Ghidra's Sleigh. Sleigh profiles other than MSP430
  and AVR8 are *experimental* and disassemble without decompiling.
- **Firmware** (*experimental*): a Cortex-M Raw profile for headerless Thumb images that discovers, decompiles
  and seeds from the vector table, from code-pointer tables (scanned by itself when discovery is sparse), from code
  pointers in data records and from the CRC routines `integrity_checks` infers; a compressed image opened directly
  as the code region, with ranked load-address candidates and a check of the base you chose; startup scatter-load
  copies followed and mapped at their run addresses; `find_main` and `binary_info`'s starting points following the
  reset handler; up to 15 further code, data or RAM regions; Intel HEX and Motorola S-record input;
  `probe_compression` for unknown LZSS and LZ4 variants; and integrity checks that find and fix an image's CRCs and
  checksums and verify those in a container's records; a code region the program writes (an application that runs
  from RAM) writable for the decompiler, so its globals do not fold to the image's bytes; a vector table the reset
  code fills in RAM and installs through VTOR read from those stores; and `peripheral_map`, which lists which code
  reads and writes which memory-mapped peripheral without an SVD. Code addresses with the Thumb bit set work where
  the code is known to be Thumb. Strings, triage, crypto and lock-mechanism tools work on Raw projects too. See
  [how to read the code in a firmware update file](docs/firmware-walkthrough.md).
- **Device privacy:** `endpoint_inventory` lists the hosts, URLs, IPs and certificates a binary or an extracted
  firmware tree names, `endpoint_blocklist` writes them as a router blocklist, and `privacy_surface` maps what a
  program, an Android app or a whole extracted tree can capture, where it can send it and what starts it at boot.
  See [how to check what a device records and where it sends it](docs/device-privacy-check.md).
- **Claim checking (experimental):** `check_claim` checks what an agent states before it is reported, such as
  "sub_1234 computes CRC-32", "main calls decrypt_config before connect", "this returns x*3+1", or "this string is
  only used by the updater". Each claim is answered verified, refuted with a counterexample, or unknown with what
  would decide it, by running the function on generated inputs against Rust reference algorithms, recomputing
  checksums, and reading the call graph, references and types. See [checking claims](docs/claim-checking.md).
- **Update diffing (experimental):** `diff_firmware` compares two versions of a device update in one call, whatever
  their form (update containers, ESP flash dumps, filesystem images, APKs, executables, directories): components
  and files added, removed or changed, and per changed program the functions (matched, with confidence), strings,
  versions, endpoints, lock mechanisms and integrity checks that differ, with moved code not reported as change.
  See [firmware version diffing](docs/firmware-diffing.md).
- **Library identification and detection:** FLIRT/FunctionID-style signatures with bundled databases (which
  also name the MSVC runtime, Visual C++ CRT and UCRT, in stripped x86 and x64 PE binaries), user PAT
  and Ghidra FID input, fuzzy candidates, packer/compiler detection (including signatures converted from Detect It
  Easy), databases built from static libraries with patterns that leave out exactly the bytes relocations patch,
  encrypted or packed code detection that keeps discovery out of it, YARA, a capa subset, capability tags
  and crypto constants, all extendable with data packs.
- **Persistent analysis store** (*experimental*): release builds save function discovery and each decompiled
  function per user and reuse them when the same binary is opened again with the same inputs, across processes;
  `rampage server store` shows what it holds. See [the store](docs/mcp.md#persistent-analysis-store).
- **Debugging:** connect to an operator-started GDB remote stub (gdbserver, QEMU, OpenOCD), read state, control
  execution, set breakpoints by function name, and bind the session to a static project. Memory and register
  writes and kill need explicit operator flags. Apple `debugserver` and Windows-target stubs are *experimental*:
  `debugserver` passed a live acceptance run on arm64 macOS, and the Windows path is not yet live-verified.
  rampage never launches or attaches to a process itself.
- **Findings ledger:** `record_finding` and `list_findings` keep what an agent established, what it does not know
  and its open questions, with evidence and confidence, in the annotation log beside the binary.
- **Heuristic flywheel** (*experimental*): a corpus built from pinned open-source libraries, a gate on held-out
  ground truth, and `.rpack` data packs for what passes. Its deterministic signature generator and call-graph
  naming ship in the bundled databases. An agent proposing signature rows through the restricted MCP server has
  not beaten that generator, so row proposals are kept as infrastructure, not as the mechanism; the gate, the
  held-out splits, `.rpack` and `bundle` judge and deliver heuristic changes. See [the flywheel](docs/flywheel.md)
  for what it has and has not shown.
- **Desktop UI** (*experimental*): a viewer for a person to inspect a binary, with listings, graphs,
  decompilation and shared annotations in one window. Editing types and driving a debugger stay with the agent.

The [feature overview](docs/features.md) and [MCP reference](docs/mcp.md) describe each area and its limits.

## Platforms and known limits

### Supported hosts

| Host | Status |
| --- | --- |
| macOS on Apple silicon | Tested; the primary development host. |
| macOS on Intel | Untested: it should build from source, but no one has run the tests on it. |
| Linux x64 (Ubuntu 24.04) | Supported. CI builds the whole workspace and runs its tests and Clippy; release archives are built for `x86_64-unknown-linux-gnu`. The desktop UI builds but its interface is untested there. |
| Linux ARM64 (Ubuntu 24.04) | Supported. CI builds the whole workspace and runs its tests and Clippy on a native ARM64 runner; release archives are built for `aarch64-unknown-linux-gnu`. The desktop UI builds but its interface is untested there. |
| Windows | Not supported as a host in 1.0; planned for 1.x. |

On any host, rampage analyses PE, ELF and Mach-O binaries alike. Windows PE binaries can be analysed, and Windows
targets debugged through an RSP stub, from a macOS or Linux host.

### Known limits

- Without `rampage-worker` beside `rampage` (or named by `RAMPAGE_WORKER`), decompilation runs in-process,
  without the worker's limits. Use `--require-worker` when you analyse hostile files.
- Decompilation produces C; it does not prove the recovered program is correct. Results report their recovery
  issues.
- Worker supervision bounds time, memory and output; it is not an OS sandbox. Analyse untrusted files in a VM or
  container if you need isolation.
- rampage itself uploads nothing, but an AI client sends tool results (strings, disassembly, decompiled code) to
  its model provider. Make sure you may disclose that material; see
  [data disclosure](docs/mcp.md#authorization-and-data-disclosure).
- Bundled library signatures match the library builds they were made from, not every version. For the MSVC
  runtime they name about 55% of the runtime functions in a statically linked binary of a CRT version they were not
  built from, with no wrong name on held-out builds (any public name of an address counts), on clang-cl and
  lld-link builds. On binaries built with Microsoft's own compiler and linker (mostly dynamically linked C++
  programs) they name about 26% at precision 0.99 on the set the rules were tuned on, and 15% at precision 0.998 on
  a fresh set of VS 2022 builds the rules had not seen. The
  Universal CRT rows come from the UCRT of SDK 10.0.10240 and name only about a tenth of a newer UCRT, which recent
  VS 2019 and 2022 builds link ([known limits](docs/known-limits.md#library-identification)).
- Encrypted or packed code is detected, not unpacked: discovery and decompilation stay out of it unless asked.
- Android DEX code is listed as Dalvik bytecode and structured pseudocode, not decompiled to Java; JVM class files
  are not read.
- microMIPS code is not decoded; MIPS16e is, in 32-bit ELF files whose header marks it (most OpenWrt programs).
- Object files: one library member per project, no 32-bit Mach-O objects, and no core dumps.
- Not yet built: Swift class vtables and ELF/COFF Swift metadata (Mach-O types and conformances are read), C++
  scalar field types, ARM64 and Itanium exception tables, and incremental re-analysis after edits.
- The benchmarks above use one model and one client; they are not general accuracy guarantees.

[Known limits](docs/known-limits.md) has the full list, and the
[comparison with Ghidra, IDA and REA](docs/comparison.md) sets it against other tools.

### Troubleshooting

- **The server is not listed in `/mcp`.** `claude mcp add` without `--scope user` registers rampage only for the
  directory you ran it in; run `claude mcp list` there, or add it again with `--scope user`. Check that
  `rampage server serve` starts from a shell: it waits for a client on stdin (Ctrl-C ends it), and a
  "command not found" means `rampage` is not on `PATH`.
- **A GUI client cannot start `rampage`.** Desktop apps often do not inherit your shell's `PATH`. Put the
  absolute path in `command`, such as `/Users/you/.local/bin/rampage` (`command -v rampage` prints it).
- **The server warns that no `rampage-worker` was found.** `decompile` then runs in-process. Install both
  executables with `tools/install.sh`, keep them in one directory, or set `RAMPAGE_WORKER` to the worker's path.
- **The build is slow.** `tools/install.sh` compiles Ghidra's C++ decompiler and optimises the whole release
  build from scratch on every run: expect 10 to 30 minutes. See
  [getting started](docs/getting-started.md#1-build-and-install) for a measured time.

## Documentation and project

- [Documentation index](docs/index.md): tutorials, how-to guides, references and explanations.
- [Changelog](CHANGELOG.md) and [stability policy](docs/stability.md).
- [Contributing](CONTRIBUTING.md) and [security policy](SECURITY.md). Report vulnerabilities privately, not in
  public issues.

## License

Apache-2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE). The decompiler embeds Ghidra (Apache-2.0), and the
AArch64/AArch32 decoder tables are generated from Arm's machine-readable architecture specification, which Arm
licenses under the BSD 3-clause license; see [Arm's license](crates/rampage-arch/src/a64/LICENSE-ARM). Other
third-party data and code, such as the Detect It Easy signatures and `carve`'s header checks adapted from binwalk
(both MIT), are listed in [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES).
