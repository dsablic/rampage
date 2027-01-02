# To do

## Status (2026-11-13)

- Release (updated 2026-12-05; the bullets below it are as of 2026-11-13): 1.0.0 to 1.11.0, 1.20.0 to 1.22.1 are
  published, 1.22.0 and 1.22.1 on 2026-12-05 (1.22.1: the Linux-only decompiler `map::at` fix; CI is green again). Contract snapshots pin every stable MCP group; changes since 1.0.0 are additive.
- Direction (2026-11-20): match or improve on IDA in everything except the interactive UI, for an agent working
  through MCP. Planning rules and the queue for after incremental analysis (both agreed that day) are in
  `docs/plans/2026-11-20-roadmap-refresh.md`; see "Planning rules" below.
- Parity roadmap: Phases 0–3 and 4.1 implemented; live Phase 1 sign-off, the Phase 2 recall target and the
  Phase 3.3 live improvement gate are open. 4.2 done for Cortex-M (experimental: vector and pointer tables,
  multi-region, HEX/SREC). Phase 5 partial (MSVC C++ metadata, Objective-C sends, Go runtime types, DWARF lookup).
  Phase 6: persistent analysis store (6.2, first half) and search at scale done. Phase 7 (annotation transfer)
  done. 4.3, the rest of Phase 5, 6.1/6.3 and Phase 8 are open.
- Debugger (Phase 9): 9.1–9.5 done (9.5's live macOS `debugserver` acceptance passed 2026-11-11); 9.6a (Windows through
  RSP stubs) implemented, live acceptance pending (experimental in 1.0). See `docs/plans/2026-10-29-debugger-control.md`.
  Cortex-M flash dump (`debug_snapshot` `raw: true`) live-verified on QEMU 2026-11-14; OpenOCD/pyOCD/J-Link on
  real probes not yet run (flash `Z0` behaviour, FPB comparator exhaustion, read-protected parts).
- REA gap-closing wave 1 (2026-10-29): `formats` tools and the findings ledger done; log compaction open.
- Head-to-head with REA: suite v1 and suite v2 published (`docs/benchmarks/`); follow-ups below. Suite v3
  (tasks where Ghidra is strong) is built in `tests/fixtures/bench-v3`, and a Haiku development pass drove the
  follow-ups below; its published run and report will follow. A second model or client is not run yet.
  Suite v4 (the post-1.0 features plus four v3 tasks) is built, not run: `docs/plans/agent-bench-v4.md`, with
  fairness calls to confirm and six rampage gaps its validation found (address-0 emulation, a missed CRC-16).
- Flywheel fast loop (`docs/plans/2026-11-05-flywheel-fast-loop.md`): the deterministic arm (exact rows, operand
  wildcarding) and call-graph propagation ship in the bundled databases; fuzzy matching failed the final split on
  both corpora and stays suggestion-only. The AI proposer has made no promotion a deterministic generator could
  not; whether it proposes code next (`docs/plans/2026-11-08-flywheel-code-candidates.md`, steps 2–4) is
  undecided. The plan for how to proceed (decided 2026-11-20, not started) is
  `docs/plans/2026-11-20-flywheel-next.md`. Open: an arm rule for rows that match another library's body (fixed by name for now); regenerating
  the bundled hash databases with callee keys for forwarders (needs the signature-corpus caches).

This file holds open items. Done sections, including every completed parity phase, are archived verbatim in
[docs/plans/todo-archive.md](docs/plans/todo-archive.md); each section below that lost done items links to them.

## Next up (agreed 2026-11-19)

Before these: a Haiku run on the compressed Cortex-M test firmware, its small fixes, then the 1.8.0 release.
Then, in order, one track at a time, each reviewed before merge:

1. [x] (2026-11-19, except the Haiku rerun and replays before the caller's block) **Finish `evaluate_function`** (closes the measured suite v3 loss: every miss was a hand-evaluated loop): SSE/SIMD
   CALLOTHER ops, x87 and float returns, a step trace on request, models for `sprintf`/`strdup`/`operator new`,
   hints so agents reach for it; then a Haiku rerun of suite v3.
2. [x] (MIPS 2026-11-19, Xtensa/ESP 2026-11-20; follow-ups in the CHANGELOG gaps) **MIPS and Xtensa** for firmware: loading, discovery and decompilation (routers, cameras, ESP32).
3. [x] (2026-11-20, `diff_firmware`) **Firmware version diffing**: two update files in, one answer out (functions, strings, endpoints, lock
   mechanisms that changed), built on unpacking, Raw loading and build diffing.
4. [x] (2026-11-20, `check_claim`) **Claim verification**: check a stated claim about the binary (a function computes X over a range, a key
   lives at Y) by evaluation, constants and xrefs; report verified, refuted or unknown with the evidence.
5. [x] (2026-11-20, first slice: stored decompilations and effective views; later slices below) **Incremental analysis and a fuller analysis store**: cache xrefs, strings and types, and re-analyse only what
   an edit touches.

After item 5: see "Queue after incremental analysis (agreed 2026-11-20)" below, which now starts with the firmware analysis gaps (0.1–0.7).

Done 2026-11-17 to 2026-11-19: Android 1.7.0, firmware leftovers, binwalk/unblob evaluation, carve signature waves
1–2, UBI/UBIFS readers, housekeeping (fixture paths with a CI check, flaky UI test, read-only annotations).

## Haiku suite v4 pass for 1.22.0 (2026-12-05)

rampage only, 1 rep, label haiku-v4-1.22.0: 18/20 strict, 18/20 lenient, $0.54, 7 tool errors (4 at 1.21.0). Both
misses are again the string-decoding tasks answered with the exact right text under `"result"` instead of `"text"`
(the open closing-instruction item below). libid-names-m0-elf, `unknown` at 1.21.0, is right (48 calls, 216 s).

## Haiku suite v4 pass for 1.21.0 (2026-12-03)

rampage only, 1 rep, label haiku-v4-1.21.0: 17/20 strict, 17/20 lenient, $0.37, 4 tool errors (8 at 1.20.0). Scripted
validation 14/16 with the two known signature gaps, as at 1.20.0. Both string-decoding misses are the exact right text
under `"result"` where the task asks for `"text"`: the closing instruction added in this release shows
`{"result":42}`, and Haiku copied its key. libid-names-m0-elf gave up (`unknown`, 37 calls). emulate-mix-x64-elf and
lock-rollback-cm4-raw, the 1.20.0 misses, are right. The first attempt stopped every run at isolation: Claude Code
2.1.335 ships a built-in `cc-plugin-verbs`, now allowlisted in `tools/agent-bench/claude-runner.py`.
- [x] (2026-12-31) The closing instruction's `{"result":42}` example led agents to answer under `"result"` whatever field the
  task names: it now shows the task's own fields, `{"text":...}`.
- [ ] Recheck the strings tasks with that instruction in the next Haiku pass (it costs model usage).

## Haiku suite v4 pass for 1.20.0 (2026-11-27)

rampage only, 1 rep, label haiku-v4-1.20.0: 18/20 strict, 19/20 lenient, $0.53, 8 tool errors (12 at 1.11.0).
Both misses are on the model's side: emulate-mix-x64-elf gave the right value inside `{"status":"ok","result":…}`
(the slip of the last three releases; still open below), and lock-rollback-cm4-raw answered refusal `reset` for the
version check without ever inspecting that function (`halt`; right at 1.10.0 and 1.11.0). libid-names-m0-raw, a
miss at 1.11.0, is right.

## Haiku suite v4 pass for 1.11.0 (2026-11-22)

rampage only, 1 rep, label haiku-v4-1.11.0: 18/20 strict, $0.31, 12 tool errors (19 at 1.10.0, 41 at 1.9.0).
Misses: emulate-libc-arm64-elf gave the `"status"` slip a third time (right value); libid-names-m0-raw answered
`unknown` with four of five names (`strtol` is not named on the held-out M0 build). Tool errors: 6 `decompile`
byte-budget refusals on large M0 functions (one even in `view=summary`), 2 `enable_tools("firmware")`, 2
`import_svd` given the `.svd` before any binary was open, 1 a raw `.bin` opened without a selector, 1 `_strtol_r` by name.
- [x] (2026-11-27, `result` now first; results never had `status`, the slip copies the bench prompt's `{"status":"unknown"}` fallback) `evaluate_function`: put the value first and drop `"status": "ok"` from successful results (the slip has now
      recurred on three releases).
- [x] (2026-11-27, rows trimmed with counts; `page` for long C) `decompile` on a large function: a summary view that cannot fit should page or trim the evidence rather than
      refuse; the code view's refusal should say which paging argument to pass and how many pages there are.
- [x] (2026-11-27, guessed names enable their groups, with `resolved`) `enable_tools("firmware")` still errors: the alias list in 1.11.0 answers where the tools live, but the agent
      reads the error as a failure. Consider succeeding with the groups that hold them enabled.

## Haiku suite v4 pass for 1.10.0 (2026-11-21)

rampage only, 1 rep, label haiku-v4-1.10.0: 17/20 strict, 18/20 lenient, $0.31, 19 tool errors (41 at 1.9.0).
Misses: emulate-libc-arm64-elf answered `{"status":"ok","result":<right value>}` (the same slip as at 1.9.0);
svd-status-readers-cm4-raw answered `[200,200,200,200]` (model slip); libid-names-m0-elf got four of five names
but `identify_functions` did not name `qsort` on the M0 held-out build, so the agent guessed (queue item 4).
- [x] (2026-11-27, see 1.11.0 above) The `"status"` slip has now recurred on two releases: consider having `evaluate_function` put the value
      first and drop `"status": "ok"` from successful results (when the next pass shows it again).

## Haiku suite v4 pass for 1.9.0 (2026-11-21)

rampage only, 1 rep, label v4-haiku-1.9.0-2026-11-21 (target/bench/h2h), the first model run of suite v4: 17/20
strict, 19/20 lenient, $0.44. All three misses are on the model's side; every tool result held the right value:
two emulation answers carried an extra `"status": "ok"` (a format slip, the values were exact), and in
patch-values-cm4-hex the agent converted `integrity_checks`' little-endian `computed_hex` `a10f98c2` to the wrong
integer. 41 tool errors, mostly Raw selector friction on the Cortex-M tasks. Follow-ups:
- [x] (2026-11-21) `integrity_checks`: give stored and computed values as integers at the field's width and byte order, beside
      the hex, so agents don't convert bytes by hand.
- [x] (2026-11-21) Raw selector friction: "file range is outside the regular source" (12 times) doesn't say the file's size
      or the range asked for; default `offset` 0 and `length` to the rest of the file when omitted; accept
      `format: "raw"`/`"bin"` for binary and common profile spellings (`cortex-m0`, `cortex-m4`); accept a `raw`
      object sent as a JSON string.
- [x] (2026-11-21) `peripheral_access` and `import_svd` argument retries (`svd`, `at`): see the argument-name item below.

## Haiku suite v3 rerun after evaluate_function (2026-11-19)

rampage only, 1 rep, label v3-haiku-evaluate-2026-11-19 (target/bench/h2h): 20/21, semantics 4/4 in 1–2 calls
each, $0.08. Earlier Haiku passes: 19/21 and 17/21, semantics 4/4 and 3/4. The miss (type-fields-written) passed in
both earlier passes, so it is likely model variance. Tool errors seen, as small follow-ups:
- [x] `inspect_jump_table` was ARM64-only; the agent tried it on an x86-64 switch. It takes the dispatch of any switch
      discovery resolved, and `function_summary` lists those.
- [x] (2026-11-21, aliases and errors naming the right call) Wrong argument names still cost a retry: `xrefs` `target` (meant `to`), `inspect_data` `count` (meant
      `size`), `class_evidence` `class_name`. Consider unambiguous aliases, or name the closest tool for filters.
- [x] (2026-11-21, the worker stopped the search at the native library) `get_type` on a Go type by its full import path (`github.com/.../restic.Snapshot`) fails; accept the full
      path as well as the package-qualified name.

## MIPS and Xtensa follow-ups (2026-11-20)

- [ ] MIPS: microMIPS (MIPS16e done 2026-11-21); multi-GOT shared libraries; MIPS library signatures (static libc stays unnamed);
      BEV exception vectors not seeded; `disassemble` from an arbitrary address doesn't know `$t9`.
- [ ] Xtensa: zero-overhead loops in decompiled C; ROM function names (from a verified ROM symbol table, not
      memory); partitions in `fs_list` and SPIFFS/LittleFS/NVS contents; rBoot 0xEA images, encrypted flash and
      secure-boot signatures; `find_main` for ESP8266 NONOS `user_init` and builds without logging; MAC16,
      ESP32-S3 vector ops, FLIX, LITBASE; window-overflow exceptions in `evaluate_function`.
- [x] (2026-11-20, acceptance pass) Test both on real firmware (a router userland, an ESP-IDF app). ESP-IDF passed
      X1–X5; router userland gaps are listed in "Acceptance pass follow-ups".

## Small hints (from the 1.7.0 docs audit)

- [x] `list_dir`'s `next` hint doesn't mention ZIP/APK (`fs_list`, `dex_metadata`).
- [x] `binary_info` on a bare `.dex` gives the headerless-image hint instead of pointing at `dex_metadata`.

## Ideas to review (unprioritised, not approved)

Ideas collected while working, to go through together before any becomes a track. The repo stays general: it
explains mechanisms and lets owners inspect and change their own devices. It holds no product-specific bypasses.

### Privacy: what a smart device records and where it sends it (2026-11-14)

Work from representative samples across device categories, not one device. Pick one or two samples per category
where the vendor publishes updates for download. They are local workloads only, never committed and never named
in the repo.

| Category | Typical firmware | Processor | Main concern | What it tests |
| --- | --- | --- | --- | --- |
| Smart TV / streaming stick | Android TV or embedded Linux in a vendor container | ARM64/ARM32 | screen fingerprinting, microphones, telemetry | firmware unpacking, DEX, `privacy_surface` |
| Smart speaker / voice assistant | embedded Linux | ARM | always-listening microphone, cloud upload | audio-capture paths, wake-word gating |
| IP camera / baby monitor | embedded Linux (often uClibc) | MIPS / ARM32 | video upload, backdoor accounts, hard-coded credentials | MIPS, endpoint inventory, credential finding |
| Robot vacuum | embedded Linux | ARM64 | camera and floor-plan maps sent to the cloud | sensor-to-network paths |
| Smart plug / bulb / hub | RTOS on ESP32 or similar | Xtensa / RISC-V | phoning home, cloud dependency | non-ARM microcontrollers (Xtensa is new), RTOS signatures |
| Printer | RTOS or embedded Linux | ARM | cartridge chip lockouts, telemetry | lock-mechanism detection (repair lock) |
| E-bike / scooter controller | bare metal | Cortex-M | parts pairing, dealer-only diagnostics | SVD, checksums, patch round trip |

- **Borrow before building.** Firmware extraction is a long tail of container and filesystem formats that binwalk
  (v3 is a Rust rewrite) and unblob have covered for years. Check their licences and APIs, and prefer using one as a
  crate or subprocess; rampage's own effort goes into what comes after extraction. Likewise, Exodus Privacy's
  tracker list could seed the analytics-SDK signatures, licence permitting. Related tools to learn from and not
  duplicate: OFRAK (unpack, modify, repack), EMBA and FACT (firmware triage), Firmadyne and FirmAE (whole-firmware
  emulation).
- **Cloud-dependency analysis.** Find which features need the vendor's servers and what fails without them: the
  first step to keeping a device working after its service shuts down.

Smart TVs and similar devices may run automatic content recognition (fingerprinting what is on screen or heard),
keep microphones live, and send telemetry. These capabilities would help an owner find and stop that on their own
device:

- **Unpack device firmware.** Approved and moved to the
  [smart-device privacy track](#smart-device-privacy-track-approved-2026-11-15).
- **Android/DEX support.** Approved and moved to the
  [smart-device privacy track](#smart-device-privacy-track-approved-2026-11-15).
- **A `privacy_surface` workflow,** a sibling of `network_surface` and `persistence_surface`:
  - Sources: microphone and camera capture (ALSA/tinyalsa, V4L2 ioctls, Android `AudioRecord`/`MediaRecorder`/
    camera APIs), screen or framebuffer capture, HDMI-CEC and input events.
  - Sinks: network sends and files that are later uploaded.
  - Paths between them, ranked by evidence, with the call chains.
  - Flag when capture runs without a user-facing trigger: started from boot, a timer or a network command.
- **Telemetry endpoint inventory.** Approved and first slice done; see the privacy track below.
- **Generic ACR/analytics SDK recognition.** Signatures for common analytics and content-recognition libraries,
  surfaced as "component X does content fingerprinting", without naming any TV vendor in the repo.
- **Configuration and feature flags.** Find settings that switch collection on or off (a viewing-data opt-out, a
  voice-assistant wake word), including ones the menu ignores, and where the code reads them.
- **Acceptance on real vendor updates (local only).** Many TV makers publish firmware updates for download, usually
  in vendor containers, often encrypted or signed. Use one or two as local workloads, never committed: start from
  the vendor's update file and list the components that open the microphone or fingerprint the screen, plus the
  endpoints they contact. Container parsing and decryption with a key the user supplies are in scope. Bundled
  vendor keys are not.
- **Patch to disable.** This builds on the patching round trip (checksum recompute, export in the original format):
  stub a capture or upload path in an owner's own firmware image. Still general tooling, not a recipe for any
  particular device.

### Gaps from a Haiku run on a compressed Cortex-M update file (2026-11-15, 1.5.0)

A vendor update container: a header table, then two LZSS-compressed Thumb-2 images (updater and application), each
behind a six-word record (base, payload offset, compressed length, additive sum, base, decoded size). Haiku found the
container, codec, sums and architecture in 29 turns ($0.32) but no function-level facts, because it never reached the
decoded code.

- [x] **List a directory.** No tool lists files, so an agent given only a folder cannot start. A small `list_dir`
  (names, sizes, kinds, a magic sniff), and `endpoint_inventory` naming the entries it ignored.
- [x] **Open decoded bytes as the primary Raw region.** A Raw region can already carry `decode`, but only as a further
  region; Haiku never found it and concluded nothing could analyse decoded output. Allow `decode` on the primary
  region (vector table and seeds then read the decoded bytes), mention it in `decode_file_range`'s result ("open
  this as a Raw project with ..."), and have `probe_compression` return a ready `raw` selector.
- [x] **Write decoded bytes to a file** (`decode_file_range` with an absolute `output_path`, same rules as
  `fs_extract`), for tools that need a file.
- [x] **String and data tools on Raw projects.** `list_strings` and `inspect_data` refuse them.
- [x] **Image records in containers.** Recognise records that name a payload's offset, compressed length, checksum and
  decoded size, and report them from `carve`/`file_layout` with the matching `decode` arguments. Started:
  `probe_compression` and `decode_file_range` report a `container_record` before the stream (length and size words
  found by value, byte-sum32/CRC-32 and address fields, `base_hints`). Done 2026-12-27: `carve` lists the records that
  verify (`container_records`), and `file_layout`'s candidates carry the `decode` arguments that were tried.
- [x] **Vector table placed at runtime.** When offset 0 is code that writes VTOR, follow the VTOR store to find the
  table. In the run's image the reset code does not store VTOR itself: it first copies sections (next item) and
  jumps into the copy, so the store is only reachable once copied code is mapped. Done: the reset-code follow
  goes on after the jump, reports constant VTOR stores and seeds the table at the last value when a mapped region
  holds it. In the run's image the copied code sets VTOR to the start of TCM, 0x300 bytes below the first copy,
  which no startup copy fills, so the table is reported as unmapped.
- [x] **Scatter-load copies.** The decoded image's reset code calls a copy loop and a zero loop for a list of
  (destination, length, source) triples (flash to TCM and RAM), then `bx` to an address in the copied code, so
  discovery from the entry stops after one function (`pointer_tables` still recovers thousands). Recognise such
  copy-table calls from the entry, and let a region take its bytes from a slice of another region (the decoded
  primary) at its run address, reporting each copy as evidence in `binary_info`. Done: regions take
  `from: {region, offset}`, and the reset code is followed by a bounded Thumb interpreter whose copies are reported
  in `raw.scatter_load` and mapped by default; on the run's image all six non-empty copies and fills map and the
  jump target decompiles.
- [x] (2026-12-27) **Raw selectors with decode re-decode on every call**: the session's cache key hashes the decoded
  bytes, so each call decodes again before it can find the project (key the cache on the selector and source metadata
  first). `inspect_data` opens its Raw image outside `Session::open_raw` (a file tool has no session), so analyst
  names do not resolve in `at` and its 16 KiB input budget refuses large selectors; route it through the session.
  Done: the session remembers what each selector opened with the file's stamp, and `inspect_data` reads the session's
  project (21 ms a call before for a 6 MiB xz image, under 1 ms now).
- [x] **Second Haiku run (2026-11-15, after cd681a9).** With the decoded image open as a Raw project, Haiku found
  the startup copy/zero routine, the relocated code's run addresses, the updater's main loop, the sum ranges, and
  USB, MIDI and storage strings, in 63 turns ($0.64). Started from a folder only, it used `list_dir` and got as far.
  What it still hit, all done since (see the later runs):
  - scatter-load (above): calls into the copied code fail with "decompilation requires a file-backed code
    address", so the application's main is never reached;
  - `decompile` with `exact_entry` refuses ARM ("x86, x86-64 and AArch64 only");
  - `triage`, `find_main`, `find_crypto` and `function_summary` refuse Raw projects, so it searched bytes by hand;
  - `xrefs` found no references to strings that Thumb code loads through literal pools in the Raw image;
  - entry-only discovery found three functions and Haiku never tried `pointer_tables`: `binary_info` or
    `list_functions` should suggest it when discovery from the entry is that small; done: both return a one-line
    `next` naming `pointer_tables` (and mapping the startup copies when `scatter_load` false left them unmapped)
    when discovery finds fewer than one function per 16 KiB of code;
  - it never ran `integrity_checks` on the decoded code to find the routine that checks the sums.
- [ ] **Reset-code follow coverage.** The scatter-load interpreter skips calls through instructions it does not
  model: long multiplies (UMULL, SMULL, UMLAL), saturating and SIMD-within-register arithmetic, LDREX/STREX, and
  exception entry (SVC). Add them when a startup routine is seen to need them.
- [x] **Third Haiku run (2026-11-16, after 2badb62): load-address guessing defeats scatter-load.** Haiku wrote both
  decoded images to files and opened them as Raw projects. The updater it opened at the right base, and decompiled
  its entry, copy and zero helpers and peripheral setup. The application it opened at 0x01000000 (the copy
  destination) instead of the record's base, so the reset-code follow stopped with `bad_fetch` and scatter-load
  mapped nothing; it never used `pointer_tables` either (58 turns, $0.59). It also misread one record field.
  - [x] **Base inference.** Offer load-address candidates for a Raw image: absolute pointers in the reset code's
    literal pool and in pointer tables that land inside the image under a given base (the classic self-pointer
    vote), and container records that name a base next to the payload. `probe_compression`/`open_as_raw` and a
    Raw `binary_info` should report the best candidates with evidence. Done: `raw_base` (pointer vote against
    prologues and string starts, literal-pool coverage, reset-code constants, vector table, hints);
    `base_candidates` in `decode_file_range`/`probe_compression` with `container_record.base_hints`. On the run's
    file both images rank the record's base first (application: 2103 function pointers, about 65 ms).
  - [x] **Say when the base looks wrong.** When the scatter-load follow ends in `bad_fetch` on a constant target that
    would lie inside the image under another base, or most literal-pool pointers fall outside every region,
    `binary_info` should say so and name the candidate base. Done: `raw.base_check` and `next`. On the run's
    application at 0x01000000 the follow's `bad_fetch` lies inside the (wrongly placed) image, so the pointer vote,
    not the fetch, names 0x60000000.
  - `find_crypto` still refused Raw projects, and `integrity_checks` found no fields on the decoded image; both done
    with the fourth run.
- [x] **Fourth Haiku run (2026-11-16, after 4e8de75).** With record base hints and base candidates, Haiku opened
  both images at the right base with in-selector `decode`. The scatter-load follow mapped the copies, and Haiku
  reached the application's RAM startup (`0x010010d2`), its init-hook table, the SVC and PendSV handlers, the VTOR
  stores and a CRC-32 polynomial literal (81 turns, $0.91). Still:
  - **it ignored `list_functions`' `next`** naming `pointer_tables` (26 functions in 3.5 MiB). Consider turning
    `pointer_tables` on by default for Cortex-M Raw images when entry discovery is that sparse, or have
    `list_functions` run that pass itself and say so, rather than asking. Done: unset `pointer_tables` now means
    automatic; a sparse discovery reopens the image with the scan and says so in `raw.pointer_tables.automatic`
    and a `list_functions` note;
  - one Raw `binary_info` summary exceeded the 60,000-byte tool budget and returned only an error (decode receipts,
    pointer tables, scatter copies and base evidence together); trim or page the Raw sections. Done: `raw` lists
    keep their first rows with counts and receipts, and oversized sections shrink to scalars;
  - `find_crypto`, `function_summary`, `triage` and `lock_mechanisms` still refuse or analyse nothing on Raw
    projects; `xrefs` and reference `search` found nothing because discovery was sparse. Done: the first three
    (and `triage_report`) take `raw`, and `lock_mechanisms` sees the functions the automatic scan finds and says why none was analysed when no
    evidence selects one (the run's image has no crypto constants and no AIRCR/DHCSR writes without an SVD map);
  - `integrity_checks` over the whole 4 MiB container exhausted its budget; it needs a hint to run on the decoded
    image's functions instead. Done: `container_streams` reports the record's byte sum as a check and `next` gives
    the decoded image's selector; on the decoded image the CRC-32 routine is found from its literal load.
  - [x] Seed a routine `integrity_checks` infers from a literal load (outside every discovered function) into
    discovery, so `decompile` and `lock_mechanisms` see it. Done: the session reopens the project with those starts
    as seeds and `binary_info` lists them in `raw.inferred_seeds`.
- [x] **Fifth Haiku run (2026-11-16, after f8f318b).** 45 turns, $0.53. Reset path, copies, CRC-32 routine and
  verified container sums all reported directly from tool output; no wrong base. Remaining gaps, in order of
  value (all done but one, which is its own entry below):
  - `xrefs` from code to strings loaded through Thumb literal pools returns nothing in Raw images, so the
    updater's error strings can't be traced to the code that checks the sums; done: the loads were in code never
    discovered (a task named only by an RTOS thread-definition record, an init-hook table in code copied to TCM).
    Discovery now follows code pointers in records the code addresses, the pointer-table scan covers every code
    region and also runs when functions cover under an eighth of the code, and M-profile `adr rN, #0` is a data
    reference; on the updater 37 functions became 991 and each sum-error string has its function;
  - `find_main` refuses Raw projects; done: Cortex-M reset handlers are followed to the first call that never
    returns or the copied code that starts the scheduler;
  - `decompile` with `exact_entry` refuses ARM; done for Raw Cortex-M Thumb (mode points, flash folding);
  - the vector-table parser reports implausible words as `stack_pointer` instead of rejecting the candidate;
    done: `raw.vector_table.refused_reason`;
  - run-to-run variance is large (run 4 reached the RTOS startup, run 5 stopped at the jump fragment): consider
    `binary_info` naming the scatter jump target's enclosing function and the first functions worth reading;
    done: `raw.starting_points`.
- [ ] `decompile` with `exact_entry` refuses ARM ELF, PE and Mach-O: the plan would need the ARM stub and veneer shapes
  (`add ip, pc` PLT entries, `ldr pc`, `movw/movt ip; bx ip`) in the stub and wrapper checks, and A32/Thumb
  interworking per address. Plain `decompile` takes any code address there.
- [x] **Flaky UI test.** `rampage-ui` `debugger::tests::local_socket::genuine_save_refusal_remains_typed_until_resources_are_recorded_despite_obsolete_binding`
  fails intermittently: locally with BrokenPipe on its socket, and on CI Linux ARM64 (2badb62) with "Harness::run
  exceeded max_steps (4)" from a text-selection repaint in `inspection_harness`. Use `run_steps` or wait for the
  socket explicitly.
- [x] **Read-only annotations for file tools.** MCP lists read-only file tools (`list_dir`, `decode_file_range`,
  `file_layout`, `carve`, ...) without annotations, which the MCP spec treats as possibly destructive; give them
  `read_only(true)`.

### Ideas from reading zword's documentation (2026-12-22)

zword (Apache-2.0, a Rust engine with its own decompiler and MCP server) was read, not run. Ideas only, no code. Marking
inferred arguments and bounding `open`/`fcntl`/`ioctl` go with the fourteenth-run argument fix; these are for the
next wave:

- [x] **Score argument counts and return types against debug info.** `rampage-eval arguments` (docs/benchmarks.md)
  scores 18 clang builds for six processors, with a baseline and a test that fails on more invented arguments or any
  wrong constant. Left, on demand: GCC-built code, values that are not constants, types and widths, parameter order
  across register banks, calls the C hides behind a followed tail call (259 of 862 unscored), and running recompiled C
  against the original code, a larger step that by itself misses dropped and invented arguments.
- [x] **A float result only passed on to another call** counts as no evidence of a result, so the function stays `void`
  (`h(f(x))` leaves `s0` untouched between the calls). Count it where the second callee is known to read `s0` as a
  parameter.
  Done: `decompile/float_results.rs` reads the next callee's code (through up to four that pass the value on) or its C
  library prototype. In a small control program, built by GCC 8 five ways, wrong return types went from 22 to 11 of 75.
  The 634 functions of the repository's other hard-float programs did not change.
- [x] **Return types of hard-float functions still wrong** in that program: a result that only comes from another call
  (`return to_radians(x)`) shows as `xunknown4`, though what comes back in `s0` and nothing else types is a float (as
  float-register inputs are typed already), and a function that ends by storing a call's result (`s->w = sinf(x)`) returns
  it, though no caller reads `s0`.
  Done: `ReturnOperation` (`extensions.hh`) types such a result where no instruction writes `s0` and `s1` as one, in the
  function or in those whose result it may be; `float_results.rs` tells the decompiler of functions whose callers are all
  known and leave `s0` unread. 74 of the 75 return types in that program are right; the last one is the next item.
- [x] **`ldr pc, [sp], #4` as a return** (A32, GCC 8 after `add sp, sp, #12; vpop {d8}`) reads as an indirect jump:
  "Could not recover jumptable", and the function returns the "call"'s result. `normalize` in that program, built with
  `-marm -O2`.
  Done: the frame had no part in it, but a call on one path only: Ghidra does not look for the return address behind
  a join of paths. `FollowReturnAddress` (`extensions.hh`) does. All 75 return types in that program are right.
- [x] **A double result shows as its low half** (`xunknown4 widen(…) { return SUB84(x * 0.5, 0); }`): Ghidra's ARM model
  recovers `d0` as `s0` only. `widen` and `widened` in `float-results-arm.elf`.
  Done: `RecoverResult` joins the halves where the function writes `d0` as one, `RecoverCallResults` where a caller
  reads both (`extensions.hh`), and `float_results.rs` tells the decompiler of functions whose callers read `d0`. Left:
  the result of a tail call through an ARM veneer (`ldr pc, [pc, #-4]`), and a structure of two doubles, which shows as
  its first. `double` parameters are done too (below).
- [x] **Wrong C: a call's result returned after other work is lost** on hard-float ARM: `float x = arith(p); p->n = 1;
  return x;`, or with a `double`, is `void`, since no instruction of the function names `s0` or `d0` after the call,
  also where its callers read the result (`float_results.rs` knows).
  Done: `NameResult` (`extensions.hh`) copies the register callers read to itself before each return, and
  `RecoverResult` gives the call a double it left (`settleCalls`). Without a caller that reads the result it stays
  `void`.
- [x] **`double` parameters of hard-float ARM functions** show as `in_d0` or two floats, and calls leave them out or
  pass halves: Ghidra's conventions list `s0` to `s15` only.
  Done: `RecoverParameters` and `RecoverArguments` (`extensions.hh`) hand Ghidra the halves and join what it accepts,
  and drop a register left empty before a double; `argumentFlow` (`shim.cc`) finds doubles that code for a Cortex-M4F
  moves by halves, and `doublesTaken` those only passed on. Fixture double-args.cpp. The argument corpus, six
  hard-float builds: calls missing an argument 122 to 23, functions missing a parameter 100 to 23, leftovers passed
  7 to 0, invented parameters 48 to 33. Left: halves used apart under a condition on a Cortex-M4F, and doubles on the
  stack (`in_stack_…`).
- [x] **Cortex-M exception handlers return nothing**: a function named only by vector table slots, with no call or jump
  to it, has no result (exception return restores r0), and takes no arguments either.
  Done: `decompile/handlers.rs` gives each `void (void)` before any library, debug or analyst signature. Of 43 handlers
  in nine programs three had a result (all in `embedded-libs-m4f.elf`), and one passed leftover registers to a
  callback. `decompile_entry`, which reads no whole program, does not know that nothing calls a handler. Also fixed:
  the reset handler of `raw-cortex-m-tables.elf` was refused, for the wrong `switch` value (`jumptable.cc`).
- [x] **Move older Ghidra patches out of the vendored sources** where that is cheap, to make updates from upstream
  easier (rule and commands in `crates/rampage-decompiler/README.md`). 19 files differ from 12.1.4, by 272 lines added
  and 40 removed. In our own code: far jumps, switch helpers, default names, what the printer, the p-code operations and
  several actions do differently, tail calls and calls that do not return (`src/flow_walk.hh`), C declarations
  (`src/declarations.hh`), the parameter order and floats of hard-float ARM, effect overrides, Darwin's narrow arguments
  and stack slots (`src/stack_slots.hh`), and what only needed a private member (`src/reach.hh`). The actions that find
  arguments, parameters and results run Ghidra's own steps, with small hooks in `coreaction.cc`. `Printer::opCall`
  still repeats Ghidra's for calls with comments between their arguments: compare it on an update. Patches that fix a
  Ghidra bug stay, and could be offered upstream (`emulateutil.cc`, `jumptable.cc`, `varmap.cc`).
- [x] (2026-12-26) **C that differed once**: in one comparison of two builds under load, three functions of
  `hello-x64.exe` (`0x140025250`, `0x140025f10`, `0x1400260b0`) had other C; which build's was not kept. Seen again in
  `tls-x64.exe`, in 8 of 23 runs of one build: `xmm0` and `rcx` are both the first Windows argument, and for a function
  that reads both Ghidra took the one whose entry was lower in memory. Fixed by a patch of `fspec.cc` (entries compare
  by their place in the specification), which could be offered upstream too.
- [x] **Decompilation is slow for whole programs**: on an arm64 Mach-O of 7,733 functions, 39 functions in three calls
  took 9.6 s here, zword's export of all 7,733 took 5.0 s (same busy machine, one run each; ours includes starting the
  server and workers per call). Find where our time goes (worker start, image load, prototype derivation, Ghidra)
  before choosing a fix; then a whole-program export or job.
  Done. Most of the time went into 166 worker processes for 39 functions: half only asked for the program's language,
  most others decompiled one callee for a comment, and each spent 0.12 s of 0.16 s on setup. Workers now take several
  functions (`decompile/several.rs`): 3.4 s in place of 13.4 s for 39 functions on another Mach-O, of 8,232 functions,
  and 43 s for all of it with `function decompile --all`. Some functions never ended (a stack buffer Ghidra moved lower
  each round, `varmap.cc`) or decompiled a huge jump target for its result. What is left is Ghidra's own time, and
  the second pass for missing arguments (over half of the worker time in one profile).
- [x] **AArch64 calls miss arguments too**: the same comparison shows `die()` for `die(msg, ...)` and `init()` for
  `init(x0)` where the caller passes them. Done with the fourteenth-run argument fix: `die(msg)` is shown; of 461
  scored AArch64 calls, 403 were right before and 450 are now.
- [x] (2026-12-26) **GOT calls in a MIPS16e PIC `main` stay `(**(code **)(v + -0x7e5c))` in the C** though
  `function_summary` and `xrefs` name the same calls. Not the stack slot, which is followed: GCC keeps `$gp` in a
  caller-saved register across a call whose callee it knows, and Ghidra takes any call to change that
  (`FollowGlobalPointer`). Seen in `switch16-gnu-mips` and `router16-gnu-mips`, not checked on the original program.
- [x] (2026-12-26) **MIPS16e: calls get arguments that are none.** `router16-gnu-mips` `main`: `handle_request(s,0xa91)`
  and `crc32_update(0,s,uVar1,0x9f4)`, the callee's own address, in the argument register the call goes through
  (`jalr $a1`). `switch16-gnu-mips` `main`: the third argument of `dispatch` was `$gp`, reloaded through `$a2`.
- [x] (2026-12-26) MIPS16e: `switch16-gnu-mips` `main` calls `(*pcVar5)(...)` in its loop, `dispatch`'s address kept in
  `$t1` across the call itself (`FollowCalledAddress`).

### Gaps from the fifteenth run: after the argument, import-search and vector waves (2026-12-23)

The fourteenth-run fixes held on the real files (three added arguments checked against the code, all passed). Calls:
class question 36, app startup 42, router services 24, Cortex-M boot 8, external chip 16; the brief asked for complete
answers before low counts, so only the Cortex-M drop (11 to 8) compares. No fallback outside rampage was needed. The
wrong C below was reproduced against the disassembly.

- [x] **Wrong C: a tail call is shown as the callee's body, or not at all.** A function ending in `pop {r4, lr};
  b log` shows what `log` does in place of the call; where `log` is an empty stub, a switch whose cases each tail-call
  it with a message becomes `return "message";`, the function gains a result, and `recovery_status` says no reported
  issues. A jump to the entry of another function (called elsewhere, named, or a stub) should be a call and a
  return, with its arguments. The argument scoring leaves 258 calls unscored for this reason (`tail_call_not_shown`),
  so it can measure the fix.
  Done: the flow analysis makes such a jump a call and a return (`jumpCallsFunction`), passes the callee's result on,
  and follows the stack pointer so that a jump with the frame still in place stays inside the function. Scoring: calls
  scored 2860 to 3016, right 2595 to 2743, `tail_call_not_shown` 258 to 106, invented parameters 156 to 144; no
  constant wrong. Left: functions only ever jumped to in stripped images; a stack pointer restored from memory; 8 more
  calls miss an argument, all newly scored (a `double` in `d0` on hard-float ARM; done since). A callee that only saves
  `r0` to its frame reads as variadic, so its calls lose their arguments (`dead_store()`); older than this.
- [x] **Pieces of one large Thumb-1 function are taken for functions** where GCC reaches them with `bl` before their code
  is explored; jumps between them now show as calls (`sub_800b572()` in `embedded-libs-m0.elf`), before as repeated
  bodies. Decide it in discovery: such a piece uses the frame and registers of its caller.
  Done: such a `bl` is a far jump (`b` reaches 2 KiB). The loader finds them (`far_jumps.rs`) by the code at the
  target, which reads a callee-saved register or pops words that nobody saved; discovery and the decompiler follow
  them as jumps. Against the symbols of five Thumb-1 programs: 1,441 of 1,442 far targets found, no function mistaken.
  Invented functions: 304 to 17 in `embedded-libs-m0.elf` (14 of them its own start-up code, which the truth leaves
  out), 315 to 0 and 479 to 4 in two larger programs. The pieces had hidden that Thumb-1 switches (`ldr rT, [rB, rI];
  mov pc, rT`) were not followed; they now are: 11, 12 and 55 more real functions in three programs, none fewer in
  `embedded-libs-m0.elf`, two fewer in a keyboard's firmware (next item). `_svfprintf_r` decompiles with 26 callees
  and 1 warning in place of 120 and 23.
- [x] **Two other Thumb-1 switch forms are not followed**: GCC `-Os` calls `__gnu_thumb1_case_uqi` (`sqi`, `uhi`, `shi`,
  `si`) with the index in `r0` and the table right after the `bl`, whose bytes are then decoded as code; Clang adds a
  byte or halfword from a table to `pc` (`add r0, pc; ldrb r0, [r0, #4]; lsls r0, r0, #1; add pc, r0`). Functions only
  their cases call are missed (two in a keyboard's firmware).
  Done: the loader finds the helpers by their code (`thumb1.rs`), the ARM decoder makes a call to one an indirect jump
  with its table, and the shim's translator emits the lookup and the jump in place of the call (`JumpSleigh`;
  Ghidra's own call fixup for `si` scales the offsets, which libgcc does not). Clang's forms, byte, halfword and word, are followed too.
  Keyboard firmware: 267 to 290 of 306 real functions, none newly invented; one more in the C++ example, no change in
  the other programs. Fixture: `thumb1-switches`, where each case calls a function of its own. Also fixed: a table at
  the very end of the image was not followed in the C.
- [x] **Wrong C: a missing out-pointer argument turns a variable into its initial value.** `v = -1; get(&obj, "KEY",
  &v)` with the address made by a pre-indexed store (`str r3, [r2, #-N]!`) shows `get(&obj, "KEY")`; nothing then
  seems to write `v`, so the loop that waits for it loses its exit and later code prints -1. The callee is a three
  instruction shim that ignores r0, moves r1 and r2 down and tail-calls. A missing argument that is the address of a
  local is worse than any other: check that case first.
  Done: Ghidra took the store for a use of the register other than the call. A store that makes the address itself, or
  stores a word at exactly a local's address, no longer counts. Checked on a fixture, with calls through a pointer; the
  real file was not at hand, and shims whose code can be read were already right, so check it there. Left: a local set
  through its address several words at a time, or by the byte, still depends on what is known of the callee, since
  compilers also use argument registers as scratch for those.
- [x] **Wrong C: a conditional return shows as `(*UNRECOVERED_JUMPTABLE)()`.** After `push {lr}`, a predicated
  `pop {pc}` (`popls`, `poplo`) in a loop is read as an indirect jump.
  Done: every A32 pop of one register into `pc` was, conditional or not, as Ghidra's ARM specifications name no return
  address; the shim names `lr`. Left: Thumb reads `push {r1}; pop {pc}` as a return; a callee without a symbol and with
  more than 1,024 p-code operations is still read the old way when its callers' arguments are derived.
- [x] **Float arguments of imported math functions are left out**: `log10f()` and `ceilf()` where `s0` holds the value;
  `powf(a, b)` is right. Give the C math functions their prototypes.
  Done, by the float convention each file declares; AArch64 and x86-64 left them out too. Left: soft-float MIPS,
  PowerPC and RISC-V, and raw ARM images, get no float prototypes; x86 shows a truncated double result as
  `extraout_ST0`.
- [x] **A loop is invented after a call that does not return** (`__cxa_end_cleanup`): the code after it, another
  function or a landing pad, shows as `do { ... } while (true)`.
  Done: the name is known, identified names count, and a call followed by a literal or, with the frame still there, by
  another function ends the path. Left: in a stripped image, a landing pad behind a call of an unidentified callee.
- [x] **`xrefs` finds nothing for a function whose address only stands in data** (a factory pointer in `.data`), while a
  byte search finds the word. Index aligned words of data sections that hold a function entry, as data references.
  Done: `xrefs` `data_references`, the brief's `data_references`, and a reason in `import_summary`. Relocations decide
  where the image has them for every pointer; elsewhere aligned words are compared. Not found: relative pointers.
- [x] **`search` for a function the image does not import** answers `incomplete_evidence` and "a lower bound". Say that
  the name is not imported. Done: `import_note`; exact where the import table is complete.
- [x] **The import summary of a virtual method's subtree counts every subclass's override** by default (618 functions,
  41 imports; restricted to the class, one import and complete). Say how many classes were merged, and point to the
  class scope when the start is a method of a known class. Done: `classes_merged` and a note; the default is unchanged.
- [x] Smaller: `subdirectories_not_read.paths` stops at 16 with no page (now `limit: 0` pages it); a MIPS16e function
  pointer with the ISA bit set shows as unnamed data (now named).
- [x] **Three tests to repair.** `parity_processors::tests::roster_section_matches_the_project_matrix` (full profile only)
  measured 16 rows where 15 profiles are left without a native decoder.
  Done: the extra one is Xtensa, which got a native decoder and decompiles since the roster was recorded.
  `worker::tests::timeout_interrupts_a_blocked_stdin_writer_and_reaps_child` and
  `successful_exit_does_not_wait_for_descendants_holding_pipes` failed when the worker tests ran in parallel on macOS,
  which checks each new executable on its first run, one after another.
  Done: each test's script is run once before the test starts.
- [x] **`search` fails on some object files** with "search mapping extends beyond retained image bytes" (an older bug
  than this run, seen on a Mach-O `.o`).
  Done: it was every object with an external symbol. `evaluate_function` had the same cause (unrelocated data) and took
  externs for zeros; `functions_referencing` now finds an extern's users.
- [x] **A constant structure in flash** (a pin or bus descriptor passed by address) prints as `code_<address>` in the C
  rather than its values. `read_data` now names each word's target and shows the first words behind it (`points_to`).
  Done: the C has the values as a comment after the call, split by the widths the called function reads them with
  (`constant_data.rs`). `read_data` alone still shows pointer-sized words, since it does not know the reader.

- [x] **Functions only reached through a table are not discovered in a stripped ELF**: a Thumb image linked at 0 with a
  command table, a table of 40 adjacent function pointers and device records, none of whose functions is called
  directly: 115 of 130 table words are named as not proven, since no discovered function starts there (with symbols
  125 of 130 are found, none false). A run of adjacent words that all lead to plausible Thumb entries, at an address
  code refers to, could seed discovery; measure false functions first.
  Done for ELF files marked M-profile (`table_pointers.rs`), on what a word points at rather than on whether code refers
  to it, which says little in an image at 0. False functions measured first, against the symbols of 18 programs (C and
  C++ with newlib and libstdc++, Cortex-M0 to M4, GCC and Clang, a keyboard's firmware, own fixtures): none of the starts
  it seeds is false. The programs like the one above go from 140 to 240 functions of about 345 (the rest is mostly
  unused library code no word names), a keyboard firmware from 237 to 269 of 306; the real file was not at hand, so check it
  there. Along the way: shared tails left with one jumper are dropped (`embedded-libs-m0.elf` loses 23 invented
  functions, two larger Thumb-1 programs 73 and 91). Left: a lone leaf below 0x10000, other 32-bit ARM ELF files.

### Gaps from the fourteenth run: after the vector table, boot-order and hard-float waves (2026-12-22)

The thirteenth-run fixes held on the real files, some partly (below). The Cortex-M boot question took about 11 calls
(was 22). The class question took about 27 (was 8) and app startup about 36 (was 8): the answers go deeper, but part
of the rise is calls spent checking C that was wrong, so the wrong-output items come first. Counts are one run each
and hand-tallied. A new question (how the firmware talks to an external chip) took about 17.

- [x] **Wrong C: arguments a caller passes on unchanged are left out of calls** (32-bit ARM hard-float seen): a
  setter that stores a float parameter through a helper shows `helper(&p->field)` though `s0` holds the value and
  the callee's own recovered prototype takes it; the same for a core register never written before the call. The
  reader sees a call that is missing its only interesting argument. Where the callee's derived prototype takes a
  register that is a live-in of the caller, or a value just loaded for the call, the call must show it.
  Done: the derived prototype was not taken because none exists for such callees (a float parameter, or an indirect
  call anywhere below, stops the derivation), so arguments came from the call site alone, where Ghidra refuses an
  unwritten input, starts no trial for a register the caller never names, and refuses a loaded value also stored.
  After the first pass, for each register a call leaves out, the callee's own code is asked: read before any write or
  call, and kept as a parameter by the callee's own decompilation; followed through callees that pass it on. Those
  registers are put to Ghidra as trials and the function is decompiled again. A pass that would lose a call's result
  is dropped. Review found invented arguments (an optional variadic one, an alignment hole) and a callee walk that
  ended with its first block: now whole-register saves count as variadic, a value made for something else needs a
  callee that reads it on every path, added holes and clobbered values are refused, and the first result always stays.
  Added arguments are marked `/* inferred */`, a register left out before a later argument is named in its place, and
  `open`, `openat`, `fcntl` and `ioctl` take one optional argument at most (fixture optional-args.c).
  A second review found the new trial for `s1` costing `s0` its own (a constant became an invented parameter), `-O0`
  variadic saves through the frame pointer and locals not set on every path taken for parameters, and evidence from
  calls of unknown target filling holes: now a call goes in with the arguments it had, one whose value changes keeps
  the first result, and all of those stay out (fixture unsure-args.c, at `-O2` and `-O0`).
  A third review found the second pass taking the bottom of the caller's frame for arguments once all registers were
  filled (`push {r3, lr}`, locals), and the `fcntl` bound reaching a program's own function of that name: now a stack
  argument the first pass did not show needs a callee that reads it (on every path if it may be a saved register;
  fixture stack-args.c), and the bound needs an import or an identified library function.
  Done 2027-01-02: where the caller itself set all argument registers, the first pass took the bottom of its frame for
  an argument (`push {r3, lr}`: `four(1,2,3,4,in_r3)`). What one instruction pushes along with other registers is
  saved, and needs a callee that reads it (`RecoverArguments::dropSavedRegisters`; `objects-saved-arm.s`).
  Open: a Win64 callee that writes only the low byte of an argument register before a call (`mov dl, 1`) seems to read
  the rest of it, so its callers show that register as an argument, marked.
  Fixture passed-args.cpp; float-args.cpp's `setup_mix` now passes all nine. Left: stack arguments the callee only
  passes on; images with MSVC vtables; registers saved to the frame the way a variadic function does (its optional
  arguments, a last pointer parameter kept in memory); calls whose callee skips a register; functions over 16,384 raw
  p-code operations; parameters a callee reads only where another path set the register; about twice the time where one
  is missing; `extraout_s0`/`in_d0` where a function mixes `s0` and `d0`.
- [x] **Wrong C: a function returning in `s0` is `void`**: a filter step ends with its result in `s0`, stores it too,
  and callers use it. Its C returns nothing.
  Done: evidence from the callers, hard-float ARM ELF only: `s0` read after a direct call before anything writes it
  makes the stored value the result too. A function using `s0` as scratch stays `void`, and so does one whose
  caller reads `s1` too.
  Left: functions called only through pointers. Results only passed on and `double` in `d0` are done since (above).
- [x] **Wrong C: a pointer to a vtable prints as a string**: `obj->field_0x0 = "\x10AB"` where the literal addresses a
  table of code pointers whose first bytes happen to be printable. Print the symbol or address when the target is a
  known vtable or holds pointers.
  Done: a string target is dropped when its words are function entries or pointers to strings or data symbols (two in
  a row, one that is all of a data symbol, or one entry after an Itanium vtable header); the length of the text is not
  looked at. Prints a symbol, a given name or `vtable_<class>`, else the
  address.
- [x] **`search` `functions_referencing` an import returns 0 hits** on a large binary (the instruction budget ends the
  scan; `truncated` says so) where `xrefs` on the stub answers in 0.1 s. Answer from the reference index.
  Done: only blocks holding a retained reference to the import's slot or stub are decoded, as address and string
  references already did. The large app's import: 0 hits after 1,000,000 instructions -> its one caller, exact, after
  19 instructions (0.1 s once analysed); an import with thousands of callers finishes too (46,488 instructions). A
  row whose function references the target more than once lists the instructions in `code.sites`. Every import of the
  small fixtures (468 in 39 files) gives the same hits as the scan did. Left: `constant` is in no index, so it still
  scans and can stop at the budget.
- [x] **Cuts with no way on**: `peripheral_map` `default_handler.vectors` lists 16 of 24 slots with no marker;
  `function_summary` lists 32 of 39 callees with no page or pointer to the rest.
  Done: both handler groups list every slot (a table has at most 256). The brief gives `calls_next_offset` and
  `references_next_offset`, passed as `callee_offset` and `reference_offset` (strings, data, constants and notable
  together); a later page holds only the lists it pages. Left: a MIPS brief's `data` is mostly the GOT slots of the
  imports it calls and callee pointers, which `calls` already says.
- [x] **`fs_list` `read` of a directory does not say subdirectories were skipped**: a `read` of one with `contains`
  returns `files: []` for a tree of hundreds of files, which reads as "no match".
  Done: `subdirectories_not_read` (`total`, `files_below`, the first 16 `paths`), leaving out those named in `read`
  too; binary files, which are not searched, are counted in `files_binary_not_searched`, apart from
  `files_without_match`. Review: directories only their files' paths name (some tars) are counted and readable;
  links that lead nowhere (`links_not_resolved`) and special entries are counted, so every entry of a directory is
  in some count; lookups go through a path map (each child had scanned every entry: 20,000 subdirectories took 49 s
  in a debug build under load, now under a second). Left: no recursive read.
- [x] **No transitive imports for a function**: "what does this need from outside" took a walk by hand. Give the reach
  view a summary of the imports the whole subtree calls.
  Done: reach already followed the subtree, but as rows by depth on the first page, with nothing saying whether they
  were all. `import_summary` names each import once (`called`, `only_read`) with `complete` and, when false, why: depth
  limit, unresolved indirect calls, undecodable code, functions whose address is taken and not entered. Review:
  imports called only at the depth limit, and code past an undecodable instruction, had left it `complete`; long
  names cut alike had merged; names past its 16 KB page with `limit: 0` and `offset`. `limit: 0` returns it alone
  (28 imports of a 44-function subtree in 1.9 KB instead of about 6 KB). Left: indirect calls are named, not
  resolved, so a C++ or callback-heavy subtree is seldom `complete`.
- [x] **Boot-order rows are bare `sub_` names**: a distinctive string the callee uses (its log tag) would name most
  modules; it took a separate string lookup to join.
  Done: `from` rows have `uses_string`: of the strings the callee itself references, the one the fewest functions
  reference (at most 8), a name before a phrase, then the shorter; 4 to 64 characters; never a literal-pool word the
  callee loads (review: one spelling "SPI1" had passed). On the real file 19 of 29 rows
  have one, 15 of them the module's log tag, the other 4 a message; the time is unchanged (1.9 s). Left: a callee
  whose tag is used only by functions it calls has none.
- [ ] Smaller: tail referencers are counted, not listed; short strings built inline from immediates stay hex; a small
  constant structure of pointers (pin and bus descriptors) is followed one `read_data` at a time.

### Gaps from the thirteenth run: after the reach, strings, call-argument and worker-check waves (2026-12-12)

Every twelfth-run fix held on the real files. Q1 (run a DSP class outside its app) took about 8 calls, Q2 (what the
app needs to start) about 8, Q3 (router boot services) about 4. A new Cortex-M question (which peripherals are set up
at boot, in what order, and which interrupt handlers are not the default) took about 22, most of them joining
per-callee reach with peripheral accesses by hand.

- [x] **No vector table report**: `binary_info` keeps 16 of 79 vector rows with no paging; `read_data` refuses a
  DfuSe file and takes no `raw`; the table was decoded from `inspect_data` hex. Add a vector table view (all rows,
  paged; the shared default handler detected; handlers grouped by target; exception names for the core vectors) for
  raw, DfuSe, HEX and ELF Cortex-M targets, and let `read_data` take the same inputs as the other raw-capable tools.
  Done: `peripheral_map` `vectors: true` (no new tool; group `types`, so the default catalog is unchanged): every
  slot read with name (`Reset`, `HardFault`, `IRQ5`), `irq`, word, handler (Thumb bit cleared), function, `default`
  and `status` (`empty`, `erased`, `refused: <reason>`), paged (default 100) with `next_offset`; `default_handler`
  (a shared short handler ending in `b .`, `self_loop`; else the target most slots share when it has 4 or more or a
  quarter of them; else a lone self loop), `shared_handlers` (others two or more slots name) and `unique_handlers`. It reads the table `vector_table` read, else the reset table at the Raw
  base, else an ELF's (`raw_vectors::image_table`). `binary_info` cutting `vectors` now points there. `read_data` is
  raw-capable (takes `raw`, opens DfuSe/HEX/S-record by path; a code-only image such as MSP430 refuses explicitly).
  On the real DfuSe file: 80 slots (initial SP and 79 vectors) in 0.2 s, default handler with 24 slots (it calls
  the crash routine, so no `self_loop`), 48 unique handlers. Left: no grouping by what a handler does (several
  distinct stubs that all call one crash routine count as distinct); a table built in RAM at run time is not read.
- [x] **No boot-order peripheral view**: which device blocks each init callee touches, in call order, took a
  `function_graph` reach per callee joined with `peripheral_map` by hand. Give `peripheral_map` a `from` function:
  per direct callee in call order, the blocks its subtree touches (bounded), with block names from a built-in
  family memory map when no SVD is loaded (only where the family is identified by evidence).
  Done: `peripheral_map` `from`: the function's own blocks, then per direct call or tail jump in call-site order the
  callee and the blocks it and its calls reach (`NAME ACCESS`), `functions` read and `truncated` (6 calls deep, 256
  functions, 4096 for a page with a note), `not_entered` (imports and shared error and reset paths that never
  return: known by name, or inferred and called from 4 or more functions; other non-returning callees, main among
  them, are entered; a note names those left out), paged; callees memoized per page. On the real file `from` the
  HAL init lists 16 calls in 1.9 s (a DWT/debug setup first, then SysTick, then clock and GPIO-like blocks; five
  walks hit the per-row bound, four shared crash and reset routines named as not entered), and `from` the reset
  handler enters main (its row reads 256 functions and 17 blocks, truncated) in 1.9 s. Left (needs data, not code): no built-in vendor family memory maps exist, so blocks stay
  `periph_<base>` without an SVD; adding them means per-family tables and an evidence rule for the family (a
  device-ID register read, a known flash/RAM layout), which is a design of its own. Rows whose walks hit the bound
  still carry blocks of shared helpers.
- [x] **Reset-handler decompile runs past a non-returning call** into unrelated code that follows it.
  Done: discovery read on past the reset handler's last call into its literal pool (no callee was known not to
  return), and the decompiler followed. Now an unconditional call whose fall-through is a word the same function
  already loaded (a literal pool) ends its path, and its callee is inferred never to return when no path through
  it returns (`Exits::pool_callees` as evidence beside a noreturn call or trap); the caller is inferred only through
  that callee (review: the pool alone had made callers noreturn). A Thumb-1 `bl` into the function's own code
  (decoded, a branch target, or before a pool right after it) is a far branch inside the function. On the real
  file the crash routine and the reset routine it ends in are inferred, so main is too (every path ends in one of
  them), and the reset handler decompiles to its six calls ending at main (was: the pool decoded as stores and a
  file-system check). Left: a pool loaded only by code explored after the call is not seen; a function that only
  spins (`b .`) with no such caller is still not inferred (treating any call-free closed loop as evidence made
  extended discoveries decline far more often, so it was dropped).
- [x] **`function_summary` misses PIC MIPS calls**: a MIPS PIC `main` shows `calls_total: 2` and no imports while
  `find_main` reports 39 distinct calls; resolve `$t9`/GOT calls the way `find_main` does.
  Done: the brief read only direct calls (`Flow::Call`); `find_main`, `xrefs` and reach use the analysis' call
  references, which hold the GOT calls it resolves. The brief now counts a call reference (else an import-slot read)
  at an indirect call as a call; only unresolved ones stay in `indirect_calls`/`notable`. The calls reached GNU ld
  lazy-binding stubs, named only from a `.MIPS.stubs` section: without section headers a GOT entry's target is a
  stub when its code is `lw $t9, ...($gp)` then `jalr $t9` within three words, and every import stub is now kept
  from noreturn inference (a stub runs into the next one, which had made the first named one look like it never
  returned). A PIC MIPS daemon's main: 2 calls, no imports, 82 indirect calls -> 39 calls, 28 imports, 1 indirect
  call (0.1 s). `function_graph` and `xrefs` did not share the gap. Review: an Objective-C send's dispatch edges
  stay a call of `objc_msgSend`.
- [x] **A float parameter that is only copied stays `xunknown4`**: a hard-float constructor's second VFP argument
  (passed on in `s1`/`s17`) is untyped, and a callee taking floats shows an extra parameter. Type parameters held in
  VFP argument registers as float where the register is only moved.
  Done: in the vendored Ghidra, an input (read or not), and a recovered call argument (by the storage its trial
  had, kept per call while its inputs are those recovery gave), in a float-class register entry with no other type
  is `float4`/`float8`; an undefined parameter type locked by a derived prototype too. Only where the ELF header
  declares the hard-float ABI (softfp and raw Cortex-M images keep s-register values untyped). The constructor is `(xunknown4 *, astruct *, xunknown4, float4, float4)`. The "extra parameter" is
  real: the callee reads s0-s3, s5 and s6, so its caller passes seven floats and s4 is a hole the callee ignores
  (nine parameters; s4 is now `float4` too). What was wrong was the caller: its call printed the float constants as
  hex words (now `1.0`, `3000.0`, `0.3`) and leaves out `r1`, which it passes on unchanged from its own parameter
  (Ghidra's ancestor check refuses a call argument that is an unwritten input). Fixture: float-args.cpp gains
  `pass_on` (a float kept in s16 and passed on) and `setup_mix`/`mix` (seven floats, s4 unused, r0/r1 passed on).
  The dropped pass-through argument (r0 and r1 in the fixture's `setup_mix`) is fixed after the fourteenth run.
- [x] **String refs count aliased tails**: a string that is the tail of others reports 120 references from 64
  functions. Count references to the string's own start, and report tail references apart.
  Done: `references`/`functions` count references to the first byte; `tail_references`/`tail_functions` the rest.
  A large app's string: 1 reference from 1 function, 119 tail references from 63 functions. A Go run with one
  referenced literal counts its references as the string's own.
- [x] **`fs_list` `read` has no line filter**: 16 init scripts came back as 34 KB for a few lines each. Add a
  `contains` (or pattern) filter on read lines.
  Done: `contains` (string or list, as `list_strings`) keeps matching lines with their line numbers (`matched` per
  file, `offset`/`limit` count kept lines); a directory in `read` then reads its files (at most 64), listing only
  files with a match. An image's init scripts with three fragments: 23 files listed, 1 without a match, 5 KB.
  Review: the directory resolves as a read path (links, `..`), `files_more` past the cap, a file named twice once.
  Left: no regex; files in subdirectories are not read.
- [x] **Writers of a field of one class**: field search over a whole app found 39 stores of 1 at offset 0; scoping
  to a class's methods (its vtable slots and constructor) would have named the one that mattered.
  Done: field mode `class` (vtable address or class name) visits the vtable's slot targets (pure-virtual stubs
  left out) and the functions referencing the vtable. On a large app a class by its exact name scopes to 8
  functions (0 of the 39 stores; 0.3 s), a vtable to 41 (0 constant stores, 29 unfixed ones); a name that is only
  part of a class's is refused naming the class. Review: a name matches exactly, else ignoring case (several
  matches or a partial one refused with up to 8 candidates); a class with several vtables is their union; the result
  has `class_scope` (class, vtables, counts); the vtable index is built once per project. Left: constructors inlined into other functions, and methods
  reached only through a base class's table, are outside the scope.

### Gaps from the twelfth run: the same questions after the switch, prototype and virtual-reach waves (2026-12-11)

Every switch-table, file-read and multi-decompile fix held. Q1 (run a DSP class outside its app) took about 12 calls
(52 before) and Q3 (boot services of a router image) about 14 (46 before); Q2 (what the app needs to start) stayed at
about 38, half of them one string at a time.

- [x] **Hard-float prototypes still list floats first**: the eleventh-run fix orders Ghidra's recovered inputs, but a
  stripped A32 constructor still decompiles as `(float4 param_1, xunknown4 param_2, xunknown4 *param_3, ...)` with
  `this` third. Find which path builds the prototype (rampage's derived prototypes, a locked or unlocked model, the
  decompile cache) and make core registers come first there too; add a hard-float fixture whose method takes
  `(this, ptr, int, float, float)` and is called, not only defined.
  Done: no prototype path was wrong. The run decompiled in a stale `rampage-worker` (built before the fix, same
  protocol version), which `cargo build -p rampage-cli` does not rebuild; in-process and with a fresh worker the
  constructor is `(xunknown4 *param_1, astruct_..._r1 *param_2, xunknown4 param_3, float4 param_4, xunknown4
  param_5)`, the caller's call in the same order (param_5 is s1, only copied, so 4 unknown bytes; not a pair).
  Worker protocol 22: a request names the supervisor's build (version and a hash of the vendored Ghidra sources,
  shim, specs and the worker's Rust, in `rampage-build-stamp` so a Rust edit does not rebuild the C++) and a worker
  from other sources refuses it (unavailable; whole-binary batches stop at once); an older protocol's response says
  to rebuild or reinstall.
  New fixture `float-args-arm.elf` (constructor called with callee-saved copies) with a prototype-order test.
- [x] **Call-site `args` stop at callee-saved copies**: a value moved into `r4`/`s16` earlier in the function and
  copied into an argument register before the call has `set_by` but no value. Follow register copies back within
  the function (bounded) to the constant, string or float.
  Done: an argument set by a register copy is followed back through copies, in the block and then into its
  immediate dominator when no block between (loops back into the block included) writes the register, with
  callee-saved registers kept across calls and MIPS delay slots ordered before their call (a delay-slot copy reads
  its source before that call); a copy into a register holding the traced one follows the same part of the source,
  and a write to part of it ends the walk; it ends at a value
  (`string`/`float`), or `from`: `r1@<function>` (a parameter: an argument register at an entry no jump re-enters)
  or `s0@<call>` (a call's result). Bounded: 8 copies, 64 blocks, functions up to 4096 blocks. On the real file the
  constructor call's r2, s0 and s1 went from `set_by` only to `r1@`, `s0@` (both parameters of the caller) and
  `s0@<call>`. Left: values computed by arithmetic, stack arguments, `r1, sp`-style addresses of locals; x86-64
  32-bit moves (`mov esi, ebx`, a zero-extension) stop the chain.
- [x] **`function_graph` reach cannot be paged**: a virtual root reached 586 functions (166 at depth 1) and returned
  the first 100 with `truncated: true` and no `offset`. Add `offset`/`limit` to the reach list, order direct callees
  before virtual ones, and let reach follow only one class's slot (the root's own class) when asked.
  Done: `offset`/`limit` (default 100, at most 1000) page `functions` with `functions_next_offset` (imports on the
  first page); rows go by depth, direct before virtual, then address. `virtual`: `all`, `own_class` (tables holding
  the root whose RTTI bases do not hold it too), a vtable address, or `none`; `virtual_tables` names the tables
  used, and with `own_class` a note lists the other vtables holding the method. On the app, depth 2 from the root:
  341 functions in four pages; the derived class's vtable gave 6 functions including the override (whose callee
  reaches the expected import at depth 3). Review: `own_class` picked the abstract base, whose slot is the
  pure-virtual stub, and followed nothing; pure-virtual targets (by name, or in a stripped image a target at
  different slot indices) now fall back to the overrides with a note, and on the app the override is reached at
  depth 1 (502 functions at depth 3). Tables found by symbol and by RTTI merge by slot-0 address and take RTTI
  bases, so an unstripped image keeps to one class; misspelt `virtual` values are refused. Left: own-class judgement
  needs RTTI bases (tables without them all count as own); a direct callee that is another class's method has its
  virtual calls left out under a restriction; a stripped abstract base with one pure slot is not recognised.
- [x] **No way from a function to its switch dispatches**: finding a `getopt` dispatch meant paging the graph; a
  search for `jr` hit only returns. List switch dispatches (address, case count, layout) in `function_summary`, and
  show function size in `find_main`'s main row.
  Done: the brief's `switches` (`dispatch`, `cases`, `entries`, `table`, `encoding`; router main: one MIPS16e
  switch, 36 cases over 57 entries); `find_main`'s summary and candidate row give bytes and blocks. Left: the
  `view` forms (summary/code/full) do not list switches.
- [x] **Many strings, one call each**: "what must exist for this app to start" took nine `list_strings` and ten
  `search` calls (device, file, sysfs and config paths, each then looked up for its referencing function). Accept
  several `contains` fragments in one call and give each string row its referencing functions (capped), so one call
  answers "which paths does this app touch, and where".
  Done: `contains` takes a string or a list (any matches, 1..32); `refs: true` adds `refs` (references into the
  string, `functions_total`, the first four functions). Four prefixes on the app: 41 rows with their functions in
  one 0.1 s call (10 KB). Left: references come from the analysis' xrefs only (a string reached through a pointer
  table in data shows the table's references, not the code's); the raw-file fallback ignores `refs`. Review: Go run
  rows take refs from the matched literal; empty fragments are refused.
- [x] **Field search budget and unfixed values**: field mode over a 13 MB app stops at 1,000,000 instructions;
  `value` drops 13,000 stores whose value is not fixed in the block. Raise the field-mode budget (a field search is
  cheap per instruction) and offer unfixed-value stores as candidate rows.
  Done: field mode's default and maximum budget is 8,000,000 instructions; offset 0, value 1, write over the whole
  app finished in one 7.2 s call (1.66 M instructions, 39 functions, the target function among them) where it
  stopped at 1 M with `resume_at` before. `unknown_values: true` adds `value_unknown` (total 20,666, the first 100
  stores by address, each `value: "unknown"`). Review: candidates are capped at about 14 KB with names cut and sent
  on the first page only (86 rows on the app; 100 long-named rows had failed the page); field byte/work budgets
  reach 8 M instructions on every architecture; a 40 s deadline stops with `time_budget` and `resume_at`; an
  explicit 1,000,000 budget is kept. Left: candidates are listed by address, not ranked.
- [x] **Decompile output is mostly declarations**: four functions at 3-4 KB each, mostly local variable lines; offer
  a view without declarations (or with used-only declarations); multi-address decompile took 18-23 s for 8-10
  functions serially. Done: `decompile` `declarations: false` (one function or a list, carried into `next`) drops the
  declaration block at the top of the body, counted in `declarations_omitted` (view=full tokens move with the text;
  `code_page` carries it). A list decompiles up to min(4, cores) functions at once when each runs in its own
  supervised worker (in-process shares one engine, so it stays serial); the four functions of the run took 10.5 s
  cold (17.5 s with the previous build), eight took 12.1 s with four workers at about 1.25 GB together. Left: with
  the current decompiler those four functions are 0.3-2.8 KB and dropping declarations saved 19 lines (11.5 to 11.2
  KB): the run's 3-4 KB a function was not reproduced; a used-only declaration view is not offered; functions
  decompiled past the result budget are discarded (the store keeps them for the `next` call).
- [ ] **Property slot objects**: getter/setter/init triples bound in a constructor (three function pointers stored
  together into a slot object) are read by hand; `class_evidence` slot roles name none of them getter or setter.

### Gaps from the eleventh run: appliance app, MIPS router userland and Cortex-M after the search and startup waves (2026-12-10)

Every tenth-run fix held. The questions themselves did not get cheaper (about 52, 36 and 46 calls): what costs now
is reading many functions one at a time, missing control flow, and arguments the decompiler gets wrong.

- [x] **microMIPS (and MIPS32) inline jump tables are not followed**: a `getopt` switch (`lh`/`addu`/`jrc` over a
  halfword table) decodes as bad instructions, so `main` ends after 198 bytes and every function reached only from
  the switch has no xrefs. Recognise PC-relative halfword/word tables on MIPS and microMIPS as switch edges;
  `inspect_jump_table` is AArch64-only: extend it to ARM32 and MIPS; `find_main` should flag a candidate whose
  body ends in undecodable bytes.
  Done: the code was MIPS16e, not microMIPS. MIPS32 absolute and `.gpword` tables and MIPS16e self-relative halfword
  tables are followed, with range-check facts carried across blocks; 32-bit ARM `cmp; ldrls pc, [pc, Rm, lsl #2]`
  and Thumb `cmp; bhi; tbb`/`tbh` too (a stripped A32 app gained 170 functions, 169 of them called or loaded as
  pointers). `inspect_jump_table` reads any resolved switch from its dispatch and ARM inline tables with a count;
  `find_main` flags a candidate that runs into undecodable bytes. Left: microMIPS is not decoded at all; ARM branch
  tables (`addls pc`) and Clang's `adr` + `ldr pc, [rX, Rm, lsl #2]`; MIPS16e case code calling through a copy of
  `$gp` made before the dispatch has no callee references; helpers reached only by a case's tail jump are absorbed
  into the switch's function. Review fixes: `inspect_jump_table` reads the table discovery stored (switches proven
  across blocks included) and reports an ignored `count`; every byte of a table is data; a rejected table teaches no
  modes; an odd literal halfway into an explored A32 instruction seeds no Thumb function unless a `blx` calls it
  (one on an instruction's first byte, or in unexplored code, still can).
- [x] **No way to read a text file inside an image**: reading 16 init scripts took 16 `list_strings` calls that split
  and trim lines. Add a bounded text read of a member (`fs_read` or an `fs_extract`-free option).
  Done: `fs_list` `read` (1..16 paths; numbered lines or `line_numbers: false`, offset/limit per file, ~50 KB a call,
  links followed, binary files refused with a hex head, per-path errors; relative to `<image>::<dir>` or beside
  `<image>::<file>`). On the router image the 16 init scripts came back in one call (two of them cut by the byte cap
  with `next_offset`). Left: non-UTF-8 encodings are shown lossily; binary judged from the first 8 KiB.
- [x] **One function per `decompile` call**: a class's overrides took about 25 calls. Take several addresses (or a
  class's override slots) in one call within the result budget.
  Done: `at` takes a list of up to 16; `functions` holds each code view (variables counted, structure rows left out)
  or its error, `next` holds the continuing call for those past the result or 60-second budget, `decompile_alone`
  those whose C needs pages. The class form is `class_evidence`'s `decompile_overrides` `at` list. Left: the list
  is decompiled serially, and MCP request cancellation is not threaded into project tools, so a function already
  decompiling runs to its own limit.
- [x] **Hard-float ARM prototypes come out wrong**: a constructor taking `(this, name, blockSize, float, float)`
  decompiled with `this` as the third parameter and the floats first. Show the argument registers (core and VFP)
  set at a call site, and check the prototype derivation for VFP arguments.
  Done: Ghidra's ARM default model is already AAPCS-VFP; its parameter sections put s0-s15 before r0-r3, so every
  recovered prototype (and unlocked call) listed floats first. A vendored opt-in (`ParamActive::sortCoreBeforeFloat`,
  set for every 32-bit ARM model) orders recovered inputs core, then VFP, then stack. `xrefs` call rows carry
  `args` (core and float argument registers the call's block sets, with value, string, float and the setting
  instruction). Left: the true interleaving of int and float parameters is not in the code (a float-first function
  now shows its floats last); soft-float ELFs (`EF_ARM_ABI_FLOAT_SOFT`) still use the hard-float default model
  rather than `__stdcall_softfp`, so a library signature with float parameters is placed in s0 there; hard float is
  read from the ELF flags only, not `.ARM.attributes` `Tag_ABI_VFP_args`; AArch64 and x86-64 recovered prototypes
  keep Ghidra's float-first order; call `args` set in an earlier block or on the stack are not listed.
- [x] **`function_graph` reach stops at virtual calls**: reach from a base method that calls through `this`'s vtable
  found nothing; resolve `[vtable + slot]` calls through the class's RTTI vtable when the object's class is known
  (or list the candidate overrides).
  Done: in a method that is a slot of known vtables, `ldr vptr, [this]; ldr fn, [vptr, #off]; blx fn` (AArch64 and
  x86-64 forms too) is followed to slot off/width in every table holding the method (at most 256), marked `virtual`;
  `class_evidence` adds `getters`, `setters`, `calls_slots` and a `decompile_overrides` `at` list. Left: `this` from
  a constructor just called (a non-method), members and parameters are not typed, so their virtual calls are not
  followed; `this` is tracked in address order, not per path; secondary vtables (non-primary bases) are not used;
  a method returning a class by value (`this` second) and the MSVC `__guard_check_icall_fptr` form are missed.
- [x] **Field search cannot filter by stored value**: a ready flag set to 1 at offset 0 is lost among every `[reg]`
  store. Accept a stored constant (`value`) in `field` mode.
  Done: `value` keeps stores whose block fixes the stored constant (p-code `store_values`, compared at the store's
  width); unfixed ones are counted in a limitation. Whole ARM app, offset 0 value 1: 37 functions in two resumed
  calls (about 19,000 stores with an unfixed value left out), including a sound routine's `strb` of 1. In the
  512-byte range named in the run there is no such store among discovered blocks: the thread body there begins with
  an ARM `ldrls pc, [pc, r0, lsl #2]` switch whose cases are not discovered (jump-table work). Left: values set in
  an earlier block, passed in or set by an earlier conditional instruction are not followed; pair and
  store-multiple stores are counted, not matched.
- [x] **`function_summary` returns a block graph**, not a summary: trim it to calls, strings, constants and size, or
  point at `function_graph`.
  Done: the default is a brief (size, blocks, calls with imports marked, strings, data, constants, notable
  instructions); `view=full/summary/code` keep the graph. On the ARM app a function whose full view was refused
  (over 60 KB) now summarises in 4.2 KB.
- [x] **A finished scan reports `truncated: true`** (`incomplete_evidence` with no `resume_at`) where only typed
  operand evidence is missing: separate "scan finished, some evidence missing" from "stopped early".
  Done: `truncated` is true only for a stop (budget, cancellation, hit cap); a finished scan with evidence missing
  keeps `incomplete_evidence` and `total_is_exact: false` with a limitation saying it finished.
- [x] **`find_main`'s initializer section is empty without saying why** in the section (the reason is in the summary).
  Done: the section holds one finding with the counts (reference none, no discovered function).
- [x] **An initialised `.data` global read through a literal** shows no writer and no note that its value is the
  file's initial value.
  Done: `read_data` on stored writable bytes adds `initial_value_note` and `runtime_writers` when any;
  `inspect_data` adds the note.

### Gaps from the tenth run: the same firmware questions after the class, search and discovery waves (2026-12-10)

The constructor, slot roles, inline strings, call reach, runtime writers and next-stream fixes held on the real
files; the delay-unit question no longer needs a constructor hunt. Calls went up for startup and protocol questions
because the run went deeper (wait-flag writer, knob value encoding), and these gaps cost the most:

- [x] **`search` immediate on a large ARM app stops at `match_work_budget` with `scanned_bytes: 0` and no
  `resume_at`**, at 45M of the 67M match-work limit, whole image or a 8 MB range alike; only a 128 KB range
  completes. A stop that made no progress must say why and give a way on (`resume_at`, or a smaller range).
  Done: block preparation (about 45 M work) and the per-search mode map no longer charge before decoding; the scan
  walks the analysis' block index. Whole image: 1,000,000 instructions then one resume (0.6 s) to the end. Unknown
  mode/lookahead no longer ends a scan; a budget too small for one instruction says so.
- [x] **No field-access search by offset**: which functions read or write `[reg, #off]` (a `this` field), grouped by
  function with read/write, so "who sets this flag / allocates this buffer" is one call. Also `search` instruction
  operands are matched in the decoder's decimal form (`#1472`), so `*#0x5c0*` finds nothing: accept hex.
  Done: `search` mode `field` (offset, access any/read/write/address) with per-function counts and sample sites;
  operand globs try both radixes. Remains: no base-register or type tracking (any register at that offset is
  listed), so a sub-object member needs the sub-object offset searched too, and a flag set through a pointer loaded
  from the field (`ldr r0, [r4, #off]; str r1, [r0]`) is found only as a read of the field; second words of pairs,
  register offsets and `ldm`/`stm` are not matched.
- [x] **No startup view**: the static initialisers (`.init_array` / `.ctors` in order, with what each references),
  then `main`'s calls in order with the strings, devices and files each callee references. Assembling it took about
  25 calls of string filtering and xrefs. Done in `find_main`: a "Static initializers" section (the loader's
  list: ELF dynamic preinit/init/`.ctors`/init_array with relative-relocation addends, sections without a dynamic
  section, Mach-O `__mod_init_func` and `__init_offsets`; each labelled with its table index and run position) with the
  strings each initializer and its direct callees (tail jumps included) reference, device nodes/paths/URLs first,
  those initializers listed first and the ones referencing nothing counted; each of main's calls into the image lists
  its callee's strings the same way. On the app: 795 initializers, 276 with strings, the 12 naming devices or paths
  first (both device-node initializers in the first page); main's model-building callee shows its 48 strings. Left: PE TLS callbacks and MSVC/MinGW CRT
  initializer tables, inline (immediate-built) strings without a decompile.
- [x] **`list_strings` caps at about 650 rows** with no path filter: a `kind` filter (paths, device nodes, URLs,
  format strings) and paging that reaches all matches. Done: the 650 was the page's byte budget (`byte_capped`,
  `next_offset` already reached every match); `kind` = path, device, url or format filters before paging.
- [x] **`decompile` defaults to `view: "full"`** (a 50 KB token array): default to the code view and keep tokens on
  request. Done: no `view` is the code view (page 0 with a `view_note` when the C is longer than a page).
- [x] **`class_evidence` `contains` matches template wrappers** (`Slot<..., Name>` rows outnumber the real classes):
  rank or filter rows whose own name matches over rows that only mention it as a template argument. Done: ranked
  (own unqualified name, then namespace, then template argument or base only), stable within each rank.
- [x] **`read_data` accepted an unknown `length`** while other tools refuse unknown arguments with a did-you-mean;
  check and make it consistent. Done: `length` is a documented MCP alias of `size` (the read used it); results now
  say so in `arguments_note`, and the agent and desktop assistant take the same aliases instead of refusing.
- [x] **EHABI loader warnings repeat on every `read_data`** result: say them once per session or summarise. Done:
  data reads list only loader warnings concerning the bytes read; EHABI ones about other code are counted in
  `loader_diagnostics.elsewhere` (`binary_info` lists them). Data inspection was the only result attaching them.
- [x] **GPIO and other sysfs control through `system("echo ... > /sys/...")`** is not surfaced by `capabilities`:
  read shell commands passed to `system`/`popen` for device paths. Done: `device-shell-control` (shell command
  strings naming `/dev/` or `/sys/` paths beside a command runner) and `device-files` (whole device/sysfs path
  strings beside a file opener), category `hardware`. Left: tying the string to the call (an xref from a function
  that calls the runner) and commands assembled at run time.

### Gaps from the ninth run: general firmware questions on a stripped ARM C++ appliance app (2026-12-09)

Every eighth-run fix held. The run then asked three general questions of the appliance app (a DSP unit's class to
its code; what the app needs at startup; the app's side of a UART protocol) and counted the friction.

- [x] **C++ constructors are missed, so a vtable's xrefs find only the destructors.** The constructor sits in an
  undiscovered gap; its vtable store loads the address from a literal pool. From a class's vtable, find every
  instruction that writes it (pool loads included, in gaps too) and offer the enclosing prologue as a function;
  `class_evidence` should name the constructors and destructors. Done (32-bit ARM): pool words in gaps equal to a
  vtable's address point (or its start, Clang's `ldr` + `add #8`) seed the `push {…, lr}` the load follows, when
  that push follows a boundary, straight-line code runs to the load, no earlier branch in the gap targets it and
  no single-function `.ARM.exidx` range holds it; `class_evidence` lists `constructors` and `destructors`
  (functions storing the vptr at offset 0). The app's constructor is found and its vtable has three xrefs; its
  functions went 14,192 to 18,444 (493 starts offered: 400 at exidx range starts, 93 in mergeable ranges, none
  inside one function's range). Left: leaf constructors with no `push`, PIC loads (`ldr` + `add rN, pc`),
  MOVW/MOVT pairs, AArch64 and x86 (`adrp`/`lea` in gaps).
- [x] **Discover only the new starts.** The constructor search's starts reran full discovery, doubling the image's
  analysis (5 s to 12.8 s). Done: `discover::try_extend` explores the new starts on top of the finished discovery
  (kept by `try_discover_extensible`), with each frozen function whose blocks the new code touches (a new start in
  or right after a block, a branch target inside one, overlapping blocks) explored again; it declines (full
  discovery) on a code-mode conflict, a cycling mode assignment, a newly inferred noreturn callee a frozen function
  reaches, a function inferred noreturn whose paths change, or a shared tail left with one jumper. Identical to
  full discovery on the image and on every fixture extension (a test drops every n-th start, or one, from 13 ARM
  fixtures and extends by them; about 2% decline, all on new noreturn callees). The image's function list: 12.8 s
  to 6.3 s, peak memory 1.2 GB to 0.71 GB. Left: a newly inferred noreturn callee could cut frozen callers short
  instead of declining, if what their dead code contributed were tracked.
  Left: each discovery still runs two whole rounds when it infers noreturn callees (2.8 s and 2.6 s on that image,
  most of it phase 1's five mode-settling passes); field-flow and vtable-load scans were cheap wins (1.4 s to 0.15 s,
  0.5 s to 0.1 s).
- [x] **Constants seed starts strictly inside one function's `.ARM.exidx` range.** Done: a constant or formed
  address strictly inside a range with its own `.ARM.extab` entry is no code pointer; such ranges are also seeded
  whatever their personality (the loader admitted only compact ones, so `__gxx_personality_v0` functions were
  unseeded). On the image 31 values were refused and its 28 false interior starts are gone; the split static
  initializer is one function; 1,343 more functions in all (14,192 then 18,444, now 19,759). Left: 3 starts remain
  strictly inside own-entry ranges, all branch targets of Thumb code misdecoded from an odd constant in an
  inline-descriptor range (branch and call targets are not refused); exception landing pads are not explored, so a
  function only cleanup code calls (`__cxa_end_cleanup`) is missed (two such on a zig ARM C++ build, where
  constants had seeded the pads); no committed ARM32 fixture has personality-routine extab entries, so the
  recall/precision numbers (0.956/0.757 to 0.961/0.935) come from a scratch build.
- [x] **No slot roles or base/derived difference.** For a class, list each slot with whether it overrides the base
  (same slot in the base vtable), and tag destructors (D1/D0), `this`-adjusting thunks and pure/empty slots. Done:
  `slot_roles` with slot-number ranges (inherited, overrides, added, pure, empty, thunks) and the D1/D0 pair, read
  for the listed rows only, against the primary base by typeinfo. Left: named-symbol `classes` rows get none;
  secondary vtables (and their thunks) are not read, so a thunk role shows only in a primary table; a stripped
  image's pure-virtual handler is not recognized without its name; the owned fixture's destructors are trivial,
  so the D1/D0 pair, thunks and pure slots have unit-test coverage only.
- [x] **`class_evidence` lists 32 of a 40-slot vtable** while the documented limit is 64; and `read_data` drops
  every pointer interpretation in an image with any EHABI loader warning. List all slots (or say how many were
  cut); keep pointer targets independent of unrelated loader warnings. Done: the row cap was a separate
  32-slot constant; it is 64 with `slots_cut`. EHABI warnings suppress pointer targets only for a range holding an
  address they name.
- [x] **Short strings built from immediates** (`std::string` SSO: `x = 0x7665642f; y = 0x7974742f; ...` for a device
  path) read as integers in decompiled C and are not found by string search. Render consecutive little-endian
  immediate stores that spell printable text as a literal (comment or substitution), and let string search see
  them. Done for decompiled C: a string comment after the run (two or more adjacent stores, five or more printable
  characters, image byte order). Left: string search does not see them (they exist only in decompiled C; a
  scan would need a per-function store pass over all code); MOVW/MOVT-built words and stores through a register
  base other than `*(T *)(base + off)` are not read.
- [x] **`search` stops at its instruction budget without saying where to raise it**: a 16 MB binary scanned 4 MB, and
  a raised budget was refused as "exceeds a public maximum" without the maximum. Name the maximum, and page the scan
  (`resume_at`) or scan all discovered code within the deadline. Done: the refusal names every maximum; an
  instruction scan stopped by a budget gives `resume_at` (the first site not searched) and the page's `scan_resume`
  the `range` to search next. On the appliance app the immediate search took two calls (1,000,000 then 173,439
  instructions, about 1 s each with a warm cache) and finished. Left: the maxima are unchanged, so one call still
  covers about 4 MB of ARM code (match work runs out at the same point as instructions). Review fixes: instructions
  before the range start are not charged, a resume never skips a block or repeats the previous stop, and only
  budget or cancellation stops give `resume_at`; sites near `resume_at` may repeat across calls.
- [x] **No transitive call closure**: which functions and imports a function reaches (bounded depth/count), to know
  what a harness must stub. Add it (a `function_graph` mode or a `function_summary` option). Done: `function_graph`
  `reach_depth` (1..=64), breadth first, each function once: imports with shortest-path depth and caller, internal
  count with the nearest 100, unknown targets, depth-limited count. On the app the DSP process function reaches two
  functions and a libm import at depth 2 (0.1 s); a larger root reaches 149 functions and 80 imports. Review fixes:
  imports only loaded from their slot are marked `read_only`, lists and names are fitted to the result, and view or
  block_offset with reach_depth are refused. Left: unresolved indirect calls (virtual, function pointers) are not
  followed; on RISC targets a slot loaded into a register and called there reads as `read_only`.
- [x] **Data written only at run time is invisible**: `read_data` on a `.bss` global shows zero fill; the function
  that stores constants there is not named. On bss/zero-fill reads, list the functions that store to the address.
  Done: `read_data` over zero-fill lists `runtime_writers` (recorded direct and base-plus-offset stores, function,
  width, and the constant when the store's block fixes it); `inspect_data` adds a `zero_fill_note`. Left: values set
  in an earlier block or passed in are not given; stores through computed pointers are not found. Review fixes:
  a store-multiple keeps its first store into the window, each block is decoded once, and each zero-fill span of a
  window is queried on its own.
- [x] **`load_records`: the next stream's offset** must be derived from `trailing_bytes`; give
  `next_stream_offset` in `binary_info`, and point at `file_layout`'s stream hints. Done (`next_stream_offset` and
  `trailing_note`; checked on all three streams of the payload).
- [x] **`search` argument shapes**: errors should carry a minimal example for `reference` (`{"kind":"string",
  "text":...}`), `immediate`, and point `list_functions` `start`/`end` to `from`/`to`. Done: a misshaped `mode` gets
  its kind's example (or the kinds), mode fields outside `mode` the envelope, a string reference's `encoding`
  defaults to utf8, and a tool with a `from`/`to` range maps `start`/`end` to them.
- [x] **An `immediate` search for a float constant finds nothing** when the constant lives in a literal pool (it is
  loaded, not encoded): say so and point at the bytes form (and `loaded_by`). Done: with no instruction hit the
  search lists `data_words` (aligned words holding the value, the loading function of each, the `bytes` pattern);
  1000.0f on the Cortex-M DFU: 9 words, 8 loaded by code. Review fixes: loaded words are listed however many
  unloaded ones come first, only after a finished scan, and all-ones words are skipped. Left: values below 0x100
  are not checked.

### Gaps from the eighth run: the same six inputs after the Cortex-A, load-record, Inno Setup and decompiler waves (2026-12-09)

Every seventh-run fix held on the real files (load-record streams 745 functions, the copy-table HEX image 866,
Inno Setup extraction with a clean DLL import table, two-argument `listen`, string literals in Raw decompiles).

- [x] **String arguments render as integers in some calls and literals in others**, in the same function, on ELF,
  PE and Raw alike: a pointer-sized argument to a callee without a `char *` parameter stays a bare address even when
  it points at a NUL-terminated string `list_strings` knows (in a read-only or R-X region). Render such constants as
  literals (or a string comment) whatever the callee's prototype says. Done: two causes. The string registration
  was Raw-only (headered images had no `char[]` symbols, so an untyped or variadic argument stayed an address),
  and callee inference locks a parameter the callee uses as an integer (`uint4`), where Ghidra's ActionConstantPtr
  refuses every constant. Strings are now read at each data reference's target (NUL-terminated, line breaks
  allowed; headered: read-only segments only, none for Go) and registered on every format; a derived (never a
  given) pointer-sized integer parameter takes a constant at the exact start of a registered string where the
  image's constants may be addresses. Real files: the Cortex-A stream's three progress messages to one display
  routine, the ARM app's 11 progress messages and a `printf` argument, the PE plugin's 26 calls in one function
  (parameter names, file names through vtable calls) read as literals. Remains: a string reached at an offset or
  through a computed address, a headered image's strings in writable data, UTF-16 strings, and C strings in a
  program that embeds Go stay addresses.
- [x] **No references into copied RAM regions.** In a Raw image with a copy table, a literal-pool word pointing at a
  string in a copied, non-executable region gets no xref (`xrefs` `to` and `functions_referencing` return 0; only a
  byte `search` finds the pool word). Pool loads should resolve into any mapped region. Done: the region was mapped;
  discovery trusted no address-sized constant at all because a copy (ITCM code at 0x400) put code below 64 KiB,
  which reads as an image based at zero. A Raw image based at 64 KiB or above now keeps constants above its low
  code copies (at least 64 KiB), and an unconditional jump into another, non-adjacent Raw region (a veneer into
  the ITCM copy) is a tail call, so the veneer no longer absorbs its target. The HEX image: the pool word's xref,
  `functions_referencing` on the task name, the decompiled `s_<name>_<address>` (copied RAM is writable, so a
  name rather than the literal); 866 to 1,566 functions. `list_strings` already listed the region's strings.
  Remains: a copied region that holds only constants (initialised data copied to external RAM) still maps
  writable, so its strings never read as literals. Of 13 earlier function starts the first run lost, none had a
  reference from discovered code (their pointer words sit in ITCM veneers only undiscovered code calls): the
  first pass's record round now finds them, and the automatic reopen judged its carried starts more strictly than
  the round (a `push {..., lr}` only), dropping leaves that follow a function's end; carried starts now pass the
  round's own test (11 of the 13 back; two sit inside a neighbour that now runs into them).
- [x] **A load-record stream for another instruction set opens empty and silent**: entry None, 0 functions, no
  warning. Warn when the entry is not in any loaded run or the stream's addresses suggest another core family, and
  word the `file_layout` hint so it doesn't imply every stream is ARM. Done: the entry was parsed and refused as
  outside every mapped code run (`raw.records.start_address` said `outside_code`; nothing else did). A record file
  whose start address lies in none of its runs now warns (the address, the runs, "may hold code for another
  processor" for a load stream; "may name boot ROM" for HEX/SREC), and the hint marks such a stream and asks for the profile of the processor it is for. Remains: no
  detection of the stream's instruction set itself (a stream whose entry lies in its runs is not flagged).
- [x] **`fs_list` on a firmware file doesn't find an embedded filesystem** that member paths and `carve` find (it
  needs `image_offset`), and `fs_list` on `<image>::<directory>` sends the caller back to that failing call. Scan
  like the member path does; list a directory's children. Done: without `image_offset`, a file that starts with
  no filesystem is read at the one top-level filesystem carve validates with an extent inside the file (carve's
  offsets cached per image, shared with member paths; archives inside a kept filesystem dropped),
  `image_offset_from` says so; several are refused with each offset and format; an executable keeps its refusal,
  which names the carved offsets. `fs_list`
  (`fs_extract`) on `<image>::<directory>` lists (writes) it; other tools name that call. Router image: listed
  at 2346859 with no arguments; `::usr/sbin` lists its 24 entries.
- [x] **A bare member path doesn't search nested images**: `<img>::home/root/app` fails where the file sits in an
  ext4 inside a ZIP inside the image; suggest the full nested path (the "did you mean" covers only one layer).
  Done: the search goes three levels deep, breadth first (four images per layer, eight and 128 heads in all,
  256 MiB each, one budget), a level only when no image on the level above holds the member. The real image (ZIP, ZIP, ext4) now gets the full
  three-step path in 0.3 s. Remains: a member deeper than three levels, or behind an image over 256 MiB, gets only
  the refusal.
- [x] **`class_evidence` on stripped ELF**: `vftables_total` 0 and empty `classes` while the RTTI rows carry about a
  thousand vtables with slots; the totals should count them. A compact mode (name + vtable) would cut paging over
  1,000+ classes from 30 calls; `rtti_class_limit` above the maximum should be refused or say it was clamped.
  Done: `rtti_vtables_total` (the stripped app: 1,286 of 1,388 classes); `compact: true` gives
  `rtti_classes_compact` rows (name, vtable, slot count), 200 a page by default (7 calls for the app, 16.7 KB a
  page), vftables without slot lists; limits above 200/100 are refused. `classes` stays empty there (named vtables
  sit in relocation-filled RELRO, not read).
- [x] **`find_main` on Cortex-A Raw images**: no startup model; the entry's last call before its endless loop was the
  init/main. `binary_info` showed no exception-vector key when no table was read (say so instead of omitting).
  Done: on both A/R profiles the entry's last unconditional call before its endless loop, or one that never returns
  (medium; conditional calls skipped, earlier calls not asked, so an init with a spinning fatal path does not win),
  else the largest callee called once (low); the load-record stream's real init is found at medium, with the system
  setup and argument registers as evidence. `raw.exception_vectors_note` says when none were read.
  Remains: an entry that reaches its C code by a jump or a register, or startup run by an earlier stage.
- [x] Minor: `search` `immediate` given as a string errors without naming the object's fields; long runs of
  consecutive peripheral stores (pad-mux setup) could collapse; a decompile can lead with dozens of "Removing
  unreachable block" comments; bundled peripheral names (licence-checked sources listed under the fifth run).
  Done: `immediate` (and its `value`) is taken bare (`"0x3f800000"`, `1000`, `-1`) and a wrong shape names the
  fields with an example; four or more consecutive unreachable-block warnings collapse to one line in the decompile
  tool (count + first three addresses; the cached C is unchanged). Not done: the peripheral-store runs (the stores
  differ by register and value, and folding them hides which pads are set). The peripheral names have their own entry
  under the fifth run.

### Gaps from the seventh run: six inputs after the codec and container waves (2026-12-09)

An effects unit's SysEx update, a chunked update container with an Intel HEX image, a DfuSe image of an RTOS
handheld (graded against its symbol file), a router factory image, an installer-wrapped plugin and a stripped ARM
C++ appliance app.

- [x] **Record-format Raw images with several regions ignore `vector_table`'s boot-header path and search.** An
  Intel HEX whose first record run is only a 512-byte flash configuration block (the i.MX RT IVT and the vector
  table sit in later runs) refuses `vector_table: true` ("no reset table was found in the first 64 KiB either"),
  and an explicit `vector_table` address in a later run fails "must be inside the mapped range" naming only the
  first run. The flat binary of the same image works. Read the boot header, search, and check explicit addresses
  across every mapped region in the window. Done: the search reads a zero-filled window over every code region
  starting in its 64 KiB (the boot header's IVT included) and re-reads the table from its own region; an explicit
  address is read in the code region holding it; handlers in any code region are accepted. The real image now
  opens with `vector_table: true` and with the table's address (0x60001460).
- [x] **Function discovery undercounts on Cortex-M firmware that dispatches through tables, and says nothing.**
  The DfuSe image: 1,760 functions by default, 6,812 with `raw.pointer_tables: true` (7,144 in its symbol file);
  a 4.6 MB image found 29 and its automatic pointer-table scan accepted no table. The automatic scan triggers
  only below an absolute density. Make the trigger relative to the image, and when the scan did not run or
  accepted nothing while coverage is low, have `list_functions`/`binary_info` suggest `raw.pointer_tables: true`
  with the coverage figure. Done: sparse is now bodies under a quarter of the code-like bytes (was an eighth; the
  DfuSe image covered a fifth): 1,760 to 6,810 functions with nothing given. No Cortex-M fixture changed its
  functions or gained a false start (measured against the fixtures' ELF symbols; no eval gate covers Raw
  discovery). Between a quarter and a half, in images of 64 KiB or more, `next` suggests `pointer_tables: true`
  with the coverage. A scan that accepted no table names the vector table's handlers outside every mapped region.
- [x] **Sparse Cortex-M images whose code runs from another address.** The 4.6 MB Intel HEX image (29 functions,
  7 of 4,588 KiB covered) has handlers in ITCM and at 0x8002xxxx, outside every record run: its code is copied
  (or linked) elsewhere, and the scatter-load follow mapped only an 8.7 KiB ITCM copy. Done: the image is XIP (its
  boot data covers the flash itself); startup copies from a table of (load, start, end) entries, and the follow
  stopped after the jump into the first ITCM copy (the loop calls copied code before it copies the rest). A table
  in the mapped bytes listing a copy the follow saw exactly is now read as the copy table, its other entries mapped
  (code where a reset-table handler or the jump lands, RAM otherwise; `copy_table`/`table_entry` reported): the vector table's copy at VTOR, more ITCM
  code, DTCM data and two external-RAM images; 29 to 866 functions. Record input takes `from` on a run (map a run
  at another address by hand). Remains: an image copied without such a table (or by an earlier stage or a boot
  ROM) still gets only the note: no base is voted from where handlers and literal-pool pointers would land (a trial
  vote on this image picked the right run by 102 to 14 of 352 sampled pointers, so it is feasible); copy-table
  entries outside SRAM always map as code, so initialised data copied to external RAM reads as code; the
  pointer-table scan accepts a table's targets only in the region holding it.
- [x] **A decoded-size candidate excludes bytes after an Intel HEX end record.** `file_layout`/`carve` offered
  the hex body's size (to `:00000001FF`) for a zlib payload that decodes to about 90 KB more (binary trailing
  data after the end record). Say in the hint that a declared size can exclude trailing data. Done: the
  decoded-size evidence says so and that a refused decode names the real size. Done since: `decoded_size_sums`
  offers the sum of two adjacent words (an offset and a length) when the first also stands earlier in the header
  as a part's size, ranked after the single words; on the sample it is the decoded size.
- [x] **`detect_tools` on a ZIP** says "Unknown file magic ... ZIP archive" and names `fs_list`/`fs_extract` but
  not the `<zip>::<member>` path form that works. Name the member path in every "is an archive" message. Done:
  the ZIP and filesystem-image guidance both name `<image>::<member path>`.
- [x] **`endpoint_inventory` skips UCI-style config files** (`config <type> '<name>'` / `option <key> '<value>'`
  / `list ...`) and shell scripts under `etc/board.d/` as "neither an executable nor configuration-like text".
  Recognise UCI syntax and shebang scripts as configuration-like so their ports and hosts are scanned. Done:
  files under `etc/config/` or opening with a `config` section, and shell fragments whose first line sources a
  library (`. /lib/...`; the board scripts have no `#!`) or lie under `etc/board.d/`, are text; the router image went from 84 to 96
  endpoints, the web server's `0.0.0.0:80`/`:443` among them.
- [x] **A nested member path's error doesn't name the missing layer.** `<image>::<inner.ext4.zip>::home/root/app`
  says only that `fs_list` lists the paths, when the right path is `<image>::<inner.zip>::<image.ext4>::...`.
  When the member is missing and the container holds one (or a few) filesystem images, suggest the path through
  that image. Done: the nested images that hold the member are suggested as "did you mean" (partitions, or among
  the first 64 files those whose first 4 KiB start an image, only disk images inside a filesystem; at most four
  opened, of at most 256 MiB each, each copied once).
- [x] **Cortex-A/R Thumb-2 and A32 Raw profiles with function discovery.** The decoded SysEx payload's main code
  is Cortex-A Thumb-2 startup (`mrc p15`); only `inspect_raw_code` read it, 4 KiB at a time. Done: profile
  `ARM:LE:32:v8T` (alias `cortex-a-thumb`; Thumb start, A32 through `blx`, `ldr pc` literals and even code pointers
  to cond-AL A32 code), A-profile `vector_table` on both A/R profiles (eight `b`/`ldr pc` slots at the base or a
  given address, handlers seeded in their state), Thumb-pointer tables with the A-profile decoder, and T32 `blx` at
  a halfword address now counts from the word-aligned PC (it was 2 bytes off). The decoder already decoded the
  system instructions (MRC/MCR, CPS, SRS/RFE, banked MRS/MSR, barriers, VFP). On the payload's code records
  flattened into one image with the header's entry: 722 functions (556 open with `push`), against 392 with the
  Cortex-M profile (6 from discovery). Remains: `find_main` has no model of Cortex-A startup (mode stacks set,
  init calls, then a loop through `adr lr`); Thumb exception vectors (`SCTLR.TE`)
  and `mov pc`/`subs pc` slots are not read; `bx`/`blx` through a register is followed only via a loaded
  constant; mapping a record image needed one region per record (more than 16), so the payload was flattened by
  hand (since done: `format: load_records`, below).
- [x] **A generic load-record table hint in `file_layout`.** The decoded SysEx payload carries records `{tag,
  address, size, 0}` after a magic word, with zero-fill records (size and no data). Recognising this shape
  generically needs more samples to keep false positives down: record the shape, the magic, and how data offsets
  follow the table. Done: the payload is three streams back to back (one per core), each a first block (the entry,
  the stream's length) then 16-byte block headers whose bytes XOR to zero (the second byte is a checksum), fill
  blocks (flag 0x100) repeating their argument word (not always zero: the hand-flattening zero-filled pointer
  fills), the last stream ending at the file's end. Raw `format: load_records` maps one stream at `offset`;
  `file_layout` lists each stream with that selector only when every header checks and the blocks end exactly at
  the stated length (at least three). Record files with more runs than the region cap are merged across their
  smallest gaps (at most 256 KiB, reported); a load stream's alignment gaps (up to 64 bytes) always merge and its
  entry's run is the primary region. 745 functions with `cortex-a-thumb` over the main stream (722 from the
  hand-flattened image). Remains: other boot-stream layouts (no checksum byte, another header order) are not read.
- [x] **Coverage counts data-only record runs.** 4 KiB chunks at least half 0x00/0xff that no discovered block
  starts in leave the code-like bytes (sparse trigger, partial-coverage `next`), as fill runs already did. Remains:
  dense data (compressed assets, text) still counts.
- [x] **Inno Setup extraction and MIPS16e argument counts.** Both done: Inno Setup under "Inno Setup installers"
  (sixth run), MIPS16e in the entry below.
- [x] **MIPS16e argument counts** (the second half of the entry above). Prototypes were applied through the GOT
  (`perror`, `socket`, `fcntl` were typed); `listen` had none, so its third argument was a leftover register.
  Done: socket and name-resolution prototypes (`bind`, `listen`, `accept`, `setsockopt`, `gai_strerror`, ...);
  `listen(iVar3,0x40)`. Remains: any other libc call missing from the built-in table reads its arguments from
  registers the same way (no import type library beyond that table on Linux).

### Gaps from the sixth run: a router factory image and a Windows plugin installer (2026-12-08)

- [x] **No strings from an ELF without section headers** (`sstrip`ped MIPS programs): `list_strings` returns 0
  while `strings` finds hundreds, so `triage_report`, `network_surface` and `find_main` see no strings either.
  Scan the loadable segments when there are no sections. Done: an image without code sections scans its R-X
  segment as a Raw image's code (`Binary::code_holds_data`); 0 to 399 strings on the section-less program.
- [x] **Inno Setup installers**: `detect_tools` names Inno Setup but `fs_list` cannot list it. List and extract
  6.x file data (the `zlb\x1a` LZMA2 stream after the `rDlPt` offset table, the setup file table) and undo its
  call-instruction filter on executables; until undone, the extracted DLL's imports read as invalid thunks.
  Done: `fs_list`/`fs_extract`/member paths read 6.0–6.4 installers (format `inno_setup`), filter undone and
  SHA-1 checked. On the installer-wrapped plugin (6.3.0, one LZMA2 chunk) all 7 files match their SHA-1, and
  the x64 DLL goes from 0 imports with the invalid-thunk warning to 243 with none. Remains: 5.x and 6.5+
  layouts, encrypted data, external slices; 6.0–6.2 and 6.4 layouts are unverified on real installers.
- [x] **LZMA, LZMA2 and xz codecs** for `decode_file_range` (a uImage's LZMA kernel needed Python), and a
  uImage payload decode like the zImage path. Done: codecs `lzma`, `lzma2` and `xz` (lzma-rust2's streams, same
  budgets); `carve`'s uImage notes give the payload's decoded size and `decode_file_range` arguments when its
  header names gzip or LZMA; a `zImage`'s xz kernel, or LZMA kernel of unknown size, decodes too.
- [x] **`image::member` behind a vendor header**: the member path finds no filesystem when the SquashFS starts at
  an offset `carve` already reports. Follow the carve candidate, or accept an offset in the path; `endpoint_inventory`
  refuses `image_offset`. Done: the member path follows the one validated filesystem carve finds (or the one of
  several holding the member) and `member_of` names its `image_offset` (carved offsets cached per image); `endpoint_inventory` takes
  `image_offset`.
- [x] **Invalid PE import thunks** say nothing about why; suggest a transformed extraction (installer filter).
  Done: the warning says the file was likely transformed after linking (call/jump filter or packer).
- [x] **MIPS16e dynamic ELF**: imports show "an unrecorded library", and `network_surface` reports 0 references to
  `listen`/`bind`/`setsockopt` that the decompiled code calls. Done: the `$s0` copy of the global pointer stays
  function-wide past `restore`, and past a GOT load through it into itself when the next read is the call through
  it (discovery decoded the epilogue first and forgot it); any other read first drops it, so a loop over a
  GOT-addressed object makes no false GOT references. Reports say "one of" the `DT_NEEDED` libraries (ELF has no
  per-symbol library; symbol versioning, which glibc builds carry and musl ones do not, could attribute some
  imports but is not read).
- [x] **`class_evidence` on PE** warns that named vtable evidence needs ELF or Mach-O while returning MSVC vftables
  with slots; word the warning for what PE does report. Done: a limitation says MSVC tables are `vftables`; the
  named-vtable limitations are left out on PE.
- [x] **`list_strings` JSON** carried a raw control character that a client's parser rejected; escape it. Done:
  serde escaped every string; the cause was a page over the 60,000-byte budget cut mid-JSON (10 of 24 pages on the
  installer-extracted DLL). Pages now keep the items that fit, with `byte_capped` and `next_offset`, and a string
  row holds at most 16,384 characters (`text_chars` gives the whole length), so paging always advances.

### Gaps from the fifth run: four firmware images of different kinds (2026-12-08)

An effects unit's DSP update as MIDI SysEx, a pedal's chunked update, a Cortex-M4 DfuSe image of an open-source
handheld (graded against its symbol file: `main`, `SVC_Handler`, `Reset_Handler` right; 1,760 of 7,144 functions
found) and the appliance update again. Every fourth-run fix held but one (below). Checked before listing.

- [x] **`inspect_data` on an i.MX image inside an image** (`update::u-boot.imx`) still refused: the Raw default
  ran on the `image::member` spelling, before staging. Done: it runs again on the staged file.
- [x] **DfuSe (`.dfu`) containers.** `triage`/`binary_info` say "Unknown file magic", `carve` finds nothing, and
  `file_layout` offers a compressed-component candidate 16 bytes off the real payload (prefix 11 + target 274 +
  element 8 = 293), whose vector table then fails. Parse DfuSe (and the plain DFU suffix): targets, elements with
  their load addresses, and a `raw` selector per element.
  Done: `carve` `dfuse` (targets, elements, suffix CRC) and `dfu_suffix`; `file_layout` `dfuse_image` with a `raw`
  selector per element (`cortex-m` + `vector_table` when it starts with a table), the off-by-16 candidate dropped;
  raw-capable tools open a one-element Cortex-M file by path.
- [x] **zlib streams.** `decode_file_range` has gzip but not zlib (`78 01/5e/9c/da`, checksum-checked header);
  `carve` misses a zlib stream; `file_layout` found the container but not the codec. Add the codec, a carve
  candidate and a probe_compression match. Done: codec `zlib`; `carve` reports `zlib` after a 4 KiB trial inflate;
  `probe_compression` decodes it as `framed_stream`; `file_layout` names `payload_codec`.
- [x] **IFF/RIFF-style chunked containers** (`FORM` + 4-char type, then tag+length chunks): list the chunks and
  their payloads instead of reading tags as numbers. `file_layout`'s decoded-size candidates included a version
  word (`0x03830000`); the real size was the two size words summed. Partly done: words whose low 16 bits are zero
  now come last among decoded-size candidates; summing adjacent size words is not tried (no general rule tells
  which pairs, and a zlib/gzip/xz/lzma payload's decode now names its size in one retry).
  Done: `file_layout` `iff_container` (chunks with tag, offset, length, payload offset and payload codec) and a
  `carve` `iff` candidate that encloses its contents. Summing size words stays untried (above).
- [x] **Raw size cap of 4 MiB** refused a 5.1 MB decoded image and a 4.7 MB Intel HEX image. Raise it (or let
  string and layout tools read past it as file bytes, as `list_strings` already does for headerless files).
  Done: 64 MiB for the native profiles (nothing but sizing depended on 4 MiB; analyses keep their budgets), record
  text 192 MiB. The session's 64 MiB of retained Raw input is unchanged.
- [x] **7-bit packed payloads** (MIDI SysEx): every byte < 0x80 is a strong hint; recognise SysEx framing
  (`F0 <manufacturer> ... F7`, per-message checksums) and offer the common unpackings (8-to-7 with a high-bit byte;
  5 bytes to one 32-bit word, low group first).
  Done: `carve` `sysex`, `file_layout` `sysex_stream` (prefix, commands, lengths, checksum rule, counter and length
  fields) with arguments for the `sysex` codec (`eight_to_seven`, `_lsb`, `seven_bit_words`, `none`). The `sysex`
  argument is an untyped object in the schema (catalog budget); Raw `decode` lists the codec but refuses it. A
  run over the 8 MiB decode input limit is given in parts; carve finds a run only at 0 or after an F7. Per-message checksums are reported, not checked.
- [ ] **Raw coverage on a large Cortex-M image**: 1,760 of 7,144 functions (25%) in a 771 KB RTOS firmware. Find
  what the misses are (pointer tables, callbacks in RTOS task/timer structures, function-pointer arrays in flash).
- [x] **A vector table not at the image base** (an NXP boot image's IVT at base+0x1000, its vector table at
  +0x1460): `vector_table: true` reads only the base. Scan for a table (or follow the IVT's entry) and recognise
  the FlexSPI config block (`FCFB`) and IVT (`D1 00 20 4x`) as i.MX RT boot structures.
  Done: `true` reads the i.MX RT boot header and searches the first 64 KiB (`raw.vector_table.located`); a
  Thumb-entry IVT is named an i.MX RT boot header with a `cortex-m` selector, and such a flash image opens by path;
  the base check takes the IVT's address as the base. Intel HEX text with a binary blob after the end record loads.
  The search takes a table off the base only when its Reset is the IVT entry, or when it is 128-byte aligned with
  empty reserved slots and more than three handlers. A DfuSe file over 65 MiB is not recognised by path.
  Remains: in an Intel HEX/S-record file whose first run is only the FCFB (512 bytes), `vector_table: true` reads
  the primary region only, so the table in the next run is not found (the start-address record still gives the
  entry). Searching every code region within 64 KiB of the base would cover it.
- [x] **Cortex-M profile on Cortex-A Thumb-2 code** decodes without complaint; a `mrc p15` in the reset path should
  say "this is A-profile". Done: `binary_info` warns when the straight-line reset path holds A/R-profile instructions
  (MRC/MCR p15,
  CPS with a mode, SRS/RFE, banked MRS/MSR, ...). The A-profile Thumb-2 profile is done
  (`ARM:LE:32:v8T`, which the warning now names).
- [ ] Peripheral blocks are unnamed without an SVD: bundle the common families' maps. Not bundled yet because licences
  differ per vendor and were not verified: candidates to check are the RP2040 SVD in pico-sdk (BSD-3-Clause) and
  Espressif's SVDs (Apache-2.0); ST's and NXP's need each file's own licence read (the cmsis-svd-data collection notes
  one per vendor) before any STM32 family is bundled.
- [x] **Decompiled Raw code shows string pointers as integers** (`sub_8001234(0x8004560)`) though `list_strings`
  and `xrefs` know the string there. Done: a Raw image's referenced strings (two characters or more) are char
  arrays to the decompiler while their bytes are read-only: `sub_8001234("LED")`; where the use is a byte pointer
  (`uint1 *`) it prints a symbol named for the text, `(uint1 *)s_hard_fault_800028e`. Headered images were not
  changed (their prototypes type `.rodata` text); a string in writable memory stays an integer. Remains: Ghidra
  prints a literal only through a char pointer, so a `uint1 *` callee parameter gets the symbol, not the text.
- [x] **`network_surface` refuses Raw projects.** Done: it is Raw-capable; strings and capability tags apply, and
  functions count by the names `rename` or `identify_functions` gave them (on every image now, not only symbols).
- [x] **`class_evidence` default output** is dominated by skipped-vtable warnings and limitations; count them.
  Done: one warning per skip reason with its count and first three addresses; architecture-specific limitations
  only for that architecture.
- [x] **`search` `loaded_by`** found the loader for one of two literal-pool hits of the same constant; check the
  other (`xrefs_to` the word, Thumb pools). Done: the second word of a doubleword/quadword literal load (`vldr d16`
  of two equal floats) names its loader. Remains: a pool whose loader discovery never reached has none; on the
  Cortex-M4 image the loader of a `1000.0` pool word sits after a Thumb `tbh` switch, and **ARM/Thumb switch tables
  (`tbb`/`tbh`, `ldr pc, [pc, rN, lsl #2]`) are not resolved by discovery at all** (`Kind::Jump(None)`), so every
  case body is missing; the aarch32 decoder needs the comparison bounds AArch64 tracks (`a64/flow.rs` `Bound`) and
  a `jump_table` (base pc+4, shift 1, 1- or 2-byte entries). Biggest remaining Cortex-M recall gap (147 of 754 KiB
  covered on that image).
- [x] **A float stored as an integer literal** in decompiled C (`field_0x8 = 0x2e158899;`). The `field_0x8` is a
  `recover_classes` structure field, typed only as bytes. Done: a field some member's decompilation types as a
  float (a VFP load or store) and none as a pointer is `float`/`double` in the class structure, so stores to it
  print as floats. Remains: a field only ever stored as an integer (no member reads it as a float) stays an
  integer; globals and locals get no such cross-function float evidence.

### Gaps from the fourth run on the same appliance update (2026-12-08, DSP focus)

Every fix from the third run held up; member paths carried the whole run. Checked before listing.

- [x] **First ARM PLT stub named 4 bytes early.** `snd_pcm_writei@plt` sat on PLT0's trailing literal word
  (0x15240), so xrefs to the import found only a data read; its callers call 0x15244.
  Done: the stub scan skips a leading ARM word that uses no r12/ip, pc or lr; analysis version 19.
- [x] **C++ classes on stripped ARM Linux.** `class_evidence` lists 1388 RTTI names but no vtables ("Skipped named
  vtable ...: vtable is not mapped read-only data": `.data.rel.ro` sits in the RW segment under GNU_RELRO), so no
  class gets its methods, and `recover_classes` took 127 s for 81 anonymous classes. Accept RELRO vtables; link
  type_info → vtable → slots; time-box `recover_classes`.
  Done: RTTI vtables give each class its vtable and slots in class_evidence (`method` finds a method's class); their slots seed discovery (8,340 → 14,144 functions; recover_classes 152 → 1,254 vtables, 116 s); RELRO named vtables are read.
- [x] **`class_evidence` has no name filter** (an agent paged 1388 classes in ~15 calls); add `contains`.
  Done: `contains` and `method`.
- [x] **Float constants in decompiled code show as `fRam002437f8`**, not their literal-pool values; and
  `read_data`/`inspect_data` have no float view. Fold read-only float loads to literals.
  Done: ARM ELF folds read-only loads; inspect_data words carry `as_float`.
- [x] **Tiny or extensionless text files** (a 7-byte `release-version`) fail with "Could not read file magic"
  in `list_strings`; the file-bytes fallback should take that error too (or a plain text reader for members).
  Done: a file shorter than any magic counts as headerless.
- [x] **`inspect_data`/`read_data` refuse a bare i.MX image** that `binary_info` and `list_strings` open as Raw
  unasked ("unsupported native image required for metadata inspection"); give them the same auto-open.
  Done: inspect_data opens it with the i.MX selector unasked.
- [x] **`archive_inventory` on a symlink** still says only "Too many levels of symbolic links".
  Done: the refusal names the link's target and the file to pass.
- [x] **`decompile` default view overflows** on a large function and needs a retry with `view=code`; fall back to
  the code view instead of refusing.
  Done: no view asked falls back to code (paged) with a view_note.
- [x] **`rampage mcp tools search` shows `mode: object`** without the mode variants (`kind: bytes` with
  `pattern`, ...); print nested object/oneOf arguments. Byte-search hits in literal pools carry no function: name
  the function whose code loads the pool word.
  Done: help prints object shapes; byte hits carry `loaded_by`.
- [x] **`triage_report` notable strings** were ~25 of 127 copies of one build-host path prefix; collapse by prefix.
  Done: 3 per leading directory, then a count.
- [x] **Triage calls a float-table `.rodata` "compressed or encrypted"**: 8.6 MB of RTTI names, JSON and float
  tables at 7.2 bits/byte. Check for float-table structure before suggesting compression.
  Done: structured-word shares (floats, text, addresses) replace the claim.
- [x] **`list_functions` has no address-range filter** (the DSP code clusters in one range).
  Done: `from`/`to`.

- [x] **Thumb virtual methods in a stripped ARM shared library are not seeded** (review of the fixes above): a
  vtable slot with the Thumb bit is accepted only where the loader already knows the code is Thumb (exports, or an
  odd entry), and the slot list stops at the first refusal. Discovery needs a per-seed mode (`ReturnFacts` or a seed
  type carrying it) and an ELF C++ fixture with RTTI (none exists; the goldens cover only Mach-O classes).
  Done: `ReturnFacts::seed_modes`; a Thumb-bit slot is a Thumb seed; past a zero slot word a table is read up to
  the next header (`later_slots`, no slot numbers; three zeros in a row, or a zero with no header after it, end the
  table); a Thumb-bit word inside a function symbol outside the Thumb ranges is refused; fixture
  `thumb-classes-arm.so` (5 to 17 functions). Remains: `class_evidence` slot lists still stop at the zero word
  (later slots only seed discovery); the loader keeps no `$a` ranges, so in an image whose function symbols are
  stripped but whose mapping symbols are not, an odd word can still be taken as Thumb inside ARM code.
- [x] **Big-endian float tables** still read as compressed in triage (`StructuredWords` reads little-endian).
  Done: words are read in the image's data byte order.

### Gaps from the third run on the same appliance update (2026-12-08, after the fixes above)

All twelve fixes above held up in a Sonnet rerun. Checked by hand before listing; claims that did not reproduce
are left out (`list_imports` already filters with `contains`).

- [x] **`binary_info` on a bare i.MX image lost its boot facts.** Since raw-capable tools open such a file unasked,
  `binary_info` returns the Raw project and `opened_with`, but no longer the IVT/DCD/HAB lines (CSF present or not,
  unsigned) the refusal carried, so the agent fell back to `xxd`. Put those evidence lines in `opened_with`.
  Done: `opened_with.facts` lists them (the HAB line among them).
- [x] **`triage_report` notable strings ignore endpoint noise.** Its "domain-like name" findings list `d.Br`,
  `D.Eu` and Go import paths (`Z9google.golang.org/...`) that `endpoint_inventory` already files as noise. Share
  the classifier, or drop what it calls noise.
  Done: a domain the endpoint classifier files as identifier, import-path or file-name noise is left out; a
  `go_package` whose length byte is `%` was missed by both and is import-path noise now. 128 notable strings left.
- [x] **A cold write into a full analysis store is slow.** The agent's 23 s `triage_report` was real: 4.0 s with
  the store off or empty, 19.6 s on a copy of a full (1 GiB, 380k entries) store.
  Done: eviction's `ORDER BY last_used, key` scanned and sorted the table each step (0.14 s); an index on both
  columns makes it 6 ms, and the cold run 4.0 s on the full store.
- [x] **File tools on a symlink say `Too many levels of symbolic links (os error 62)`.** Opening without following
  links is deliberate, but the error should say the path is a symlink and name its target to pass instead
  (`file_layout` on an extracted firmware link to a versioned file beside it).
  Done: the byte-range tools (the ones that refuse links) say `<path> is a symbolic link to <target>` and name the
  resolved file to pass, or that the target does not resolve here (a link into the image's own paths).
- [x] **`inner` on analysis tools.** Only `fs_list`, `fs_extract` and `endpoint_inventory` take `inner`; every
  binary inside a nested image must be extracted before `lock_mechanisms`, `binary_info` and the rest can read it.
  Weigh against the tool-list budget (perhaps a member path on the existing `raw`/image selectors).
  Done: `path` takes `image::inner...::member` on every MCP tool, with no schema change; the member is staged
  once by key under `rampage/members` (links inside followed), `member_of` says so, and `inner` on a tool
  without it names the spelling. The daemon in the doubly nested rootfs opens in 0.4 s.
- [x] **U-Boot default environment.** `list_strings` finds no `bootcmd`/`bootargs` in a U-Boot image, so whether
  the kernel is verified at boot stayed unknown. Recognise the built-in default environment (NUL-separated
  `name=value` pairs) and report it, e.g. as a `file_layout` hint.
  Done: `file_layout` hint `uboot_environment` (21 variables here; `bootcmd` boots with `bootz`, no
  `hab_auth_img`). `list_strings` had missed them because discovery decoded U-Boot's text as A32 and strings
  inside instructions were dropped: runs of 16+ characters now stay (318 -> 1295 strings).
- [x] **`find_main` on Cortex-M** returned no candidate for a small STM32-class image (222 functions) whose reset
  handler runs a standard startup; follow reset → `__libc_init_array`/copy loops → the final call.
  Done: not a heuristic gap. With `vector_table: true` find_main already names `sub_8000120` (copy and zero
  loops, a setup call, then main before the endless loop); the run opened it without, so there was no entry.
  find_main now says the image starts with a vector table, gives its Reset handler, and names the selector change.

### Gaps from the rerun on the same appliance update (2026-12-08)

A Sonnet rerun after the section below was done reached every finding with rampage alone (no fallback tools for
extraction or analysis, 31 tool calls). These are the gaps it still hit, most costly first.

- [x] **Strings over a decoded kernel.** `list_strings` with `raw` is capped at 4 MiB (`Raw length must be
  1..=4194304 bytes for ARM:LE:32:v7`), so a 7.5 MB decoded kernel could not be searched for `verity`,
  `MODULE_SIG` or the command line; the agent fell back to `grep`. Offer a strings scan of a file range (or a
  decoded range) without a Raw project and its size cap.
  Done: a headerless file without a format of its own is read as its bytes by `list_strings` (MCP) and `string list`
  (CLI), rows by `file_offset`; the 7.5 MB decoded kernel answers in 0.6 s (no `verity`; command line found).
- [x] **`endpoint_inventory` through nested images.** On a ZIP update holding boot images and a nested ZIP with an
  ext4 rootfs it scanned 0 files: members that are neither executables nor config text are ignored, nothing
  recurses into the nested ZIP or ext4, and `inner` is refused (`unknown field inner`). Recurse into nested
  images, or accept `inner` as `fs_list` does.
  Done: `inner` accepted (tool and CLI `--inner`); a scan lists images among its members under `nested_images` with
  the `inner` reaching each. On the update: outer zip names the nested zip, which names the ext4; scanning it at
  depth two pages 50 files in 0.3 s.
- [x] **Device-tree blobs.** No tool reads a `.dtb`: `fs_list`, `binary_info` and `triage_report` reject it
  (`Unknown file magic`), so `model`, `chosen/bootargs` and nodes were unreachable. Recognise FDT (magic
  0xd00dfeed) and list nodes and properties. Also `docs/mcp.md` and `docs/cli-reference.md` name device trees as
  containers, which sent the agent to `fs_list`; fix that wording.
  Done: `Format::DeviceTree` in rampage-unpack (nodes as directories, properties as files, decoded value as each
  note; model, compatible and bootargs in the layer notes). On the board's .dtb: 249 nodes, 1142 properties,
  `chosen/bootargs` read in one `fs_list` call. The wording now says `fs_list` reads only the device tree among
  those containers.
- [x] **`find_main` on 32-bit ARM.** "The `__libc_start_main` heuristic models x86-64, AArch64 and MIPS argument
  registers only, not arm": nothing found on a stripped armhf glibc program. Model r0 (main) for ARM.
  Done: r0/a1 modelled, and an ARM literal-pool load is read through; on the 17 MB armhf program main comes back
  at medium confidence (`ldr r0, <pool>; bl __libc_start_main@plt`). Fixture: start-arm*.elf (clang + lld).
- [x] **First `triage_report` on a large binary.** 34 s on a 17 MB armhf ELF (later tools 0.1–1.7 s). Profile;
  report what it is waiting on, or return a partial report by a deadline.
  Done: `triage_report` alone was 0.7 s; the wait was the first whole-program analysis (function discovery), where
  each start's ARM decoder rebuilt the round's mode map. Shared per round: 24.5 s to 3.8 s cold on that binary.
- [x] **`triage_report` packing warning.** ".rodata has entropy 7.22: packed or encrypted code is likely" and
  "Packing or protection signals were seen" on an ordinary stripped C++/protobuf program, steering toward
  `analysis_diagnostics`. Check what the high-entropy rodata is and require more than section entropy before
  saying packed.
  Done: the hint took the r-x segment's permissions over the section's kind (`read_only_data`); now the kind
  decides. 8.6 MB of high-entropy `.rodata` is reported as compressed or encrypted data, and the summary says no
  packing signal matched.
- [x] **`endpoint_inventory` protobuf noise.** Descriptor fragments still listed as hosts: `google.protobuf.api.name`,
  `enum.name`, `field.name`, `7C::7`, `::7`, `com.google.protobufB`, and Go package paths (`github.com`,
  `google.golang.org`). Classify by evidence (descriptor bytes around them, no scheme, dotted identifiers).
  Done: member names under a type label are identifiers, import paths (bare or with the go_package tag) a new
  `import_path` noise, short IPv6 scraps dropped, `java_package` trimmed. On the program: 0 hosts, 0 IPs left.
- [x] **`integrity_checks` CRC-8 survivor.** On a U-Boot image one CRC-8/SMBUS "valid" match over the whole image
  survives the chance filter (score 0.4, low) while 25 others are omitted. Find out why it was kept (code-bound?)
  and whether that evidence is real.
  Done: not real. The "reference" was the CRC-32 routine's literal-pool load of its table pointer; the stored byte
  was a byte of that pool word. The CRC routine's own literal-pool slots no longer count as referenced
  constants (their values do); its callers' slots still do, where an expected value may be patched in.
- [x] **`xrefs` to an import.** `xrefs` takes no import name as its target (`to_import` is refused), and
  `list_imports` gives no address to pass for `system`, so the agent found the `system()` caller through string
  xrefs. Accept an import name (or its PLT/GOT address) as the target.
  Done: `to` already took `system` (it resolves to `system@plt`); the refusal of `to_import` now says so,
  `list_imports` gives the `stub`, and `to` the GOT slot adds the stub's callers (10 rows for `system`).
- [x] **List the MCP tools from the CLI.** No command lists the tools and their argument schemas (the agent tried
  `rampage mcp tools`, then read docs and `invalid arguments` errors). Add one.
  Done: `rampage mcp tools [NAME] [--group G]` (and `server serve tools`), text or `--json`.
- [x] **Apply the raw selector a refusal names.** `lock_mechanisms` and `integrity_checks` on a bare i.MX boot image
  fail with `Unknown file magic` and print the exact `raw` selector to use. When the recognizer is sure (an IVT
  that fills the file), open it that way, saying so, instead of refusing.
  Done: MCP raw-capable tools open such a file (IVT 0x40, length filling it) with that selector and add
  `opened_with` {raw, reason}; IVT 0x41+ (maybe 8M AArch64) and boot-media dumps still refuse.
- [x] **`fs_extract` on boot images.** It reports `executables: []` for a U-Boot image, a zImage and a DTB: right
  for ELF, but it could name them as boot images (i.MX, zImage, FDT) with the tool that reads each.
  Done: `boot_images` [{path, format, read_with}] (and `boot_images_total`), only when there are any; the
  package's U-Boot, zImage and DTB are all three named.

### Gaps from a run on a packaged ARM-Linux + Cortex-M appliance update (2026-12-07)

A consumer audio-appliance update: a plain ZIP (rootfs member stored, the rest deflated) holding a nested rootfs
zip (one ext4 image), a U-Boot i.MX boot image, a `zImage` and a DTB. The target is an i.MX6 Quad (Cortex-A9)
running RT Linux 4.18 (Yocto); one large ARM userspace binary does all the signal processing, and a Cortex-M0
(mbed) on a UART handles the front panel and is reflashed by `stm32flash` from the Linux side. No manifest, hash
or signature in the package; integrity is ZIP CRC-32 plus the flasher read-back only. A Sonnet run reached these
facts but fell back to standard tools in several places.

- [x] **LZO codec for `decode_file_range`.** `carve` finds the kernel's compressed stream, but there is no LZO
  decoder, so the `zImage` payload could not be decompressed. Add LZO (and confirm LZ4/LZOP, listed below under
  carve wave 2, actually decode, not just tag).
  Done: carve only tagged LZ4 frames and lzop; nothing decoded them. `decode_file_range` (and `raw.decode`) now
  take `lzo1x` (raw), `lzop` (checksums verified) and `lz4-frame` (frames, linked blocks, and the legacy kernel
  format), each stopping at its own end; a wrong `expected_output_size` is refused with the decoded size.
- [x] **`zImage` awareness.** No kernel version or compression method reported. Recognise the ARM `zImage` wrapper
  (magic `0x016f2818`), name the decompressor, and expose the compressed payload offset/size as a `decode` selector.
  Done: `carve` tags `arm_zimage`; `file_layout` hints the compression, payload range, decoded size, `Linux version`
  banner and `decode_file_range` arguments; `binary_info`'s refusal says the same. Added a `gzip` codec so the common
  case decodes; xz/zstd/LZMA kernels are located only (add when a sample needs them).
- [x] **i.MX boot-image (IVT/HAB) recognizer.** The U-Boot image read as "Unknown file magic" until a raw profile
  was supplied by hand, and `carve` emitted noisy uImage false hits inside it. Parse the IVT/boot-data/DCD header,
  report the load address and entry, and read the HAB signature pointer (0 = unsigned) instead of guessing. Seed a
  raw ARM project from the parsed load address.
  Done: `rampage_loaders::imx` parses IVT, boot data, DCD and the CSF pointer; `carve` tags `imx_boot_image` and
  leaves magic-only hits inside it out; `file_layout` hints and `binary_info` guidance give a `raw` selector. That
  needed an A32 Raw profile: `ARM:LE:32:v7` (alias `arm`), native decoder, ARM state only (no Thumb-2 builds).
- [x] **`endpoint_inventory` on a large ARM binary.** On the ~17 MB userspace binary one run exited with no reply
  and a retry ran over 5 min before being killed; it also returned nothing on the whole ~113 MB rootfs. Needs a
  budget/deadline and a partial result, and a directory/rootfs mode that walks members instead of one blob.
  Done: analysis waits until `timeout_ms` on a helper thread, then strings come back untraced (the analysis keeps
  going into the store; the 17 MB binary: 3.1 s with a 3 s budget, then 0.2 s in full). A filesystem image is read
  member by member (the real ext4: 87 files in the first 20 s page, paged by cursor).
- [x] **CLI parity for the unpack/inspect tools.** `fs_list`, `fs_extract`, `lock_mechanisms`, `integrity_checks`
  and `endpoint_inventory` are MCP-only; the run had to hand-write a JSON-RPC client. Expose them on the CLI (the
  acceptance drivers want them too).
  Done: `binary fs-list`, `fs-extract`, `endpoints`, `lock-mechanisms`, `integrity-checks` (JSON output; the last
  two raw-capable). `integrity-checks` reports only: fixing stays with MCP's `fix` and its receipts.
- [x] **`fs_list` summary mode.** It dumps up to 200 entries as one JSON blob with no counts/kinds summary; add a
  summary like other list tools.
  Done: `summary: true` gives files and bytes per directory (one level below `prefix`), the 25 largest files,
  extensions and setuid/setgid files. On the real 4,368-file rootfs it is 4.4 KB and names the 17 MB program first.
- [x] **`lock_mechanisms` / `integrity_checks` on raw U-Boot.** `lock_mechanisms` found 0 functions on the raw
  U-Boot image; `integrity_checks` returned low-confidence noise. Check against a correctly loaded i.MX boot image
  (depends on the recognizer above).
  Done: loaded at its IVT address, discovery found only 102 of ~1,200 A32 functions (U-Boot calls through pointer
  tables). `pointer_tables` now reads A32 tables, automatic when sparse: 1,676 functions (2,447 before a review kept data out); `lock_mechanisms` analyses
  93 and finds no lock (the image is unsigned), with the CRC checks listed as non-locks. `integrity_checks` dropped
  chance 8-bit matches (25 omitted, with a note) and the zero sums of zero bytes; it names the CRC-16 and CRC-32
  routines.
- [x] **Speed on the large binary.** CLI `function xrefs` took ~42 s and `function decompile` ~29 s per call on the
  ~17 MB binary; profile and cache (the store should help once warm).
  Done: with the analysis stored, `function xrefs` takes 0.04 s (the 42 s was discovery without a store; release
  builds keep one by default). A cold `function decompile` spent 7 of its 8.5 s writing the 17 MB image to the
  worker through a pipe refilled every 5 ms; the pipes now `poll`: 1.6 s, and 0.05 s once stored.
- [x] **CLI flag consistency.** `function xrefs --to` vs `function decompile --at`: pick one convention for a target
  address across subcommands.
  Done: `--at` everywhere: `function xrefs --at` aliases `--to` (direction stays explicit with `--from`), and the
  findings commands alias `--at` to `--address`.
- [x] **`--raw-json` help lists profile names.** The help for the raw profile selector does not enumerate the
  available profile names.
  Done: the long help (`--help`, not `-h`) lists each language ID with up to three aliases, from the alias table.
- [x] **Raw Cortex-M0 RAM sizing from the vector table.** The RAM segment is sized from observed references, not the
  initial stack pointer in the vector table's first word; use the SP when present.
  Done: an accepted table's SP maps the SRAM from its 16 MiB block start up to the SP as unbacked RAM around the
  other regions (`initial_sp` source). On the front-panel image (SP 0x20002000) the 8 KiB of SRAM is now mapped;
  only the 404 bytes of copied data were before.
- [x] **`layout` cap above 64 MiB.** `file_layout` stops at 64 MiB on large images; raise or page it (the rootfs
  here is ~153 MB).
  Done: it already paged, but the whole-file continuation followed the first cut list, here regions after 64 KiB,
  so it could not cover the image; it now moves on by 64 MiB, the cut list keeping its own bounds offset. A
  `filesystem_image` hint points at `fs_list`, and budgeted, memoized entropy samples took the call from 28 s to
  2.5 s.
- [x] **Wording nits.** `privacy_surface` calls a line/instrument input a "microphone"; `network_surface` flags
  protobuf documentation URLs as high-confidence endpoints. Classify by evidence, and widen the audio-input label.
  Done: native capture is `audio input`; a URL quoted in a message is medium, a documentation link there low and
  not networking evidence; protobuf type-URL prefixes are not hosts. On the 17 MB binary the two style-guide URLs
  are low and no function is ranked as networking code (two were, for `type.googleapis.com`).

### Binwalk and unblob (2026-11-17)

The agent runs showed `carve` and `file_layout` missing many container formats (no tags for ext4, Android sparse,
OTA, UBI or vendor headers) and `fs_list` refusing UBI/UBIFS, SquashFS 3.x and vendor variants. The existing
"Borrow before building" note above already suggests evaluating binwalk and unblob. Two shapes, not exclusive:

- **binwalk v3 as a Rust library for signature scanning (preferred).** Its signature set (hundreds of formats)
  feeds `carve`/`file_layout` as candidates with offsets and confidence; rampage's own bounded extractors still do
  the unpacking, and binwalk's extractors (which run external tools) are not used. First check the crate's API
  stability, licence (MIT), dependencies (any C or external tools pulled in), and its behaviour on hostile input
  (bounds, time).
- **binwalk or unblob as an optional external extractor.** When installed, run it as a subprocess, sandboxed to a
  new output directory with time and size caps, for formats rampage can't read, and report what it extracted. This
  gives the broadest coverage, but it is an external dependency that runs third-party extraction code on hostile
  input, so it stays opt-in (an explicit tool argument or a config setting), never automatic.

**Evaluated 2026-11-18: don't depend on the crate; port its formats into `carve` natively.** binwalk 3.1.0 (MIT):

- Its dependencies rule it out. It has no cargo features, so the library always pulls in 124 crates, including
  `bzip2-sys` and `lzma-sys` (C builds) and `plotters`/`font-kit` (Core Text on macOS, freetype/fontconfig on
  Linux) for its entropy graph.
- It has 85 signatures, not hundreds. The API is a plain `scan(&[u8])`: the whole file must be in memory, and
  there is no time budget or cancellation.
- Hostile input: 3000 mutated slices produced no panics. But some validators decompress, so the scan is slow on
  repeated magics. 20 MB of repeated gzip headers took 11.8 s, against 0.04 s for `carve`. 40 MB of mixed
  SquashFS/xz/bzip2/LZMA magics took 5.6 s, against `carve` stopping at its candidate cap at once. On 400 MB of
  real binaries both took about 2 s.
- Coverage on a composite of our fsimages fixtures: binwalk found 3 ext filesystems, 2 Android sparse images, a
  tar, a bzip2 stream and the 8000-inode SquashFS, all of which `carve` missed. Both found nothing in the
  LZSS-compressed Cortex-M update. binwalk skips past a container it has recognised, so it reports no blocks from
  inside it.

Follow-ups for `carve` (its signature list stays the reference, and its code is MIT, so port with credit):
- [x] Tag what `rampage-unpack` already reads: ext2/3/4, Android sparse, tar, bzip2, OTA payload. (carve
      signatures wave 1: minimal header checks in carve, since rampage-loaders cannot depend on rampage-unpack's
      decoders.)
- [x] Don't report streams inside a container that has a known extent. 219 of 245 candidates on the composite
      were xz/zstd blocks inside SquashFS images already reported. Now 24: inside SquashFS, sparse and OTA images
      only validated executables are reported, inside ext, tar, cpio and ZIP every validated candidate, and each
      image's notes count what was left out.
- [x] The x86-64 ELF at the composite's end is listed twice, at the same offset. Not reproduced: the CLI and
      every MCP page size list it once (one candidate per offset by construction); a test now asserts unique
      offsets on the composite.
- [x] The 8000-inode SquashFS (`deep-8000.sqfs`) isn't recognised at offset 0x4c44b (binwalk: "compression
      unknown"). It records compression id 0 (none), which backhand writes and reads; carve now accepts it.
- [x] UBI/UBIFS readers for `fs_list`/`fs_extract` (2026-11-19).
- [x] Wave 2 of the signatures (2026-11-19): UBI/UBIFS, JFFS2, CramFS, TRX, DTB/FIT, FAT, MBR/GPT, UEFI volumes and
      capsules, LZ4 frames, LZOP.
- [ ] Skipped from wave 2: YAFFS2 (binwalk's check has no checksum, too weak), vendor headers (Seama and CFE carry
      no checksum, TP-Link needs vendor-keyed MD5, binwalk doesn't validate JBOOT's), SREC/HEX inside a container.
      Revisit only when a real sample needs one.

**unblob evaluated 2026-11-18: not as a dependency or a subprocess; use it as a second format reference.** unblob
26.6.4 (MIT, Python):
- It needs Python 3, 20 pip packages (including lief, pyperscan/hyperscan, cryptography and ubi-reader) and 15
  external tools (7z, sasquatch, debugfs, simg2img, unar and others). With 9 of them missing, most extractions
  of the composite failed.
- Recognition on the composite matched binwalk's, including correct extents (every ext, sparse, SquashFS, tar,
  cpio, xz and bzip2), in 3.4 s and 160 MB. It found nothing in the LZSS-compressed Cortex-M update.
- Hostile input: 20 MB of repeated gzip headers was still running when it hit the 5-minute timeout (`carve`:
  0.04 s).
- The subprocess shape is dropped. It would make users install a Python stack plus native tools, and it adds
  minutes-long scans on hostile input, while what it adds over native readers is the formats we port anyway.
  Reopen only if a real sample needs a format we can't port.

### Other ideas (2026-11-14)

- **2.0 candidates** (breaking changes, only if a 2.0 is justified):
  - move `get_type`/`list_types` into `core` (agents missed them, see the suite v3 Go task);
  - promote proven experimental tools (`evaluate_function`, the analysis store);
  - drop argument aliases.
- [x] **Shorter tool descriptions.** The full catalog is close to the agent-bench harness budget, and every agent
  session pays for it in tokens. Done (1.7.0): the default `tools/list` went from 134,699 to 99,455 bytes (26% less),
  all groups from 262,002 to 199,966, and the shown instructions have 358 characters spare; detail moved to
  docs/mcp.md "Tool details", and `catalog_size` fails if the default list passes 104,400 bytes.
- **Name provenance in the UI (2026-11-20).** Show whether a name or comment came from a symbol, a signature, an
  agent or a person. Needs a check of what the annotation log records about who made an edit, and possibly an API
  change. Not a priority.
- **`evaluate_function` follow-ups:** SSE/SIMD user-ops, x87 floats, float return values, and a step trace on request
  for explaining a result. Done 2026-11-19 (see "Next up", item 1).

## Smart-device privacy track (approved 2026-11-15)

Device owners inspect what their own devices record and send (right to repair, privacy). The other privacy ideas
above stay under review until each is approved.

- [x] **Unpack device firmware, first slice** ([plan](docs/plans/2026-11-15-firmware-unpacking.md),
  [docs](docs/firmware-images.md)). `fs_list` and `fs_extract` (group `carve`, crate `rampage-unpack`): SquashFS 4.0
  with all six codecs, ext2/3/4, Android sparse, full OTA payloads (delta refused by name), cpio and tar; nesting via
  `inner`, embedded images via `image_offset`; hostile-input limits; pure-Rust codecs on `backhand` and
  `ext4-view`. Opening a filesystem image as a binary points at `fs_list`.
- [x] (2026-11-19, `fs_list`/`fs_extract`, fixtures from mtd-utils) **UBI and UBIFS.** Recognised and refused today. UBI: volume table, PEB-to-LEB mapping, volumes as `image`
  entries. UBIFS: superblock and master node, the index B-tree, inode/dentry/data nodes with LZO, zlib and zstd
  data. No local `ubinize`/`mkfs.ubifs` here (mtd-utils is not in Homebrew), so fixtures need a test-side
  generator or a Linux recipe; evaluate the `ubifs` crate (MIT, 0.1) first.
- [ ] **Vendor SquashFS variants and SquashFS 3.x** (backhand has AVM and several LZMA variants behind features
  that build C; they would need pure-Rust codec hooks), and a big-endian SquashFS fixture.
- [x] (2026-11-18 and 2026-11-19, carve signature waves 1 and 2; vendor headers skipped, see above)
  **Finding images inside vendor containers.** `carve` tags SquashFS and cpio but not ext4, Android sparse, OTA
  payloads or UBI; teach it those (and `file_layout` hints), so `image_offset` comes from a tool, not by hand.
- [x] (2026-12-27, any image compressed with gzip, xz, bzip2 or zstd) Compressed tar (`.tar.gz`, `.tar.xz`). (The CLI
  route, `rampage binary fs-list`/`fs-extract`, is done.)
- [ ] Acceptance on a real vendor update (local only, never committed or named): from the vendor's update file to
  the binaries inside.
- [x] **Telemetry endpoint inventory, first slice** ([docs](docs/endpoint-inventory.md)). `endpoint_inventory` and
  `endpoint_blocklist` (group `carve`): URLs, PSL-checked hosts, IPv4/IPv6, pins and PEM/DER certificates in a binary
  or an extracted tree, with noise rules, `local`/`package` labels, xref and networking-caller evidence, decoded
  strings, domain and component groups, cursor paging; hosts/dnsmasq/unbound/domain/IP blocklists.
- [x] **`privacy_surface` workflow, first slice (1.6.0)** ([docs](docs/privacy-surface.md)). One binary: capture
  sources (ALSA/tinyalsa/PulseAudio/PortAudio/AAudio, V4L2/framebuffer/DRM/evdev ioctls, device paths, Android
  audio/camera/screen names), `argument` evidence from constant arguments at the call, network/file sinks with
  their endpoints, ranked capture-to-send call paths, triggers (program start, timer, network command, user input)
  and `no_user_trigger`.
- [ ] `privacy_surface` follow-ups: HDMI-CEC (`CEC_RECEIVE`, libcec); MIPS argument reading (delay slots) and
  32-bit x86 stack arguments; arguments set in a predecessor block; a CLI route for APK and directory input;
  programs started by other programs at run time (scripts run by services) in directory mode.
- [ ] Endpoint follow-ups: IPv4 addresses stored as integers in code (immediates passed to `connect`/`sin_addr`);
  `network_code` through one call level (a string passed to a helper that calls `connect`); hex SHA-256 and
  SHA-1 pins; merging groups across directory pages; a real-firmware precision check (local only). (The CLI route,
  `rampage binary endpoints`, is done.)

- [x] **Android APK and DEX, first slice (1.7.0)** ([plan](docs/plans/2026-11-16-android-dex.md),
  [docs](docs/android.md)). New crate `rampage-dex`: DEX 035–041 (checksums reported, every table bounded),
  Dalvik disassembly of all opcodes and payloads, binary XML and the manifest model, platform permission
  protection levels (AOSP). ZIP/APK in `rampage-unpack` (`fs_list`/`fs_extract`). Group `android`:
  `dex_metadata` (manifest, permissions, components, start-at-boot receivers, native libraries with JNI exports,
  classes/methods pages, a `privacy` section of capture APIs invoked with callers, permissions and boot
  reachability, `jni` links of native methods to exports) and `dex_code` (smali-style bytecode).
  `endpoint_inventory` reads DEX string pools with the methods that load each string, and APK native libraries.
- [x] **Android slice 2: `privacy_surface` on an APK, DEX file or directory (1.7.0).** DEX sources and network
  and file sinks, a call graph across DEX files (direct, virtual through the class hierarchy, `by_name`,
  callbacks, const-class component starts), Android triggers (boot, app start, push, jobs, exported components,
  UI) with `no_user_trigger` under the native evidence discipline, native libraries merged through JNI; directory
  mode with init `.rc`/systemd/init.d boot starts across files.
- [x] **Android slice 2: string decryption (1.7.0).** Static decoder methods emulated at constant-argument call
  sites by a bounded Dalvik interpreter; results in `dex_metadata` (`decoded_strings`), `endpoint_inventory`
  (`dex_decoded`) and `privacy_surface`.
- [x] **Android slice 2: Dalvik pseudocode (1.7.0).** `dex_code` `view: "pseudo"`: locals, if/else and loops from
  the control flow, Java-like calls, gotos for the rest.
- [ ] Android follow-ups (slice 2):
  - Dalvik to Java decompilation beyond the pseudocode view: type propagation through expressions, SSA-based
    local naming, expression folding across instructions, `switch` and `try`/`catch` as structures.
  - String decryption follow-ups: decoders taking a `byte[]`/`char[]` built at the call site (`new-array` +
    `fill-array-data` arguments), instance decoders, decoders whose input comes from a static field of another
    class, and float arithmetic.
  - Obfuscation-aware naming: detect short renamed identifiers, keep stable aliases, use annotations for
    rename/comment on DEX methods.
  - `resources.arsc`: resolve `@0x7f...` manifest values and string resources (URLs often live there); scan
    `res/xml` and `assets/` for endpoints.
  - Decode `RegisterNatives` tables in `JNI_OnLoad` (method name, signature, function pointer) to link natives by
    address; AAB protobuf manifests; APK signature blocks.
  - A CLI route (`rampage android inspect|code`) and real-APK precision checks (local only, never named).
  - Read every DEX file of a DEX 041 container (only the first is read; the others are counted in a warning).
  - `scan::index` stops collecting callees at 4096 per method without saying so: report it. Map
    `READ_PHONE_NUMBERS` to the identifiers APIs it guards (`getLine1Number`).
  - Attribute `static_values` (field initial values, often URLs and keys) to their fields and scan them in
    `endpoint_inventory`.
- [x] (2026-11-19, with a CI check) **Committed fixtures without local paths.** About 16 older fixtures embed the builder's home directory in
  debug info (e.g. `tests/fixtures/bin/debug-x64.elf`, `tests/fixtures/bench-v2/twins/widgets-x64.elf`,
  `tests/fixtures/firmware/locks-*-sym.elf`, `crates/rampage-api/tests/fixtures/decode-*.elf`). Rebuild them with
  `-ffile-prefix-map` (or same-length filler, as for the endpoints fixtures) and add a CI check that no committed
  binary contains `/Users/` or `/home/`.

## Proposed tracks (2026-11-08, not started)

Queued behind the flywheel work, one at a time; each needs its own design and go-ahead.

- [ ] **Malware-analysis workflow** (defensive analysis and detection):
  - dump a decrypted stage or module from a debug session and open it as a linked analysis target, instead of
    a classic OEP/import-rebuilding unpacker;
  - extract indicators (C2, keys, decoded strings) with evidence links;
  - draft YARA rules gated against a goodware corpus, a candidate flywheel family after compiler/tool
    identification.
  Samples run only in disposable QEMU or VM guests reached through the debug stubs, never on the host. Needs a
  real packed fixture.

## Queue after incremental analysis (agreed 2026-11-20)

From [the roadmap refresh](docs/plans/2026-11-20-roadmap-refresh.md), which gives the reasons, with the
maintainer's amendments of 2026-11-20. One track at a time, each reviewed before merge and closed by its
acceptance run.

**First, ahead of the numbered items (added 2026-11-22 by the maintainer): firmware analysis gaps.** These come
from an agent run and a hand analysis of a private vendor image: a Cortex-M audio device whose application is
LZSS-compressed and runs from RAM. Acceptance is that image (local only, never committed or named) plus a public
fixture for each item. Start with 0.1 and 0.2.

- [x] (2026-11-26, `writable` regions for the decompiler: SRAM or decoded-and-stored; private image 53→0 warnings; open:
      scatter-load copies keep their own verdict; native constant search and `evaluate_function` still read initial
      bytes) 0.1 **A decoded image that runs from RAM is mapped read-only** (likely correctness bug). The application
      decodes to its load address in RAM and runs there, but the Raw project maps that primary region `r-x`. The
      decompiler warns "Read-only address is written" on every global store, and Ghidra may fold reads of these
      "read-only" globals into constants, so decompiled output can be silently wrong. Fix: map a decoded image
      whose load address is RAM (or that the code stores into) as writable, and let the `raw` selector state
      region permissions. Add a test that a global the decompiler reads is not constant-folded.
- [x] (2026-11-26, `xrefs`/`search` rows carry `base` and `access`; cross-block on ARM; open: MIPS/RISC-V across
      branches, field annotations in `disassemble`) 0.2 **References to struct fields reached through base + offset.** Embedded code loads a base address from
      a literal pool and reads `ldrb rX, [rY, #11]`. Finding who reads one field (a link-state flag) took a
      Python scan. Xrefs and `binary search` references should resolve pool base plus immediate offset (and
      register-relative stores) to the field's address, with evidence.
- [x] (2026-11-26, `binary decode --output`) 0.3 **Decoded bytes to a file from the CLI.** `write_decoded_range` is MCP-only and CLI `binary decode`
      writes nothing, so CLI agents (and the hand analysis) re-implemented the LZSS decoder to get a file to
      scan. Add `--output` (new file only, same refusals as the MCP tool).
- [x] (2026-11-26, `peripheral_map` in group `types`, CLI `binary peripheral-map`; open: bases passed in arguments,
      blocks over 1 KiB without a shared base split into windows, MCP cancel flag for ordinary tools) 0.4 **A peripheral map without an SVD.** Identifying which code configures which peripheral (here, serial
      audio) meant histogramming address-like words, and data tables swamped the signal. Build the map from
      load/store instructions only: the bases and offsets each function touches, by function and by block.
- [x] (2026-11-26, tables the program fills in RAM are read at VTOR install; `entry` hint on refusal. The private
      image's 0x1000000 table has no bytes in the image and is not filled during the startup follow: it stays refused,
      with a clearer reason) 0.5 **Vector tables:**
      - A table installed through VTOR just below a mapped scatter copy (VTOR 0x1000000, copy at 0x1000300) is
        refused, so the handlers it names are never seeded. Accept a table that overlaps a mapped region or
        backed bytes.
      - When an image starts with code rather than a vector table, the check refuses every word without saying
        to set `entry` (and drop vector seeding). Add that hint.
- [x] (2026-11-26, `sub_<hex>` in C and `calls[].name`; DECOMPILE_CACHE_VERSION 2) 0.6 **Decompiler call names:** calls render as `func_0x…` while everything else uses `sub_…`. Use one
      naming scheme so names round-trip between tools.
- [x] (2026-11-26, MCP tool names route to their CLI command; unknown subcommands suggest one) 0.7 **CLI and docs naming:** the docs say `binary_info`, the CLI says `binary inspect`. Add aliases for
      the MCP tool names, or an error that suggests the right subcommand.

1. [x] (2026-11-20, open-source inputs: [report](docs/benchmarks/acceptance-2026-11-20.md); the maintainer has no
   second vendor version, so the vendor step was a single-file run) **Acceptance pass on real samples** (local, never committed or named) for MIPS, Xtensa and ESP images,
   `diff_firmware`, Android and `check_claim`. The set is built, not run:
   [acceptance set](docs/plans/2026-11-20-acceptance-set.md), `tools/acceptance/`. Deterministic checks first,
   then the eight Haiku tasks, then the maintainer's own vendor update pair.
2. [x] (2026-11-21, M5 87/87, M1 95.3%) **MIPS16e (and microMIPS)** decoding and discovery. Added 2026-11-20: 76 of the 87 programs in the OpenWrt
   root filesystem, `busybox` among them, are MIPS16, so on routers the MIPS work reaches about one program in
   eight. A real sample needs it, so rule 2 schedules it. Check M5 of the acceptance set measures the gap first.
3. **Flywheel steps 1–3** ([plan](docs/plans/2026-11-20-flywheel-next.md)): close row proposals, measure
   headroom, then the unattended code loop. Steps 1–2 done 2026-11-21
   ([headroom](docs/benchmarks/flywheel-headroom-2026-11-21.md)): library identification picked (20,497 reachable
   misses no miner takes); parameter types second (pointers recovered as 8-byte integers: 1,350 of 1,771 misses);
   call graph on firmware shipped 2026-11-21: M4F 51→60%, M0 31→45% recall, no wrong names (`qsort` stays
   unnamed: only application code calls it). Step 3 harness merged 2026-11-22 (`flywheel-code-run`, two
   security reviews fixed). **Paused by the maintainer before the first paid run** ($5 cap, Sonnet; needs
   `ANTHROPIC_API_KEY`; Claude Code has not yet run inside the sandbox).
4. [x] (2026-11-22) **Signature recall on firmware** (the arms and call graph gated on the embedded set). Built a dev split (`build.py dev`:
   11 images from GCC 11.3, 12.2, 13.2 and 13.3 with an owned program and kernel configuration) and a negative split;
   the 14.3 fixtures are now the final split (read once). Shipped a Thumb operand tier (scheme 4: load/store
   offsets and stack adjustments) and a call graph that also trains on hook-enabled kernels: dev 51.5→56.3%, final
   M4F 60.1→63.9%, M0 45.4→46.3%, no wrong names. No Cortex-M input in the acceptance set; a private vendor image
   (Cortex-M, not GCC/newlib) gets no names before or after. Open: masking data immediates failed the training gate;
   most remaining final misses differ in length, not operands ([embedded set](docs/signature-corpus.md#embedded-firmware-set)).
   Follow-up: the databases shipped before this name `xEventGroupSetBitsFromISR` on an inih function in the
   held-out negatives (6 false names), and `__getopt_r` on stubs in the tombstone half; look at why.
5. **Object files and static archives** (roadmap 4.3). Slice 1 done 2026-11-26: ELF `.o` and `ar` members
   (`lib.a(member.o)`), relocations for x86-64/i386/AArch64/ARM/Thumb/MIPS/RISC-V (byte-identical to ld.lld at the
   same layout), `extern` and GOT segments; libgcc.a 147 members, 249/253 symbol-table functions (the 4 are aliases).
   Slice 2 done 2026-11-27: COFF `.obj`/`.lib` (import libraries listed), Mach-O `MH_OBJECT` and universal `.a`,
   `build_signatures` from a static library with relocation-exact PAT masks; acceptance: every symbol-table function
   in 12 real libraries (MSVC libucrt/libcpmt/libvcruntime/libcmt x64+ARM64, libclang_rt.osx, Homebrew archives).
   Open: whole-archive projects; TLS, MIPS64 composite, Mach-O TLV, COFF TOKEN/SECREL7, arm64e auth relocations;
   linker relaxation (patterns miss relaxed GOT loads); 32-bit Mach-O objects; DWARF in objects; thin archives; core
   dumps; rebuilding the bundled corpus with relocation patterns; ARM64 libucrt `strtok` decompile failure.
   - [x] (2026-11-27, only prefixed names are demangled) The demangler reads a function named `f` as `float` (a bare one-letter name is not a mangled name).
6. **Analysis depth by measured headroom:** parameter types and interprocedural signatures, then C++ class
   layout, `__CxxFrameHandler4`, Swift metadata.
   Measured 2026-11-27 ([plan](docs/plans/2026-11-27-parameter-types.md), dev set rebuilt by `tools/types-dev/build.sh`,
   truth committed): 1,360/2,915 positions correct, 1,170 of 1,555 misses are pointers as 8-byte integers. Slice 0
   done 2026-11-27 (`--path api|raw`; both identical: prototypes and propagation never fire on stripped static
   binaries; acceptance zstd/inih/tinyexpr O2 1,968/3,474). Slice 1 (dereference evidence) done 2026-12-02: dev
   1,360 -> 1,750, acceptance 1,968 -> 2,406 (125 broken: int arrays read at constant indices become structures),
   new holdout zlib + Lua 758 -> 1,673 (13 broken); both stated targets missed, see the plan. Library route and slice 2
   (callee prototypes with derived types, leaves first) done 2026-12-03: dev 1,750 -> 1,908 (0 broken), acceptance
   2,406 -> 2,510, holdout 1,673 -> 2,035 (2,060 with identification); spurious unchanged; missing/dead recovery and
   the `struct_pointer` -> `pointer` cut missed. Next (on demand): derivable callees through switch tables and
   identified leaves, caller evidence for dead positions, slice 3 (float/width) only if worth 20+ positions.
   C++ class layout ([plan](docs/plans/2026-12-03-cpp-class-layout.md)): slice 0 done 2026-12-03 (`tools/cpp-dev`,
   `class_headroom`): dev tinyxml2 + jsoncpp, 3,593 class positions, 1,680 struct pointers but only 234 share their
   class's type; each per-function type holds 23% of its class's members where one shared type would hold 76%.
   Slice 1 done 2026-12-04 (`recover_classes` with apply): dev unified 234 -> 1,257, struct pointers 1,680 ->
   2,533, members the type holds 23% -> 45% (target 50% missed: the grouping's ceiling), 327 positions carry fields
   of derived classes or holders. Slice 2 done 2026-12-04 (vtable links through RTTI, RTTI names): dev unified ->
   1,600, members the type holds -> 52% (50% met), Box2D acceptance unified 251 -> 399. Field types done
   2026-12-04: dev 2,633 of 4,820 pointer members declared pointers (387 non-pointers too), vptr declared at 702
   of 1,550 positions (none wrong), Box2D 187 of 516 (was 3); pointers to the right class only 13 of 3,298.
   Class size done 2026-12-05 (constructors join by vtable store, RTTI classes kept apart, size from named scalar
   `operator new`): dev unified 1,609, type fields outside the class 3,674 -> 2,697, vptr 772; Box2D unified 435,
   outside 247 -> 138; `operator new` sized a class only 8 times (pool allocators). Next (on demand): sizes from
   other evidence, pointer-to-class evidence from reads through the value.
   `__CxxFrameHandler4` ([plan](docs/plans/2026-12-05-msvc-fh4.md)): slice 0 done 2026-12-05 (`tools/msvc-fh4`, local
   corpus linked against the cl.exe-built static runtime, independent truth decoder): dev stl.exe 243 and tasks.exe
   572 FH4 unwind ranges, none decoded today; 21 catches (6 typed), 95 leaf cleanup funclets found only through the
   tables. Slice 1 done 2026-12-05: every FH4 function equal to the truth decoder's (dev 226 and 500, acceptance
   Notepad++ 8.6.9 x64 1,744, none from another handler); Notepad++ discovery 8,907 -> 10,983 functions (leaf
   cleanup funclets and destructors). Next (on demand): ARM64.
   Swift metadata ([plan](docs/plans/2026-12-05-swift-metadata.md)): slice 0 done 2026-12-05 (`tools/swift-corpus`,
   swift-argument-parser examples and a Yams/swift-collections driver, arm64 and x86_64, stripped twins with symbol
   truth): of 8,858 own functions (dev) rampage names 0; witness tables and type descriptors could name 2,241, and
   1,849 Swift imports show mangled. Slice 1 done 2026-12-05 (`rampage-swift-demangle`, a port of the Swift
   6.4.2 demangler): all 59,347 corpus names demangled, 100% equal to `swift-demangle --simplified` and to its full
   form; `rampage language inspect` on `math` demangles all 5,081 Swift symbols. Slice 2 done 2026-12-05
   (`rampage-loaders` `swift.rs`, `language_metadata` `swift`, accessor and witness names): on the stripped builds
   no name wrong; dev `math` 105/108 accessors and 716/720 witnesses named, acceptance `yamlcheck` 196/199 and
   1,760/1,779; every own type and conformance listed; positional witness indices checked against `Tq` symbols or
   the unstripped witness tables. Next (on demand): slice 3, class vtables and `swift_` runtime calls.
   - [x] (2026-12-27) Objective-C method names of Swift classes keep the mangled runtime class name
     (`-[_TtC1a4Bird ping]`); print the demangled class (`-[a.Bird ping]`) once the ObjC reader can demangle
     `_TtC`/`_TtGC` names, checked against symbol truth. The demangler port reads old type manglings (`_Tt`): all
     1,760 names in ten Apple applications and Xcode's libraries equal `swift-demangle`'s, in both forms.
   - [ ] The types eval grows to 15-31 GB per process on the LZ4 O0 builds (one in-process engine for every
     function; raw path too): find what accumulates, so several O0 runs fit on a 32 GB machine.
7. **Windows:** the flywheel's Windows corpus, then a Windows host build. Started 2026-12-06
   ([plan](docs/plans/2026-12-06-windows-corpus.md)): MSVC runtime rows built from the CRT archives (hashes and
   names, bundled; inputs local through `xwin`), gated on clang-cl PEs per CRT version. Slice 0 done: on x64 `/MT`
   drivers the bundled databases name 6 of 2,702 runtime functions; rows from another CRT version's archives 1,433,
   from the same version's 1,727. Slice 1 done: `fetch-windows.sh` and `build-windows.sh` (480 reproducible PEs,
   truth from the PDB). Slice 2 done:
   - The arm also reads the training CRT archives (relocation-exact masks; static C++ functions named by their
     CodeView procedure name).
   - Held-out and final binaries link programs that no training binary or negative links (544 PEs; negatives are
     cJSON and owned programs).
   - A collision-rule bug that dropped rows matching the negatives' CRT copies is fixed.
   - Overlap and novelty follow the arm's sources; archives are checked against each origin's versions.

   Held-out recall with the default source (binaries and archives) is 0.5310 at precision 0.9972, archives
   alone 0.4603 at 0.9994, bundled 0. Overlap against binaries and archives is 97.8%, so the recipe refuses only
   above 99%, with its reason recorded. Gains are recognition (263 novel bodies). Next: slice 3, the gate, the
   final read and the bundle; it bundles hashed rows only (arm rows hold Microsoft code bytes) or stops and asks.
   Slice 3 done: the hashed arm (SHA-256 keys and names; archive bodies hashed with relocated fields zeroed, plus
   the training binaries' bodies) is bundled as `hashes-44f447dedfe8`, 19,335 keys. Held out: recall 0.6111,
   precision 1.0000 (PAT arm: 0.5310 at 0.9972); no name on the negatives' code; no change on the x86_64 ELF
   corpus or the 15 i386 signature-corpus cases. Final read #1: recall 0.5929, precision 0.9999 (2 false names in
   20,328). PDB truth now scores any public name of an address as right (the `write`/`_write` alias was a scoring
   bug). Names: every name the libraries' symbol tables and debug records give ship (maintainer, 2026-12-06,
   option (a)); external names only (`--hash-names external`, held-out recall 0.4822) was not taken.
   (Slices 5 and 6, below, fixed what the next lines count: precision is 0.9945 there and 0.9986 on a fresh set.)
   Slice 4 (acceptance) measured 2026-12-06 on 294 Assemblage cl.exe/link.exe builds, scored against their own
   PDBs (`rampage-eval pe-names`, `tools/flywheel/msvc_acceptance.py`); recounted after review.
   - **Precision is 0.9280, under the 99% criterion.** Runtime recall is 0.31: `/MT` 0.30 (0.41 without
     `RayTracer.exe`, whose x86 runtime discovery mostly misses) and `/MD` 0.32. ConcRT, with no rows, is at 0.0005.
   - 450 of the 743 false names are bodies under 32 bytes: 18-byte STL accessors that call a getter they did not
     inline equal the UCRT's `__fpecode` and `__pxcptinfoptrs`.
   - 94 are runtime functions under another CRT version's name (`is_managed_app`), and 59 are STL version
     aliases.
   - The rows were not tuned.
   - Source B, `.github/workflows/msvc-acceptance.yml` (VS 2022 builds of SQLite, Lua and tinyxml2), is added. It
     runs after merge with `gh workflow run msvc-acceptance.yml --ref main`.
   - [ ] Assemblage terms to confirm: the dataset card's licence is `other`, and each binary carries its source
     repository's licence. Nothing is stated on research use or redistribution of the dataset. Only counts and
     names are published; confirm before relying on it further.
   - [ ] ConcRT (`libconcrt`) rows, if VS 2015-era `<future>`/`<thread>` programs matter (2,004 functions, 32 false
     names in 2 binaries).
   - [x] Slices 5 and 6 (2026-12-06/07, see the plan):
     - rules against false runtime names: funclets and stubs, `std` template code, linkage, bodies under 32 bytes
       and deleting destructors only through callee keys, no names with build-specific parts;
     - bundle `hashes-4396add61bde`;
     - Assemblage precision 0.9945 (development set);
     - source B first run 0.9716 (failed, then fixed; rerun 1.0, regression check only);
     - source C holdout (miniz, pugixml, yyjson; MSVC 14.44) 0.9986, so the acceptance criterion is met;
     - corpus held-out recall 0.6111 to 0.5574, still 0 false names.
   - [ ] UCRT rows from the Windows SDKs' own UCRT: xwin ships one 10.0.10240 `libucrt.lib` for every SDK, so UCRT
     recall on newer programs is about 0.07 (source C 0.0764). Needs a fetch path beside xwin.
   - [ ] Source C's 2 false names: pugixml's x86 `xml_document` destructor named as a boost `refcount_ptr`
     destructor (57 bytes).
   - [ ] `??_Etype_info` and other deleting destructors that call only `operator delete` are not named.
   - [ ] The i386 signature-corpus cases were not rebuilt for the slice 5–6 rows.
   - [ ] Negatives with cl-built C++ program code (STL accessors, templates), kept local.
   - [ ] Names that changed between CRT versions (`__scrt_is_managed_app`, FH3 functions): aliases, if accepted.
   - [ ] rampage's PDB reader refuses one Assemblage PDB ("empty or oversized function name").
   - [ ] The 2 final-split false names (x86 `msvc-crt`), unread by design: look for them on the acceptance set.
   - [ ] `/MD` binaries: held-out recall 0.38 against 0.63 for `/MT`.
   - [ ] Call-graph name relations for the MSVC runtime (allowed as data; not built).
   - [x] x86 discovery misses 20% of a statically linked MSVC runtime (647 of 3,249 functions; x64 none): the
     functions only relocated words name are followed now (2026-12-27). 225 of 5,608 are missed (4%), 116 of them
     referred to by nothing. Fixture `relocated-tables-x86`.
   - [ ] Rescore `RayTracer.exe` and the rest of Assemblage with the x86 functions discovery finds now; the set is not on
     this machine. The held-out CRT split is done: x86 recall 0.6334 (was 0.4969).
   - [ ] Truth for static functions of the CRT archives, which xwin ships without a PDB: 132 right held-out names count
     as false (`pre_c_initialization`). The linker's map names them.
   - [ ] Call-graph propagation names `_handle_nan` `atan` (x64, 8 per split) when the PAT arm seeds it; the
     hashed rows do not (no training false name), so it no longer blocks anything.
   - [ ] Hashed rows from binaries alone give 58 held-out false names, not yet classified (that source is not
     shipped).
   - [ ] Binary-derived rows name sibling template and wide/narrow instances (`string_output_adapter` methods as
     the `stream_output_adapter` ones, `_wopen` as `_open`); archive rows do not.
   - [ ] 920 held-out functions get no row because the schema refuses their lambda instances of
     `__crt_seh_guarded_call`.

Between tracks: the UI assessment tab, `mine-transcripts`, demoting rarely used core tools.

Competitors looked at 2026-11-21:
- [x] radare2: `radare2-mcp` 1.9.0 (r2ghidra, default tools, no `-r`) as a third agent-bench server. Haiku v4:
      10/20 against rampage's 17/20, $0.50 ([report](docs/benchmarks/r2mcp-haiku-2026-11-21.md)). 8 of 10 misses
      are tools its default set lacks (emulation, signatures, file writes). r2mcp was right on
      svd-status-readers where rampage's run was wrong, with 1 tool error to rampage's 19.
- [ ] A pass with r2mcp `-r` (raw commands: ESIL emulation, writes, zignatures), about $1, when a comparison
      needs r2 at full breadth.
- [ ] kuna (Noelo-Lab, Apache-2.0 Rust port of Ghidra's decompiler, about IDA-level structure on DecBench): spike
      it as an alternate decompiler backend behind a flag, measured on the goldens and suite v4. Its crackme
      friction loop is now flywheel step 6 (revised plan): probes first, after the step 3 harness lands.

Measurement (rule 3): the Sonnet headline of suite v4 (about $13) and one run with a second model or client come
after the acceptance pass's fixes have landed, not straight after incremental analysis.

Catalog budget (rule 6): measured after incremental analysis merged, 103,358 of 104,400 bytes (1,042 free). The
rule stands.

## Acceptance pass follow-ups (2026-11-20)

From [the acceptance report](docs/benchmarks/acceptance-2026-11-20.md).
- [x] Read dynamic symbols of section-less ELF files from `PT_DYNAMIC` (M5: five OpenWrt libraries list 0
      functions). Done 2026-11-21. Goes with the MIPS16e track: both are needed on a real router.
- [x] (2026-12-26) MIPS position-independent switch tables (M1: zlib's `inflate` and `inflateBack`). Discovery has them
      since 2026-12-10 (M1 now 96.9%, 125 of 129). In the C, `inflateBack` had one case of six: its loop enters the
      switch in a known state, which also broke such loops on x86, x86-64, ARM and RISC-V.
- [x] (2026-12-26) MIPS position-independent tail calls (`lw $t9, …($gp); jr $t9`) lost arguments and result in the C:
      zlib's `adler32` read `void adler32(void)` and called `adler32_z()`. So did every call of a function the library
      exports itself, on x86-64, ARM, AArch64 and RISC-V through its PLT stub.
- [x] (2026-12-26) A jump straight to an import (MIPS `jr $t9`, x86 `jmp [slot]`, AArch64 `br x16`) lost the import's
      result (zlib's `zcalloc` read `void` and called `malloc`) and showed "Could not recover jumptable" and "Treating
      indirect jump as call" warnings, though the call had its name. 599 fixture functions had them, 104 do now: their
      jumps go where the code does not say.
- [x] (2026-12-26) PLT stubs of i386 and RISC-V read as the import, without warnings: `ebx` is known in the stubs that
      use it, and RISC-V's `funcptr_align` is 1, as `jalr` clears bit 0. In Debian's `liblua5.4` the warnings fall from
      265 to 46 on i386 and from 232 to 12 on RISC-V. The first PLT entry keeps them: the loader fills its slot. Found
      on the way: stubs behind the `xchg ax, ax` of a `.plt.got` had their name on it (316 on amd64).
- [x] (2026-12-26) i386 position-independent switches: the offset table's address is followed through the stack, and the
      C knows what an unnamed `__x86.get_pc_thunk` returns. zlib's i386 `inflate` has all its code and 31 cases.
      Found on the way: no x86 switch that compares a byte, or memory it reads again, was followed. On amd64, 258 of 266
      table jumps of five libraries are now, in place of 65; functions' code is 95.3% covered in place of 90.3%.
- [x] (2026-12-26) x86 computed `goto` through a table the loader writes (`.data.rel.ro`), whose index only a mask or
      its width as a byte bounds: the table ends at the first word that is no code address (`JumpTable::open_ended`),
      and `labels_of` tells its labels from a table of functions. In Debian's `amd64` libraries 247 of 291 such jumps
      are followed, none before; functions gain 80 KB, none lost. i386 `luaV_execute` has its C: Ghidra's `sanityCheck`
      now ends a table at a target that is not code. Left: 39 jumps of Python's `_sre`, whose index nothing bounds.
- [x] (2026-12-27) The C read the words the loader fills as 0 in x86-64 and AArch64 images that LLVM's linker made: a
      `RELA` addend is not in the file. The decompiler now gets those segments relocated.
- [x] (2026-12-26) Seed `DT_INIT`, `DT_FINI` and the init/fini arrays, plus function pointers in relocated data (M1:
      90.7% against a 95% bar). Constructors done 2026-11-21; pointers in relocated data now, on 32-bit ARM and MIPS32
      (M1 99.2%, 128 of 129). Over 35 Debian libraries for MIPS and ARM with their symbols, every function a relocated
      word names is found but 15, and no other address. A Thumb switch's cases are decoded as Thumb there too.
- [x] (2026-12-26) Discovery of some large stripped 32-bit ARM libraries took minutes or never ended: Debian armhf's
      `libgobject-2.0.so`, `libgio`, `libruby-3.1` and `libcrypto`. They take 2, 0.4, 5 and 4 s. A mode only every other
      round named made the endless one; the rest was a round for each level of calls, and A32 read out of Thumb code.
- [x] (2026-12-26) A Thumb PIC switch with a table of words (`adr r3, table; ldr.w r2, [r3, r0, lsl #2]; add r3, r2;
      bx r3`), the `itt hi; bxhi lr` guard before a `tbb` and clang's A32 `ldr rN, [table]; add pc, …` are read. Over
      Debian's ARM libraries with their symbols: 66 more functions, 19 fewer that are none, none lost.
- [x] (2026-12-26) GCC's A32 PIC switch, a branch per case (`cmp rN, #M; addls pc, pc, rN, lsl #2`): a `JumpTable`
      whose `is_code`, so nothing is read. Debian armel's libraries with their symbols: 36,434 of 40,397 functions
      found before, 37,533 now, and 21 fewer that are none. Jumps in code two functions both run through no longer
      count towards a shared tail, which had split functions first reached by tail calls.
- [x] (2026-12-26) Debian armhf's `libruby-3.1` had 4,614 of its 6,908 functions found. Its `ruby_setup` ended at a call
      of `prctl` named `rb_big2dbl`: a partial sum in an A32 PLT stub (`add ip, pc, …; add ip, ip, …`) is another
      import's slot once the GOT has more than 4 KiB. The decoder no longer reports those sums (`is_plt_step`): 6,557
      found, 1,944 more over all armhf libraries, and 5,507 fewer that are none over armel's.
- [x] (2026-12-26) A Thumb or A32 switch whose bound is in a register (`movw r2, #781; cmp r3, r2; bhi default; tbh [pc,
      r3, lsl #1]`): 27 in Debian's ARM libraries, mostly parsers. A dispatch under a condition (`addls pc`) is now also
      proven across blocks, and a literal before the code is read. 120 more functions over armhf, 568 over armel, none
      lost.
- [x] (2026-12-26) The code `__builtin_setjmp` resumes at is explored as its function's own: an address the function
      forms, with its stack pointer stored, whose code runs back into the function's middle (`runs_back`). It was a
      false function on most architectures, cutting `rb_vm_exec` of `libruby-3.1` in up to nine, and missed in Thumb.
      Debian's libraries: 68 fewer false functions on amd64 and armel, 76 on arm64, 24 on mipsel. MIPS `teq $zero,
      $zero` (`__builtin_trap`) now ends its path.
- [x] (2026-12-26) The C has the code `__builtin_setjmp` resumes at: discovery records it
      (`DiscoveredFunction::resumes`) and `JumpSleigh` emits `if (__builtin_setjmp() != 0) goto` there, with no patch
      to Ghidra. At the stack pointer's store three functions of `libruby-3.1` read old values after resuming, so the
      edge is at the next call or branch.
- [x] (2026-12-26) The edge of a `__builtin_setjmp` passes a join that only the setjmp and what resumes lead to, so
      `rb_protect` on mipsel and `vm_catch_protect` on amd64 have what is stored behind it. It is behind the last store
      before the call, not at the call: a branch between an argument's load and the call costs the argument.
- [ ] MIPS16e follow-ups (when a sample needs them; design note "Remaining after review"): PLT and MIPS16e call
      stubs unnamed in section-less programs (`find_main` low confidence on busybox); literal-pool words decompile
      as loads; functions reached by a lone data pointer or method-pointer structs (rpcd plugins); fuzzy
      signatures refuse all MIPS; 64-bit MIPS16e; `dropbear`/`px5g` counts fell after the string-pointer rule
      (472→457, 74→65) without truth to say whether real functions were lost.
- [x] (2026-12-27) `diff_firmware` on Xtensa: code that only moved counted as changed (F2: 546 against 12). The
      listing cap was most of it; the rest were pool constants (pointers read as text, strings left out of the file,
      the pointer's own bytes) and like functions paired crosswise. Two releases of a public ESP32 firmware with
      10,500 functions: 3,514 changed before, 136 now. The MicroPython pair of F2: 29, was 546
      ([rerun](docs/benchmarks/acceptance-2026-11-20.md#rerun-of-f2-x6-and-task-6-2026-12-27)).
- [x] (2026-12-27) ESP8266 IROM function recall, 61% (X6): functions only a pointer table names (command handlers), and
      no more false starts at a literal ahead of a prologue. Tasmota 16.1.0 against its linker map: 88% to 97% of the
      global functions. The MicroPython image of X6: 93% of its functions.
- [x] (2026-12-26) `privacy_surface`: AndroidX `AccessibilityNodeInfo.getText` is not screen capture (A3). It counts
      only where the app has an `AccessibilityService`, as R8 may rename the library. Simple Flashlight has none left.
- [x] (2026-12-26) `dex_metadata`: declared-permission protection level by name. `aapt2` 9.5.3 on Simple Flashlight
      5.10.1 agrees on the package, versions, SDKs, the 3 permissions, the 3 features and all 40 components with their
      `exported` and `permission` (A2).
- [x] (2026-12-26) `binary_info`: report the MIPS ISA revision (agent task 3): `mips`, with the ABI, floating point and
      extensions, from `e_flags` and the abiflags record.
- [x] (2026-12-27) Rerun agent task 6: the `diff_builds` hint leads to `diff_firmware`, and the answer is right.
- [x] (2026-12-27) `diff_firmware` on that pair listed 13 functions as added and 11 as removed where 2 and 1 are; now 3
      and 1 (`pair_alike`, and `<self>` for a call to itself).
- [x] (2026-12-27) The third is a false start: 0x400d29db is a jump target inside `esp_register_shutdown_handler`. Zeros
      after a call that does not come back were read as an instruction reaching into the next function.
- [x] (2026-12-27) An ESP image can split its code between two segments inside a function (`coex_core_release` in both
      of these): `Binary::read` and `read_to_segment_end` go on into an adjoining Raw region, and `adjoin_segments` lays
      the bytes of such segments side by side.
- [x] (2026-12-27) A string or a table of constants that lies across two adjoining DRAM segments (MicroPython 1.22,
      1.23 and 1.26 have such segments) was listed as two or not at all (`Binary::segment_runs`).
- [x] (2026-12-27) Of the MicroPython 1.24.0 image for the ESP8266, 85 functions have no partner in 1.24.1, where
      discovery does not list them: only records of two words name them. One pointer is enough now where code ends
      before the address; both versions miss the same 96 of 3,168, of which 3 are named by a pointer.
- [x] (2026-12-27) 83 of the function starts listed for the MicroPython ESP8266 image are data in its code section: 10
      now (`XtensaEntry`, what an entry's registers allow).
- [ ] ESP8266: 93 functions of MicroPython that nothing names or calls (unused parts of Espressif's libraries) are not
      listed. They lie between functions, behind their literals; `XtensaEntry` could judge such gaps.
- [x] (2026-12-27) `tools/acceptance/derive_truth.py` took every symbol in a code section for a function: 1,560 of the
      4,731 it gave for the ESP8266 image are data. It reads the symbols' type now, and counts weak functions too.
- [x] (2026-12-27) Sorting functions of Rust's standard library ended at the time or memory limit: a step back in the
      index of a stack buffer moved the buffer lower in every round (`AliasChecker::gatherOffset`).
- [x] (2026-12-27) Table jumps with no bounds check (Rust leaves it out for an enum: `movzx eax, byte [..]; lea; movsxd;
      add; jmp`). Discovery ends the table before the next referenced address or the first entry that leaves the
      function; the decompiler gets those cases (`giveSwitchCases`, Ghidra's own jump table override) where it finds no
      table or one with other targets, also for comparisons too far from the jump. `rpds` and `orjson`: all 16 right.
- [x] (2026-12-27) The same on AArch64 (`ldrb`/`ldrh` from the table, `add`, `br`), a quarter of the table jumps in
      Rust programs. Of 82 generated functions 4 had the right cases, and all have now, as ELF and as Mach-O.
- [x] (2026-12-27) Of 7,061 functions in an AArch64 `rustup`, 37 did not decompile, most of them for more than 1 GiB
      of memory: Ghidra followed tables read past their end into other functions (`FlowWalk::checkTables`). 8 are left.
- [x] (2026-12-27) 3 of those 8 ended with `Overlapping input varnodes` or, on the second try, with SIGSEGV
      (`pulldown_cmark`'s `Parser::new`): a stack slot split twice (`Heritage::refinement`, `placeMultiequals`). The
      same fault made the C of about 20 others wrong without a word.
- [x] (2026-12-27) `hyper`'s `Lazy::poll`, which took more than 1 GiB: after `add sp, sp, #n` the walk through the
      flow no longer knew the stack pointer, so an AArch64 tail call behind it was followed into the callee
      (`FlowWalk`).
- [x] (2026-12-27) Of 64,000 functions in eight more AArch64 programs, 5 did not decompile. One (`libqpdf`) ended with
      `Overlapping input varnodes`: a stack slot that is never set, read in three passes (`Heritage::entryValue`).
- [x] (2026-12-27) Behind a loop that probes the stack (`sub sp, sp, #4096; ldr xzr, [sp]; cmp sp, x9; b.ne`) Ghidra
      did not know the stack pointer: 32 functions in `bat`, `uv` and `rg`, mostly their largest (`FlowWalk`).
- [x] (2026-12-27) The same behind a call that probes the stack, with the size in `rax` (`x15` for Windows on AArch64):
      each function with a frame of 4 KiB or more in macOS programs for x86-64 (`JumpSleigh::stackProbe`).
- [x] (2026-12-27) A jump through a table of functions was a switch with their code as its cases
      (`FlowWalk::callsFunctions`): `libaom`'s `av1_lowbd_fwd_txfm_neon` took 5 GB for 13 instructions.
- [x] (2026-12-27) Of 36,592 functions in `uv` (stripped, 32 MB), 67 did not decompile, ten of them with 2 to 451
      instructions: they jump to functions that nothing calls, whose code was followed (`tail_calls::makes_frame`). Of
      501 functions this changes in three stripped programs, 485 have the structure they have with symbols (68 before).
- [x] (2026-12-27) 0x10058f38c, 335 instructions long, ran into the memory limit while a very large callee was followed
      for its parameters: not done any more above 65,536 operations (`flowOperations`).
- [x] (2026-12-27) `Conditional execution: Illegal op in iblock` ended two (0x1010b3684, 0x10165acb0): a bug in Ghidra,
      whose check lets a COPY through that its replacement then refuses (`ConditionalExecution::resolveIblockRead`).
- [ ] About 60 functions in these programs still end at the time or the memory limit, which `--timeout-ms` and
      `--memory-mib` raise. All are very large: some 54 in `uv` (3,000 to 29,000 instructions); `libqpdf`'s
      `Handlers::initHandlers` (7,600) and `bat` 0x10001bfdc (20,000, 5.2 GB) for memory; `_mono_method_to_ir` (27,000)
      and `bat` 0x100248580 for time. 4 of the first 37 need 50 to 116 s and less than 1 GiB (`regex`'s
      `ExecBuilder::build`; 250 to 500 calls), and a profile shows no hot spot.
- [ ] Such a call can show the register it jumps through as an argument, where the callee passes registers on
      (`libc_start_main_stage2(…, 0x205a9)` in `hello-thumb.elf`).
- [ ] The probe loop on RISC-V, whose step and limit come from registers (`lui t2, 1; sub sp, sp, t2`), and the one for
      an over-aligned frame on AArch64, which only leaves a needless `while` in the C.
- [x] (2027-01-01) An AArch64 switch whose bound is compared in another copy of the index (`and w10, w9, #0xff`,
      `cmp w10, #4`, then `and x9, x9, #0xff` for the table) counted as one without a bound in discovery (`h2`'s
      `State::is_recv_headers`; `flow::LowBits`). Left: the table's copy made before the compared one.
- [x] (2026-12-27) Every function of a Mach-O image that imports `_time` failed: the name was replaced inside the
      `{time_t}` of its prototype.
- [x] (2026-12-27) `<&str as Pattern>::is_contained_in` (Rust) did not decompile: `Unable to find unique hash for
      varnode`, for the 16 bytes of a vector that change at one instruction (`Funcdata::buildDynamicSymbol`).
- [x] (2026-12-27) An ESP8266 image with the eboot loader first (Arduino, Tasmota): the hint of `binary_info` named
      offset 0x0 only, and `file_layout` and `diff_firmware` took the application at 0x1000 for the bootloader.
- [x] (2026-12-27) Go string headers in externally linked ELF PIE images are read with the addresses the loader writes.
- [x] (2026-12-27) A decompiler worker went on, up to its own limits, when the process that started it was killed by a
      signal. A thread of the worker watches the control socket.
- [x] (2026-12-27) `check_claim` on a Cortex-M function whose table lives in SRAM it fills lazily came back unknown
      (the table address is unmapped). The SRAM below the vector table's stack pointer has been mapped since; for other
      RAM the answer now names the `ram` region to give, and the docs say how. No RAM is assumed silently: the result
      lists what was read unset.

## Incremental analysis: later slices (2026-11-20)

Design and measurements in `docs/plans/2026-11-20-incremental-analysis.md`. Rule 2 applies: schedule one when a
real workload needs it.
- [ ] Per-function invalidation after a rename or prototype edit, from what the engine actually looked up.
- [ ] Stored results for `triage_report`, `identify_functions`, `integrity_checks`, `lock_mechanisms`, each with an
      audited key. (2026-12-27) The reports were made faster first: on a 110 MB Mach-O they take 1.9, 0.7, 1.3 and
      3.3 s from a warm store (they took 5.6, 4.4, 1.5 and 15.7 s). Store them only if that is still too slow for
      someone: a key has to cover the packs, the annotations and the arguments.
- [ ] Persist the Go and DWARF type indexes (about 6 s per process on a 26 MB Go binary).
- [ ] Cheaper per-call validation after patch authority (150 ms remains on 26 MB).
- [ ] Load effective views with the same symbol recovery as a normal open, so an unpatched view shares entries.
- [ ] Cache the annotation fingerprint per revision.
- [x] (2027-01-01) Record Linux digests for the decompile golden test (it checked nothing on Linux). All 41 are the same
  as on macOS.

## Planning rules (agreed 2026-11-20)

Full text in [the roadmap refresh](docs/plans/2026-11-20-roadmap-refresh.md#rules-agreed-2026-11-20).

1. A track is done when it has run on an input it was not built from; until then it stays experimental.
2. Follow-ups default to "when a sample needs it"; schedule one only if it blocks a queued track or an
   acceptance run.
3. A Haiku benchmark pass with each release, a Sonnet headline per feature set, and tasks the project did not
   write.
4. Compare static results with IDA where its licence allows, as a reference and not as truth.
5. Retire a stale gate or run it.
6. The core tool list is at its budget: demote rarely used core tools before adding one.
7. Release when a track and its acceptance are done.

## Desktop UI: inspect and assess (2026-11-20, queued after the functionality tracks)

The UI's role is a quick way for a person to inspect and assess a binary and review an agent's findings, not an
interactive debugger or editor. Existing views are wrapped (kept, fixed, no new features). Plan and slices:
[docs/plans/2026-11-20-ui-inspection.md](docs/plans/2026-11-20-ui-inspection.md). It starts only after the
functionality work in "Next up" and its follow-ups; analysis features come first.

- [x] 1. Assessment tab (detection, packed regions, library identification, capabilities, start-here links).
- [x] 2. Surfaces, always on request (network, persistence, privacy, crypto, locks).
- [x] 3. Findings ledger view.
- [x] 4. Files that are not executables (file layout, filesystem tree, APK summary).
- [x] 5. Export the assessment.

## Head-to-head agent benchmark follow-ups (2026-11-05)

Observations from [the rampage vs REA runs](docs/benchmarks/agent-h2h-2026-11-05.md); rampage was not tuned
during the benchmark.

- [ ] The model sometimes calls a bare tool name (`enable_tools`, `list_strings`) and the client refuses it: 4
  of 6 C++ runs in the first run, 2 in the second. Check whether tool descriptions or `enable_tools` output name
  tools in a way that invites unprefixed calls.
- [x] The second run's one rampage miss (`objc-superclasses`) never enabled the `types` group for
  `language_metadata`. Done: `language_metadata` and `class_evidence` moved to `core` (2 tools, about 2.3 KB of
  tools/list) instead of enabling `types` by default (20 tools, about 35 KB).
- [x] Results over Claude Code's 50,000-character limit are spilled to an unreadable file. Done: every tool
  declares `anthropic/maxResultSizeChars` = `RESULT_LIMIT_CHARS` (61,024).
- [x] Add harder, less-saturated agent tasks. Done as [suite v2](docs/benchmarks/agent-h2h-v2-2026-11-05.md).
- [ ] Repeat the head-to-head with a second model or client before drawing conclusions beyond this one.

## Benchmark suite v2 follow-ups (2026-11-05)

From [suite v2](docs/benchmarks/agent-h2h-v2-2026-11-05.md). Fixed: `function_summary` fitting, linear exact-text
search with a resume cursor, Go string-run match addresses, raw-profile aliases and headerless guidance, hex ARM
immediates in `inspect_raw_code`, one-line argument errors and unknown-argument refusal, chained-fixup RTTI.

- [x] `search` `functions_referencing` a string stops on `match_work_budget` with nothing scanned on the 50 MB
  Hugo image (all 4 scale-string runs): `prepare_search` charges a B-tree insert for every discovered block of
  the whole program before decoding, then decodes every instruction to compare its references. For string
  references, find the string's addresses first (the now-linear text search) and walk the retained xrefs to
  them, decoding only the referencing sites; until then agents fall back to text search + `xrefs`.
  Done 2026-11-13 (restic 26 MB: budget stop → 1 exact hit; Go literals bounded by the next referenced literal).
- [x] Byte patterns with wildcards still charge their length per candidate start; a 50 MB image needs a
  literal-prefix prefilter or a larger default budget.
- [x] ARM immediates are printed in LLVM's decimal (`movt r1, #1934`) by the shared native renderer, used by
  `disassemble` and search operand globs too. Only `inspect_raw_code` appends hex now; adding it to the native
  listing needs its own field or comment so CLI/UI comment columns and operand-glob matching stay unchanged.
- [x] No Raw Project profile for ARM/Thumb (Cortex-M): firmware runs needed `inspect_raw_code`, which has no
  functions, xrefs or decompilation. A reviewed ARM/Thumb Raw profile would let `raw` serve them. Done:
  experimental `ARM:LE:32:Cortex` (aliases `cortex-m*`, `thumb`, `armv7m`, ...), native Thumb decoder, ARM v8
  decompilation, 4 MiB cap ([Cortex-M profile](docs/sleigh-decoding.md#cortex-m-profile)).
- [x] Go string literals referenced only through static `{ptr, len}` headers in data (not by code) get no
  `go_literal` start, since data-to-data references are not retained; reading headers would bound them too.
- [x] `function_graph` refuses oversized views like `function_summary` did; page its blocks the same way (edges
  index whole-function block positions, so paging keeps them valid).

## Suite v3 Haiku pass follow-ups (2026-11-13)

- [x] DWARF types at scale: `import_debug_types`/`import_debug_layouts` previews stopped on whole-file budgets on a
  7.9 MB SQLite build, so struct layouts were unreachable. Done: `get_type` DWARF fallback with per-request bounds.
- [x] Whole-file DWARF import previews still return nothing at this size; make them return partial results. Done
  2026-12-27: `import_debug_types` takes `types`, and without them imports what fits. 1,385 imported layouts from the
  SQLite build and a 34 MB C++ program equal `llvm-dwarfdump`'s. `import_debug_layouts` keeps its whole-file budgets.
- [x] DWARF lookup: C++ types nested in classes, DWARF 5 type units / `.debug_types`, zstd-compressed sections. Done
  2026-12-27: layouts of 443 of 447 sampled types equal `llvm-dwarfdump`'s in a 34 MB C++ program, with and without
  type units (the rest: three bit-field structs the check misread, one name past the 512-byte limit).
- [x] Persistent analysis store (roadmap 6.2, first half): SQLite cache of discovery, keyed by every analysis
  input and the rampage build, with an `ANALYSIS_VERSION` golden test. Open: caching signatures and strings if they
  matter, incremental re-analysis after edits, deleting a rejected store automatically.
- [x] `switch-pic-x86-so` took 12–20 rampage calls: unnamed i386 PIC PLT stubs. Done (named through the GOT base).
- [x] Recurring argument-name errors cost a retry per call. Done (unambiguous aliases, numeric strings).
- [x] `go-nested-field` took 20–26 rampage calls against REA's 14: no Go runtime type metadata. Done (`get_type`
  Go source). Open: Go before 1.16, position-independent Go ELF (pointers filled in at load time).

## Function evaluation (2026-11-14)

- [x] `evaluate_function` (core, experimental): run a function on arguments with a p-code interpreter instead of
  simulating it; every suite v3 semantics miss was a hand-evaluated loop. Open: interpret the SIMD processor
  operations Sleigh leaves as CALLOTHER (SSE `memset`/`memcpy` stop with `user_op`), float results, and a
  benchmark run with the tool.
- [x] Library stand-ins for common C imports in `evaluate_function`, and `string_decoding` `evaluate: true`
  running candidate decoders on their blobs. Open: models for `sprintf`/`strdup`/`operator new`, and replays
  that start before the caller's block.

## Firmware patching round trip (2026-11-14)

- [x] `integrity_checks` (CRC/checksum/digest fields, brute force + code + emulation, fix as patches in dependency
  order), `export_image` (HEX/S-record record rewrite, binary file, flat binary, PE CheckSum), Raw project patches.
  Open: checks over several discontiguous ranges or with the value's bytes skipped/zeroed inside the range;
  polynomials built over several instructions (`movs` + shifts/adds) and 8-bit CRC polynomials in code; PE patch
  admission; persisting Raw patches across sessions; a run on a real owner's image.
- [x] Device confirmation of fixes: with `emulate` (the default), each value a fix writes or previews is checked by
  running the routine that confirmed the check (`evaluate_function`, same argument form) over the range as the fix
  leaves it, the fix's earlier writes passed as memory writes: `fix.writes[].device_check` is `agrees`, `disagrees`
  (also a note) or `unconfirmed` with the reason (no routine was confirmed, the run did not return, it could not
  start); it never blocks the write. Open: checks only emulation confirmed have a routine (one confirmed by code
  references alone stays `unconfirmed`); routines with another signature than `(start, length|end)` (a context
  struct, a seed argument, a CRC over a table of ranges); digests (SHA-256/MD5) are never run.
- [x] Static ELF32 ARM firmware patched in place (record version 3, PT_LOAD file-byte mapping, no dynamic/RELR
  relocations or overlapping segments), `integrity_checks` fixes and `export_image` (patched ELF, flat binary at load
  addresses) on it; CRC-16 polynomials formed by one Thumb/A32 immediate or a literal word.
- [x] (2026-12-27) Search ELF firmware checks in load-address space too: a CRC over flash that includes `.data`
  initial values (a section loaded at another address than it runs) is not found today, since blocks are run-address
  segments, and a `.data` patch can leave such a check stale (only a note says so). Add the load-address image (the
  `objcopy -O binary` layout) as search blocks, map a found range back to file offsets for the fix, and report the
  check's space as `load`. Done, for sections loaded elsewhere than they run; gaps read as 0xff.

## CMSIS-SVD peripheral maps (2026-11-14)

- [x] `import_svd` and `peripheral_access` (types group): SVD registers as struct globals in decompiled C with
  bit-field comments, names in disassembly/xrefs/evaluation faults, constant-address access scan, `mmio` values
  for `evaluate_function`. Open: an `svd` field on the `raw` selector (Raw annotations are per session, so the
  map must be imported again after a restart; skipped to keep the catalog small), carrying maps in
  `transfer_annotations`, accesses through pointers passed between functions, and a run on a real vendor SVD
  and image. (`evaluate_function` on Raw projects landed with the suite v4 gap fixes.)
- [x] Extend the Cortex-M decompiler settings (device-range volatility, flash words read through a formed
  address not folding) from Cortex-M Raw projects to Cortex-M ELF firmware: recognise it by the ARM attributes
  section's CPU profile 'M' (Tag_CPU_arch_profile), not by load address. Done: `Binary::m_profile()` covers
  M-profile ELFs (attributes profile 'M' or an M-only Tag_CPU_arch); the decompiler settings apply to M-profile
  ELF executables (statically linked: no interpreter, needed libraries or `.dynamic`; not relocatable objects).
- [x] Cortex-M decompilation is fast and order-independent (callee inference kept per engine). It was slow on
  library-heavy firmware (`embedded-libs-m0` `0x80092ca` 6.5 s, most of it in callee prototype derivation) because
  `resetCalleeInference` dropped every derived prototype before each top-level decompile; keeping them as derived
  would have made output depend on order (budget cut-offs, cycle verdicts taken against the in-progress root).
  Design (shim.cc, Cortex-M handles, which never have vftables; the MSVC vftable path keeps the old reset):
  - Facts per function from one scratch flow (`flowFacts`): hidden flow (indirect call/jump, `svc`, bad code),
    flow into another function, registers written, direct calls. The scratch flow also replaces following the
    registered function, whose jump-table recovery cost ~150 ms per callee with a switch.
  - Every verdict is a property of the function alone, cached for the engine's life: register effects are Known
    when everything reached is at most 256 functions, at most 16 calls deep, acyclic and clean; a prototype can be
    locked when everything reached (analyst-locked functions excluded) is at most 64 functions, acyclic and
    derivable, and is then derived bottom-up once.
  - Which callees a decompilation sees locked (`calleeView`) is fixed by the function alone: its direct callees in
    the order its flow finds the calls (Ghidra's call specs), each taken while the union of what they reach stays
    within 64 functions (this bounds a cold request's derivations as before, without the old budget spent on subtrees that could never lock). Other derived
    locks among its direct callees, and its own, are set aside for that decompilation and put back before the next.
  - Every analysis on these handles starts without the globals earlier analyses discovered (Ghidra's `mapGlobals`
    adds typed symbols to the global scope) and without `typerecovery_exceeded`, which `Funcdata::clear` keeps
    (vendored `clearTypeRecoveryExceeded`): both made output depend on history on main too (`0x80020b0` read as
    `uint4 *` or `uint4`; `0x8002dd4` lost its "not settling" warning and some propagation once analysed before).
  Measured (release, loaded machine): `0x80092ca` fresh 6.3-8.4 s -> 1.8-2.5 s; every fourth function (138) on one
  engine 294 s -> 29 s; fresh engine per function, every 20th (28) 144 s -> 19 s; all 549 on one engine 1308 s ->
  ~130 s, forward, reverse and fresh-per-function byte-identical. 66 of 549 outputs differ from main: more callees
  locked (arguments recovered, or dropped where the callee never reads them), globals typed only by the function's
  own use. Tested by `cortex_m_elf_decompilation_does_not_depend_on_history` (functions on cycles, over the budget,
  the largest one, a leaf and its caller, and the two above: fresh vs after others vs after all).
  Open: a global that only a callee's analysis typed now reads as an address constant (`(xunknown4 *)0x200009cc`
  instead of `&ram_200009cc`); a program-wide global pass would name them deterministically. The same two leaks
  remain on every other architecture (kept so their output is unchanged). MCP requests run in a fresh worker each,
  so they gain the cheaper cold path but not the cache, unless a worker is kept per project.
- [x] (2026-12-27) The same two history leaks existed on every other architecture: Ghidra's `typerecovery_exceeded` and
  the globals an earlier analysis discovered. A third one too: pairs of registers take their place in the join space, and
  variables their order, when an analysis first needs them (`registerJoins`). In 14 fixtures and 9 other programs, some
  10,000 functions compared in two orders, only the third showed (6 functions in `zsh`).
- [x] (2026-12-28) Return-type contexts can refuse a decompilation: on `embedded-libs-m0`, giving a function a signature
  could make its own decompilation fail (6 of 80 void functions given an `int4` result). The signature gives the
  functions around it type hints, and only three of the 23 ways the decompiler refuses one dropped the hint; the
  others failed the decompilation. All 23 do now, and the 141 functions tried in two firmware images decompile.

## Objective-C dispatch (2026-11-13)

- [x] `objc_msgSend` resolution (selectors, receiver classes, method lookup, `objc_sends`, xref rows, comments).
- [x] (2026-12-27) Receiver classes from ivar and property types, framework methods' results, local functions' results
  and block captures: about two thirds of the sends in installed apps get one, up from 40%.
- [x] (2026-12-27) Follow selectors and receivers through stack slots (most x86-64 and `-O0` unknowns).
- [ ] The receivers left are parameters (a delegate method's first argument has a class its protocol declares),
  elements of collections and objects in Swift code.
- [ ] Rewrite decompiled sends as `[obj sel]` instead of a comment; Swift metadata.

## Protected and packed code (2026-11-13)

- [x] Encrypted/packed code regions detected per window; discovery skips them; PACE protector signature; real
  UPX-packed fixtures in `tests/fixtures/packed/`.
- [x] (2026-12-28) List the named entry points inside a skipped stretch instead of only counting them: `list_functions`
  gives 32 of them, those its filters select, under `unexplored_code`.
- [ ] The x86 decode-share margin is thin (random bytes decode ~95% against the 97% threshold); entropy carries x86.

## Build diffing and annotation transfer (roadmap Phase 7, 2026-11-13)

- [x] One-to-one build matching with per-method confidence and `transfer_annotations` (preview/apply, provenance,
  conflicts). zlib 1.2.13 → 1.3 acceptance met with zero false matches.
- [x] (2026-12-27) `diff_builds` uses the new matcher.
- [ ] CFG-shape similarity for changed functions; a single undo for transfers larger than one batch.

## Head-to-head suite v3: tasks where Ghidra is strong (run and published 2026-11-14)

Built as 21 tasks in `crates/rampage-eval/tasks/v3` and published as
[the suite v3 report](docs/benchmarks/agent-h2h-v3-2026-11-14.md). The design notes are kept below.

The suite-v2 fairness review found that its categories lean towards what rampage was built around (RTTI evidence,
pclntab names, `diff_builds`). Suite v3 should balance that with tasks where Ghidra is known to be strong. Keep v2's
rules: truth independent of both servers, tool-neutral prompts, owned or pinned fixtures, strict and partial
scores defined before any run.

- [x] A symbol-rich C or C++ release binary (pinned sqlite or openssl from upstream sources, checksummed), with
  questions answered from its own symbols and DWARF: callers of an internal function, a struct field's use.
- [x] Decompiler-heavy semantics: what a function computes for given inputs (loops, bit tricks, 64-bit
  arithmetic on 32-bit targets), with truth from host runs of the owned source.
- [x] Type propagation: apply one struct type and answer a question that needs it carried through several
  functions.
- [x] Switch tables: the case value that reaches a given block, for jump tables in PIC and non-PIC code.
- [x] MSVC-built PE C++: RTTI hierarchy, vtables and exception handlers (needs a pinned MSVC-built binary with
  a PDB as truth).
- [x] 32-bit x86 (cdecl/stdcall/fastcall), including calling-convention questions.
- [x] Go inside Ghidra's supported range (Go 1.15–1.26 for Ghidra 12.2), stripped and at scale, so its Go
  analyzers apply.
- [ ] Rizin installed on the host, or REA's Rizin-backed tools declared out of scope in the prompt-independent
  setup, so REA's advertised catalog matches what can run.

## Open acceptance gate: live Phase 1 completion

Under planning rule 5 this gate is run once through the current agent runner or retired; its earlier attempts
used a harness that has since been removed. Not decided which.

- [ ] Genuine live checked import → central C++ struct retype → owner-linked field verification and fresh replay.
- [ ] Record successful reconstruction call bound N and independent DWARF agreement; execution caps are not N.
- [ ] Diagnose the model-side failure only with new evidence; keep first attempts and prior publications frozen.
- [ ] Do not claim full Phase 1 acceptance from controlled test success alone. The maintainer approved
  proceeding through Phases 2–6 while this live acceptance gate remains open; frozen results are unchanged.
- [ ] Carry forward the native C++ class-evidence limit: stripped exceptions workload currently yields no class
  rows; symbolized vtables are skipped as not mapped read-only. Do not relax evidence rules to inflate scores.

## Audio/firmware investigation acceptance workloads

The workload: explain a third-party audio plugin or firmware image you are authorized to analyse.
The batches below track investigation outcomes and remaining blockers, not a competing feature queue.
The goal is to answer: what features exist, where their code lives, how parameters reach processing, and
which links are static candidates versus observed execution. Ship reusable improvements driven by actual
investigation obstacles, not a plugin-specific analyzer or another extension framework.

### Next three execution batches

#### Batch 2 / P0: explain one complete named effect

Question: how does one simple user-visible effect turn its parameters and input buffers into output?
Choose a small, self-contained effect (EQ, filter or delay sized), not an entire effect suite.

- [x] Match the selected catalogue ID and parameter metadata to code/data evidence, keeping resource
  declarations distinct from binary associations and runtime availability.
  One simple mono/stereo catalogue pair is corroborated by symbolic indices and native model records.
  A separately registered matching primitive is located; their composition link remains unproven.
- [ ] Trace the host/core entry, model creation, parameter-update path, processing schedule and sample kernel.
  Record buffer shapes, state, coefficient updates, bypass and sample-rate/block-size behavior where supported.
- [ ] Produce an evidence-linked feature map using existing annotations/workflows where sufficient:
  feature, module/slice identity, address, role, supporting references, confidence and unresolved links.
  Keep third-party inputs local; repository examples use owned inputs and generic descriptions.
- [ ] Fix only the highest-impact blockers on that path. Current candidates are an unresolved bounded ARM64
  parameter-routing jump table and incorrect/missing recovered signatures or mixed integer/float storage types.
  Diagnose the specific shape before choosing a recovery change; warnings remain visible until actually resolved.
  - [x] Bounded fatal-wrapper recognition prevents a real primitive-update function from absorbing adjacent code
    after its assertion wrapper. Re-tested through MCP; throwing imports, conditional/unknown transfers and
    resumable/system traps are excluded, and wrapper reads consume shared preparation budgets.
- [ ] For each fix, show the failing owned case, corrected result and repeated real investigation. Check the
  important arithmetic/control flow against assembly; use source-known fixtures for independent ground truth.

Done: a reader can follow one named effect from controls to sample processing, locate the relevant code in MCP,
and see exactly which associations remain uncertain. A primitive alone or a plausible decompilation is not enough.

#### Batch 3 / P0: transfer to an independent implementation before expanding scope

- [ ] Apply the same catalogue -> descriptor -> code workflow to a second plugin from a different developer that
  you are authorized to analyse. Do not add developer-specific conditions to make the case pass.
- [ ] Find a meaningful processing or parameter/state path, not just exports or a factory forwarding wrapper.
  If a candidate cannot be inspected statically, record the boundary and select another accessible candidate;
  no installer execution or security-setting changes.
- [ ] Compare manual handoffs, critical unresolved links and query cost against the starting investigation.
  Record regressions as well as gains; an explicit refusal is honest reporting, not transfer success.

Done: the improvements support a second independent implementation and produce another useful code map.
If they do not transfer, fix the demonstrated general limitation before starting another feature family.

### P1: confirm selected links at runtime (after the first static effect map)

- [x] (2026-12-28) Add bounded read-only stack-frame enumeration to the existing stop-token-pinned LLDB protocol and
  API/CLI/MCP; include thread/frame identity and qualified module/image/load addresses with explicit failures. Done:
  `list_frames` ([protocol](docs/lldb-query.md#stack-frames)). On an owned recursive program every frame agrees with
  LLDB's own.
- [ ] Replace the custom stack-walk script in the authorized disposable-host experiment with rampage queries.
- [ ] Observe one selected processing callback and one parameter/state path when safely reachable, then compare
  them with the static map. Keep registered, reachable and observed-execution claims separate.
- [ ] Preserve the stop identity and DATA-order evidence requirements; ARM64 order remains unknown without
  affirmative stop-bound evidence. No automatic launch/attach/resume/stepping/breakpoints/expressions/writes.

Done: an explicitly operator-stopped disposable host can confirm selected links through rampage alone,
without audio-device output, DAW/project changes or unsupported capture claims. This is not full flow coverage.

### Parallel track: efficient unknown-firmware/binary investigation

Decoder-provider implementation and static investigations can run independently from the plugin queue.
Shared API/CLI/MCP edits and builds remain coordinated; each parallel worker owns a disjoint file scope.

- [x] Initial read-only inventory found a raw update header, an updater label, plausible Thumb instructions
  and readable effect/preset names. Standard executable carving found no validated embedded image; this is
  partial visibility, not a recovered container, proven architecture or evidence of encryption.
- [x] Corroborate two compressed component extents and decode both in memory with explicit LZSS parameters:
  exact declared input consumption/output lengths and matching stored additive checksums; no payload files.
  Traceable initial-vector/startup evidence supports a local Thumb mapping, not a proven physical device map.
- [x] Reproduce the actual tool gap: unknown-file inspect/triage/strings and explicit-offset disassembly refuse
  before useful inspection because they require native executable headers. Zero carve candidates missed the
  proprietary components; it did not establish that the image was empty or encrypted.
- [x] First enabling slice: format-independent byte/ASCII-string triage on explicit file ranges, with offsets,
  bounded previews, fill/occupied-region summaries and range hashes; no native loader or extraction required.
  Done: `file_layout` / `binary layout` ([file layout](docs/file-layout.md)).
- [x] Second enabling slice: explicit raw-code windows with file range, address base, architecture, code mode
  and byte order supplied as analyst assertions. Use the existing decoder; no guessed executable layout or seeds.
  MCP and CLI expose bounded original-file windows; owned compiler/IT/literal/boundary cases and a real loader
  window passed. Unknown backward literals and prior out-of-window IT context remain explicit limitations.
- [ ] Use that raw Thumb view to corroborate the initial loader's decode loop, callers and component address
  fields, then follow one decoded startup/control path. Exact chip, field roles and full memory map remain open.
  - [x] Corroborate the ring start, flags, reference assembly and ring wrapping through MCP raw inspection.
- [x] Promote the corroborated codec experiment into an explicit internal decoder-provider interface with
  a built-in LZSS-4K variant, not a public SDK or triage-plugin ABI change. Shared API/CLI/MCP accept an explicit
  file range, codec, dictionary parameters and supplied output size, returning transient bytes/receipts only.
  Source-range/output hashes, consumed/trailing counts and decoded-offset previews remain separate from
  container authentication, source offsets and load addresses. No file publication or execution is supplied.
  Both real components reproduced the independent decoded hashes, exact input/output lengths and stored
  byte sums through the CLI; raw-code loading and the complete loader contract are still open.
- Static only: no updater/installer execution, flashing, emulator execution or security changes. Do not turn
  this into an automatic unpacker or a generic firmware framework before the first traced loader path.

### Embedded library signatures (2026-11-14)

Done: the bundled embedded firmware set (scheme 3; newlib/newlib-nano, libgcc, compiler-rt, FreeRTOS, STM32F4
HAL/LL; [signature corpus](docs/signature-corpus.md#embedded-firmware-set)) and Raw-project `identify_functions`.
Held-out GCC 14.3 firmware: 100% precision, 51% (M4F) and 31% (M0) recall. Open:

- [ ] Recall across compiler releases: newlib and FreeRTOS C code changes with every GCC major. GCC 10.3 and 11.3 are
  trained (2026-12-27: 706 of 959 names in GCC 11.3 firmware, 428 before). Open: GCC 14, which is the held-out release
  (its firmware is at 106 of 158 and 116 of 227; training on it needs another held-out one), older ones still in use
  (7, 9), and a fuzzy tier, if one ever passes its gate on firmware.
- [x] (2026-12-27) FreeRTOS signatures match only configurations laid out like a trained one; add CubeMX's default
  configuration and more ports (ARM_CM7, ARM_CM33_NTZ). Done with ST's 10.3.1 kernel and the CMSIS-RTOS2 wrapper: 696
  of 819 names in CubeMX programs (291 before), 419 of 590 on M7 and M33 (198), none wrong.
- [ ] More families: Zephyr's kernel and drivers (its firmware links picolibc, which is done), TI's SimpleLink
  drivers, and IAR/Keil runtime libraries (licences permitting). Done (2026-12-28): the Pico SDK (555 of 799 names in
  three programs, none wrong), Nordic's nrfx (665 of 889 in four, 483 before), NXP's MCUXpresso drivers (636 of 766 in
  three, 376 before; i.MX RT is trained, not measured), and picolibc (525 of 660 in three programs of Zephyr SDK 0.17,
  326 before; 337 of 432 in two built with GCC 13).
- [x] (2026-12-28) Assembly functions whose symbols have no size (112 of 341 in a Pico RP2040 program: its floating
  point, divider and memory routines) are never learned, since the signature sets take only functions a symbol table
  delimits. Done for the bundled set: `build.py` gives them sizes (Pico fixture: 169 names, 146 before). A user's own
  `build_signatures` still leaves them out.
- [ ] Try the embedded call graph's rule (a training sequence that a callee contradicts does not count while another
  one fits; 72 more names in 17 dev images, none wrong) on the host-library graph, gated on the flywheel corpus.
- [x] (2026-12-27) `build_signatures` still writes scheme 2, so a user's own Thumb firmware database keeps
  literal-pool addresses in its hashes; build scheme 3 for Thumb there (an additive output change). Done for all
  32-bit ARM, patterns included. Two programs sharing zlib and newlib (GCC 8.5): 106 of 210 shared functions named on
  M4F (92 before), 133 of 215 on M0 (118), none wrong and none lost.
- [x] (2026-12-27) Of those programs' shared functions, 69 (M4F) and 50 (M0) are not discovered in the stripped ELF
  (`__aeabi_f2d`, `__gedf2`, `__assert`, `__libc_fini_array`, `__fp_lock_all`), so no signature can name them: find
  why, starting from the calls that reach them. Found (2026-12-27, a program of the same shape: 87 of 280 missed on
  M4F, 72 of 298 on M0): a third on M4F were reached by one tail call only, fixed (62 left; over 129 stripped
  Debian ARM libraries 831 functions gained, 3 wrong, none lost). Of the rest nearly all are referenced by nothing
  or only by such functions (`fseek`, `strtof_l`): a search of the gaps between functions finds them (6 and 1 left;
  2,254 more in the libraries, about 5 wrong, none lost; no start in nine kinds of data appended to an image).
- [x] (2026-12-27) No hash scheme masks the address a `movw`/`movt` pair builds in Thumb code (clang writes one for
  every global on ARMv7, GCC for ARMv7-A and with `-mslow-flash-data`), so such a function matches only at the same
  data addresses. Done in scheme 3, which only the bundled embedded set used in a release: 414 of 414 functions of a
  clang program match in another layout (277 before).
- [x] (2026-12-28) A32 code is hashed with the addresses in its literal pools and `movw`/`movt` pairs, so it matches
  only at the same data addresses. Done in scheme 3, switch tables too: 218 of 296 newlib functions two programs share
  (191 before).
- [x] (2026-12-28) A database built from one program can name a function after its twin, where the program holds only
  one of the two: `fprintf` was named `fiprintf`, `gmtime` `localtime` (4 of 222 names on A32, 5 of 257 on Thumb).
  Done: it records the callees' names, and a name they contradict is withheld (`SignatureDb::contradicted`). In twelve
  pairs of programs 11 of 19 wrong names go, no right one; 6 of the other 8 were `counter++` named `vTaskSuspendAll`:
  a short body that calls nothing and loads a literal from behind its end no longer has a name (14 right ones lost).
  The bundled sets do not record callees: they are trained on whole libraries, twins included.
- [x] ELF discovery does not seed Cortex-M vector-table handlers (Raw projects do), so `xPortPendSVHandler` and
  friends stay unnamed in ELF firmware. Done: an M-profile ELF's table (vector section, or the lowest flash words,
  corroborated by Reset == entry) seeds its handlers. Open: report the ELF table's per-word evidence in
  `binary_info` as Raw does.

### Firmware gaps seen in an agent run on a Cortex-M image (2026-11-09, done 2026-11-12 except follow-ups)

An agent analysing a headerless ARM Thumb (Cortex-M) firmware image fell back to
`strings`/`xxd`, a Python wrapper around the rampage CLI for range disassembly, an entropy/0xFF-run map, and an
LZ parameter brute force. Each is a candidate MCP tool; one at a time, each needing its own design and go-ahead.
Verify first which of these the existing raw-window and decoder-provider slices above already cover.

- [x] **Firmware layout tool.** Regions, 0xFF/0x00 padding runs, per-block entropy (packed areas), string
  clusters and range hashes in one call. Extends the byte/ASCII triage slice above. Done: `file_layout` (MCP
  `core`) and `binary layout`, up to 64 MiB per call with capped lists and a continuation range, plus labelled
  Cortex-M vector-table candidate hints (evidence only; the Raw selector's `vector_table` does the seeding).
- [x] **Unknown-compression probe.** Try LZSS/LZ4/LZ77 variants and a bit-order/length-encoding sweep against a
  supplied or expected output size or an entropy drop, and return candidate decoder-provider parameters. Builds
  on the explicit LZSS-4K provider; the agent re-derived this by hand.
  Done: `probe_compression` (LZ4 block + 160 LZSS variants; confident only with an expected size). Open: ring fill
  byte often undecidable, deflate/LZMA/LZO/LZ4 frames, arch-aware output checks, a run on a real image.
- [x] **Cortex-M vector table and entry detection.** Reset/SP/handler candidates with evidence, so the first
  load needs no trial and error. Pairs with the ARM/Thumb Raw profile item under the benchmark follow-ups. Done:
  `raw.vector_table` seeds entry and handlers and reports each word's verdict in `binary_info`, with a labelled
  base-address suggestion it never applies.
- [x] **Raw ingest in one call.** Blob plus arch, mode and base address returns a ready project (see the
  ARM/Thumb Raw profile item), so agents need not read `cli-reference.md` and `sleigh-decoding.md` to learn it.
  Done: `"raw":{"profile":"cortex-m","offset":0,"length":N,"base_address":...,"vector_table":true}` on any
  raw-capable tool; the server instructions and headerless-file guidance show it.
- [x] **Range disassembly to text**, native in `inspect_raw_code`, replacing wrapper scripts. Done through the
  Cortex-M Raw Project instead: `disassemble` with `raw`, `count` up to 1000 and `view: "code"` pages over the whole
  image (tested end to end on the owned fixture).
- [x] **Thumb-2 MSR decode bug.** `msr basepri, r0` (`80 f3 11 88`) decoded as invalid, stopping discovery and
  `inspect_raw_code`. Done for the Cortex-M Raw profile, the documented path for Cortex-M code: M-profile
  decoding adds hand-written `MRS`/`MSR` encodings (UNPREDICTABLE forms refused) and makes A-profile-only
  instructions (BLX to A32, Advanced SIMD, SETEND, ERET, ...) UNDEFINED, llvm-mc-checked. `inspect_raw_code`
  `thumb` stays A-profile and its docs point Cortex-M users at the Raw profile.
- [x] **Tail-call splits without symbols.** A function first reached by a tail call (`b.w f`) before its own
  call is seen splits at internal join points: 1,773 of 6,030 starts on a generated 1 MiB Cortex-M image, the same
  on its stripped ELF. Discovery should drop the caller's stale exploration once `f` becomes a function. Done: callers are re-explored
  once a later start appears, before shared tails are counted (generated 6,000-function image: 8,234 → 6,002
  starts, exact; other binaries unchanged). Still open: a function reached only by one tail call stays in its
  caller, except on 32-bit ARM (2026-12-27).
- [x] **Multi-stage images.** Load a decoded bootloader payload as a second region at its RAM base, linked to the
  source range. Overlaps the dump-as-linked-target idea in the malware-analysis track.
  Done as `raw.regions` (file-range, decoded or unbacked code/data/ram regions) plus `format` `ihex`/`srec`.
  Open: HEX run addresses, regions from a second file, vector/pointer-table scans beyond the primary region.
- [x] **Function discovery from pointer tables.** Discovery seeds only the entry point. Seed from tables of code
  pointers, with evidence per seed, so a raw image needs no hand-built symbol list (the Cortex-M vector table
  is done through `raw.vector_table`). Done: opt-in `raw.pointer_tables` (needs two strong targets per table;
  fixture 17/17 precision, 17/18 recall). Leaf-only tables are refused; adjacent tables report as one run.
- [x] **Decompiler accuracy on a raw Thumb image:**
  - a `bl` checksum call dropped its length argument (a stale `r1` from earlier code);
  - a shift-and-mask rendered as `&0xfff << 4`, which hid the real operation; compare against the disassembly
    on an owned case before changing anything;
  - literal-pool addresses showed as unnamed `iRam…`/`pxRam…` variables, so name or annotate them.
  Done for Cortex-M Raw images: pool folding, region names, IPRA-aware callee effects and parameter-only callee
  prototypes; the shift-and-mask is correct Ghidra output (documented). Open: `--exact-entry` path, other
  architectures, pool constants printed as numbers, callees whose return is used still print `void`.
- [x] **Performance at about 5k symbols.** Listing 5,182 seeded symbols took about 22 seconds, and `xrefs --to`
  ran past 2 minutes on the same image. Profile both and fix the slow path (likely a scan per query rather than
  an index). Done: the slow path was a full-image hash per xref row (binding check); now once per query. The
  22 s listing did not reproduce on the Cortex-M profile; re-time the original Sleigh workflow. Open: one image
  hash per call remains (cache the raw identity in `rampage-loaders`). Done 2026-11-13: hashed once per open.
- [x] **Container recognition.** Triage and `carve` do not flag a proprietary compressed container, i.e. a
  header with load address, sizes and a byte-sum around an LZSS stream. Report "header-checked
  compressed-component candidate" with extents, so the compression probe has a starting range.
  Done as the `file_layout` hint `compressed_component_candidate` (size + byte-sum/CRC-32 or packed payload at a
  boundary with a decoded-size word); triage and `carve` unchanged.
- [x] **MCP tools in subagent sessions.** The agent had no rampage MCP tools and fell back to the CLI. Find out
  why (server config, permissions or startup), and document how to expose them to agents. Done: configuration, not
  a server fault. On the machine that ran it, `rampage` was neither installed on `PATH` nor registered at any
  Claude Code scope, so no session there could start the server.
  [MCP](docs/mcp.md#agents-subagents-and-scripted-sessions) now covers scope, subagent `tools` lists, `claude -p`
  flags and startup checks.

### Execution rules for speed

- One active slice per independent track; shared-file edits and the central build queue stay serialized.
  Each batch ends with a usable investigation result and a short next blocker.
- Use MCP first. Scripts are for genuinely necessary host/process coordination, not routine JSON consumption.
- Timebox an unproductive investigation to 60-90 minutes; record the exact missing evidence or failing query,
  then choose the smallest enabling fix or another accessible target rather than expanding the framework.
- Run changed-area regressions and a real before/after first; expand validation for the touched consumers
  before publication. Use shared `target/`, two build jobs and the existing low-debug/non-incremental profiles.
  Review nontrivial diffs independently; retain timeout/failure limits instead of reporting an unearned pass.
- Keep commercial binaries, payloads, extracted code, captures and secrets out of git. Commit only generic
  implementation, owned fixtures and generic documentation. No release tags or CI dispatch for ordinary work.
- Defer general resource-import frameworks, broad C++ reconstruction, new component-plugin infrastructure,
  raw-firmware support and UI expansion unless the active investigation demonstrates they are the next blocker.

## IDA/Ghidra gap-closing wave 1 (done earlier)

Done items and notes are archived in [todo-archive.md](docs/plans/todo-archive.md#idaghidra-gap-closing-wave-1-done-earlier).

### Pending follow-ups from this wave

Done items and notes are archived in [todo-archive.md](docs/plans/todo-archive.md#pending-follow-ups-from-this-wave).

- [x] (2026-12-28) MIPS signatures: mask `lui`/`addiu` HI/LO address pairs. Done in hash scheme 3, by dataflow (a
  linked program has no relocations to gate it): a `lui` is masked only with the instruction that completes it,
  followed over branches and dropped at calls; numbers (`ori`) and KSEG1 device registers are kept. Fixtures:
  `linked-mips*`, `libmips.a`. OpenWrt musl programs: 81-93 of 235 shared functions named before, 120-140 now, none
  lost; `sprintf` is still named `sscanf` where the reference has no `vsprintf`. Across two OpenWrt releases, 63 of
  232.
- [x] (2026-12-28) MIPS discovery ran a function on into the one its `j` tail call goes to: in a stripped static musl
  program 65 of 263 functions were not found and `cos` spanned 912 bytes for 272. Done: `tail_starts` and `gap_starts`
  read MIPS32, and the Thumb far-`bl` rule no longer takes a `jal` for a jump. 3-14 missed of about 250 in six
  programs, 9-20 of 2,061 in OpenWrt's `libc.so`, no false start inside a function. Left: a leaf behind its caller's
  own return (`wctomb`/`wcrtomb`), chains that jump backwards to one nobody has found (`strtod`/`strtox`).
- [x] (2026-12-28) Linux system calls had no effects in the C: the number or the first argument read as the result, a
  buffer the kernel fills kept its old value, and `exit_group` returned. Done on x86, x86-64, ARM, AArch64, MIPS o32
  and n64, PowerPC and RISC-V: `system_calls.rs` finds the calls and their numbers, `JumpSleigh` emits each as a call
  with a prototype model of the kernel's registers. Checked by eye on 14 to 22 wrappers of a static musl program for
  each of eleven targets. Left, in need of a sample: MIPS n32, ARM's old ABI, SPARC and s390x, `call *_dl_sysinfo` in
  static 32-bit glibc programs.
- [x] (2026-12-28) AArch64 programs without unwind tables: `tail_starts` and `gap_starts` read AArch64 through an
  `EntryFrame` of its own. A static musl program: 109 of 110 functions, 12 before. Checking it on unoptimised code
  showed 1,230 (ARM) and 3,620 (MIPS) false starts in a C++ program, from offsets taken for code pointers, and some 60
  of these passes, from jumps to the next instruction. Fixed: `offset_site`, `loaded_base`, `.eh_frame` ranges in
  `unwind_ranges`, and entries that close or write to a frame they have not opened are none.
- [x] (2026-12-28) x86-64 and i386 ELF programs without unwind tables: `X86Entry` reads 64-bit code (System V: aligned
  calls, saved registers) and serves `tail_starts` and `gap_starts`. A static musl program: 98 of 98 and 95 of 100, 92
  and 12 before. Every function it adds to the repository's fixtures was checked by eye.
- [x] (2026-12-28) The same for 64-bit MIPS, RISC-V and 32-bit PowerPC (`entry_frame/{riscv,ppc}.rs`): 114 of 116, 170
  of 175 and 101 of 101 functions of static musl programs, 0, 153 and 14 before. musl's 64-bit MIPS `_start` leads to
  `_start_c`; a function that loops on a system call never returns (`loops_on_system_call`); and `gap_starts` reads
  past what a compiler left behind a call that never returns.
- [x] (2026-12-28) PowerPC64 (ELFv2): calls go to a function's local entry, 8 bytes in, which was listed as a function
  of its own. `ppc64.rs` finds the first entries, `Target::local_entries` maps calls to them, and the decompiler gets r2
  and r12 at entry, r2 after `ld r2, 24(r1)`, and the names of the linker's import stubs (`ppc64_stub_names`).
- [x] (2026-12-28) Results that a function's own code does not show: `decompile/used_results.rs` reads what callers do
  with the first and the second result register after the call. 33 of 1,200 functions of `tmux`, 15 of 150 of an OpenWrt
  program and 30 of 250 of an ARM C++ one read as `void` and return a value. Left: Windows x64; and a width of 4 bytes
  in unoptimised code that writes `al` before its last call.
- [x] (2026-12-28) MIPS: `$zero` as a base reads as 0, and the offset table of a statically linked program is constant.
  Left: a switch whose table's page is kept on the stack (`printf_core` of musl for MIPS64 at -O2).
- [x] (2026-12-28) Apple ARM64 calls with a format string: their arguments on the stack (`deriveFormatInputs`). Left:
  variadic functions without a format string (`open`'s mode, `execl`, `objc_msgSend` with a list), a format from
  `gettext`, doubles typed as such, and calls in code the compiler moved into a shared `OUTLINED_FUNCTION`.
- [x] (2026-12-31) Format strings elsewhere: x86, x86-64, ARM64, 32-bit ARM and MIPS o32 (`deriveSlotInputs`), with
  prototypes for the `_FORTIFY_SOURCE` functions. In Debian's `xz`, `gzip` and `bc` 670 of 681 calls show what the
  format asks for. Left: the 11 others (`"%-*s %s"` on ARM, a float among them on MIPS),
  `long double`, 32-bit iOS (doubles are not aligned there). Windows needs nothing: the convention gets a test program right.
- [x] (2026-12-31) The same on MIPS n64, RISC-V and 64-bit PowerPC. Found on the way: `fmv.x.d`/`fmv.x.w` read the wrong
  place (`MoveEmit`; a bug in Ghidra's specification), a call that becomes direct late lost its optional arguments, and
  ELFv2's stack arguments were taken to start at 112. In Debian's `xz`, `gzip`
  and `bc` 406 of 412 calls have what the format asks for, before 299 of 368. ELFv1 has no fixture.
- [x] (2026-12-31) 64-bit PowerPC: code with VSX instructions (`mffprd`), which compilers emit for POWER8, the least that
  little-endian systems run on, ended in `halt_baddata`. Little-endian code is read with Ghidra's `A2ALT` variant. Left:
  POWER8 code for big-endian systems, which the default variant still reads, as older processors differ.
- [x] (2026-12-31) The import stubs LLD writes for MIPS programs that are not position-independent had their name on the header
  before them, so their callers called `sub_...`. Not tried: GNU ld's and 64-bit ones, which have the same shape.
- [x] (2027-01-01) A function that ends with a call through a pointer (`object->table->destroy(object)`) said "Could not
  recover jumptable" and "Treating indirect jump as call", which hid the switches that are lost in truth. Where the
  stack is as on entry and the target is a pointer as loaded or passed, `NameVariables` (`extensions.hh`) takes both
  away. Left, with the warning: calls through an array of pointers by index, which look like a switch; the first
  entry of a PLT; import stubs of 32-bit PowerPC that reach their slot through `r30`.
- [x] (2026-12-31) PowerPC64: ELFv1 function descriptors (`ppc64::descriptors`) and import stubs, on Debian's `ppc64` port.
  Left: relocatable objects, whose `.opd` is not read, and references to a function through its descriptor.
- [x] (2026-12-31) SPARC and m68k: discovery stopped at the entry code. Effective addresses (`m68k.rs`), the offset
  table register (`Tracker::table_register`, `step_m68k`), switches (`switches.rs`, once MIPS's alone), pointers in
  relocated data, format strings, and SPARC's window simulation folded (`WindowEmit`). Of 251 format calls in Debian's
  `bc`, `gzip` and `xz` for SPARC 211 have what the format asks for, on m68k 157 of 173. Left: stack arguments in
  functions with `alloca` (`bc`'s parser) and in `xz`'s lists; GOT words a SPARC file leaves zero (`R_SPARC_RELATIVE`)
  in discovery.
- [x] (2026-12-31) Switches on PowerPC and RISC-V in discovery (`powerpc_switch_op`, `riscv_switch_op`), 32-bit
  PowerPC's table of addresses through `r30` (`Tracker::table_base`, `powerpc_address_tables`), and the search of gaps
  past switches and past `nop` behind calls (`gap_starts::Reader::resume`). Left: some 24 KB of OpenWrt's `busybox`
  that a function the search cannot judge hides, tables of assembly in `libcrypto` read as a dozen functions, functions
  that a conditional branch tail-calls.
- [x] (2026-12-31) SPARC and m68k once more: the search of gaps (`tail_starts::applies`), byte comparisons
  (`Op::LowByte`, `Op::SetLowByteBelow`), constants of earlier blocks in the address tracker (`Disassembler::assume`),
  SPARC imports that never return in the decompiler, and no facts past such calls (`Joins::noreturn_calls`). Of
  `bc`, `gzip` and `xz` some 2% of the code is left over, tables among it. A byte compared in memory
  (`cmpi.b #32, (a2)`) is followed since 2027-01-01 (`m68k::BYTE_AT`).
- [x] (2026-12-31) The decompiler gets every switch discovery followed (`WorkerOperation::SwitchCases`, before only
  those with a hidden bound), and masks bound an index (`Op::LowBits`). Tables GCC writes no comparison
  for, as it knows the range from what is assigned (`li t4, 7`, three in `lrzip` for RISC-V), since 2027-01-01
  (`switches::few_values`).
- [x] (2026-12-31) Switches on 64-bit MIPS in discovery, with table addresses and indexes in the stack frame
  (`switches::stack_slot`), and bytes with a case for each value (`Known::Byte`), there and on PowerPC.
- [x] (2027-01-01) The dispatches left in `patch` for MIPS: a signed byte as the index (`Known::SignedByte`), a compared
  register that counted as written (`written_registers`), and two comparisons of one index (`switches::meet`).
- [x] (2026-12-31) MIPS: a call through `$t9` in a block where paths join, each of which loaded the same import (`exit`
  in `xz`'s `tuklib_exit`), stayed an indirect call in discovery, so the function was not known to never return and its
  callers' C ran on into the function behind them (`joined_switches::Proven::Target`). The decompiler, too, learned
  that a call goes to an import that never returns only after it had followed the code behind (`FinalCalls`). On other
  architectures hardly any call is of that kind but on m68k (2027-01-01: `jsr (a2)`, 134 in `gzip`; the constants of
  its address registers cross blocks and calls, as those of every callee-saved register do now).
- [x] (2026-12-31) Switches on s390x in discovery (`s390x_switch_op`): 27% more of Debian's `bc`. There is no
  specification to decompile it with.
- [ ] PowerPC64 leftovers: images with several tables of contents,
  Power10's prefixed instructions (`pld`, `@notoc` calls and their stubs).
- [ ] Functions nothing refers to in Windows programs, where jump tables and exception handlers lie among the code (2%
  of the functions of an x86 one).
- [x] (2026-12-31) 32-bit PowerPC: a `bl` to the next instruction whose `mflr` came more than four instructions later
  counted as a call, which split musl's `printf_core` in two, with Clang 18 at -O1, -O2 and -Os (21 to 24 in between).
- [x] (2026-12-31) 32-bit PowerPC: import stubs among the code (`ppc32_stubs.rs`), and constants and `.got2` words fold.
  Stubs for `r30` set by a call into the offset table (`bl _GLOBAL_OFFSET_TABLE_@local-4`, the old BSS-PLT) are not tried.
- [x] (2026-12-31) PowerPC: `isel` (`JumpSleigh::select`), and no functions behind `DT_FINI` in files without section
  headers (`Binary::code_ends_after`). The single-instruction decoder (`sleigh_decode.rs`) still lacks `isel`.
- [x] (2026-12-31) 32-bit PowerPC: format strings (`ArgumentSlots`: floats apart, 8 bytes in even pairs; a second try with
  floats in core registers for soft-float code), and LLD's stub symbols (`00000000.plt_pic32.printf`) read as `printf@plt`.
  Left: a call with eight `%s` whose stack arguments the model does not see, in OpenWrt's `busybox`.
- [x] (2026-12-31) 32-bit PowerPC: musl's `_start` calls over a data word (`bl 1f; .long ...; 1: mflr`): a jump now.
- [x] (2027-01-01) Rare false starts on ARM: an address that conditional code changes (`add r2, pc, #N; addeq r2, r2,
  #4; vldr s0, [r2]`), and a conditional load of an offset (`ldrne`, then `addne r0, pc, r0`; `flow::Perhaps`).
- [x] (2027-01-01) m68k: switches whose table's address lies in a data register, loaded from the offset table blocks
  before (`m68k::loaded_data_register`; `step_m68k` takes a base of an earlier block where it leads to a filled entry).
- [x] (2027-01-01) MIPS lazy-binding stubs ran on through the stubs behind them in C (`WorkerOperation::SlotJumps`).
- [x] (2027-01-01) Writes of globals before or in an endless loop were missing from the C
  (`Heritage::guardEndlessLoops`).
- [x] (2027-01-01) Functions that end in a call of one that only loops failed to decompile ("Unavailable instruction"):
  a call with no code behind it is evidence that its callee never returns (`Exits::pool_callees`).
- [ ] The same where the callee ends in the system call `exit` with nothing behind it (`quit` in the `system-calls-*`
  fixtures): discovery does not read the call's number. 15 of 39 functions of the fixtures still fail.
- [x] (2027-01-01) RISC-V: calls through a slot that holds a function of the program itself (`Binary::read_got` takes
  the values of relocations; `through_register` knows `c.jr` and `c.jalr`).
- [x] (2027-01-01) ARM, AArch64 and RISC-V: variables reached through the offset table show in C, not the table's word
  (`offset_table_operations`).
- [x] (2027-01-01) The address of a named global shows as `&name` (`Printer::pushConstant`), not as a number.
- [ ] The address of a field or element of a named global, `&pair.b`, still shows as a number, as do those of globals
  without a name (60 to 180 in each stripped `gzip`).
- [x] (2027-01-02) Calls of functions an object file leaves undefined had no arguments: the jump to itself in the slot of
  each was taken for its code (`missingCode`).
- [x] (2027-01-02) Measured and left as it is: an argument that the caller also stores through is left out where no later
  argument follows (`counter = 4; f(3, &counter)` shows `f(3)`). Keeping every such address made none of 47,727 calls
  right and 36 wrong, with Lua, Mbed TLS and zlib built by GCC 14 and clang 19 for ARM64, ARM, Thumb and RISC-V, one
  object per file, calls between files compared with the declared number of parameters. GCC leaves addresses it stored
  through in the argument registers (`f(x, pxVar4)`).
- [ ] What mostly leaves arguments out in those calls (4,542 of them): the caller passes its own parameters on in the
  registers they came in (`luaL_len(L, i)` calls `lua_len()`), and nothing at the call tells. About 4 in 10 are the
  first call of their function. Other calls of the same function may tell how many it takes.
- [ ] Ghidra's "Heritage AFTER dead removal" shows in 4 more of about 3,900 functions since then. It starts the analysis
  over once for such a variable; the C of those four lost nothing. Starting over twice may remove the note.
- [ ] Rare false starts left on ARM: round numbers that name code (0x80000).
- [x] Verify the MSVC RTTI path against a real PE. Done 2026-11-12 on owned clang-cl x86/x64 fixtures with PDB truth
  (`tests/fixtures/msvc-cpp`): RTTI already correct; vftables, `__CxxFrameHandler3` EH tables and PDB names added.
- [ ] MSVC follow-ups, most valuable first (x64 `__CxxFrameHandler4` done 2026-12-05, see item 6): PDB types; virtual
  calls through virtual bases or vftables stored by a constructor in the caller; fold catch-resume points back into
  parents on x86 too (no unwind ranges there), where `cl.exe`'s inline catch blocks are also unverified. Done
  2026-12-27: x86 SEH scope tables (`_except_handler3/4`), ARM64 `.pdata` starts, C++ and SEH tables and vftables,
  static `__C_specific_handler`, and catch-resume points on x64 and ARM64. Done 2026-11-13: virtual call → vftable
  slot in decompilation, paged `rtti_classes` with base-only rows, `/OPT:ICF` in debug-type import.
- [ ] C++ class LAYOUT reconstruction (fields/sizes), building on the RTTI name/hierarchy recovery now in place.

## Heuristic-database layer (pluggable detection DBs)

Done items and notes are archived in [todo-archive.md](docs/plans/todo-archive.md#heuristic-database-layer-pluggable-detection-dbs).

- [x] A real packed fixture: UPX-packed ELF and PE in `tests/fixtures/packed/` (2026-11-13).
- [x] Detect It Easy signatures imported (544, exact conversions only). Open: an alias table to merge DIE and rampage
  names (e.g. "MSVC" vs "Microsoft Visual C/C++"); DIE's UPX scripts (helpers/loops) are not converted, and UPX-packed
  ELF is not detected yet; a Linux userland false-positive sweep.
- [ ] Later DB kinds: Ghidra FidDb import (Apache, library-function ID, format conversion); ClamAV `.ndb/.ldb`
  as a user-supplied runtime input (GPL data -- never bundled); richer capa features once disasm extraction lands.

## Heuristic flywheel (propose -> measure -> gate -> promote)

Done items and notes are archived in [todo-archive.md](docs/plans/todo-archive.md#heuristic-flywheel-propose---measure---gate---promote).

- [ ] Additional bound/comparison forms (including `BC.cond`) and broader compiled scheduling acceptance.
- [x] (2026-12-28) Masking for 32-bit ARM literal pools: Thumb's and A32's are masked in scheme 3 (MIPS `lui`/`addiu`
  pairs have their entry under "Pending follow-ups from this wave").
- [ ] Tool-ID remaining: Zig on stripped builds and PEs, Clang on Mach-O/PE (no producer record), the whole-file
  "rustc version" rule (tentative; scope or drop), real NSIS/Inno Setup installer fixtures, a Zig-language Mach-O
  fixture.
- [ ] PDB-backed type truth and automated proposal/gate/promote stages with held-out provenance and rollback.

## Ideas from adjacent projects (REA, Ghidra-MCP)

### REA gap-closing wave 1 (2026-10-29)

Done items and notes are archived in [todo-archive.md](docs/plans/todo-archive.md#rea-gap-closing-wave-1-2026-10-29).

- [x] (2026-12-27) Annotation log compaction: a write that would pass a limit compacts the log first and keeps the old
  one in `<log>.history` (`annotations/compact.rs`). It also closes the gap of a log whose checked state was cleared.
- [ ] A log still holds at most about 7,000 current annotations, as every 1.x reader stops at 8,192 lines. Library
  names cost two each (name and identity), so a large firmware image can reach that. More needs a log format that
  older readers refuse, or several edits to a line.
- [ ] Ledger: deleting entries, clearing optional fields, appending evidence on update.

- [ ] APK (JADX) and Electron unpacking are lower-priority follow-ons; carving is not archive extraction.
- [ ] .NET external or assembly-qualified enums, symbolic enum-attribute names, resource payloads,
  and comparison of `dotnet_il` with ildasm/ILSpy once available. Metadata bindings do not establish accessor behavior.
- [ ] Per-path pointer-comparison offsets. Nontrivial image selection
  does not load embedded snapshot JSON; pointer-peer flags alone would not establish usable support.

## Plugin system (later)

Done items and notes are archived in [todo-archive.md](docs/plans/todo-archive.md#plugin-system-later).

- [ ] WASM component plugins (wasmtime is already a dependency via yara-x): sandboxed, language-agnostic code for
  detectors, format loaders and workflows behind a WIT interface; bytes plus read-only analysis queries in,
  findings out. The output schema enforces the evidence/confidence/limitations contract.
  The bounded triage-component milestone below implements the first explicit executable lane and genuine guest
  composition, not general detector/loader plugins, automatic discovery, or a stable public SDK. Static builtin
  registries remain separate. Broader capabilities and module migration require independent acceptance.

### Experimental triage component milestone

Done items and notes are archived in [todo-archive.md](docs/plans/todo-archive.md#experimental-triage-component-milestone).

- [ ] Linux component gate is wired but not locally executed; cancellation inside compilation and uninstrumented
  guest-cancellation latency,
  broader source loading and component grammar, other workflow migrations, MCP/UI providers and a stable SDK
  remain unearned. The follow-up below adds opt-in installation and an instrumented activation checkpoint.

## Decompiler: embedded Ghidra (the decompilation path)

Done items and notes are archived in [todo-archive.md](docs/plans/todo-archive.md#decompiler-embedded-ghidra-the-decompilation-path).

- [ ] C++ class recovery: typed vtables/RTTI and `this` pointers in the decompiler. The embedded library reads
  types from C declarations or XML, not Ghidra `.gdt` archives, so this needs a header/type pipeline, not a
  `.gdt` import. Larger, separate effort.
- [ ] Richer automatic `main`/entry signature recovery without debug metadata.

### Integration acceptance order

Done items and notes are archived in [todo-archive.md](docs/plans/todo-archive.md#integration-acceptance-order).

3. [x] Compiler ABI selection: PE Windows and Darwin PowerPC defaults, explicit API/CLI overrides, strict
   compiler-ID/data-model validation and target-sized runtime declarations. Reviewed coverage includes
   ILP32/LP64/LLP64, Windows x86 cdecl, clangwindows aliases and all 13 bundled processor targets.
   - [x] ARM BE8 mixed instruction/data endian selection, preserved by compiler overrides.
   - [x] Darwin ARM64 fixed stack packing and explicit variadic slot allocator/compiler model.
   - [x] OS/library-specific typedefs: off_t/time_t/mode_t/pid_t prototypes sized by width placeholders, with the
     POSIX I/O and time functions that use them (documented 32-bit Linux off_t and 32-bit Darwin time_t edges).
    - [x] Declared Darwin ARM64 narrow integer input extension to 32 bits, preserving unknown upper bits and
      existing return rules. Owned compiled/recompiled C covers 58 comparisons; input-window controls include
      cloned models, packing, promotions and conservative malformed-spec refusals.
    - [ ] Remaining ABI-specific work: general Darwin ARM64 variadic call recovery and broader ABI/call correctness.
5. [x] Portable specification packaging and supervised resource/cancellation integration,
   including allocation-failure containment at the C ABI. This is not an OS sandbox or native memory-safety proof.
   - [x] Embed specifications, versioned verified cache and relocated executable regression without Ghidra.
   - [x] Bound text/token output; contain standard exceptions during decompilation.
   - [x] Opt-in supervised worker with wall-clock cancellation, bounded concurrent pipe I/O and memory enforcement
     (Linux hard limits; macOS sampled RSS), API/CLI/session integration without native fallback.
   - [x] Packaged sessions automatically select a sibling worker; install script ships worker and CLI together.
   - [x] Complete C ABI exception containment with allocation-free fallback and poisoned-state handling.
   - [ ] Other supervisor platforms and native upstream memory-safety remediation.
6. [ ] Persistent user types/signatures/calling conventions and typed globals, then debug-type imports and
   class recovery.
   - [x] Validated persistent signatures and type declarations, API/MCP tools and shared-log dependency checks.
   - [x] Validated persistent typed globals with complete mapped-data storage and dependency checks.
   - [x] Bounded embedded-DWARF scalar/pointer signature preview/import with non-overwriting application.
    - [x] Bounded named Itanium vtable/RTTI/code-slot class evidence; no asserted object layouts.
    - [x] Bounded read-only verification of parsed flat-struct layouts and ordered worker assertions for x86-64 GCC;
      independent compiled size/alignment/offset and field-use gates. Assertions are ephemeral, not debug imports.
    - [x] Separate checked embedded-DWARF flat-struct pointer import: explicit producer struct alignment, bounded
      C metadata, identity-qualified types, persistent assertions, frozen consent and one atomic dependency batch.
   - [ ] Exact aggregate/debug-layout import, external PDB/dSYM support and automatic class-layout recovery.
8. [ ] Versioned differential benchmarks: precision/recall, thunks, signatures/calls/strings/switches, warnings,
   coverage and time/memory across stripped/symbolized compiler/optimization/ABI corpora.
   - [x] Discovery precision/recall and installed Ghidra version instead of a hard-coded version.
   - [x] Versioned bounded corpus runner with explicit signature/call/string/switch assertions, failure coverage,
     timing and resource diagnostics; not an equivalence score.
   - [ ] Matched-setting differential decompilation corpus and coverage/runtime/memory metrics.

**This supersedes the hand-written "Deep ARM64 track" below as the route to decompiled output.** That native
IR/SSA/pseudocode work stays as complementary, evidence-bounded diagnostics (and feeds the function list the
decompiler works from); it is no longer the path to source recovery, so it is not worth hand-reimplementing what
Ghidra already provides (types, structuring, FP/SIMD, every architecture). Keep only the parts that improve
rampage's own discovery and CFG, which the decompiler depends on.

## Superseded sections (archived 2026-11-20)

"Current status (native analysis track)", "Deep ARM64 track and remaining work" and "General-purpose
reverse-engineering roadmap" moved whole to
[todo-archive.md](docs/plans/todo-archive.md#superseded-sections-archived-2026-11-20) with their 36 open boxes.
The embedded Ghidra decompiler, the parity roadmap and the debugger plan replaced them, as the sections
themselves said. Items from them that are still wanted are tracked where they now belong: Windows debugger live
acceptance (status above), object files and class layout (the agreed queue), runtime capture follow-ups
(`docs/plans/2026-10-29-debugger-control.md`).
