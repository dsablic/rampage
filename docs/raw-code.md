# Raw code

Headerless code (a flash dump, a decoded firmware image, a ROM) has no file header saying where it loads, what
processor runs it or where it starts. rampage reads it in two ways:

- a **Raw project**: the `raw` selector, accepted by the Raw-capable tools, maps the bytes at an asserted base
  address with a processor profile, and discovery, decompilation, strings, patches and the rest run as on an
  ordinary binary;
- a **raw-code window**: `inspect_raw_code` decodes a few instructions of x86, x64, ARM or AArch64 linearly, with
  no functions or references ([below](#raw-code-windows)).

This page is the workflow for Raw projects. The field-by-field reference is [Raw projects in MCP](mcp.md#raw-projects),
the processor profiles are in [Sleigh decoding](sleigh-decoding.md#ordinary-raw-projects) and the Cortex-M
specifics in [the Cortex-M profile](sleigh-decoding.md#cortex-m-profile). For a whole vendor update file, start
with [the firmware walkthrough](firmware-walkthrough.md).

## Open a Raw project

Pass `raw` instead of a native image: `profile` (a Raw language ID or an alias such as `cortex-m4`, `msp430` or
`avr`), `offset` and `length` (the bytes in the file) and `base_address`. For Cortex-M firmware add
`"vector_table": true` to read the vector table at the base: Reset becomes the entry and the other handlers seeds.
The table is refused as a whole, with `raw.vector_table.refused_reason`, when its Reset word is no Thumb address in
the code, or when its initial SP lies outside RAM (0x10000000 to 0x40000000, or a `ram` region you map) and fewer
than two other handlers check out: an image that starts with code (many decoded updates do) is then not misread,
and you open it with `entry` instead; `binary_info` warns, and `list_functions` says in `next`, when a refused table
leaves the project without an entry. A table with an SP in external SDRAM is kept, its SP word flagged
`sp_outside_ram`; map that RAM as a `ram` region to accept it.

When the words at the base are no reset table, `true` looks further in. An i.MX RT boot header is read first: a
FlexSPI configuration block (`FCFB` at the base or 0x400) and an IVT at 0x1000 (tag 0xd1, version 0x4x), whose
entry is the Reset handler and whose boot data gives the image's start and length. Then the first 64 KiB are
searched for a reset table: an initial SP in RAM, a Reset handler in the image, and either Reset equal to the
IVT's entry (at any word: firmware may copy its table before setting VTOR) or, as VTOR requires, 128-byte aligned
with the reserved slots 7 to 10 empty (0 or erased) and more than three handlers in the image, so a struct of
function pointers in data is not taken for one. The one with Reset equal to the entry, then the most handlers,
then the lowest address, is used. `raw.vector_table.address` is where it was found and
`raw.vector_table.located` says how (the boot header's facts, and what the base's words were). With no table
found, an i.MX RT IVT's entry still becomes the entry. A `vector_table` given as an address is read there only.

On an image read with the Cortex-M profile, the straight-line code at the entry (to the first unconditional branch
or return, at most 64 instructions) is checked for instructions only A/R-profile processors have: MRC/MCR to CP15,
CPS with a mode, SRS, RFE, banked-register MRS/MSR, ERET, SMC and the like. `binary_info` then warns that the image
looks like Cortex-A/R code: A32 (ARM-state) code opens with the `arm` profile; A-profile Thumb-2 code has no Raw
profile, and `inspect_raw_code` (arch `arm`, mode `thumb`) reads it.

An accepted table's initial SP also sizes the SRAM: from the start of the 16 MiB block holding the SP (0x20000000
on an STM32) up to the SP is mapped as unbacked, writable RAM wherever no other region maps it, so `.bss`, the
heap and the stack are memory the analysis knows. Those regions report `source: {"type": "initial_sp",
"initial_sp": ...}`. On an STM32F0 with an SP of 0x20002000 the 8 KiB of SRAM is mapped around the data the reset
code copies. Nothing is added when a `ram` region you map holds the stack top, or when the span is over 4 MiB. The
gaps take region slots (16 in all), the one under the SP first; any past that stay unmapped. A part whose RAM does
not start at its block (an i.MX RT with its SP in OCRAM at 0x20200000) gets the hole below mapped too, harmlessly:
those regions hold no bytes.

```json
{
  "path": "tests/fixtures/firmware/raw-cortex-m.bin",
  "raw": { "profile": "cortex-m3", "offset": 0, "length": 800, "base_address": "0x8000000", "vector_table": true }
}
```

Start with `binary_info`, which reports the interpretation under `raw` (regions, vector table, pointer tables,
startup copies, the base check), then `list_functions` and `decompile`. Use `"view": "summary"` when the full
report is large: `raw` lists keep their first rows with counts. The session keeps the project, with its
annotations, for that exact interpretation. Over MCP, once it is the only binary the connection has opened, later
calls may leave out `path` and `raw` (or give the path alone) and reach the same project; with more than one open,
repeat the `raw` object (see [the session target](mcp.md#inputs-paging-and-decompiler-tokens)). The CLI takes the same object as
`--raw-json` ([CLI reference](cli-reference.md#raw-projects)).

Only MSP430, AVR8, Cortex-M, MIPS32 and Xtensa decompile; the other Sleigh profiles disassemble. On Cortex-M, `decompile` with
`"exact_entry": true` decompiles from an address you assert (an odd address is read as the Thumb code at the even
one, with a `note`), discovered or not, with its context
counts and omissions; plain `decompile` also takes any code address. Multiple regions, decoded
regions and scatter-load are Cortex-M only, except a decoded primary region, which any profile takes, and further
regions, which A32, MIPS32 and Xtensa take too; pointer tables are for both ARM profiles. A constant pointing at a
NUL-terminated string the code references (two characters or more, in read-only memory) reads as the literal in
decompiled C, `f("LED")` rather than `f(0x8004560)`, also where the callee has no prototype, takes the string as a
variadic argument, or takes it as an integer by a prototype callee inference derived (`f((uint4)"LED")`, the
string's first byte only). Where the use is a byte pointer rather than a char pointer (a callee typed `uint1 *`),
it reads as the name you gave the string, else as a symbol named for its text,
`puts((uint1 *)s_hard_fault_800028e)`; so does a string in a copied RAM region, whose bytes the program may
change. A literal-pool word that only spells a short string (`0x00636261`, "abc") and is loaded as a value stays
an integer. An image based high keeps the addresses its literal pools hold even when startup copies code below
64 KiB (a vector table copied to zero, ITCM code): constants up to the end of those low copies stay numbers. An
unconditional jump from one region into another, non-adjacent one (a veneer into copied code) is a tail call to a
function there.

## A-profile ARM (A32) bootloaders

U-Boot and other bare-metal code for ARM application processors (Cortex-A5 to A17, ARMv5 to ARMv7-A) in ARM (A32)
state opens with the `ARM:LE:32:v7` profile (aliases `arm`, `armv7`, `armv7a`, `cortex-a9`, `cortex-r5`, `armv7r`,
...), decoded natively as ARM ELF code is: up to 64 MiB, further `regions`, typed operands and data references,
and `decompile`.
Code is read in A32 state except where discovery follows a switch to Thumb (`blx`, a Thumb vector literal). U-Boot for
64-bit boards (i.MX 8M and most newer) is AArch64, for `inspect_raw_code`. Because "arm"
is often said of Cortex-M firmware, an alias refuses bytes that start with a Cortex-M vector table (an SRAM stack
pointer, then an odd reset handler inside the range) and points at `cortex-m`; the exact name `ARM:LE:32:v7` reads
them as A32 anyway. An i.MX boot image (`u-boot.imx`, or a boot-media dump with the IVT at 0x400) tells its own load address
and entry: `binary_info` on the file, a `file_layout` `imx_boot_image` hint and `carve`'s `imx_boot_image`
candidate give a ready selector, such as

```json
{"profile": "arm", "offset": "0x0", "length": 482304, "base_address": "0x877ff400", "entry": "0x87800000"}
```

Over MCP, a raw-capable tool given such a file with no `raw` opens it with that selector unasked when the IVT is
sure: version 0x40 (an IVT of 0x41 or later may be i.MX 8M AArch64), with a length that fills the file. The result's
`opened_with` gives the selector, why, and the image's `facts` (IVT, DCD, HAB state); later calls on the path name it as `session_target`. A boot-media dump,
where partitions follow the image, keeps its refusal and the selector it names.

U-Boot reaches most of its code through tables of function pointers, so with `pointer_tables` unset the scan for
[pointer tables](#pointer-tables) runs automatically when discovery from the entry is sparse.

## A/R-profile Thumb-2 (Cortex-A, Cortex-R)

Cortex-A and Cortex-R firmware built for Thumb-2 (startup with `mrc p15`, `cps` and banked stack pointers, C code in
Thumb, a few A32 routines) opens with the `ARM:LE:32:v8T` profile (aliases `cortex-a-thumb`, `cortex-r-thumb`,
`armv7a-thumb`, `thumb2a`, `v8t`; Ghidra's name for AArch32 starting in Thumb, which decodes ARMv7-A/R Thumb-2 too).
Everything `ARM:LE:32:v7` offers applies; code not known to be A32 is read as Thumb, an `entry` or seed with bit 0
set names the Thumb code at the even address, `bl`/`blx` and `ldr pc` literals switch state as on ARM ELF, and the
pointer-table scan looks for Thumb (odd) pointers, decoded with the A-profile instruction set. `ARM:LE:32:v7` refuses
an odd entry and points here.

On both A/R profiles `vector_table` (`true` for the base, which is 0xFFFF0000 for high vectors, or an address such as
VBAR's) reads the eight A32 exception vectors: each slot's `b <handler>` (an A32 handler) or `ldr pc, [pc, #n]`
(the literal word's bit 0 selects Thumb) seeds its handler in its state, Reset becoming the entry when none is given.
`b .` and the reserved slot are unused. The table is refused, seeding nothing and warning, unless Reset branches into
the code and at least six slots are branches; `binary_info` `raw.exception_vectors` lists each slot with its verdict,
and without `vector_table` `raw.exception_vectors_note` says that none were read. A later stage loaded mid-RAM has no
vectors: give its `entry`.

```json
{"profile": "cortex-a-thumb", "offset": "0x1000", "length": 262144, "base_address": "0x80008000", "entry": "0x80008001"}
```

Each known start (the entry, seeds, handlers) sets the state up to the next start, as ELF function symbols do, so
the listing and decompiler read undiscovered code in the state of the start before it. The Cortex-M profile's
warning about A/R-profile instructions on its reset path names this profile.

## MIPS boot ROMs and bare-metal MIPS

A MIPS32 boot ROM, bootloader or bare-metal image (router and camera SoCs, PIC32 in MIPS32 mode) opens with the
`MIPS:BE:32:default` profile (aliases `mips`, `mips32`, `mipseb`) or `MIPS:LE:32:default` (`mipsel`), decoded
natively like Cortex-M: up to 64 MiB, further `regions` (a second stage at its RAM address, for example), typed
operands and data references, `decompile` with the MIPS o32 C model and `evaluate_function`. Without `entry` the
entry is `base_address`: a MIPS32 boot ROM starts at the reset vector, 0xbfc00000 (uncached kseg1), and copies or
jumps to code in cached kseg0 (0x80000000 up). Map the image where it runs:

```json
{
  "path": "tests/fixtures/mips/boot-mips.bin",
  "raw": { "profile": "mips", "offset": 0, "length": 1186, "base_address": "0xbfc00000" }
}
```

Absolute `lui`/`addiu` pairs give string and data references, and `find_main` follows the reset code to its C entry
(see [find main](#find-main)). The exception vectors at 0xbfc00200 and 0xbfc00380 (BEV set) are not
seeded on their own; add them to `seeds` when the image has handlers there. A Raw MIPS image is read as MIPS32
only: microMIPS and MIPS16e code, MIPS64 and the vector table, pointer-table and scatter-load options of Cortex-M
have no MIPS equivalent. A Linux userland or kernel ELF needs no Raw project: open it directly
(position-independent code resolves its GOT through `$gp`, and MIPS16e code is decoded when the ELF header marks
it, as OpenWrt's programs do). An ELF whose header marks microMIPS code gets a `binary_info` warning and a
`list_functions` note that only its MIPS32 code is analysed.

## ESP32 and ESP8266 firmware

Espressif firmware is Xtensa code: the ESP32, ESP32-S2 and ESP32-S3 (LX6/LX7 cores, windowed register ABI) and
the ESP8266 (LX106, call0 ABI). The `Xtensa:LE:32:default` profile (aliases `xtensa`, `esp32`, `esp8266`, `lx6`,
`lx7`, `lx106`) is decoded natively, as Cortex-M and MIPS are: up to 64 MiB, further regions, typed operands and
data references, `decompile` and `evaluate_function`. An app image (the `.bin` a build writes, magic 0xE9) opens
with `"format": "esp"`, which takes every address from its segment headers: give the image's file `offset`
(default 0) and no `length` or `base_address`.

```json
{
  "path": "tests/fixtures/xtensa/esp32-flash.bin",
  "raw": { "profile": "esp32", "format": "esp", "offset": "0x10000" }
}
```

Each segment becomes a region at its load address by the chip's memory map: IRAM and flash-mapped IROM code,
flash-mapped DROM constants, DRAM and RTC memory as RAM with their initial bytes, and the rest of the chip's DRAM
(`.bss`, the heap) as RAM without bytes, so globals there resolve and `evaluate_function` can use them. A valid
image needs its checksum and, when one is appended, its SHA-256 to match. esptool's padding segments and
addresses outside the map are reported and not mapped; segment counts above 16, lengths past the file and
overlapping segments are refused. Segments that adjoin in memory read as one, since a linker section can be split
between two of them inside a function. The header's entry (`call_start_cpu0` on ESP-IDF) is the entry. `binary_info`
reports the image under `raw.esp`: chip, ABI, flash mode, size and frequency, every segment with its memory, the
checksum and appended SHA-256 (each with `valid`), and `esp_app_desc` (project name, version, ESP-IDF version,
build date and time, secure version, the ELF's SHA-256). An ESP8266 image at the start of a flash dump also maps
the rest of the flash as IROM at 0x40200000 plus its offset, as the cache does, so its flash code (NONOS SDK
`irom0` at flash 0x10000, 0x40210000) is in the project; the cache maps only the first 1 MiB, and `raw.esp.notes`
says when flash past it (or past the profile's 64 MiB) is left out. Plain `binary` bytes of Xtensa code with no
image header are taken as call0 when their 4-byte aligned frame allocations outnumber `entry` prologues four to
one, else as windowed. ESP32-family chips without Xtensa cores (C2, C3, C6, H2,
P4: RISC-V) are refused.

A whole flash dump is not opened as one project. `binary_info` on it (with no `raw`) names what it holds: the
bootloader image at 0x1000 (0 on the ESP32-S3), the partition table at 0x8000 (or another 4 KiB boundary below
0x10000) with each partition's label, type, subtype and offset, and the `raw` selector of each application
partition's image. `file_layout` hints the same structure, `carve` reports `esp_image` and `esp_partition_table`
candidates (the table's MD5 entry checked), and `list_dir` names `esp_image` and `esp_flash` files. Open the
bootloader with its offset as you would an app.

Some dumps start at flash 0x1000 rather than 0: a file that begins with an ESP32 or ESP32-S2 bootloader image (as
MicroPython's ESP32 `.bin` does) is read that way, as is one whose partition table at file 0x7000 points at
application images 0x1000 bytes early when the bootloader fails its digest. Partition offsets are then mapped
through that base, so the `factory` app at flash 0x10000 is at file 0xf000, and the selectors `binary_info`,
`file_layout`, `carve` and `diff_firmware` give are file offsets; the open error says that the dump starts at flash
0x1000.

Discovery seeds windowed functions from their `entry a1, N` prologue and call0 ones from their stack adjustment
(`addi a1, a1, -N`, with the argument moves GCC schedules before it), so task entries and handlers reached only
through pointers are found. Strings, globals, constants and far call targets are `l32r` literals: references go to
what the literal holds, `-mlongcalls`' `l32r` + `callx8` is a call to its target (ROM functions included),
`disassemble` comments each `l32r` with the string or function it loads, and constant search matches it
(`loaded_constant`). The decompiler folds literals (flash is read-only), so calls and strings read as addresses
rather than literal-pool variables, and code from an ESP8266 image or an ELF whose `.xtensa.info` says call0 gets
the call0 model. The decompiler does not model zero-overhead loops (`loop` bodies read as running once), which
`evaluate_function` does. ROM functions are not named. `find_main` finds `app_main` from ESP-IDF's `main_task` (see
[find main](#find-main)).

## Choose the base address

The base is your assertion, and a wrong one quietly ruins a Cortex-M project: the vector table is refused, literal
pool pointers point nowhere and the reset-code follow fetches outside the image. rampage suggests bases and checks
the one you chose, but never changes it:

- `decode_file_range` and `probe_compression` return `base_candidates` for decoded bytes: up to five bases ranked by
  pointers that land on function prologues and strings, literal-pool constants, reset-code constants, a vector
  table at offset 0 and hints from a container record. When one is clearly strongest, `next` names it.
- When handler words in the vector table fall outside the mapping, `raw.vector_table.base_address_suggestion`
  gives the most aligned base that would hold them.
- `raw.base_check` in `binary_info` judges the base you gave: `consistent`, `looks_wrong` (with
  `better_candidate` and a `next` naming the base to reopen with) or `unknown`.

See [load-address candidates and `base_check`](mcp.md#load-address-candidates-and-base_check) for the evidence and
the rules.

## Open a compressed image

A firmware update often stores its application compressed. Put `decode` in the selector and the decoded bytes
become the primary code region: `offset` and `length` then select the encoded bytes (at most 8 MiB), and
`decode.expected_output_size` is the mapped size. The vector table, pointer tables, entry and seeds address the
decoded bytes.

You rarely write `decode` by hand. `decode_file_range` and each reproduced `probe_compression` candidate return
`open_as_raw`, the selector without `profile` and `base_address`: add those two and pass it as `raw`.
`write_decoded_range` (CLI: `binary decode --output PATH`) writes the decoded bytes to a new file when another
tool needs one, such as a scanner that reads files. See
[a compressed image as the code region](mcp.md#a-compressed-image-as-the-code-region) and
[decoding](decoding.md).

## Code that runs from RAM

A compressed application cannot run from flash: a bootloader decodes it into RAM and jumps there, and its globals
sit in the same bytes as its code. Mapped read-only, as flash is, that image misleads the decompiler: every store to
a global carries `WARNING: Read-only address (ram,0x…) is written`, and a read of a global the program changes can
be folded into the value the image held (`return 3;` for a mode set at run time). On Cortex-M a primary region the
program writes is therefore writable for the decompiler:

- mapped in SRAM (0x20000000 to 0x3fffffff), it is writable by its address, as is a further `code` region or a
  record run there;
- decoded (`decode`) anywhere else, it is writable once discovery finds at least two functions storing into it
  outside their bodies;
- `"writable": true` or `false` on the selector says so yourself, such as for a plain dump of an image that runs
  from RAM at a non-SRAM address. A further `code` region takes `"writable"` the same way. Other profiles refuse it.

Its function bodies, literal pools and strings stay read-only, so calls, switches, strings and constants read as
before; only its globals stop folding. Check
the verdict in `binary_info`: each region's `writable` and `writable_reason` (`ram_address`, `stores` or
`stated`). An image that runs from flash stays read-only, so its constants keep folding. See
[writable code regions](mcp.md#writable-code-regions).

## Map further regions

A Cortex-M project takes up to 15 `regions` beside the primary one, each `code`, `data` or `ram`, so a second
stage or RAM is analysed at the address it runs from. A region takes its bytes from one of:

- a range of the same file (`offset` and `length`);
- a decoder's output over a range (`decode`, as above);
- a slice of an earlier region (`from: {region, offset}`), for code or data that startup copies from its load
  address to its run address. `"region": "primary"` slices the primary region, decoded bytes included;
- nothing: a `ram` region without `offset` is zero-filled or uninitialised RAM, or memory-mapped I/O.

Backed regions together hold at most 64 MiB. A patch to a slice goes to its source region.
[Multiple regions](mcp.md#multiple-regions-intel-hex-and-s-records) has the fields; Intel HEX and S-record files
(`"format": "ihex"` or `"srec"`) map their record runs as regions instead, and so does a binary load-record stream
(`"format": "load_records"`, see below). With record input, `from: {region: n, offset}` slices the record run
`binary_info` lists as `raw.<kind>.n` (0 for the first), so a run linked to execute elsewhere (external RAM, a
TCM) is mapped there too. A file whose runs and added `regions` (a statement of a run's kind adds none) pass the
16-region cap opens with its closest runs merged, gaps of at most 256 KiB zero-filled, down to eight; a gap holding
a stated region is not filled, the merged bytes must fit the profile's byte cap, and `raw.records` reports
`gaps_filled` and `gap_bytes`. A merged region takes a stated kind only when every run in it states the same one.
`export_image` with the original format refuses a patch inside a filled gap, which no record holds.

### Load-record streams

Some boot ROMs load a stream of blocks rather than an image: a 16-byte header per block (a flags word whose top
byte is a signature and whose second byte makes the header's sixteen bytes XOR to zero, the block's address, its
byte count and an argument), each followed by its data. A first block (flag `0x4000`) gives the entry as its
address and the stream's length after it as its argument; fill blocks (`0x100`) repeat their argument word over
their count with no data bytes; ignored blocks (`0x1000`) are skipped; a final block (`0x8000`), where a stream has one, comes last (not every stream has one). An
update may hold one stream per core, one after another. `file_layout` lists each stream it can walk exactly (every
checksum, at least three blocks, the blocks ending at the stated length) as a `load_record_stream` hint with the
selector, and `"format": "load_records", "offset": <stream>` maps its runs as regions with the header's entry
(an odd entry is Thumb, and the run holding it is the primary region); gaps of up to 64 alignment bytes between
blocks are merged. On an effects unit's decoded update this opened the main core's code at its run addresses
without hand-flattening the blocks: 745 functions with `cortex-a-thumb`. The other streams of an update can be for
another processor (a DSP core beside the ARM one), so the selector leaves the profile to fill in. A stream whose
entry lies in none of its runs is marked so in the hint, and opening it warns that the start address was not used,
lists the runs, and says the stream may hold another instruction set; the project then has no entry (give `entry`
when the code is for the profile chosen).

## Let scatter-load map the startup copies

Startup code usually copies code and initialised data from flash to TCM or SRAM, zeroes `.bss`, then jumps into
the copied code, so discovery from the entry stops in the startup code. On Cortex-M, rampage follows the reset
code from the entry with a bounded interpreter (nothing runs on the host) and records what it copies and zeroes.
By default each copy is mapped at its run address and the jump into it is seeded, so `list_functions` and
`decompile` reach the copied code without hand-written `regions`.

A copy is mapped only when it is safe to:

- the part of the follow that made it finished (a copy cut off by a skipped call or an unclean stop is
  `incomplete`), and nothing overwrote it;
- its source lies wholly in one backed region and its destination is unmapped (a region you state yourself always
  wins);
- the 16-region and 64 MiB caps hold.

Copied code that ran and was not stored into afterwards maps as `code`; other copies map as writable `ram` with
their initial bytes; zero fills map as unbacked `ram`.

Startup code often copies from a table of `(load, start, end)`, `(load, start, size)` or `(load, start, words)` words, and the follow may
stop before the loop reaches every entry (it has to call code it cannot follow first, such as an external-memory
controller's setup). When a copy the follow saw complete is listed exactly in such a table in the mapped bytes, the
table's other entries are copies too: each is mapped, as `code` when a reset-table handler or the jump into copied
code lands in it and as writable `ram` otherwise, listed with the address of its `table_entry`; an entry whose
destination is peripheral or system space ends the table,
and `raw.scatter_load.copy_table` gives the table. On a Cortex-M7 Intel HEX image with a boot header whose
handlers run from ITCM and external RAM, this took discovery from 29 functions to 866. Every copy, mapped or not, is listed in
`raw.scatter_load` with its source, destination, store sites and routine, and an unmapped one says why in
`not_mapped_reason`. A patch inside a mapped copy is refused with the load address to patch instead.

After the jump the follow goes on, bounded, for stores to the Vector Table Offset Register: the table at the last
value is read when a mapped region holds it, and its handlers are seeded, so interrupt handlers that only a
relocated vector table names are discovered. Code that relocates its vectors often fills a table in RAM the image
has no bytes for, just below the copied code, and then sets VTOR: when the follow sees those stores, the table is
read from them (`vector_table_bytes: "stored"`), judged as the reset-time table is (an initial SP in RAM and a
Thumb Reset handler in mapped code, or Reset and two more handlers), and its handlers are seeded. A table nothing
in the follow fills is refused, and `vector_table_refused` names the mapped region that begins above it when the
table is the memory reserved below that region.

To see the copies without mapping them, pass `"scatter_load": false`. When that leaves discovery sparse,
`list_functions` says so in `next`. See [scatter-load copies](mcp.md#scatter-load-copies) for every field and
stop reason.

## Functions named only in data

Discovery follows calls, jumps and code addresses the code loads. Firmware also names functions only in data:
an RTOS thread definition (`{name, entry, stack size, priority}`) passed by address, a driver descriptor, a table
of init routines. On Cortex-M, after discovery the words just past each address the code references are read;
an odd word that points at code outside every discovered function, not at text, becomes a function start when
its target opens with `push {..., lr}` or follows the end of another function (a return, a branch, padding), and
decodes straight to a return or branch, for up to three more rounds. A word among three or more code pointers in a
row (an array) needs the `push {..., lr}`, so an init or handler table counts and a switch's case labels do not.
So a task's code, and the strings it loads, are found although nothing calls the task. The work is bounded across
rounds; `binary_info`'s `raw.record_seeds` says what was seeded and whether the budget ran out.

## Pointer tables

Handlers reached only through tables of function pointers (command tables, callback arrays) are not found from
the entry. On the ARM profiles, `pointer_tables` controls a scan for such tables in every code region (the primary
one, startup copies and your `regions`), each table's targets in the region holding it. Cortex-M tables hold Thumb
pointers (bit 0 set); A32 tables hold word-aligned pointers, such as U-Boot's init sequences and driver operations:
on one i.MX6 U-Boot, discovery from the entry found 102 functions and the automatic scan seeded 339 more from 36
tables, for 1,676 in all. A32 targets must open with an unconditional instruction, so pointers to text and data
next to code pointers are not seeds; handlers whose address is only loaded from a literal pool are not found.

- unset (the default): automatic. The scan runs only when discovery from the entry, seeds, vector table,
  scatter-load jump and data records finds fewer than one function per 16 KiB of code, or functions covering less
  than a quarter of its code-like bytes (runs of one repeated byte, such as erased flash, and 4 KiB chunks at
  least half 0x00 or 0xff bytes that no discovered block starts in, such as a record run of tables, do not count;
the chunk rule applies to ARM profiles only, whose code holds few such bytes), and
  `binary_info` reports what happened under `raw.pointer_tables.automatic` (`applied`,
  `found_none` or `refused`, with `covered_bytes`); `list_functions` adds a `note`. A Cortex-M discovery that is
  not that sparse but covers under half of the code-like bytes gets a `next` suggesting `true`, with the coverage;
  a scan that accepted no table, on an image whose vector table names handlers outside every mapped region, says
  the code may run from where it is copied or linked;
- `true`: always scan;
- `false`: never scan.

A table is accepted only when at least two distinct targets look like real functions; switch tables and stray
constants are reported as refused. See [Raw projects](mcp.md#raw-projects) for the evidence rules.

## CRC routines discovery missed

When a Cortex-M project opens with `pointer_tables` unset (the default), a CRC routine that no discovered code reaches (called only through a computed
pointer) is looked for the way `integrity_checks` infers it: a CRC-32 polynomial literal nothing references, the
PC-relative `ldr` of it outside every function, and a `push {..., lr}` prologue before the load. Each such start is
seeded into discovery, so `decompile`, `lock_mechanisms` and `integrity_checks` see the routine as a function, and
`binary_info` lists it in `raw.inferred_seeds` with that evidence. Code outside every discovered function that calls
the routine with a Thumb `bl`, inside a `push {..., lr}` routine, is seeded too (and its callers, three rounds deep),
so `xrefs` to the routine finds the check that uses it.

## Who reads a structure field

Firmware keeps its state in structures in RAM and reaches a field through a base register: `ldr r1, =0x20001234`
(a literal-pool load) or a MOVW/MOVT pair, then `ldrb r0, [r1, #11]`. `xrefs` `to` the field's address (0x2000123f
here) lists every load and store that reaches it so, with `access` (`read` or `write`) and `base`: `site` (the
instruction that set the base), `address`, `offset` and `width` in bytes. A row without `base` is a direct
reference. `search` with `references` carries the same `base` on its hits.

The base is followed through the function: along each straight-line run, and across branches and loops when every
path into the access sets the same base (a structure pointer loaded once into a callee-saved register and read in
a loop counts). A register written in between, a base set on only some paths, and stack-pointer-relative slots
give no reference. RAM, peripherals and the private peripheral bus (0x10000000 to 0xe0100000) need not be mapped:
a field there is listed when its base is mapped or lies in that space too. The rows show the structure's layout
from the code: `xrefs` `from` a function lists each field it touches with its offset from the base.

## Which code drives which peripheral

`peripheral_map` (CLI: `binary peripheral-map`) answers it without an SVD, from loads and stores only, so the
address-like words in literal pools and data tables that no instruction dereferences stay out. Each block is the
1 KiB window holding a base register's value, or a Cortex-M core block (SCB, NVIC, SysTick, MPU, DWT and the other
architectural ones, with register names); each row lists the offsets read and written with their widths and the
functions touching them. On `tests/fixtures/firmware/raw-cortex-m-peripherals.bin`:

```sh
fw='{"profile":"cortex-m3","offset":0,"length":596,"base_address":"0x8000000","vector_table":true}'
rampage --raw-json "$fw" binary peripheral-map tests/fixtures/firmware/raw-cortex-m-peripherals.bin
```

```text
48 accesses (30 reads, 18 writes) in 5 peripheral blocks from 5 functions; rows 1-5 of 5
0x40015800 periph_40015800 [address]  29 reads, 13 writes, 2 functions: sub_8000068, sub_8000040
  +0x0 w 4B  sub_8000040
  +0x4 rw 4B  sub_8000040
  ...
0xe000ed00 SCB [core]  0 reads, 1 writes, 1 functions: sub_80001b0
  +0x8 VTOR w 4B  sub_80001b0
next: decompile sub_8000040: it writes the most registers (5 registers in 1 peripheral block); ...
```

The function writing many registers of one block is usually its configuration routine; the one reading a status
offset in a loop and writing a data offset is the transfer path. `by_function` (`--by-function`) turns the map
around: each function with the blocks and offsets it touches (`0x8 VTOR w`). Filter with `function` or an address
range (`start`, `end`); a register keeps its block and offset whatever the filter. Misaligned accesses and
"functions" that are really data decoded as code (their instructions run over NUL-terminated text) are left out,
and on Cortex-M a store to the bit-band alias counts at the word and bit it reaches (`bit_band`). Once you know the
part, `import_svd` names the blocks and registers on the same map. An ELF
Cortex-M image works the same way; a hosted program gets an empty map with a note. See
[`peripheral_map`](mcp.md#inputs-paging-and-decompiler-tokens) for the fields.

**Boot order.** `from` (a function address or name; the reset handler for boot order) lists each direct call the
function makes (tail jumps too) in call-site order: the callee and the blocks it and the functions it calls touch,
as `NAME ACCESS` (`SysTick w`, `periph_40015800 rw`), with `functions` read and `truncated` when the walk stopped
(6 calls deep, 256 functions; 4096 functions for a page). Imports and the shared error and reset paths that never
return (known by name, or called from 4 or more functions) are not entered and are named per row (`not_entered`) and
in a note; other callees that never return, `main` after the reset handler, are entered. `uses_string` helps to
recognise a bare `sub_` callee: of the strings the callee itself references (4 to 64 characters, at least 3 letters),
the one the fewest functions reference, at most 8 (a literal-pool word that happens to spell text is none); of equals a name or tag before a phrase, then the shorter. It is a
string the callee uses, often its log tag, and not its name; a callee with none has no such field. `from` itself lists the function's own blocks. Rows page with `offset`/`limit`. Blocks
carry SVD names after `import_svd` and core block names on Cortex-M; other blocks are named by address (no vendor
memory maps are built in).

**The vector table.** `vectors: true` lists a Cortex-M image's exception vector table: every slot read (the 16 core
slots, then external interrupts until the table ends) with its name (`Reset`, `HardFault`, `SysTick`, `IRQ5`), the
stored word, the handler (Thumb bit cleared) and its function, or `empty`, `erased` or why the word was refused.
`default_handler` is a handler shared by two or more slots that only branches to itself (`self_loop`), else the
handler most slots share when it has 4 or more or a quarter of them, else the one self loop,
its slots marked `default`; `shared_handlers` groups other handlers two or more slots name; both list all their slots. Rows page with
`offset`/`limit` (default 100). It reads the table `vector_table` read on a Raw project (DfuSe, Intel HEX and
S-record files that open by path included), else the reset table at the Raw base, and on an ELF the table in a
vector-table section or at the start of the image whose Reset is the entry.

## Where to start reading

Once discovery has run (a Cortex-M request with `pointer_tables` unset runs it at open), `binary_info` lists
`raw.starting_points`: at most eight functions worth reading first, each with its reasons. They are the reset
handler, the function scatter-load's jump lands in and a trampoline's target, `find_main`'s candidate, the
largest init routines the startup calls through its table, the CRC routines in `raw.inferred_seeds`, and those discovery
found that no other code reaches. The
summary view keeps the whole list.

## Find main

`find_main` on a Cortex-M project follows the reset handler: through scatter-load's jump into copied code, and a
short trampoline that only loads the next code address and jumps there, to the first call that never returns (an
infinite loop, a scheduler start by `svc` or by pending PendSV through ICSR, or a call to such a function). After
the C runtime init (copies and zero fills, a loop of indirect calls over an init table) that call is the candidate
at medium confidence. When the startup jumps into copied code that itself calls the scheduler start, that copied
function is main. Each candidate lists the instructions it rests on; a reset handler that only calls a few
functions and loops gets no candidate. A main that returns, or a scheduler started another way, is not found. A
project opened without `vector_table` has no entry to follow: when the image starts with a vector table that
checks out, the summary gives its Reset handler and says to reopen with `"vector_table": true`.

On a MIPS project `find_main` follows the reset code at the entry. The usual `b reset` at the vector, which jumps
over the exception vectors, and other jumps taken before the stack pointer is set are followed (up to three); the
first forward jump after `$sp` is set, or one from uncached kseg1 into cached kseg0 (`la $t0, f; jr $t0`), is the
boot ROM's C entry, at medium confidence when discovery found a function there. Reset code that reaches its C code
by a call, sets the stack after its last jump, or jumps through a table is not followed.

On an A/R-profile project (`cortex-a-thumb`, `arm`) `find_main` reads the entry, which typically sets up the system
(`mcr`/`mrc p15`, `msr`, `vmsr`, `cps`), zeroes BSS, calls its init or main with arguments and parks in an endless
loop should that return: the candidate is the entry's last unconditional call before that loop (or before the entry
ends), at medium confidence when the loop follows it or the call never returns, else (no loop) the largest function
the entry calls once, at low confidence. When that last call never returns, reads r0 first and follows another call
with nothing writing r0 between (`exit(main(argc, argv))`), the earlier call is the candidate. Conditional calls
(`blne`, a call in an `it` block) are skipped, and only the last call is asked whether it never returns: an earlier
init whose error path calls a spinning `fatal` would read so too. The evidence names the system setup, the call with the argument registers written before it, and the
loop. An entry that reaches its C code by a jump or through a register, or startup run by an earlier boot stage,
is not followed.

On Xtensa (an ESP image or an Xtensa ELF) `find_main` takes `app_main` from ESP-IDF's `main_task`, the function
that logs "Returned from app_main()": the call between that line and "Calling app_main()" whose callee
`main_task` calls nowhere else, at high confidence (medium when only the "Returned" line is there). The startup
chain (`call_start_cpu0`, `start_cpu0`, the scheduler) creates that task through a pointer and is not followed,
so firmware without those log lines (the ESP8266 NONOS SDK's `user_init`, builds with logging off) gets no
candidate.

## Raw-capable tools

These tools take the `raw` selector:

| Area | Tools |
| --- | --- |
| Overview and triage | `binary_info`, `triage`, `triage_report`, `find_main`, `function_summary`, `capabilities` |
| Functions and code | `list_functions`, `disassemble`, `function_graph`, `decompile`, `xrefs`, `search`, `analysis_diagnostics`, `entry_diagnostics` |
| Data | `list_strings`, `read_data`, `inspect_data` (a file tool; takes the project's names once it is open) |
| Annotations | `rename`, `set_comment`, `annotate_batch`, `list_annotations`, `undo`, `redo` |
| Execution | `evaluate_function` (processors the interpreter supports, Cortex-M, MIPS32 and Xtensa among them) |
| Peripherals | `import_svd`, `peripheral_access`, `peripheral_map` |
| Patching | `patch_bytes`, `revert_patch`, `list_patches`, `integrity_checks`, `export_image` |
| Detection | `identify_functions`, `find_crypto`, `lock_mechanisms`, `network_surface` (strings, capability tags, and functions by the names `rename` or `identify_functions` gave them; a Raw project has no imports) |

Other tools refuse a `raw` selector by name. Annotations on a Raw project live in the session only: no sidecar or
log is written. On a Raw project `triage` and `triage_report` say which file-format facts (imports, build time,
hardening) do not apply.

## Raw-code windows

`inspect_raw_code` inspects a bounded original-file range without an executable header. Supply `path`,
`offset`, `length`, `arch`, `mode`, `code_byte_order`, `data_byte_order` and `base_address`; `instruction_limit`
defaults to 64. Architecture/mode/order/base are analyst assertions, not detection or validated load mappings.

The result binds the selected bytes to a range hash, preserves original-file offsets separately from asserted
VAs, and returns linear decoder observations with a stop reason, consumed/remaining counts and continuation
parameters. It does not follow targets or create functions, annotations, sidecars or extracted files.

CLI uses the same request fields, excluding the positional path:

```sh
request='{"offset":0,"length":4,"arch":"arm","mode":"thumb",
"code_byte_order":"little","data_byte_order":"little","base_address":"0x1000"}'
rampage --json binary inspect-raw input.bin --request "$request"
```

Limits: 4096 input bytes, 256 instructions, x86/x64/ARM/AArch64 and little-endian code/data only; ARM requires
`arm` or `thumb`, other architectures `native`. `thumb` is A-profile Thumb: M-profile system-register moves (`msr
basepri, r0`) are invalid here. Open Cortex-M code as the `ARM:LE:32:Cortex` Raw profile instead ([Cortex-M
profile](sleigh-decoding.md#cortex-m-profile)), which decodes them. Invalid/incomplete instructions remain
unconsumed. ARM literal reads use complete words in the supplied suffix; backward literals and prior IT context
outside the window remain unknown. JSON is bounded and complete or refused. File access uses the Unix regular-file
checks; reads are non-atomic. `inspect_raw_code` does not decode compressed input; use a Raw project with `decode`
for that.

Owned acceptance assembles `tests/fixtures/src/raw-window.s` for Thumb, extracts its `.text` centrally, and
runs `compiler_owned_thumb_window` with `RAMPAGE_RAW_FIXTURE` set to those bytes. No target execution is needed.
