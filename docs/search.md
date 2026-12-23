# Search reference

## Scope

`Project::search` queries retained mapped bytes or production-discovered instruction/reference evidence.
Ranges are half-open virtual addresses. Unmapped file overlays, virtual gaps and zero-fill are not searchable
byte content. Analysis does not execute the target or write annotations.

Byte/text API queries default to no function context to avoid initializing native analysis unnecessarily.
Set `include_context` for a bounded function name, address and annotation/loader/synthetic name provenance.
Native searches use independently discovered instruction boundaries, retained instruction modes and resolved
flows; they do not sweep arbitrary bytes as instructions.

## CLI and MCP

The Core MCP tool is `search`. Its request uses the mode and paging fields directly, alongside the common
binary `path`; there is no `query` envelope. Transport requests default `include_context` to true.

The CLI routes are:

```text
rampage binary search FILE --query REQUEST.json
rampage search FILE --query-json '{"mode":{"kind":"bytes","pattern":"48 8B ??"}}'
```

Request files and inline JSON are capped at 1 MiB. File loading uses checked regular-file descriptors and
source revalidation; it is Unix-only. Inline JSON remains available on other platforms.
Transport ranges and address-reference selectors accept numeric VAs, address strings or resolvable names.
Immediates remain numeric typed values, never symbol lookups.

Responses retain complete rows within 60,000 JSON bytes. A too-large first row or header rejects instead
of cutting strings or dropping evidence silently. Continuation offsets page the observed hit set, including
when the underlying scan is incomplete; they do not imply that a scan budget can be bypassed by paging.

## Query modes

The native request contains a tagged `mode` object:

| Kind | Fields | Meaning |
| --- | --- | --- |
| `bytes` | `pattern` | Hex bytes with byte/nibble wildcards; all-wildcard patterns reject |
| `text` | `pattern`, `encoding`, `regex` | ASCII or Unicode UTF-16LE/BE text; optional bounded regex |
| `immediate` | `immediate` | Structured signed/unsigned operand value with optional semantic width |
| `instruction` | `mnemonic`, `operands` | Whole-field case-insensitive ASCII globs |
| `references` | `target` | Retained references to the exact target VA; a hit reached through a base register plus an offset (a structure field) carries `base` |
| `functions_referencing` | `reference` | Distinct native functions with matching retained evidence |
| `field` | `offset`, `access`, `value`, `unknown_values`, `class` | Functions that read, write or form the address of `[reg, #offset]`, with counts and sample sites; `value` keeps only stores of that constant, `unknown_values` lists the undecided stores, `class` visits one class's code only |

Example byte request:

```json
{
  "mode": {"kind": "bytes", "pattern": "48 8B ?F ??"},
  "range": {"start": 4096, "end": 8192},
  "offset": 0,
  "limit": 100,
  "include_context": true
}
```

An immediate is typed explicitly:

```json
{
  "mode": {
    "kind": "immediate",
    "immediate": {
      "value": {"kind": "signed", "value": -1},
      "width_bits": 32,
      "include_displacements": false,
      "include_addresses": false
    }
  }
}
```

Displacements and address candidates are excluded by default. Unsupported native operand evidence is
reported rather than recovered by parsing formatted instruction text. Width means semantic operand width,
not merely the encoded immediate field width.

32-bit ARM and Thumb have no typed operand evidence. There a constant matches as `loaded_constant` where an
`ldr rN, [pc, #imm]` loads it from a read-only literal pool or a MOVW/MOVT pair in one block builds it, the way
firmware holds a CRC polynomial or an address. Constants built other ways (shift-and-add sequences, split
additions, a MOVT whose MOVW is in another block, `ldrd`/`vldr` pools) are not matched, so an ARM search
always stays a lower bound (`total_is_exact` false).

Xtensa operands are typed (immediates of `movi`, `addi`, compare-with-constant branches and shifts), and the
literal an `l32r` loads matches as `loaded_constant`.

MIPS operands are typed (`lui`'s immediate shifted into place, `addiu` sign-extended, loads and stores with base,
displacement and size), and a 32-bit constant built by `lui` and `ori`/`addiu` in one block also matches as
`loaded_constant`, as a CRC polynomial is. Branch targets are not immediates.

Instruction globs use `*` for zero or more bytes and `?` for one byte; other characters, including backslash,
are literal. Whitespace collapses to one space. These are not regex. An operand-only query uses the implicit
mnemonic `*`. Numbers match in either radix: an operand rendered `#1472` matches `*#0x5c0*` and `[rax + 0x5c0]`
matches `*1472*`. When the pattern holds a digit, it is also compared with every standalone number on both sides
written in hex, so a pattern mixing radixes (`*#0x5c0*lsl #2*`) matches too; register names such as `r10` and x86
scales such as the `8` of `rcx*8` are not numbers.

### Field access

`{"kind": "field", "offset": "0x5c0", "access": "write"}` answers "who sets this field": one row per function
whose code uses `offset` from a base register, with `field.reads`, `field.writes` and `field.addresses` (counts
over the sites the scan reached) and up to four `field.sites` (`site`, `access`, `text`). `offset` is a number
(negative allowed) or a string, decimal unless it starts with `0x` (`"0x5c0"`, `"-8"`, `16`); `access` is `any` (the default), `read`, `write` or `address`. A
read-modify-write (`add dword ptr [rdi + 8], 1`, an atomic) counts as both a read and a write; `address` is a field
address formed without an access (`add r0, r4, #0x24`, `lea rsi, [rdi + 0x24]`, an A64 `add x0, x19, #0x24`), as
when a sub-object is passed to a helper.

```json
{"mode": {"kind": "field", "offset": "0x3c", "access": "write"}}
```

x86 and MIPS read typed memory operands (`[base + disp]` without an index register). 32-bit ARM, Thumb and AArch64
read the decoder's rendering: loads and stores of every kind (pairs, exclusives, acquire/release, atomics such as
`stadd` and `cas`, FP/SIMD `ldr d0`) at `[rN]`, `[rN, #imm]` or `[rN, #imm]!` (a post-indexed `[rN], #imm` is at
offset 0), and `add`/`sub rd, rN, #imm` with `rd` other than `rN` and no flags set. Stack-pointer, PC-relative,
AArch64 frame-pointer (`x29`) and MIPS `$gp` bases are excluded; on other architectures an instruction with a
memory operand but no operand evidence makes the total a lower bound. Not matched: the second word of a pair
(`ldrd`, `strd`, `ldp`, `stp` at offset + 4 or + 8), register-offset forms (`[r0, r1]`), `ldm`/`stm`/`push`/`pop`. The offset is relative to whatever the base register holds: a
member of an embedded sub-object is at the sub-object's offset plus the member's, and code that receives the
sub-object's address (`this + 0x24`) uses the member's own offset, so search both (and `access: "address"` at the
sub-object offset finds who passes it on). The base register is not tracked, so unrelated structures with a field
at the same offset are listed too, and so are frame-pointer locals and arguments where the frame pointer is an
ordinary register name: x86 `[rbp - 8]` and `[ebp + 8]`, ARM `[r11, #-8]`, Thumb `[r7, #8]`.

`value` (a number or string, as `offset`) keeps only the stores whose stored constant the instructions before them
in their block fix to that value, at the store's width: `{"kind": "field", "offset": 0, "value": 1}` finds
`mov r3, #1; str r3, [r0]` (or `strb`, or a conditional `strne`) among every `[reg]` store. A value matches a
narrower store when it fits the width or is its sign extension (`-1` or `"0xffffffffffffffff"` matches a byte
store of 0xff); `0x101` matches no byte store. A pair or store-multiple (`stp`, `stm`) is counted as unknown. It implies writes (`access` `read` or
`address` is refused); the counts and sites then cover only those stores. A store whose value comes from an
argument, a load or another block is left out and counted in a limitation, so a function setting the flag from a
register set before a branch is missed: search without `value` to see every store, or add
`"unknown_values": true` to list them after the matches as candidates: `value_unknown` holds their `total` and the
first `stores` by address (`site`, `function`, instruction `text`, and `value: "unknown"`), at most 100 and about
14 KB (long names cut), on the first page (`offset` 0) only. The values come from the
target's p-code (the same evaluation as `read_data`'s `runtime_writers`); a target without it refuses the filter.

`class` scopes a field search to one C++ class's code: a vtable address (slot 0, as `class_evidence` gives
`vtable`, or the symbol two words before it) or a class name (exact, else the one class named so ignoring case;
a name that only part of a class name matches, or that several classes match ignoring case, is refused, listing up
to eight candidates with their vtables). A class with several vtables (an MSVC class with several bases) is the
union of its tables. The search visits the vtables' slot targets (pure-virtual stubs left out) and the functions
that reference a vtable (the constructors and destructors storing the vptr). The result's `class_scope` names the
class and its `vtables` and counts the functions, slots and vptr writers; its first limitation says the same. `{"kind": "field", "offset": 0, "value": 1, "class": "0x2000"}`
answers which of the class's methods store 1 in its first member. A constructor inlined into another function, and
methods reached only through a base class's table, are outside the scope.

Function-reference selectors include:

```json
{"kind":"address","target":12288}
```

```json
{"kind":"string","text":"水😀","encoding":"utf16_le"}
```

```json
{"kind":"import","name":"puts","library":"libA"}
```

```json
{"kind":"constant","immediate":{"value":{"kind":"unsigned","value":42}}}
```

A misshaped `mode` is refused with a minimal example of its kind (or the list of kinds, when `kind` is missing or
unknown), and a `kind`, `pattern` or `reference` given outside `mode` is refused with examples of the `mode`
envelope.

Reference-string encodings are `utf8` (the default when `encoding` is omitted), `utf16_le` and `utf16_be`;
ordinary text encodings are `ascii`,
`utf16_le` and `utf16_be`. Import selectors use retained names and optional library identity, not arbitrary
analyst aliases or inferred unnamed forwarding chains. Address, string and import references use the same target index
as the xref API: only the blocks holding a matching reference are decoded, so the search finishes on a large image
too. A function that references it from several instructions is one row, whose `code.sites` counts them and lists the
first eight (an exact address is not an immediate-value search). A `constant` is in no index: that search decodes every block
in range and can stop at the instruction budget with a `resume_at`.

## Unicode and regex

UTF-16 matches bind Unicode scalars back to their actual source-byte positions, including surrogate pairs.
Invalid surrogates divide valid runs; no replacement characters are invented as searchable content.
Zero-length regex matches reject. Regex compilation, nesting and DFA cache are bounded.

Regex evaluates complete virtual text runs within the declared search scope. Oversized decoded runs or runs
cut short by a scan budget are not submitted as artificial complete strings; this avoids invented anchor
matches. A decoded UTF-16 regex run is limited to 1 MiB of UTF-8 text.

## Paging, budgets and evidence

Hits are address-sorted and deduplicated. `offset` and `limit` select rows, not how much content is scanned.
Limits are 1–1,000 rows per page. An interrupted scan reports a lower-bound total and an explicit stop reason,
not a complete negative result.

Default/public maxima are 256 MiB of scanned bytes, 64 Mi conservative matching-work units, 1,000,000
instructions and 100,000 results. `field` mode, which only tests each instruction's text (about 4.5 s a million on
a 32-bit ARM image), allows 512 MiB, 512 Mi and 8,000,000 instructions, so each instruction's decoder window fits
on every architecture, and stops after 40 s of wall-clock time with `stop_reason` `time_budget` and `resume_at`. A
budget field left out takes the mode's default; one given (even 1,000,000) is kept. Byte patterns contain at most 4,096 bytes; regex compiled size and DFA
cache are each capped at 1 MiB. Mappings are also bounded. Reports distinguish instruction, source-byte,
reference and matching-work counters rather than presenting them as physical I/O measurements.

Exact text (ASCII or UTF-16) is matched with a linear substring search and charged one matching-work unit per
candidate start, so the default budget covers about 64 MB of mapped bytes; byte patterns with wildcards are
charged their length per candidate start. When a budget or cancellation stops a byte/text scan, the report
gives `resume_at`, the first address whose matches were not searched, and the first 32 `unscanned_ranges` with
`unscanned_range_count` and `unscanned_bytes`; searching again with `range.start` at `resume_at` continues the
scan. A regex scan resumes at the start of the domain it stopped in, which may repeat that domain's earlier hits.
A result-cap or text-run-limit stop gives no `resume_at`: a range cannot skip retained hits, and the same run
would stop the scan again.

An instruction scan (`immediate`, `instruction`, `field`, `functions_referencing`) walks discovered blocks in address order;
on a large image (a 16 MB ARM application) the 1,000,000-instruction maximum stops it part way (a `field` scan's
8,000,000 covers such an image in one call). Its report then
gives `resume_at` (the stop site, or the start of a later block that begins below it, so no block is skipped) and
the MCP page a `scan_resume` hint carrying the `range` to search next (`{"start": resume_at, "end": the same end, or
the image's}`). A block overlapping the range start is decoded from its own start, but only instructions from the
range start on count toward the budget, and the scan finishes the blocks that begin at or before the range start
before it stops, so each resume gets further; repeating it until no `resume_at` comes back covers every discovered
block. Sites in blocks overlapping `resume_at` may be reported again, and with `functions_referencing` a function
may appear in more than one call (a `field` row's counts then cover only that call's part). The scan starts at
once: it reads the analysis' sorted block index for the range instead of collecting and ordering the blocks first,
and shares one instruction-set mode map per analysis, so the match-work budget goes to decoding (a whole-image scan
of a 16 MB ARM application stopped before its first instruction when both were charged per call). An instruction
whose mode or get-PC lookahead is unknown is decoded without it and counted in a limitation, not a reason to stop.
Only budget and cancellation stops give `resume_at`; a budget too small for the first instruction says so.
`truncated` means the scan stopped early (a budget, cancellation or the hit cap). A scan that reached every block
in its range but lacked some evidence (instructions without typed operands, as most 32-bit ARM instructions are for
`immediate`, undecodable blocks, unknown successors) is finished: `truncated` false, no `resume_at`, `stop_reason`
`incomplete_evidence` and `total_is_exact` false, with a limitation counting what was missing; searching again does
not change it. A budget
above a maximum is refused with every maximum named.

`functions_referencing` an import takes its name as the import table has it or as rampage prints it: demangled, or as its stub or slot (`foo@plt`, `__imp_foo`). Of a demangled name the return type, template arguments,
parameter list, ABI tags and trailing qualifiers may be left out, and then every overload or instance counts. The kind
of a special symbol (`vtable for`, `typeinfo for`, `guard variable for`, `non-virtual thunk to`) must be given, as
`c++filt` prints it or as rampage does (`{vtable(ns::Q)}`). `import_note` says
which imports were taken. When others share the qualified name but differ in what you gave (`ns::bar(long)` where
`ns::bar(int)` is imported) it names them, and the total is a lower bound. A symbol version (`foo@V1`) is not compared;
the note says so.

A name the image does not import gives `import_note` too. Where the import table is complete it says so, and the total
of 0 is exact. Where it may not be (a statically linked ELF, static PIE included, or any image whose import table is
empty, a packed or encrypted image, a Raw image, a snapshot, imports by ordinal, a dynamic symbol table whose length
the file does not record, a loader warning about imports), the note gives the reason and the total stays a lower bound.
The note also gives the address when the image defines the name itself, imports spelled like it (a leading underscore, an
`A` or `W` suffix), and `dlsym` or `GetProcAddress` when the image could look the name up at run time.

An `immediate` search that finds no instruction hit also checks the aligned data words of mapped bytes for the
value (4 bytes, or 8 for width_bits 64 or a value wider than 32 bits, in the image's byte order; values below 0x100
and all-ones words such as erased flash are skipped), once the instruction scan has finished.
A constant no instruction encodes, such as a float (`1000.0f` is `0x447a0000`) a Cortex-M `vldr` loads from a
literal pool, then comes back as `data_words`: the `bytes` pattern, how many words hold it, how many some code
loads, the first words with the function that loads each (`loaded_by`), and a note pointing at the `bytes` search
that lists every copy.

Decoder windows and required semantic lookahead are charged before use. Pointer/literal probes consume
the same inspection budget; duplicate probes within one instruction can reuse checked bytes. Unaccepted
decoder windows still count as inspected source. `inspected_code_bytes` is supplementary evidence and must
not be added again to decoded/source totals.

Native analysis/cache initialization is not interruptible. Cancellation and scan budgets govern subsequent
search work; reports disclose this distinction. Unresolved indirect flow and unsupported evidence remain
limitations, not proof that no reference exists.

File offsets are returned only when justified by retained backing. Packed image offsets in owned memory
captures are not represented as offsets in the original capture document.
