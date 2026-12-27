# File layout

MCP `file_layout` and `binary layout` map any regular file in one call, without a loader, header or mapping.
They are the first look at headerless firmware or an unknown blob: where the padding is, which parts look
packed, where the text is, and what the occupied parts hash to. Nothing is decoded, extracted or executed.

```sh
rampage binary layout firmware.bin
rampage --json binary layout firmware.bin --offset 0x8000 --length 0x40000 --block-size 1024 --utf16
```

MCP takes the same fields with `path`: `{"path": "firmware.bin", "offset": "0x8000", "length": "0x40000"}`.

## Requests

| Argument | CLI flag | Default | Meaning |
| --- | --- | --- | --- |
| `offset` | `--offset` | 0 | Original-file offset where the selection starts. |
| `length` | `--length` | rest of file, at most 64 MiB | Selected bytes, 1..=64 MiB. |
| `min_fill_run` | `--min-fill-run` | 64 | Shortest run of one repeated byte reported as fill, 8..=16 MiB. |
| `block_size` | `--block-size` | 4096 | Entropy block size, 512..=16 MiB. Blocks start at `offset`. |
| `min_string_length` | `--min-string-length` | 6 | Shortest printable run counted as a string, 4..=64. |
| `cluster_gap` | `--cluster-gap` | 64 | Largest gap between strings of one cluster, 1..=4096 bytes. |
| `cluster_min_strings` | `--cluster-min-strings` | 3 | Fewest strings a cluster needs, 1..=64. |
| `utf16` | `--utf16` | false | Also cluster UTF-16LE strings of ASCII-range characters. |
| `hints` | `--no-hints` | true | Report heuristic hints. |
| `region_limit` | `--region-limit` | 128 | Regions returned, 1..=256. |
| `block_limit` | `--block-limit` | 1024 | Per-block entropy values returned, 1..=4096. |
| `cluster_limit` | `--cluster-limit` | 16 | String clusters returned, 1..=128. |

An explicit zero length, an offset at or past the end of the file and a range outside the file are refused. Offsets
and lengths accept integers, hex (`0x...`) or decimal strings.

## Results

Every `offset` and `length` in the result is an integer count of original-file bytes, as in `inspect_raw_code`,
`decode_file_range` and `carve`. Hint values that are addresses (`initial_sp`, `reset_handler`) are hex strings.

- `source_offset`, `source_length`, `source_size` and `source_range_sha256`: the selection, the file's size and the
  SHA-256 of the selected bytes. `source_observation` says the file was revalidated around a non-atomic read, as
  for `inspect_raw_code`.
- `summary`: occupied bytes and regions, fill bytes by kind (`0xff`, `0x00`, other), high- and low-entropy bytes,
  string and cluster counts. Totals cover the whole selection, including list items that were cut off.
- `regions`: the selection as contiguous runs. `kind` is `fill_ff`, `fill_zero`, `fill_other` (with `fill_byte`)
  or `occupied`. A fill region is a run of one byte at least `min_fill_run` long; everything between fill runs,
  shorter runs included, is occupied. Occupied regions carry `sha256` and `entropy_bits_per_byte` of their bytes.
  A fill run of any length is one region.
- `entropy`: Shannon entropy in bits per byte, rounded to two decimals, for the whole range (`whole_range`) and
  per block. `entropy.blocks` is an array of numbers, one per block, where block `i` starts at
  `source_offset + i * block_size`; `last_block_bytes` is the size of the last, possibly short, block. `spans`
  merges adjacent blocks that are high (at least 7.2) or low (at most 2.0), with their `block_count`, minimum and
  maximum; medium blocks are not listed. Entropy measured on a small sample is biased low: uniformly random
  256-byte blocks average about 7.2 bits per byte, so half of them would miss the high threshold, while 512-byte
  blocks average about 7.6. The block size is therefore at least 512, and a last block shorter than 512 bytes is
  not classified. High entropy is typical of compressed or encrypted data and low entropy of padding or tables,
  but the flags are statistics, not identifications.
- `string_clusters`: dense areas of printable strings (bytes 0x20..0x7e and tab, as `list_strings` counts them),
  from the first string's start to the last one's end, where consecutive strings are at most `cluster_gap` bytes
  apart. Each has its `encoding` (`ascii` or `utf16_le`), string count, string bytes, `density` and up to three
  previews. A preview's `length` is the string's size in bytes, `characters` its length in characters, and `text`
  at most 48 characters, with `truncated` set when cut. `list_strings` returns every string; this is a map of
  where they are.
- `hints`: heuristic candidates, labelled by `hint_interpretation: heuristic_candidates_not_mappings`. Each has a
  `kind`, an `offset`, its `evidence` and an object named for the kind. A `filesystem_image` hint comes first when
  the selection starts with the magic numbers of a filesystem image or archive that `fs_list` reads (ext2/3/4,
  SquashFS, UBI, ZIP and the rest): its evidence names the format and points at `fs_list` (`summary: true`),
  `endpoint_inventory` and `fs_extract`, since a byte layout of a filesystem shows only its blocks. When the cap is
full it displaces the last hint of another kind, never a vector-table hint. Vector-table and compressed-component
  hints share the cap of 8. Vector-table hints come first and are never displaced; compressed-component hints
  fill the remaining places. Each kind is listed in offset order.

  `cortex_m_vector_table_candidate` has a `cortex_m` object (`initial_sp`, `reset_handler`,
  `handler_words_checked`, `handler_words_plausible`). It is checked at the start of each occupied region and at
  the word-aligned offset just before it, since a table whose first byte equals the preceding fill byte starts
  inside the fill run. It needs a word-aligned initial SP in the SRAM (0x20000000..0x3ffffffc) or CCM
  (0x10000000..0x11000000) range, followed by an odd reset address below 0x20000000, and at least 4 of the next 14
  exception words inside the range, at least half of them zero or odd code-region addresses. Only region starts
  are checked, so a table that follows padding shorter than `min_fill_run`, or that sits inside occupied bytes,
  gets no hint; lower `min_fill_run`, or open the range as a Cortex-M Raw Project with `vector_table` set to its
  address. A candidate establishes no architecture, load base or entry point; [raw-code windows](raw-code.md#raw-code-windows) and
  [Sleigh decoding](sleigh-decoding.md) take those as explicit analyst assertions.

  `arm_zimage` is an ARM Linux `zImage` found by its header word (0x016f2818 at 0x24) anywhere in the range, at
  most four. Its evidence gives the header's start and end words and size, the kernel's compression (gzip, lzo,
  lz4, xz, zstd or lzma, from the first stream magic after the header that decodes), the compressed stream's offset
  and length, its decoded size and whether the size word the kernel build appends agrees, the `Linux version`
  banner, an appended device tree, and `decode_file_range` arguments to pass unchanged (also to
  `write_decoded_range`). The gzip, lzo and lz4 kernels are decoded in memory (at most 96 MiB, 5 s) for these
  facts; xz, zstd and LZMA kernels are only located. The arguments are left out past `decode_file_range`'s limits
  (8 MiB in, 16 MiB out).

  `imx_boot_image` is an NXP i.MX boot image found by its Image Vector Table on a 1 KiB boundary of the range, at
  most four: the IVT version, entry and load address, the boot data's image range (and whether it is a ROM
  plugin), the DCD's command counts and how many registers its writes set, the HAB state (unsigned when the CSF
  pointer is 0, else whether a CSF header is there), and a `raw` selector (`ARM:LE:32:v7` at the IVT's address
  with the entry) for the code. An IVT whose entry is a Thumb address is an i.MX RT image (a Cortex-M7 booting
  from FlexSPI NOR, its FlexSPI configuration block `FCFB` at the image start and the IVT at 0x1000): its evidence
  says "i.MX RT boot header" and the selector is `cortex-m` from the image start (the boot data's start) with
  `vector_table: true`, which finds the vector table behind the boot header ([raw code](raw-code.md)).

  Three update containers are recognised at the start of the range, each with a `structure` object holding what
  was parsed:

  - `dfuse_image`: a DfuSe (DFU 1.1a) file. `structure` has the prefix's `version` and `image_size`, each
    target's alternate setting, name, size and `elements` (`header_offset`, `data_offset`, `address`, `size`),
    and the DFU `suffix` (vendor, product and device IDs, DFU version, the stored CRC and `crc_valid`: the CRC-32
    over every byte before it). The evidence gives one line per element with the `raw` selector that opens it at
    its load address: `cortex-m` with `vector_table: true` when the element starts with a Cortex-M vector table
    (an SRAM initial SP, an odd Reset inside the element, most of the next 14 words zero or odd addresses inside
    it), else the same range with `"profile":"<processor>"` to fill in. A compressed-component candidate whose
    header lies in the DfuSe headers before an element is dropped (its size word is the element's).
  - `dfu_suffix`: a whole file that ends with a plain DFU suffix whose CRC-32 holds; the firmware is the bytes
    before it, with no load address recorded.
  - `iff_container`: an IFF-style chunked container, `FORM` or `RIFX` (big-endian) or `RIFF` (little-endian): a
    32-bit length, a four-character form type, then chunks of a four-character tag, a 32-bit length and the
    payload, padded to an even length. `structure` has `magic`, `byte_order`, `form_type`, `length`, `extent`,
    `chunk_count` and the first 256 `chunks` (`tag`, `offset`, `length`, `payload_offset`, and `payload_codec`
    when the payload starts with a gzip, xz, zlib or LZMA stream; the evidence then gives `decode_file_range`
    arguments). Only the top level is walked: a `LIST` or nested `FORM` is one chunk.
  - `sysex_stream`: back-to-back MIDI System Exclusive messages (`F0`, a manufacturer byte below 0x80, data
    bytes below 0x80, `F7`), at least two or one that fills the range. `structure` has the message count and
    length, `common_prefix` (hex, at most 16 bytes every message starts with), `commands` (the byte after the
    prefix, most frequent first, with message counts), the length range and the most frequent `lengths`,
    `payload_7bit` (always true: a byte of 0x80 or more other than F7 ends the run), the `checksum` rule that
    computes the byte before every F7 (`xor`, `sum` or `twos_complement` of the bytes from `from`), a
    `counter`: a one- or two-byte field of 7-bit bytes after the command that counts the main command's messages
    up by one (`offset` from F0, `width`, `order` `little` or `big` for the 7-bit groups), and a `length_field`:
    such a field right before the payload whose value is every main-command message's payload length (`unit`
    `bytes`, `groups_of_5` for 7-bit words, or `eight_to_seven_bytes` for the unpacked size). The byte after the
    prefix is a command only when it is no counter and takes at most 8 values (or one of them covers most
    messages); otherwise every message counts. The checksum rule and the fields are inferred from the first 4,096
    messages, the checksum and length field then checked on all. The evidence gives `decode_file_range` arguments
    for the `sysex` codec ([decoding](decoding.md#sysex-payloads)) for the main command's messages: the header runs
    through the counter or length field (or the command), the trailer is the checksum (when one was found) and F7,
    and `expected_output_size` is computed for `seven_bit_words` (when every payload is a whole number of 5-byte
    groups) and `eight_to_seven`; messages shorter than header and trailer are counted and skipped. A run over the
    8 MiB decode input limit is given as parts that end at message boundaries, to decode one by one and join.
    Which unpacking the device uses is not known from the framing: check the output.

  `load_record_stream` is a binary load-record stream at the start of the range, or several one after another (at
  most eight listed): 16-byte block headers whose bytes XOR to zero, a first block with the entry and the stream's
  length, then blocks of an address, a count and their data (fill blocks repeat a word), ending exactly at the
  stated length after at least three blocks. One evidence line per stream gives its offset, length, block and fill
  counts, entry, address runs and the `raw` selector (`"format":"load_records"` at its offset, with
  `"profile":"<processor>"` to fill in: a stream may be for another core than the ARM one, and one whose entry lies
  in none of its runs says so; [raw code](raw-code.md#load-record-streams)).

  `uboot_environment` is a U-Boot environment (the default one built into the bootloader, or a stored copy): a
  run of at least three NUL-separated `name=value` variables around `bootcmd=` or `bootdelay=`, at most two. Its
  evidence gives the count and bytes, `bootcmd`, `bootargs`, `bootdelay` and the other boot variables present
  (values cut at 400 characters), every variable's name, and which boot commands (`bootm`, `booti`, `bootz`, as
  whole words) and `hab_auth_img` the commands call. No `hab_auth_img` does not by itself mean nothing is checked:
  a signed FIT under `bootm`, or a build that authenticates inside `bootz`/`booti`, depends on the U-Boot build.

  `compressed_component_candidate` is a header-checked compressed-component candidate: a small header whose
  words agree with the bytes after it. Its `container` object has `header_offset` (the first field matched; the
  header may start earlier), `payload_offset`, `payload_length`, `payload_entropy_bits_per_byte`, `byte_order`
  of the matched words, `size_field` (the word equal to the payload length), `checksum_field` when one verifies
  (`kind` `byte_sum32`, `byte_sum16` or `crc32`, with its `offset` and `value`), `payload_end` (`range_end`,
  `fill_run`, `next_candidate` or `none`), `payload_codec` when the payload starts with a gzip, xz, zlib (its
  header and a trial inflate of its first 4 KiB) or LZMA-alone header (the codec `decode_file_range` takes; the evidence then gives its offset and length),
  `decoded_size_candidates` (header words 1 to 128 times the payload length; words whose low 16 bits are zero, as
  often a version or flags word as a size, come last), `decoded_size_sums` when two adjacent words sum to a further
  candidate (an offset and a length of the last of several parts laid end to end: the first word is a
  decoded-size candidate that also stands earlier in the header, as the earlier part's size, and the second is
  smaller; offered after the single words, since a single word may state only the first part), `other_header_words` (uninterpreted; a load address or flags may be among them) and `checks_passed`.
  Headers are looked for where a payload starts at most 128 bytes after the start of the range, of an occupied
  region (the first 4096), or of the previous candidate's payload end (so back-to-back components chain). Fields are 32-bit words,
  little or big endian, within the 64 bytes before the payload. A candidate needs a size word of at least 64 that
  fits in the range, and either a checksum over exactly the payload (a 16-bit sum also needs a boundary or a
  packed payload) or a payload of at least 6.5 bits per byte that ends at the range end or a fill run, with a
  decoded-size word. `decode` holds `decode_file_range` arguments that were tried in memory and turn exactly the
  payload into exactly a stated size: the classic 4 KiB-ring LZSS, an LZ4 block, or the codec of `payload_codec` (at
  most 32 decodes within 1 s, payloads with a checksum first). `dictionary_fill_unproven` says that the LZSS stream
  copies from the ring before writing there, so the sizes cannot tell the right `dictionary_fill`. Without `decode`,
  hand `payload_offset`, `payload_length` and a
  decoded-size candidate to `probe_compression` ([decoding](decoding.md#probing-an-unknown-variant)). Not
  checked: checksums over the header or the decoded bytes, checksums other than these three, and fields wider
  or narrower than 32 bits other than 16-bit sums. Payload entropy is measured over its first 64 KiB. Byte sums
  are always checked. CRC-32 is tried only for a packed payload that ends at a boundary or has a decoded-size
  word, and over at most 64 MiB per call. Entropy is sampled once per payload start and length, over at most
  256 MiB of samples per call; past that a payload counts as not packed. `bounds.container_search` reports the
  seeds examined, the CRC bytes, and whether the seed limit, the CRC budget or the entropy budget
  (`entropy_budget_exhausted`) was reached, in which case candidates may be missing. On 64 MiB of concatenated
  executables the search adds about 0.1 s of CPU to the layout (release build, 2026-11-12); on the first 64 MiB
  of a 153 MB ext4 image, whose small words fit as sizes everywhere, the whole layout takes 2.5 s with the
  entropy budget spent (it took 28 s without one).

## Bounds and continuation

The selection is at most 64 MiB, read into memory once. A request without `length` on a larger file covers the
first 64 MiB from `offset`.

`bounds` has, for each list, the `total`, the number `returned` and `next_offset`, the offset of the first item
left out; returned items are a prefix in offset order. Regions, blocks and clusters are capped by `region_limit`,
`block_limit` and `cluster_limit`. When one of them was cut, or the 64 MiB cap stopped a whole-file request,
`continuation` gives the `offset` and `length` of a follow-up call and names what was `truncated` (`regions`,
`blocks`, `string_clusters` or `range`). With an explicit `length`, the follow-up starts at the first item cut off
and restarts every list there, so items after it may repeat, and its entropy blocks are aligned to the new offset;
following continuations until there is none covers the whole selection. A whole-file request the 64 MiB cap
stopped continues with the next 64 MiB instead, even when a list was cut earlier: a fragmented image (a
filesystem's small blocks fill `regions` within its first 64 KiB) would otherwise never reach its end. A list cut
off in that part stops at its `bounds.<list>.next_offset`; request that offset with an explicit `length` reaching
the continuation's offset to read the rest of it.

Two lists do not move the continuation. Entropy spans are capped at `block_limit` and at most 128: they summarise
`entropy.blocks`, which is complete up to its own cut, so spans past their cap can be read from the block values.
Hints are a sample of at most 8: `bounds.hints` says how many there were and the lowest offset of any omitted
hint, which may lie below returned hints of another kind; call again from that offset to see more.

When the blocks were cut off, `entropy.suggested_block_size` is the smallest power of two that fits every block in
`block_limit`, or 16 MiB, the largest block size, when none does (only a 64 MiB selection with a `block_limit`
under 4 is in that case).

The whole JSON result is at most 60000 bytes or refused, naming the limits to lower. The defaults fit even when
every list is full of long entries, such as escape-heavy string previews and alternating entropy spans.

## Limits

- Unix regular files only, with the same checks as the other file-range tools: no symlinks or special files, and
  the file must not change during the read.
- One read of the selection into memory, then linear passes. A 16 MiB image of alternating 1 MiB random and 0xff
  blocks takes about 0.6 s end to end with a development build of the CLI (2026-11-09, Apple silicon).
- Random data contains short printable runs by chance, so high-entropy regions show chance string clusters (of
  short strings, density up to about 0.5 with the defaults). Read clusters against the entropy spans, or raise
  `min_string_length`.
- No format, architecture or codec detection (a compressed-component candidate names a codec only where one was tried and
  fits): [`carve`](cli-reference.md) finds embedded headers and the components whose header verifies,
  [explicit decoding](decoding.md) decompresses a range with supplied or probed parameters, and `binary triage` reports
  whole-file entropy of loadable formats, plus code sections judged encrypted or packed from their entropy and
  decode evidence.
