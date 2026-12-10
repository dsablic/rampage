# Explicit content decoding

`binary decode` and MCP `decode_file_range` decode a selected regular-file range without requiring an
executable header. The API returns an owned `DecodedContent` buffer and a separate bounded `DecodeReceipt`.
CLI/MCP return the receipt and a requested preview; the full content stays transient. `binary decode --output`
and MCP `write_decoded_range` (group `carve`) write it to a new file instead.

When the variant is unknown, `binary probe-compression` and MCP `probe_compression` sweep the built-in families
over the range and return ranked parameter sets that `decode_file_range` accepts unchanged
([probing an unknown variant](#probing-an-unknown-variant)).

## Decoder providers

The internal `Decoder` interface accepts bytes, options and a cooperative cancellation callback. A provider
returns decoded bytes, consumed input bytes and work steps. The host supplies file access, source checks,
hashing, resource ceilings and previews. There is no dynamic provider loading, public plugin SDK or new
permission granted to the triage-report WASM ABI.

| Codec | Variant |
| --- | --- |
| `lzss-4k` | The classic 4096-byte ring: LSB-first flags, one means literal, 12-bit ring position (first byte, then the second byte's high nibble), length nibble plus three. Ring start default 4078 (`0xfee`), fill default zero. |
| `lzss` | Every LZSS parameter explicit in an `lzss` object (below). `lzss-4k` is the `lzss` variant with window 12, minimum match 3, `lsb_first`, literal bit 1, `split_byte` and `ring_position`. |
| `lz4-block` | The LZ4 block format: token, literals, 16-bit little-endian distance, match of at least four. No frame header, checksum or external dictionary. |
| `lz4-frame` | An LZ4 frame (magic `0x184d2204`): header, block and content xxHash32 checksums and the content size are verified; linked and independent blocks; no dictionary ID; only the first frame. Also the legacy format (magic `0x184c2102`) that Linux `zImage` and initramfs builds use: it has no end mark, so it ends with the input or at a block size that does not fit what is left, such as the decoded-size word a kernel build appends. |
| `lzo1x` | A raw LZO1X stream, any compression level (1, 1_15, 999), up to its end-of-stream marker. The run-length `lzo-rle` variant is refused. |
| `gzip` | One gzip member: the header, the deflate stream, and the CRC-32 and size trailer, all verified; the input after the member is trailing. |
| `zlib` | A zlib stream (RFC 1950): the CMF/FLG header check (deflate, a window of at most 32 KiB, no preset dictionary; one is refused), the deflate stream and the Adler-32 trailer, verified. |
| `lzma` | The LZMA "alone" (`.lzma`) format: a 13-byte header (properties, dictionary size, 64-bit decoded size). A size of all ones means the stream ends with its end marker, as Linux kernel builds write it; a stated size ends it there. The receipt's `dictionary_size` is the header's. |
| `lzma2` | A raw LZMA2 chunk stream with no header, ending at its end chunk. No header names a dictionary, so it is sized to the decode's output limit (the smaller of 16 MiB and 128 times the input range), which every back-reference of a valid stream fits in; the receipt reports that size. |
| `xz` | One xz stream: the stream header, block headers, each block's CRC-32, CRC-64 or SHA-256 check, the index and the footer, verified. At most one BCJ or delta filter per block. A concatenated stream after the first is trailing input. The receipt's `dictionary_size` is 0: each block names its own. |
| `sysex` | The payloads of a run of MIDI SysEx messages, unpacked from 7-bit bytes, with every parameter in a `sysex` object ([below](#sysex-payloads)). |
| `lzop` | An `lzop` file, as `carve` tags it and a Linux `zImage` built with LZO holds: the header checksum and every Adler-32/CRC-32 the blocks carry are verified; stored blocks are copied; only the first member; filters are refused. |

The `lzss` object:

| Field | Values | Meaning |
| --- | --- | --- |
| `window_bits` | 10..=13 | Offset bits (a 1, 2, 4 or 8 KiB window); the length field has the other `16 - window_bits` bits. |
| `min_match` | 2, 3 | Added to the length field. |
| `flag_order` | `lsb_first`, `msb_first` | Which bit of a flag byte describes the first of its eight tokens. |
| `literal_bit` | 0, 1 | The flag bit value that means a literal. |
| `reference_layout` | `split_byte`, `le16_offset_low`, `le16_length_low`, `be16_offset_low`, `be16_length_low` | How the two reference bytes split into offset and length. `split_byte`: offset is the first byte plus the second byte's high bits; length is the second byte's low bits. The others read a 16-bit word in the named byte order with the offset or the length in the low bits. |
| `offset_mode` | `ring_position`, `distance`, `distance_minus_one` | An absolute position in a ring (with `initial_write_offset` and `dictionary_fill`), or a distance back from the next output byte (optionally biased by one). Distances past the output start refuse. |

`initial_write_offset` and `dictionary_fill` are top-level arguments, used only by ring offsets; they must be
zero (their default for every codec but `lzss-4k`) otherwise. `lzss` parameters are refused for the other codecs.

No codec is guessed by the decoder. `lzss-4k`, `lzss` and `lz4-block` stop at the expected output size, an analyst
assertion; a reference that would exceed it refuses instead of being shortened to fit. `lz4-frame`, `lzo1x`,
`lzop`, `gzip`, `zlib`, `lzma`, `lzma2` and `xz` stop at their own end, which must fall at the expected output size: a mismatch is refused with the size the
stream decoded to, so a second call can pass it (the receipt's `completion` is then `stream_end_reached`). Trailing encoded input is reported, not silently treated as padding or certified as part
of a complete stream.

### SysEx payloads

MIDI devices take firmware as System Exclusive messages (`F0`, a manufacturer ID, data bytes below 0x80, `F7`),
whose payloads pack 8-bit data into 7-bit bytes. Codec `sysex` reads messages from the range start to the first
byte that starts none (the rest is trailing input; a malformed message is refused) and unpacks each payload on its
own. The `sysex` object (required for this codec, refused for the others; `--sysex` with JSON on the CLI):

| Field | Meaning |
| --- | --- |
| `header_length` | Bytes from each message's `F0` (counted) to its payload: manufacturer ID, device, command, counters. At least 1. |
| `trailer_length` | Bytes after the payload through `F7` (counted): 2 for a checksum and `F7`. At least 1. |
| `unpack` | `eight_to_seven`: groups of 8 bytes, a byte of high bits (bit 6 for the first data byte) then 7 data bytes; a short last group gives one byte fewer than its length. `eight_to_seven_lsb`: the same with bit 0 for the first byte. `seven_bit_words`: groups of 5 bytes of 7 bits each, least significant first, give one little-endian 32-bit word (the top 3 of the 35 bits must be zero; a payload must be a whole number of groups). `none`: the payload bytes as they are. |
| `message_prefix` | Optional hex bytes, at most 32, a message must start with (`F0` included) for its payload to count, e.g. the data command's messages only; default every message. |

A message too short for `header_length` and `trailer_length` carries no payload and is skipped (an end-of-update
message, say); both are at most 65,536. Per-message checksums are not checked. `file_layout`'s `sysex_stream` hint
([file layout](file-layout.md)) names the framing and gives these arguments, with `expected_output_size` for each
unpacking that fits. The field case, an effects unit's update of 10,004 data messages
(`F0`, a 4-byte ID, command `7E`, a 2-byte counter, 640 payload bytes, an XOR checksum, `F7`), unpacks with
`seven_bit_words` to 5,122,128 bytes whose CRC-32 is the one its last message carries. In the MCP schema `sysex`
is an untyped object (its fields are listed here only, to keep the catalog small). Raw tools' `decode` lists the
codec with the others but refuses it, as it takes no `sysex` object: write the output with `write_decoded_range` and open that file
instead, so `open_as_raw` is left out of a `sysex` result.

## CLI

An owned literal example:

```sh
printf '\007ABC' > sample.lzss
rampage --json binary decode sample.lzss --codec lzss-4k \
  --offset 0 --length 4 --expected-output-size 3
```

The output preview is `ABC`. To inspect another decoded window, set `--preview-offset` and `--preview-size`.
Offsets and lengths accept hexadecimal or decimal. A zero preview size requests hashes and metadata only.
`--output PATH` also writes the whole decoded output to a new file, for tools that need one, with the refusals of
MCP `write_decoded_range` ([below](#mcp)). Unlike MCP, the CLI first resolves the directory you typed (relative to
the working directory, through `..` or a symlink such as macOS `/tmp`) to its canonical path; the file name itself
is still never followed or replaced, and a path ending in a separator is refused. The receipt then has `written`
(`path`, the canonical path written, and `bytes`) and keeps its `preview` (MCP drops it), and the text output ends
with the path. There is no automatic extraction,
native loading or execution.

| Argument | Meaning |
| --- | --- |
| `--codec` | Required; `lzss-4k`, `lzss`, `lz4-block`, `lz4-frame`, `lzo1x`, `lzop`, `gzip`, `zlib`, `lzma`, `lzma2` or `xz` |
| `--lzss` | Codec `lzss` only: the `lzss` object as JSON, as `probe-compression` prints it |
| `--offset`, `--length` | Required original-file range |
| `--expected-output-size` | Required analyst-supplied size: where LZSS and `lz4-block` stop, where the other codecs' own end must fall |
| `--initial-write-offset` | Ring write position below the window; default 4078 for `lzss-4k`, zero otherwise |
| `--dictionary-fill` | Ring initialization byte in 0 through 255, default zero |
| `--timeout-ms` | Cooperative decode-phase timeout, default 3000, at most 10000 |
| `--preview-offset` | Decoded byte offset, default zero |
| `--preview-size` | 0 through 1024 bytes, default 256 |
| `--output` | A new file to write the whole decoded output to; never replaces a file or follows a symlink |

Native-image `--arch`, `--image-offset` and `--image-length` selectors do not apply and are rejected.

## MCP

`decode_file_range` belongs to the default core group. Its arguments use `path`, `codec`, `offset`, `length`
and `expected_output_size`, with `lzss` and underscore spellings for the optional CLI parameters above. File
offsets and lengths may be nonnegative JSON integers or hexadecimal/decimal strings. Unknown selectors and missing
codec selection refuse before source access.

`decode_file_range` writes no file. `write_decoded_range` (group `carve`, beside `fs_extract`; CLI
`binary decode --output`) takes the same decode
arguments without a preview, plus `output_path`, and writes the whole decoded output to that new file for tools
that need one; the result is the receipt with `written` (`path`, `bytes`). The path must be absolute, its directory
must exist and be named by its canonical path (a directory reached through a symlink or `..` is refused, naming
the canonical one), it must not end in a path separator, and no entry of that name may exist: an existing file or symlink is never replaced. The file
is created exclusively without following a symlink, with mode 0644 before the umask (never executable), and is
removed again if writing fails. Nothing is written when the path or the decode is refused.

Preview paging repeats the bounded decode rather than retaining a hidden payload cache. Compare source-range
and output hashes across observations; matching hashes are content evidence, not authenticity or atomicity.

To analyse the decoded bytes as code, the MCP result's `open_as_raw` is a Raw project selector (`offset`, `length`
and `decode` with these parameters) and `next` says what to add: a `profile` and the `base_address` the image
loads at. Passed as `raw` with the same `path` to `binary_info`, `list_functions`, `decompile` and the other
Raw-capable tools, it maps the decoded output as the project's code region
([details](mcp.md#a-compressed-image-as-the-code-region)). A decoded size above 64 MiB (the Raw cap) has no
selector.

The result also carries `base_candidates`, ranked load addresses for the decoded bytes as Cortex-M code with their
evidence ([details](mcp.md#load-address-candidates-and-base_check)), and `next` names one when it is clearly the
strongest. When little-endian words within 64 bytes before the range hold its compressed length and decoded size
(two different words, each value at least 16), `container_record` lists that record's words with inferred roles:
`compressed_length`, `decoded_size`, `payload_offset`, `byte_sum32` or `crc32` of the compressed bytes (with
`checksum_over`), `address` (4 KiB aligned, above the decoded size and not a power of two up to 8 MiB, which are
sizes and flags more often) or `unknown`. Address words are grouped as `base_hints` with their field offsets, and
`base_candidates` validates them against the decoded bytes. Roles are inferred from values, never from a fixed
layout.

## Receipts and limits

Receipts retain the selected source range and file size, SHA-256 of selected bytes, their additive byte sum,
the codec and its exact parameters (`lzss` for that codec), dictionary size, expected/actual output sizes, output
SHA-256, consumed/trailing input counts and work/deadline settings. Completion is labelled
`expected_output_size_reached`, never an inferred stream end. Decoded offsets are a distinct coordinate space:
they are not original-file offsets or load addresses.

| Resource | Ceiling |
| --- | --- |
| Selected encoded input | 8 MiB |
| Decoded output | 16 MiB |
| Expansion | 128:1 against the entire selected input, including trailing input |
| Decoder work | 64 Mi steps: one per token plus one per emitted byte |
| Preview | 1024 bytes |
| Encoded JSON receipt | 16384 bytes; errors refuse rather than truncate JSON |

The built-in Rust decoders cooperate with cancellation and allocation/work budgets; this is not a sandbox
for untrusted third-party provider code. Source reading and hash computation are not forcibly timed out.
File-range access requires Unix regular-file checks; other platforms refuse that operation.
Final symlinks, special files, out-of-range reads and observable descriptor/path changes are rejected.
Metadata is revalidated around reading/decoding, but file reads are not atomic with concurrent modification.

Neither a successful decode, a size match, a hash nor an additive checksum authenticates the content or proves
container-field meanings. No commercial decoded payloads, container templates or captures are bundled with
this facility; test vectors are independently owned.

## Probing an unknown variant

```sh
rampage binary probe-compression image.bin --offset 0x1110 --length 0x9c40 --expected-output-size 0x10000
```

MCP: `probe_compression` (core) with `path`, `offset`, `length` and optionally `expected_output_size`,
`candidate_limit` (1..=16, default 5), `timeout_ms` (1..=30000, default 15000) and `preview_size` (0..=128, default
48). A [file layout](file-layout.md) `compressed_component_candidate` hint supplies the payload range and
decoded-size candidates.

When the range starts with a gzip, xz, zlib (its header and a trial inflate of its first 4 KiB) or LZMA-alone header (a decoded size, when stated, of
1 byte to 4 GiB), that stream is decoded first, whole, through
`decode_file_range`'s provider and budgets (the expected size, when given, must match), and reported as
`framed_stream`: `codec`, `verified`, `decode_check` (`verified`, or why not: `decode_file_range` would refuse it,
the deadline passed, or an LZMA stream with a stated size decoded without its end marker and no supplied
`expected_output_size` to match, since LZMA has no checksum), and when it decoded its `decode_arguments` (`length`
is the input it consumed), `open_as_raw`, output size and SHA-256, consumed and trailing input and a preview. A
verified framed stream skips the sweep: `candidates` is empty and `sweep.stopped_early` is
`framed_stream_verified`. One that does not decode is reported and the sweep runs.

The sweep, within 768 Mi work steps and the deadline:

1. The LZ4 block format is tried first, once on the whole range, so a spent budget or deadline cannot skip it.
   Without an expected size, a block that ends with literals followed only by padding (one repeated byte) ends
   there; a sequence that fails leaves none of its literals in the output.
2. With an expected size, a token walk over the whole input (no copying) for each of the 160 parses (window,
   minimum match, flag order, literal bit, reference layout) keeps those that reach the size exactly.
3. Each remaining LZSS variant decodes the first 16 KiB of input, in distance, biased-distance and ring modes. For
   ring offsets, the starts tried are `window - max_match` and zero, plus the starts that best explain the first
   references when neither does. Each is scored on parse statistics: skewed length fields, references close
   behind the output end, references that read written data, and an entropy drop.
4. The best variants decode the whole range. A ring variant whose output reads the initial fill is also decoded
   with fills 0x00, 0x20 and 0xff.

Each candidate has a `verdict`, `score`, `decode_arguments` (pass to `decode_file_range` with `path`), output
size and SHA-256, consumed and trailing input, `stream_end`, literal and reference counts, `metrics`, named
`checks`, `parse_equivalents`, `same_output_variants` and a short preview. `decode_check` says whether
`decode_file_range`'s provider, with its budgets, reproduced the bytes; a reproduced candidate also has
`open_as_raw`, the Raw selector for its decoded bytes, and the report a `next` hint, as `decode_file_range` gives.
Each candidate's `container_record` reads the words before the range against its consumed length and decoded size,
and the first three candidates with `open_as_raw` carry `base_candidates` for their decoded bytes, with the
record's `base_hints` among them.

| Check | Passes when |
| --- | --- |
| `enough_references` | At least 16 references decoded |
| `input_consumed` | At most 3 trailing bytes, or trailing bytes that are one repeated byte (padding) |
| `output_entropy_below_input` | Output entropy at least 0.1 bits per byte below the input's |
| `expected_output_size_reached` | With an expected size: decoding reached it exactly |
| `length_fields_skewed`, `references_mostly_near`, `references_read_written_data` | LZSS parse statistics look like an encoder's, not noise |
| `block_ends_with_input` | LZ4: the block's last literals end at the input's end |

Variants that decode the same bytes from the same input fold into the simplest (`same_output_variants`).
Variants that split the input into the same tokens but decode different bytes, such as another minimum match,
distance bias, ring start or fill, are parse-equivalent. They are ordered by `extendable_matches`, short
references whose next output byte equals the byte after their source, which a greedy or lazy encoder would
have extended. The right parameters have almost none, and shifted ones have many. Output entropy breaks ties.

`confident` needs every check, the supplied size and a first candidate with clearly fewer extendable matches
than any parse-equivalent rival: at least two fewer and less than half as many. It must also score at least 0.05
above every passing candidate with a different parse. Otherwise passing candidates are
`plausible` and the others `weak`. Without an expected size nothing is confident. An exercised ring fill is
often undecidable from the stream, since every fill decodes self-consistently; the first is then `plausible`
and its rivals are listed.

`sweep` reports the families and parameter space, counts of variants, walks, sample and full decodes, size
mismatches, steps (including those of a decode that ran out of budget or was cancelled), and `stopped_early` when
the space was not fully tried: `work_budget`, `cancelled` (the deadline), `allocation_failure` or
`decoder_error`. Each candidate's `decode_check` reproduction shares a separate 10 s deadline per call; one that
passes it says `not reproduced`.
`not_tried` lists what is outside the sweep: other LZSS token shapes and end markers; variable-length LZ77 codes,
LZO, LZMA, deflate, zstd, Brotli and LZ4 frames (`decode_file_range` decodes LZO, lzop and LZ4 frames when named); streams not starting at the offset; and architecture-aware
plausibility.

Measured on owned inputs (`cargo run --release -p rampage-decode --example probe_sweep`, Apple silicon,
2026-11-12): seven LZSS variants and LZ4 over generated firmware-like content, a 4.9 KiB Thumb image and a
252 KiB executable. With the decoded size, every `confident` first candidate decoded the original exactly
(18 of 32 cases). The other 14 were `plausible`, 13 of them with the right parameters first; most were an
undecidable ring fill over zero-heavy content. In the 14th the right fill was a listed rival. Uncompressed and random inputs got only `weak` candidates. A 1 MiB stream takes
0.3 to 0.5 s with the size and 0.4 to 1.5 s without; 1 MiB of uncompressed or random input takes 1.3 to 2.1 s.
