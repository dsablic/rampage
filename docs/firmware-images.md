# Firmware filesystem images

Device firmware usually ships its programs and configuration inside filesystem images: SquashFS on routers and
cameras, UBI and UBIFS on raw NAND flash, ext4 and Android sparse images on TVs and set-top boxes, an Android OTA
`payload.bin` for system updates, cpio for an initramfs, ZIP for an Android app (APK) or a packaged update.
`fs_list` lists such an image and `fs_extract` writes its files to a directory, so the binaries inside open as
ordinary analysis targets. Both are file tools in the `carve` group: they take any file path, open no project and
carry the MCP read-only annotation (`fs_list`) or the one for writing new files (`fs_extract`).

## Formats

| Format | Read |
| --- | --- |
| SquashFS 4.0 | gzip (zlib), xz, lzma, lzo, lz4 and zstd; little-endian (big-endian is read but untested) |
| ext2, ext3, ext4 | read-only, extents included |
| Android sparse image | unsparsed on the fly; the filesystem inside is opened directly. Content that is no filesystem lists as one entry, `unsparsed.img` |
| Android OTA `payload.bin` | major version 2, full payloads: REPLACE, REPLACE_BZ, REPLACE_XZ, ZERO, DISCARD. Partitions list as `<name>.img` |
| cpio | newc (`070701`) and crc (`070702`) |
| tar | ustar, GNU long names, pax `path`, `linkpath` and `size` |
| UBI | raw flash dumps and `ubinize` output, eraseblock size found from the headers (powers of two, 4 KiB to 16 MiB; bad or erased blocks at the start are skipped; OpenWrt's end-of-image marker, "EOF" in an erase counter header's padding, is accepted and noted by `carve`). Volumes list as `<name>.img` (type `image`, noted static or dynamic and with the format inside) and open through `inner`. A LEB written more than once is read from its newest copy whose data CRC checks out; a static volume reads at its data size, a dynamic one up to its last mapped LEB, unmapped LEBs before that as 0xFF |
| UBIFS | in a UBI volume or as a bare dump of its LEBs back to back. The index tree from the newest master node, then the journal written since the last commit replayed over it; data uncompressed, LZO, zlib or zstd; symlinks, hard links (noted, written as copies) and device nodes (`device major:minor`). Extended attributes are not read; fscrypt-encrypted files are listed and not decrypted; authenticated images are read without checking their HMACs |
| Device tree (`.dtb`, U-Boot FIT) | version 16 or later: nodes list as directories and properties as files holding their raw values, each property's `note` its decoded value (strings, `<cells>` or `[bytes]`); the layer notes give `model`, `compatible` and `chosen/bootargs`. A FIT image's `images/*/data` properties are its kernel, device trees and ramdisks |
| Inno Setup installer | 6.0 to 6.4 setup programs: files listed by install destination and read with checksums checked; see [Inno Setup installers](#inno-setup-installers) |
| ZIP (APK, AAB, JAR) | stored and deflate members, ZIP64; the central directory is authoritative, and inflation stops at a member's declared size; encrypted members and other methods are listed with a note and not read; members whose data overlap another's are noted. [`dex_metadata`](android.md) reads an APK's manifest and DEX files |
| Compressed image | an image of any format above (a device tree excepted) compressed with gzip, xz, bzip2 or zstd: `.tar.gz`, `.tar.xz`, `.cpio.gz`, `.img.zst`; see [Compressed images](#compressed-images) |

A delta OTA payload lists its partitions, each noted with the first operation that needs the previous build
(SOURCE_COPY, BSDIFF, PUFFDIFF, ...); rebuilding one is refused with that reason, since the payload alone cannot
reproduce it. Partition and operation SHA-256 hashes in the manifest are checked, and a mismatch is an error.

### Compressed images

A `.tar.gz` lists as the tar inside it, with no step in `inner`: `layers` has the compression (`gzip`, `xz`, `bzip2`
or `zstd`; its `size` is the decompressed one, its notes the compressed one), then the image. Several streams one
after another, as pigz, pbzip2 and pzstd write, are read as one, and checksums are checked. Bytes after the last
stream, such as a signature, are left and counted in the notes (not for bzip2, whose decoder does not say where a
stream ends). Compressed data that holds no image (a kernel, a text file, a second compression) is no image either,
and other tools treat it as they do any file: `carve` and `file_layout` name `decode_file_range` for it.

Each call decompresses the whole stream into an unlinked temporary file, held to `max_file_bytes`, `max_bytes` and
`max_ratio` as a nested image is, and takes that long: write a large archive out once with `fs_extract` to read it
many times. A member opened as `<archive>::<path>` is staged, so later calls on it decompress nothing.

### Inno Setup installers

A Windows setup program built with Inno Setup 6.0 to 6.4 lists like an archive (layer format `inno_setup`): the
loader's offset table (`RT_RCDATA` resource 11111, CRC-checked) locates the setup header, whose CRC-checked,
LZMA-compressed blocks hold the `[Files]` entries and the file locations. Each file lists at its install
destination with `\` as `/` and the directory constant first (`{app}/plugin.dll`, `{commonappdata}/...`), its
Components, Tasks, Languages and Check conditions in its `note`. Two entries installing to one destination (an
x86 and an x64 copy chosen at install time) list the second as `name~2.ext` (`~3` and on when that name is taken
too, compared case-insensitively). Reading a file decompresses its chunk (LZMA, LZMA2, zlib or bzip2, or stored),
undoes the call-instruction filter Inno applies to executables (so an extracted DLL's calls and import thunks are
as built) and checks its SHA-1 (SHA-256 from 6.4); a mismatch is an error. The layer notes name the release, the
application, the compression and the counts. `fs_extract` and member reads take the files chunk by chunk, front
to back, so each solid chunk is decompressed once, and entries sharing one file's data read it once. All reads of
one installer may decompress at most twice its chunks' declared sizes plus 64 MiB, and a chunk decompressed again
counts as output only to the compression-ratio limit.

Refused, with the reason: releases before 6.0 (named, e.g. `an Inno Setup 5.5.9 installer`) and loader tables of
a newer revision, which stay ordinary programs to every other tool (`file_layout`, `diff_firmware`); encrypted (password-protected) file data, listed with a note; data in external `setup-N.bin`
slices; entries with no data in the installer (files copied from the source medium) list as `other`. The setup
program's own uninstaller entry and the compiled `[Code]` script are not listed (the notes count them). An
installer inside a ZIP opens through `inner` (`["setup.exe"]`) or a member path (`<zip>::setup.exe::{app}/x.dll`).

Nothing external runs: every codec is pure Rust, and no extractor needs to be installed.

## Listing

```json
{"path":"update.bin","image_offset":"0x4000","inner":["system.img"],"prefix":"/etc","offset":0,"limit":200}
```

- `image_offset` (default 0) reads an image embedded in a larger file, such as one `carve` or `file_layout`
  found. Hex strings or integers.
- `inner` descends into nested images, outermost first: a partition of an OTA payload (`["system.img"]`), a UBI
  volume (`["rootfs.img"]`, then the UBIFS or SquashFS inside it is listed), an image file inside an archive
  (`["payload.bin", "vendor.img"]`). Each entry named is spooled into an unlinked temporary file. An Android
  sparse image needs no `inner`: its filesystem is opened directly.
- `prefix` keeps entries at or below one path; `offset`/`limit` page them (limit 1–1000, default 200; a page also
  stops at about 50,000 JSON bytes, with `byte_capped`).

The result has `layers` (each image on the way, outermost first: `format`, `size`, the `entry` it came from, and
`notes` such as the compression, block size or whether a payload is full or delta), `counts` by entry type over
the whole image, `total` entries matching `prefix`, `entries` and `next_offset`. Each entry has its `path` inside
the image (no leading `/`, as stored, not sanitised), `type` (`file`, `dir`, `symlink`, `char_device`,
`block_device`, `fifo`, `socket`, `image` for a partition or volume, `other`), `size`, `mode` (permission bits
including setuid, setgid and sticky, as stored), `uid`, `gid`, `link` (a symlink's target) and `note`.

`summary: true` returns, in place of `entries`, where the bytes are among the entries matching `prefix`: `files`
and `file_bytes`; `directories`, files and bytes per directory one level below the prefix (files directly in it
under the prefix itself, `.` at the root); the `largest` files; `extensions` by bytes; and `setuid_setgid` files with their mode and owner. Each
list holds the top 25 with its `_total`. Summarise first, then page a directory with `prefix`.

### Reading text files

```json
{"path":"firmware.bin","read":["etc/init.d/network","etc/rc.d/S20network","etc/config/system"]}
```

`read` (1 to 16 member paths) returns, in place of entries, each file as text: `files`, each with its `path` (the
target, when symbolic links inside the image were followed; then `requested` and `links` too), `size`,
`lines_total`, `offset`, `text` and `next_offset`. Lines are numbered from 1 (`    1\t...`) unless
`line_numbers` is false; `offset`/`limit` page each file's lines (default 400, at most 1,000), and the call's text
stops at about 50,000 bytes (`byte_capped`, with `next_offset` to continue). Bytes that are not UTF-8 are shown
lossily and NUL bytes as `␀`; a line longer than 2,000 characters is cut with its remaining bytes counted. A file
that looks binary (in its first 8 KiB more than 1% NUL bytes or 10% other control bytes) is refused with its first
64 bytes as `hex_head`; a directory, a device or a missing path gets an `error`, and so does a file larger than
4 MiB (write it with `fs_extract`), or one that fails to read. The other paths are still read; once the call's
bytes are spent the files after are marked `not_read`. Links are followed at every component (`lnk/file` with
`lnk -> etc`) and `.`/`..` collapse, stopping at the image's root. With a member path, `read` is relative to it:
`<image>::etc/init.d` with `read: ["network"]`, or `<image>::etc/config/system` with `read: []` for the file itself;
a path starting with `/` is from the image's root.

`contains` (one fragment or a list of up to 32, as `list_strings` takes it) keeps only the lines holding any of
them, case-insensitively, each still numbered by its line in the file; each file then has `matched` (lines kept),
and `offset`/`limit` count kept lines. With `contains`, a directory in `read` reads the files directly in it: the
directory path is resolved as a file path is (links and `..` followed, so a link to a directory reads that
directory), and each child link is followed too. At most 64 files are read per directory; past that the result has
`files_more` (how many were left) and `truncated: true`. Files with no matching line are counted in
`files_without_match` rather than listed, and binary ones, which are not searched, in `files_binary_not_searched`.
Subdirectories are not entered: `subdirectories_not_read` gives how many there are, the files below them and the
first 16 paths to name in `read`, so an empty `files` with it set is not "no match in the tree" (a directory that
only its files' paths name counts too, and can be read). The same call with `limit: 0` reads no file and pages the
whole list from `offset` (`next_offset` continues it), and that of `links_not_resolved`. `links_not_resolved` gives the links that lead nowhere (a
missing target, a loop) and `special_entries_not_read` counts devices, pipes and sockets. Each listed file names the directory as `in`, and a file also named in
`read` itself is listed once, as named. `<image>::etc/init.d` with `read: []` and
`contains: ["START=", "DAEMON="]` gives every init script's start order and program in one call. A member path
reads the filesystem staging would pick (one of several carve finds, by which one holds the member) and names its
`image_offset`.

## Extracting

```json
{"path":"payload.bin","inner":["system.img"],"output_dir":"/tmp/system","paths":["etc","bin/busybox"]}
```

`fs_extract` takes the image as `fs_list` selects it, an absolute `output_dir` that must not exist yet (its parent
must) or be an empty directory (not a symlink to one), and optionally `paths`: entries or directories to write,
default all. The result counts `files`, `dirs`,
`symlinks` and `bytes`, lists `executables` (absolute paths with `format` `elf`, `pe`, `macho`, `dex`, `wasm`, at
most 200; `executables_total` counts all) and `skipped` entries with their reason (at most 200; `skipped_total`),
and echoes the `limits` used. Open an executable by its path with `triage_report` or any binary tool. Files that
are boot images rather than executables are listed under `boot_images` (only when there are any; at most 200,
`boot_images_total` counts all), each with its `format` (`imx_boot_image`, `arm_zimage`, `device_tree`, `uimage`)
and `read_with`, the tool that reads it.

Every image is treated as hostile:

- **Paths.** An entry whose path has a `..`, an empty or NUL component is skipped as path traversal; a leading `/`
  is dropped, so absolute paths land under `output_dir`. Every directory on the way must be a real directory, and
  files are created exclusively (`O_CREAT|O_EXCL`), so nothing is written through an existing name or symlink.
  A duplicate name, or one that clashes on a case-insensitive filesystem, is skipped.
- **Symlinks** are created after everything else, only when their target resolves inside `output_dir`; absolute
  targets are rewritten relative to it (`/etc/hostname` from `var/hostname` becomes `../etc/hostname`). A symlink
  below another symlink, or one escaping the root, is skipped. Symlinks are never followed.
- **Special files.** Device nodes, FIFOs and sockets are skipped. Files are written 0755 when any execute bit was
  set, else 0644; directories 0755. No setuid, setgid or sticky bit is ever written.
- **Limits.** `max_bytes` (total written, default 4 GiB, at most 64 GiB; nested images and compressed
  ones spooled to temporary files and OTA partitions rebuilt on the way count too), `max_files` (files, directories
  and links written, default
  100,000, at most 1,000,000), `max_file_bytes` (any one file or nested image, default 2 GiB, at most 16 GiB) and
  `max_ratio` (default 1000, at most 100,000): once more than 64 MiB has come out, more than `max_ratio` output bytes
  per input byte is refused as a decompression bomb. Bytes that are synthesised rather than decompressed count too,
  against a nominal input: Android sparse fill and don't-care chunks (their 16-byte header), OTA ZERO and DISCARD
  extents (16 bytes each), SquashFS sparse blocks (their 4-byte block-list entry), ext and UBIFS holes (4 KiB per
  file) and unmapped LEBs of a UBI volume (64 bytes each).
  Fixed: at most 4 image layers, 500,000 entries per image, 128 directory levels (checked before backhand builds a
  SquashFS tree), 256 MiB of SquashFS tables, 4,000,000 UBI eraseblocks, and for UBIFS 64 index levels, 4,000,000
  index nodes, 8,000,000 inodes, directory entries and data blocks (index branches counted, repeats included), and
  node reads while opening of four times the image size plus 16 MiB. Exceeding a limit stops the extraction with
  an error; files written before it stay.
- **Malformed input.** Truncated or inconsistent images are errors, not partial listings. A file whose content
  turns out corrupt (a bad OTA data hash, a broken SquashFS block) is skipped with its reason and its partial file
  removed; when every file fails, the extraction is an error. OTA operations must exactly fill their extents, no two
  extents of a partition may overlap, and a partition declares at most one operation and one extent per block.
  UBI headers, volume table records and UBIFS nodes are CRC-checked: a damaged UBIFS index node, inode or directory
  entry is an error, and a damaged data node or static-volume LEB skips its file. The UBIFS index is walked without
  recursion, each child one level below its parent, and a node reached twice is refused as a cycle; a directory
  linked twice, and an entry named `.`, `..` or holding `/` or NUL, is skipped with a note. Each node type has a
  minimum and maximum length, checked from its header before the node is read; an index naming one leaf twice is
  refused. A journal that ends in a damaged node (a write cut short by power loss) is read up to it, with a note.
  Every size and offset is range-checked.

## Opening an image as a binary

`triage_report` or any binary tool given a filesystem image answers that the file is a SquashFS, ext, Android
sparse, OTA payload, cpio, tar, UBI or UBIFS image and names `fs_list` and `fs_extract`, instead of the
headerless-image guidance. Given a ZIP, it names `dex_metadata` for an APK, AAB or JAR, and `fs_list` and
`fs_extract` for its members. A file in no format rampage reads, such as a vendor update container, gets a
container-level answer from MCP `triage` and `triage_report` instead: its largest regions, the compressed
components headers describe and `carve`'s first candidates. `fs_list` and `fs_extract` given such a file with no
`image_offset` read the one top-level filesystem `carve` validates in it (as a member path does; archives inside a
filesystem, such as `.jar` files in an ext image, and the UBIFS inside a UBI image do not count), report its
`image_offset` and say so in `image_offset_from`; when carve finds several, the refusal names each offset and
format to pass as `image_offset`. An executable (an installer, a binary with an archive appended) is read as
given: its refusal names the filesystems carve finds in it.

## Reading a file inside an image without extracting it

Over MCP, any tool's `path` can name a file inside an image: the image file, the nested images `inner` would
list (zero or more), then the member's path, joined by `::`:

```json
{"path": "/fw/update.zip::rootfs.ext4.zip::rootfs.ext4::usr/sbin/daemon"}
```

The member is staged once, private (directories 0700, files 0600), under `rampage/members` in the cache
directory (`$XDG_CACHE_HOME`, else `~/.cache`), keyed by the image's path, size, modification and change times
and inode and by the steps, so later calls reuse it and its annotations stay with it. Staged members hold at most
4 GiB together (the least recently used go first); the directory is safe to delete. Member and `inner` steps with
`..` are refused, and nothing is staged for an image the server may not read. A symbolic link that is the member itself is followed inside the image (at most 8 links); a link among
its parent directories is not. The
result carries `member_of`: the image, `inner`, `member`, the `staged` file and any `links` followed. When the
member is not in the last layer named, the error asks "did you mean" the path through the nested images in that
layer that hold it: `update.zip::rootfs.ext4.zip::usr/sbin/daemon` names the missing `rootfs.ext4` step, and
`update.zip::usr/sbin/daemon` names both missing steps. Partitions and files whose bytes start an image are looked
in (inside a filesystem, only disk images, not the `.jar` or `.zip` files it holds), at most four per layer and
eight in all (and 128 file heads read), of at most 256 MiB each, three levels deep, breadth first: a level is
searched only when no image on the level above holds the member. `fs_list` on `<image>::<directory>` lists that
directory (a `prefix` given is taken inside it; `fs_extract` writes it, `paths` inside it), and another tool given
a directory names that call. `fs_list` with `read` on `<image>::<directory>` reads the paths inside it, and on
`<image>::<file>` the file itself (`read: []`) or the paths beside it.

An image file that does not start with a filesystem, such as a router factory image (a vendor header, a uImage
kernel, then the SquashFS), is read at the filesystem `carve` finds in it: the one validated SquashFS, ext, cpio,
tar, ZIP, UBI, UBIFS, sparse or OTA image there (device trees are not counted), or, when there are several (the
first 8 by offset), the one whose listing has the member (or the first `inner` step). `member_of` then has
`image_offset`. The offsets carve found are cached per image (path, size, times and inode), so a second member of
the same image costs no carve. When the member is in none or in more than one, the refusal names their offsets for `fs_list`'s
and `fs_extract`'s `image_offset`. A path that
exists as written, or whose first part is no file, is opened as given. An `inner` argument on a tool that has none
is refused with this spelling.

## Next: the endpoints inside

`endpoint_inventory` with `path` set to the image itself, or to an extraction's `output_dir`, lists the hosts, URLs, IPs and certificates the
tree's programs and configuration name, grouped by domain, and `endpoint_blocklist` turns them into a router
blocklist. See [endpoint inventory and blocklists](endpoint-inventory.md).

## Not supported yet

Vendor SquashFS variants and SquashFS 3.x; JFFS2, CramFS and YAFFS2 (`carve` finds JFFS2 and CramFS images but
`fs_list` does not read them); UBIFS extended attributes and fscrypt-encrypted content; UBI images whose eraseblock
size is not a power of two; delta OTA payloads (by design: they need the previous build); images compressed with
legacy LZMA (`.tar.lzma`), LZ4 or lzop, or behind two compressions; opening
images inside vendor containers automatically (`carve` finds the offset of
a SquashFS, ext, UBI, UBIFS, Android sparse, OTA payload, cpio, tar or ZIP image, also inside TRX, FAT, MBR/GPT or
UEFI containers; pass it as `image_offset`). ESP32/ESP8266 flash partitions are not listed by `fs_list`: `binary_info`
and `file_layout` name them, and an app partition opens with its offset in `"format": "esp"`
([ESP32 and ESP8266 firmware](raw-code.md#esp32-and-esp8266-firmware)); SPIFFS, LittleFS and NVS contents are not
read. The design and its trade-offs are in
[the plan](plans/2026-11-15-firmware-unpacking.md).

Update files that are not filesystems are not listed either, but `carve` and `file_layout` read their structure:
a DfuSe (`.dfu`) file's targets and elements, with a `raw` selector per element at its load address (a file of one
Cortex-M element opens by path alone); a plain DFU suffix and its CRC; an IFF-style chunked container's chunks
(`FORM`, `RIFF`), with the codec a chunk's payload starts with; and a run of MIDI SysEx messages, whose 7-bit
payloads `decode_file_range`'s `sysex` codec unpacks ([file layout](file-layout.md), [decoding](decoding.md#sysex-payloads)).
