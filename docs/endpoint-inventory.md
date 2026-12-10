# Endpoint inventory and blocklists

A device's firmware usually names the servers it talks to: update and telemetry hosts in URLs, bare host names in
scripts and configuration, IP literals for fallbacks, certificate pins for the servers it trusts. `endpoint_inventory`
lists them for one binary or for a whole extracted firmware tree, with the evidence for each, and
`endpoint_blocklist` writes the chosen ones as a blocklist for a router's DNS or firewall. Blocking at the router is
the least invasive fix an owner has: the device is not modified, and the block survives firmware updates.

Both are file tools in the `carve` group. They take a path, open no project and need no other tool first.

## The owner's flow

[How to check what a device records and where it sends it](device-privacy-check.md) walks through this flow
with `privacy_surface`, from the update file to a router blocklist.

1. `endpoint_inventory` with `path` set to the firmware's filesystem image (ext2/3/4, SquashFS, UBIFS, cpio, tar,
   ZIP, ...), or to a directory `fs_extract` wrote it to (see [firmware filesystem images](firmware-images.md)). A
   filesystem inside a larger file (behind a vendor header, at an offset `carve` reports) takes `image_offset` and
   `image_length`, as `fs_list` does.
   Read `domains`: each registrable domain, the hosts under
   it and the files naming it, most files first, so "five programs and a boot script talk to `*.vendor-cloud.example`"
   reads at a glance.
2. Look closer at one program: `endpoint_inventory` on its path alone traces references, so each finding names the
   functions using the string and the networking APIs they call; `decode` adds strings decoded at run time.
3. `endpoint_blocklist` with the same `path` (or the chosen hosts as `entries`) writes the list in the router's
   format.

## endpoint_inventory

```json
{"path":"/work/rootfs","cursor":null,"max_files":200,"timeout_ms":20000,"xrefs":false,"decode":false,
 "kinds":["url","host","ip"],"limit":100}
```

- `path` is an executable or any other file, or a directory. A directory is walked without following symlinks; its
  executables (ELF, PE, Mach-O, by their magic), Android packages (DEX files by their magic; `.apk`, `.aab` and
  `.jar` ZIP files) and configuration-like text files (a `#!` line, or `.sh`, `.conf`,
  `.cfg`, `.json`, `.xml`, `.prop`, `.properties`, `.ini`, `.yaml`, `.yml`, `.rc`, `.service`, `.env`, `.lua`, and
  UCI-style configuration: any file under an `etc/config/` directory, or one whose first line that is no comment
  opens a `config <type> '<name>'` section within its first 512 bytes; and shell fragments under `etc/board.d/` or
  `etc/uci-defaults/`, or whose first statement sources a library, `. /path`) are
  scanned, in the byte order of their paths. Other files are counted as `ignored`, and the first 20 are named in
  `ignored_entries` with the reason (binary data under a text name, or neither kind). A path that is not UTF-8 is
  written with `\xHH` escapes (and a backslash doubled), in components and cursors alike.
- A filesystem image is read like a directory without extracting it: `image` names its format, every file member's
  first bytes are read to classify it, and each one worth scanning is copied to a private temporary file, scanned
  and deleted. Components, cursors and paging are the paths inside the image. Symlinks are counted, not followed.
- An image inside the image (an update ZIP holding a zipped ext4, a tar holding a SquashFS, a UBI volume, an OTA
  partition), however large, is not opened on its own: it is listed under `nested_images` with the `inner` that
  reaches it (the first 50; `nested_images_total` counts them all). Pass that `inner` (outermost first, as
  `fs_list` takes it; `--inner` in the CLI, repeatable) to scan its members; cursors page within it. Each call
  reads the nested image out of its container again, so a page of a large zipped rootfs costs that read too.
- A directory scan stops after `max_files` scanned files (default 200, at most 5000) or `timeout_ms` (default
  20000, at most 120000), whichever comes first, and always after at least one file. It then returns `next_cursor`
  and `stopped` (`max_files` or `timeout_ms`): pass `next_cursor` as `cursor` to continue. Listing the tree counts
  against `timeout_ms` too (a tree that cannot be listed in time is refused: scan a subdirectory). Executables over
  256 MiB and text files over 4 MiB are skipped with their reason.
- `xrefs` looks up the functions referencing each string. It defaults to on for a file and off for a directory or
  an image, where analysing every executable would be slow. The analysis it needs waits until `timeout_ms`: past it,
  the binary's strings come back untraced (`signal` `not_traced`) with a limitation saying so. In the MCP server the
  analysis finishes in the background and is kept in the analysis store, so the same call a little later answers in
  full.
  (A 17 MB ARM program took about 20 s to analyse the first time and 0.2 s from the store.)
- `decode` runs the candidate string decoders that [`string_decoding`](mcp.md) finds in emulation (bounded as
  `string_decoding` with `evaluate`) and reads endpoints from their output.
- `kinds` keeps only rows of those kinds; `limit` caps the rows returned (default 100, at most 500). The whole
  result stays within about 56,000 bytes: rows and then groups are cut until it fits, and `endpoints_omitted` says
  how many rows were left out.

### What is found

| Kind | What |
| --- | --- |
| `url` | `http`, `https`, `ws`, `wss`, `mqtt`, `mqtts`, `coap`, `coaps`, `ftp`, `ftps`, `sftp`, `tftp`, `rtsp`, `rtsps`, `rtmp`, `rtmps` URLs. A URL whose host is built at run time (`https://%s/api`) is kept without a host. |
| `host` | A host name whose suffix the Public Suffix List knows, lowercased (DNS names ignore case). A two-label name outside a URL counts only under a common TLD (`com`, `net`, `org`, `io`, country codes that are not words...), since `user.name` or `self.id` are identifiers. Internationalized URL hosts are written in punycode. |
| `ip` | An IPv4 dotted quad (no leading zeros, optional `:port`) or an IPv6 literal of three or more groups, with a group of three or more digits (`fe80::1`), or `::1`; shorter IPv6-looking text (`7C::7`) is binary data. |
| `local` | A name or address that no outside server answers: private, shared, loopback, link-local and multicast addresses, documentation ranges (RFC 5737, RFC 3849, RFC 9637), reserved names (`example`, `test`, `invalid`, `localhost`, `local`, `internal`, `home.arpa`, any `example.<suffix>`), single-label names and names under an unknown suffix. `reason` says which; `form` says whether it was a URL, host or address. |
| `pin` | `sha256/<base64>` and `pin-sha256="<base64>"` pins, and a string that is exactly a base64 SHA-256 (with `reason`, since that is a pin only by shape). `pins_certificate` names a certificate in the inventory whose public key it pins. |
| `certificate` | A PEM block or DER certificate, parsed: subject, issuer, common name, subject alternative names, expiry, self-signed and CA flags, SHA-256 and SPKI pin. Strings inside it are not reported again. |
| `package` | A reversed-DNS package or class name of three or more labels (`com.example.app`, `org.apache.commons`): not a host. A name ending in a classic TLD (`com`, `net`, `org`, `io`...), or in a country code with four labels or a country code in front too (`de.pool.ntp.org`), is a host even when it starts like a package. A protobuf descriptor's `java_package` loses the next field's tag byte (`com.google.protobufB` lists as `com.google.protobuf`). |

Look-alikes are counted under `noise` with a few examples, never reported as endpoints:

| Noise | Rule |
| --- | --- |
| `version` | A dotted quad after `version`, `ver`, `build`, `release`, `firmware`, `fw`, `revision`, `rev`, `sdk` or `v` (within three words), or written `v1.2.3.4`. |
| `filename` | A name whose last label is a file extension (`config.json`, `run.sh`), a shared library (`libfoo.so.1`), or a name right after a path separator. |
| `namespace` | A URL or name on an XML namespace or schema host (`www.w3.org`, `schemas.android.com`, ...) or a protobuf `Any` type-URL prefix (`type.googleapis.com`, `type.googleprod.com`), or any URL in a string with `xmlns`. |
| `license` | A licence URL (`www.apache.org/licenses`, `www.gnu.org/licenses`, ...). |
| `netmask` | A dotted quad that is a contiguous mask (`255.255.255.0`). |
| `identifier` | A dotted name whose last label is mixed case (`Settings.Builder`), or with mixed-case labels under no known suffix, followed by `(`, or two labels under a TLD that doubles as a word; also a lowercase member under a type name (`google.protobuf.Api.name`, a protobuf field's full name) unless it ends in a classic TLD. |
| `import_path` | A Go or protobuf import path with no scheme (`github.com/org/repo`, or a descriptor's `go_package` with its tag and length byte before it). |

### Evidence

Each row is one value in one file (`component`), with `occurrences` and up to four `evidence` items:

- `origin`: `string` (a readable string in the image, with its `address` and `encoding`), `decoded` (emulated
  decoder output, with the blob's `address` and `decoded_by`), `text` (a `line` of a text file), `bytes` (an
  `offset` in a file no loader opened), `dex_string` (a DEX string pool entry), `dex_decoded` (the output of a
  static DEX decoder method emulated at a call site, with `decoded_by` naming the decoder, its constant inputs and
  the call's code address, and the calling method as `functions`) or `certificate`;
- `functions`: the functions referencing the string (`name@0xaddress`), and `network_apis`: the networking APIs those
  functions call, from the list `network_surface` uses.

An APK is scanned member by member: each DEX file's string pool is a component `<apk>!classes.dex`, with the
methods whose code loads the string (`const-string`) as `functions` (`Lpkg/Class;->name(params)ret`) and the Java
and Android networking calls those methods make (`java.net.URL`, `HttpURLConnection`, sockets, `WebView`,
OkHttp) as `network_apis`; each native library is a component `<apk>!lib/<abi>/<name>.so`, analysed like any ELF.
Strings an app hides behind a static decoder (`static String a(String)`, `a(int)` over a byte array) are recovered
by emulating the decoder at each call site that passes it constants, with `decode` (see
[decoded strings](android.md#decoded-strings)); they appear as `dex_decoded` evidence on the component of the DEX
file holding the call. On the privacy APK fixture with `"decode": true`, the upload URL exists only as the output
of a decoder:

```json
{"value": "https://upload.example.net/v2/audio", "form": "url", "component": "watch.apk!classes.dex",
 "signal": "network_code",
 "evidence": [{"origin": "dex_decoded",
               "decoded_by": "Lcom/example/watch/Codec;->decode(Ljava/lang/String;)Ljava/lang/String;(\"2..*)`uu/...\") at 0x0002",
               "functions": ["Lcom/example/watch/Uploader;->upload([B)V"],
               "network_apis": ["Ljava/net/HttpURLConnection;->getOutputStream", "Ljava/net/URL;-><init>",
                                "Ljava/net/URL;->openConnection"]}]}
```

`signal` ranks the row: `network_code` (referenced from a function that calls a networking API), `referenced`,
`unreferenced` (references were looked up and none found) or `not_traced`.

### Groups

- `domains`: one entry per registrable domain as the Public Suffix List gives it (its private section included, so
  `x.github.io` is its own domain; a name that is itself a suffix is its own group), or per IP address, with its hosts, the components naming it, the kinds
  seen, whether it is `local` and whether any finding is tied to networking code; most components first.
- `components`: each scanned file with its format, its finding count by kind and the non-local domains it names.

Paged directory scans group within the page; merge the pages to see the whole tree.

## endpoint_blocklist

```json
{"path":"/work/rootfs","output":"/work/blocklist.conf","format":"dnsmasq","level":"domain",
 "allow":["time.vendor-cloud.example"],"deny":[],"include_local":false}
```

- The hosts come from an inventory of `path` (a file or directory; the scan must finish within `max_files` and
  `timeout_ms`, otherwise nothing is written), or from `entries`: each one host name, URL or IP address as a whole
  (an entry with spaces or several lines is refused), taken as given.
- By default only `url`, `host` and `ip` findings are written. `include_local` adds `local` ones (documentation and
  reserved names, documentation ranges). Never written: loopback, unspecified, private, shared, link-local,
  site-local, multicast and reserved addresses and on-network names (`localhost`, `.local`, `home.arpa`), since
  blocking them at a router means nothing or cuts devices off their own network; single-label names, which are no
  DNS names a router can block; and names that are public suffixes themselves (`co.uk`, `s3.amazonaws.com`), since
  blocking one blocks every domain under it.
- `level`: `domain` (default) widens each host to the registrable domain the Public Suffix List gives, and only
  then; `host` writes the host names seen. Hosts stay at host level, listed in `kept_at_host_level` with the
  reason, when they are under shared cloud, hosting or CDN domains (`amazonaws.com`, `azure-devices.net`,
  `cloudfront.net`, `googleapis.com`, Akamai and Fastly domains, `herokuapp.com`, `github.io`...), whose names other
  customers share; when `allow` names something under their domain; or when `deny` is given and no pattern covers
  the whole domain.
- `allow`: names (with everything under them), addresses or CIDR blocks that stay reachable.
- `deny`: when given, only entries matching one of its patterns are written, at host level unless a pattern covers
  the whole registrable domain (`deny: ["telemetry.vendor.com"]` writes that host, not `vendor.com`).
- `output` must be an absolute path naming a file in an existing directory. The directory is resolved once to its
  real path (symlinks in it are followed) and the result names that path; the file itself must not be a symlink.
  It must be new or a blocklist this tool wrote (its first line is the `# rampage endpoint blocklist` header);
  replacing any other regular file needs `overwrite: true`. The list is written to a temporary file in the opened
  directory and renamed over the name, after checking again that the name is not a symlink or non-file; a replaced
  file keeps its permission bits. `replaced` says whether a file was replaced.

| `format` | Lines | For |
| --- | --- | --- |
| `hosts` | `0.0.0.0 host` and `:: host` | `/etc/hosts`, routers with a hosts list (IPv4 and IPv6 lookups). A hosts file cannot block a whole domain, so at domain level it lists the domain and every host seen under it. |
| `dnsmasq` | `address=/domain/0.0.0.0` | dnsmasq (blocks the domain and everything under it) |
| `dnsmasq_server` | `server=/domain/` | dnsmasq, answering locally only |
| `unbound` | `server:` then `local-zone: "domain" always_nxdomain` | unbound |
| `domains` | one name per line | Pi-hole and AdGuard Home lists |
| `ips` | one address per line | firewall rules |

DNS formats leave out addresses and `ips` leaves out names; `left_out` counts them, with the local, never-blocked,
single-label, public-suffix, allowed and not-denied entries. Each file starts with one `#` comment line naming the format, level and entry count.

## Limits

- Matching is lexical: addresses built at run time, encrypted or compressed data, and IPv4 addresses stored as
  integers in code are not found; strings decoded at run time are found only with `decode`, and only for decoders
  `string_decoding` recognises.
- In DEX code, a string reaches the network only through calls in the same method that loads it: a URL kept in a
  field or passed to another class reads as `referenced`. Strings an app decrypts are found only when a static
  decoder takes constants at its call site and runs within the interpreter's model and budgets; strings built
  across methods or loaded from resources at run time are not seen; the manifest and `resources.arsc` are not
  scanned.
- `network_code` means a referencing function calls a networking API directly; a string passed to a helper that
  makes the call reads as `referenced`.
- The Public Suffix List is the one compiled into the `psl` crate (MPL-2.0 data; see THIRD-PARTY-NOTICES), so
  suffixes added later are unknown and names under them read as `local`.
- A blocklist blocks names and addresses, not traffic: a device can still reach a server through an address it
  hard-codes elsewhere, a DNS-over-HTTPS resolver, or a name the firmware builds at run time.
