# Swift metadata

Status: queue item 6, after `__CxxFrameHandler4` ([plan](2026-12-05-msvc-fh4.md)). Slice 0 (corpus and headroom)
done 2026-12-05.

## Why

rampage shows every Swift name mangled (`_$sSe4fromxs7Decoder_p_tKcfCTq`, not `dispatch thunk of
Decodable.init(from:)`): `language.rs` demangles C++, Rust and MSVC names, not Swift. A stripped Swift executable
lists only `sub_` functions, though the binary still describes its types: the `__swift5_*` sections hold a nominal
type descriptor per struct, class and enum (name, parent, metadata accessor), field records (names and mangled
types), protocol conformances (type, protocol, witness table) and the protocols it declares. What an analyst loses:
readable imports and symbols, the program's types and their fields, and which functions are metadata accessors and
protocol witnesses.

## Corpus

Built here with the Xcode toolchain (`swiftc` 6.4.2) by `tools/swift-corpus/build.sh`, from release sources
fetched by URL and SHA-256: `swift build -c release` for arm64 and x86_64 (SwiftPM links Swift dependencies
statically), each executable with a stripped twin and its truth (every `$s` symbol, mangled and as
`swift-demangle --simplified` prints it). Outputs stay in `target/swift-corpus`.

| Set | Input | Why |
| --- | --- | --- |
| Dev | swift-argument-parser 1.5.0's examples `math`, `repeat`, `roll` | property wrappers, `Codable`, generics, protocol-heavy library code |
| Acceptance (never tuned on) | `tools/swift-corpus/yamlcheck` over Yams 5.1.3 and swift-collections 1.1.4 | classes, enums with payloads, a C library (libyaml) underneath, collection generics |

Truth: the unstripped build's symbols name every own function, so on the stripped twin a name rampage gives can be
checked by address, and each own function's kind (protocol witness `TW`, metadata accessor `Ma`, a method with a
vtable method descriptor `Tq`) says what metadata could name it. Demangling is checked against `swift-demangle`.

## Slice 0 result (2026-12-05)

`tools/swift-corpus/headroom.py`, stripped arm64 builds (x86_64 within 3 functions per program):

| | dev (3 programs) | acceptance `yamlcheck` |
| --- | ---: | ---: |
| own Swift functions | 8,858 | 9,015 |
| ... protocol witnesses (named by a conformance's witness table) | 1,943 | 1,779 |
| ... type metadata accessors (named by a type descriptor) | 298 | 199 |
| ... class methods with a vtable entry | 3 | 16 |
| ... no metadata names them | 6,614 | 7,021 |
| named by rampage today | 0 | 0 |
| Swift imports, shown mangled today | 1,849 | 1,234 |

Demangler: `symbolic-demangle` (MIT, a vendored Swift 5.5.1 C++ demangler, the only maintained crate) demangles
5,380 of `math`'s 5,684 symbols and 13,521 of `yamlcheck`'s 13,886; what it leaves mangled are manglings newer than
5.5 (`Md` demangling cache variables, `MR` mangled-name references, `g5`/`Tm` merged and outlined forms), and its
full output differs from `swift-demangle`'s in a quarter of names (`Swift.String?` printed as
`Swift.Optional<Swift.String>`, the name-only mode dropping argument labels).

So the gain is in three places: every Swift name rampage shows (imports, symbols of unstripped builds, `language`
output), the types and fields the descriptors list, and a quarter of a stripped binary's own functions named from
witness tables and descriptors. The rest (closures, specializations, plain functions) has no metadata naming it;
that stays the signatures' and the decompiler's job.

## Slices

1. **Demangle Swift.** Every Swift name rampage shows comes out demangled wherever C++ names do (imports, symbols,
   `language_metadata`, decompiler output, search). Proposed (to confirm): a Rust port of the Swift demangler (the Swift
   project's `Demangler.cpp`/`NodePrinter.cpp`, Apache-2.0 with the runtime library exception, current version),
   not `symbolic-demangle`: no second C++ build in the loader path, the current mangling grammar, and the
   simplified printing analysts read. Target: every own and imported `$s` name of both sets demangled, the
   simplified form equal to `swift-demangle --simplified` for at least 99%, no panic or hang on the fuzzed corpus
   names.
2. **Types and conformances.** The loader reads `__swift5_types`, `__swift5_fieldmd`, `__swift5_proto` and
   `__swift5_protos` (relative pointers, context descriptors, mangled type references resolved through symbolic
   references): `language_metadata` lists types (kind, full name, generic parameters, fields with demangled
   types, class superclass) and conformances; metadata accessors and witness-table entries become named discovery
   hints (`type metadata accessor for T`, `protocol witness <n> for P in conformance T`, with the requirement's name
   when the protocol is the binary's own). Target: on the stripped dev and acceptance builds, every own type the
   unstripped symbols list, and every accessor and witness named at the truth address, none wrong.
3. **Class vtables and `swift_` runtime calls (on demand).** vtable entries to method impls, `swift_allocObject`
   sizes to class layouts as C++'s `operator new` does.

## Out of scope

Swift on Linux and Windows (ELF and COFF carry the same sections under other names; on demand), reabstraction
thunks and async function splitting in the decompiler, and Objective-C interop beyond what the ObjC reader already
does.
