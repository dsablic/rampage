# Swift metadata

Status: queue item 6, after `__CxxFrameHandler4` ([plan](2026-12-05-msvc-fh4.md)). Slice 0 (corpus and headroom)
done 2026-12-05. Slice 1 (demangling) done 2026-12-05.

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

## Slice 1 result (2026-12-05)

`crates/rampage-swift-demangle` ports `Demangler.cpp`, `NodePrinter.cpp` and `Punycode.cpp` at
`swift-6.4.2-RELEASE` (no unsafe, no dependencies): the `$s`, `_$s`, `$e`, `_$e`, `$S`, `_$S` and `_T0` manglings,
full and simplified printing, a resolver hook for symbolic references (slice 2 supplies the resolution). Apple's
6.4.2 toolchain also emits `Md` (demangling cache variable) and `MR` (mangled-name reference), which the release
sources lack; both were added as its `swift-demangle` prints them. `language.rs` routes Swift names to it, and a
function whose simplified name collides with another's takes the full form.

`swift_demangle_check` (`crates/rampage-eval/examples`), every name of each truth file, simplified against the
truth's `swift-demangle --simplified` column and full against `xcrun swift-demangle --compact`:

| Truth file | Names | Simplified equal | Full equal | Left mangled |
| --- | --- | --- | --- | --- |
| dev `math` arm64 / x86_64 | 5,684 / 5,685 | all | all | 0 |
| dev `repeat` arm64 / x86_64 | 5,053 / 5,054 | all | all | 0 |
| dev `roll` arm64 / x86_64 | 5,049 / 5,050 | all | all | 0 |
| acceptance `yamlcheck` arm64 / x86_64 | 13,886 / 13,886 | all | all | 0 |
| total | 59,347 | 100% | 100% | 0 |

The Swift project's own test inputs (`manglings.txt`, `simplified-manglings.txt`, kept as crate test data) pass
on every line in scope: 264 and 9 checked, 248 and 208 old-mangling (`_T`) lines skipped, 7 lines without an
expectation skipped, no known failures. 500,000 fuzzed inputs (random bytes and mutated corpus names) neither
panic nor hang. `rampage language inspect` on `math` (arm64) demangles all 5,081 Swift symbols; `rampage funcs`
leaves 54 of its 981 named Swift functions mangled, where even the full form is shared (8 `one-time initialization
function for configuration`, merged copies of one thunk).

Review fixes (2026-12-05): word substitutions could copy an 8,000-byte word per input byte (a 14 KB name reached
1.1 GB in the C++ design); an identifier longer than the 4,096-byte output now fails, and the arena caps text at
1 MiB and child links at 2^20 (the same name: None in 0.2 ms, 2 MB). A `Tf...p` cut off at the end fails instead of
looping until the node budget. Where `swift-demangle` would print `<<too complex>>` (nesting past 768) or
`<null node pointer>`, the name counts as not demangled; no corpus name is affected. Mach-O `__T0` and `__$s` names
lose one underscore first, as `swift-demangle` does (`__T0SS` is `String`). Stack: about 256 KiB at the crate's
opt-level 2 (set in the workspace for dev builds), about 4 MiB unoptimized.

Slice 2 notes (API, not built yet): slice 2 needs the parsed tree, not only text, so expose a tree API
(`demangle_type_tree` returning the `NodeFactory` and the root). A resolver for nested symbolic references needs an
entry that demangles a referenced mangled name into the existing factory, with a recursion-depth guard against
self-referencing metadata. `NodeId` is not tagged with its arena: an id from one factory reads garbage (not a panic)
in another, so the API should keep ids and their factory together.

## Slices

1. **Demangle Swift.** Every Swift name rampage shows comes out demangled wherever C++ names do (imports, symbols,
   `language_metadata`, decompiler output, search). Decided 2026-12-05: a Rust port of the Swift demangler (the Swift
   project's `Demangler.cpp`/`NodePrinter.cpp` at `swift-6.4.2-RELEASE`, the installed toolchain's, Apache-2.0 with
   the runtime library exception; credited in NOTICE),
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
