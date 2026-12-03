# C++ class layout from stripped code

Status: queue item 6 after parameter types ([plan](2026-11-27-parameter-types.md)). Slice 0 (the measurement)
done 2026-12-03 at 1.21.0; slice 1 next.

## What a stripped method looks like today

tinyxml2 10.0.0, `zig c++ -O2`, x86-64 musl, stripped. `XMLNode::InsertEndChild(XMLNode *)` (0x1012d10):

```c
astruct_1012d10_RSI * sub_1012d10(astruct_1012d10_RDI *param_1,astruct_1012d10_RSI *param_2)
  iVar2 = param_2->field_0x8;
  if (iVar2 != param_1->field_0x8) ...
  iVar4 = param_2->field_0x10;
  ...
    if (param_2 == *(astruct_1012d10_RSI **)(iVar4 + 0x38)) {
  ...
    (**(code **)(*(int8 *)param_2->field_0x60 + 0x28))();
```

The DWARF layout of `XMLNode` (`rampage type layout`) is 0x68 bytes: vptr at 0, `_document` 0x8, `_parent` 0x10
(`XMLNode *`), `_value` 0x18 (`StrPair`, 24 bytes), `_parseLineNum` 0x30, `_firstChild` 0x38, `_lastChild` 0x40,
`_prev` 0x48, `_next` 0x50, `_userData` 0x58, `_memPool` 0x60 (`MemPool *`, a class with a vtable).

What parameter types slice 1 already gets right: every offset it names is a true member start. What it lacks:

1. **One type per class.** `this` and the argument are both `XMLNode *`, yet each parameter of each function gets
   its own structure (`astruct_<entry>_<register>`), so no two methods agree and fields seen in one method never
   reach another.
2. **Field types.** `_parent` is read as an integer and dereferenced by hand (`*(iVar4 + 0x38)`); a field that is
   dereferenced is a pointer, and one compared with or stored from a value of class C is a `C *`.
3. **Size and the vtable pointer.** The constructor's `operator new(0x68)` and its vptr store say how big the class
   is and which vtable it carries; neither reaches the type.

The pieces rampage has: RTTI class names and hierarchy (`rtti_classes`), Itanium and MSVC vtables with their slots,
virtual calls resolved to a vtable slot in decompilation, slice 1's synthesized structures, and callee prototypes
(slice 2).

## Corpus

Built from public release tarballs (`target/flywheel/sources`), `zig c++`, static against musl, `-g`, x86-64 and
AArch64; the stripped twin is what is decompiled, the DWARF twin the truth, as for parameter types.

| Set | Input | Why |
| --- | --- | --- |
| Dev | tinyxml2 10.0.0, jsoncpp 1.9.5, O0 and O2 | a virtual node hierarchy; value classes, `std::string` members, readers and writers |
| Acceptance (never tuned on) | Box2D 2.4.1, O2 | shape, joint and contact hierarchies, many float members |
| Holdout (read once) | LevelDB 1.23, O2 | abstract `Iterator`, `Comparator`, `Env`; pimpl classes |

Truth, per function the DWARF twin defines: each parameter (and `this`) whose type is a pointer or reference to a
class, the class's name, size and members (offset, size, whether a pointer and to which class), and whether it has a
vptr. Library code (libc++, musl) is excluded as for parameter types: only functions the project's own objects
define are scored.

## Metrics

Per position (a parameter typed `C *` in the truth):

- **class**: the existing types-eval class (`struct_pointer` correct, `pointer` or integer missed).
- **unified**: the recovered pointee is the type every other position of class C got (one type name per class);
  the headline. Scored as the share of a class's positions that carry its most common recovered type.
- **fields**: of the offsets the decompiled C names on that position, how many are true member starts of C (or of
  a member's own layout); and of C's members any position names, how many the recovered type has.
- **field types**: of the named members that are pointers in the truth, how many the recovered type declares as
  pointers, and to the right class.

Per class: recovered size against `sizeof`, and the vptr member at offset 0 for a class with virtual methods.

## Slices

0. **Measure.** `tools/cpp-dev/build.sh` (the corpus above), `rampage-eval class-truth`, and a `class_headroom`
   example that scores the four position metrics and the two class metrics on `--path raw|api`. Record dev and
   acceptance; holdout not built.
1. **One type per class.** Positions linked by evidence share one synthesized structure: methods in one vtable (their
   `this`), a callee's parameter and the caller's argument (slice 2's locks), a constructor's `this` and the object
   `operator new` returned; named from RTTI where the class has one (`XMLNode`), otherwise `aclass_<vtable>` or by
   the first constructor. Fields are the union of every member's accesses.
2. **Field types.** A field that is dereferenced is a pointer; one that holds a value of a unified class is a pointer
   to it; a field read only at offset 0 by an indirect call through it is a vptr.
3. **Size and vptr.** Size from `operator new` in a constructor's caller (or the largest access); the vptr member
   from the constructor's store of a vtable address.

Each slice states its targets once slice 0 has measured the headroom, and is reported against dev, then acceptance.

## Slice 0 result (2026-12-03)

`tools/cpp-dev/build.sh` builds the corpus; `class_headroom` (`crates/rampage-eval/examples/class_headroom.rs`)
reads the truth from the DWARF twin and scores the stripped one. Reproduce:

```sh
tools/cpp-dev/build.sh target/flywheel/sources OUT target/release/rampage-eval dev   # or acceptance
cargo build --release -p rampage-eval --example class_headroom
target/release/examples/class_headroom --path api OUT.json OUT/NAME.debug.elf:OUT/NAME.elf:OUT/NAME.own.txt ...
```

| | Dev (8 builds) | Acceptance (2 builds) |
| --- | ---: | ---: |
| Positions (parameters typed pointer to a class) | 3,593 | 1,369 |
| Left out: the function takes a float or all-float struct by value | 48 | 188 |
| Classes with positions / with a vptr | 139 / 31 | 73 / 27 |
| raw: recovered as a struct pointer | 0 | 0 |
| api: recovered as a struct pointer | 1,680 (46.8%) | 946 (69.1%) |
| api: unified (carry their class's most common type) | 234 (6.5%) | 205 (15.0%) |
| api: field offsets named: member start / inside a member / outside | 4,224 / 1,330 / 2 | 3,496 / 1,161 / 6 |
| api: members named by some position, of all | 922 / 1,216 (75.8%) | 1,065 / 1,630 (65.3%) |
| api: members each position's type holds, mean share | 22.7% | 30.6% |
| api: pointer members named (field types to win) | 384 | 192 |

Reading. Slices 1 and 2 of parameter types already turn about half the class positions into structure pointers, and
their offsets are right (two of 5,556 on dev name no member). What is missing is all of the class's identity: each
position carries its own structure, so a method sees 23% of its class's members where one shared type would show
76%. `inside` offsets are fields of a member held by value (`XMLNode::_value`, a `StrPair`): a nested structure, not
an error. Raw (Ghidra alone) recovers no structure pointer at all.

How the truth is read, and what that cost (fixed before the numbers above): nested class definitions, lambdas (each
anonymous class keyed by its DIE), bit-fields (`DW_AT_data_bit_offset`), array sizes from subranges, member sizes of
classes defined in another unit, and the hidden return pointer (`DW_CC_pass_by_reference` or wider than 16 bytes),
which the decompiler lists first. Functions with float arguments are left out rather than paired by register class:
the decompiler's storage gives register-space addresses, not names.

Slice 1 targets (dev; acceptance is reported, not tuned on): unified 234 -> 1,200 or more; members each position's
type holds 22.7% -> 50% or more; struct pointers not below 1,680; offsets outside every member stay at most 2.

## Out of scope

MSVC-built code (needs a cl.exe corpus; RTTI and vftables are already read), `__CxxFrameHandler4`, templates beyond
what the corpus holds, multiple and virtual inheritance beyond recognising an adjustor thunk.
