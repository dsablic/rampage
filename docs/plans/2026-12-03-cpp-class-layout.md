# C++ class layout from stripped code

Status: queue item 6 after parameter types ([plan](2026-11-27-parameter-types.md)). Slice 0 (the measurement)
done 2026-12-03 at 1.21.0; slice 1 (one type per class), slice 2 (vtable links, RTTI names) and field types done
2026-12-04; class size, constructors and classes kept apart done 2026-12-05.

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
1. **One type per class.** Decided 2026-12-03: an explicit apply, as `identify_functions` does (an action in an
   existing tool group, not a new core tool). It analyses the whole binary once, writes the class groups as one
   undoable annotation batch, and decompilation then types each grouped parameter with its class's shared
   structure, as evidence (unlocked). Plain decompiles get no added latency, and the output does not depend on the
   order in which functions were decompiled. The eval scores it as `--path classes`. Positions linked by evidence
   share one synthesized structure: methods in one vtable (their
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

## Slice 1 result (2026-12-04)

`recover_classes` (types group) with `apply`, scored by `class_headroom --path classes` (the classes path decompiles
through the worker, as the MCP server does):

| dev (8 builds) | api | classes | target |
|---|---|---|---|
| unified | 234 | 1,257 | 1,200 or more: met |
| struct pointers | 1,680 | 2,533 | not below 1,680: met |
| offsets the C names outside every member | 2 | 2 | at most 2: met |
| members the position's type holds (mean) | 22.6% | 44.6% | 50% or more: missed |
| type fields outside every member | 4 | 2,191 (327 positions) | (new) |

Acceptance (Box2D 2.4.1 O2, x86-64 and AArch64; reported, not tuned on): unified 205 -> 251 of 1,369, struct
pointers 946 -> 966, members the type holds 34.3% -> 37.4%, offsets the C names outside every member 6 -> 6, type
fields outside 13 -> 247. Little gain: at O2 Box2D's methods are mostly inlined or take their objects by value
(`b2Vec2`), so few objects pass unchanged through direct calls; grouping by calls alone does not carry over to such
code, which is what slice 2's vtable links and RTTI are for.

The members metric first counted the offsets each function's C names, which a shared type cannot change (22.7% ->
26.3%); it now also counts the fields of the parameter's type (`type_mean_share_per_position`), what the target meant.
The grouping's ceiling was the slice 0 simulation, 45.8%: the remaining members are those no direct call links,
which vtables (slice 2) would. Of the 2,191 outside fields, 2,127 lie past the class's end: base classes grouped with
their derived classes (`XMLNode` with `XMLElement` and `XMLDocument`) and a first member with its holder
(`Json::PathArgument` with its `std::string`, the same pointer); 64 fall inside a class. Telling those apart needs
what links them to be typed: a vtable or allocation size per class.

Cost and what changed to get there:
- Each function is decompiled within five seconds (a patched `Action::perform` checks a per-thread deadline);
  libc++'s `std::__init_pat` alone ran for more than 30 seconds. 0 to 40 functions per build fail, mostly AArch64
  timeouts; functions over 1,000 instructions (runtime library code on this corpus) are skipped.
- One worker request per function cost more than the decompilations (each request carries the whole image), so the
  worker takes batches; one failing as a whole is split and retried. A batch build of tinyxml2 O2 takes about 90 s.
- Stored once per class, not per function: per-function copies of each layout passed the annotation log's 2 MiB
  line and 8 MiB cache bounds on jsoncpp O0.
- The fresh-context review found the deadline disarmed by nested context decompilations, a timeout cached as an
  underivable callee, an unusable engine failing every later function, and helper callees (`free`, `operator
  delete`) merging every class; each was fixed before these numbers.

## Slice 2 result (2026-12-04): vtable links and RTTI names

`recover_classes` finds each class's primary vtable through its RTTI (Itanium: a word holding the typeinfo address
after a zero offset-to-top, then slots that are function entries; PE: the MSVC vftables at offset 0) and joins the
`this` (first argument register) of every method it lists; a method several vtables list belongs to the base they
all derive from. A group holding a class's methods takes the class's name. Same corpus and path as slice 1:

| | slice 1 | slice 2 |
|---|---:|---:|
| dev: unified | 1,257 | 1,600 of 3,593 |
| dev: struct pointers | 2,533 | 2,733 |
| dev: members the position's type holds (mean) | 44.6% | 51.8% (slice 1's 50% target now met) |
| dev: offsets the C names outside every member | 2 | 2 |
| dev: positions whose type has fields outside the class | 327 | 495 (3,527 of 3,674 fields past the end) |
| acceptance: unified | 251 | 399 of 1,369 |
| acceptance: struct pointers | 966 | 995 |
| acceptance: members the type holds | 37.4% | 43.5% |
| acceptance: type fields outside every member | 247 | 247 |

Each build has 120 to 240 primary vtables (most are libc++'s), 300 to 730 methods linked, and 10 to 29 classes named
from RTTI; libc++'s template classes keep `aclass_` names. The new outside fields are nearly all `tinyxml2::XMLNode`
(239 positions): its methods now join the group that calls already merged with `XMLElement` and `XMLDocument`, so
more base positions carry derived fields. Separating a hierarchy needs each class's size (slice 3).

The fresh-context review found a by-value return slot taken as `this` (it precedes `this` on every Itanium target
but AArch64), Thumb vtable slots never matching (bit 0), and same-named anonymous-namespace classes merged; all
fixed before the numbers above. Skipping methods that return their first parameter also drops those returning
`*this` (1,628 -> 1,600 unified on dev): kept, as the conservative choice.

Next (on demand): field types (pointer members, vptr), then the class size from `operator new` (slices 2 and 3 of
the original list).

## Field types result (2026-12-04)

Each decompilation reports what a function does with the pointer-sized values it reads from its object's fields
(`pointee_fields[].use`): dereferenced or called, passed to a direct callee's parameter, or the first word with a
slot read through it and called. `recover_classes` merges that per class: a field is a pointer when some method
dereferences or calls its value, a pointer to class B when its value is passed to a parameter in B's group, and the
vtable pointer (`code **`) at offset 0 when a method calls through it or the group holds RTTI virtual methods. The
decompiler builds the pointed-to class's structure too (`this->next` of a list node reads `Node *`). Same corpus and
path; the scores count members at their start in the position's own type:

| | dev | acceptance (Box2D O2) |
|---|---:|---:|
| unified (slice 2) | 1,600 of 3,593 (1,600) | 399 of 1,369 (399) |
| pointer members the type holds, declared pointers | 2,633 of 4,820 | 527 of 1,185 |
| ... declared pointers to the member's class | 13 of 3,298 | 0 of 1,119 |
| non-pointer members declared pointers | 387 | 6 |
| positions of classes with a vptr that declare it | 702 of 1,550 | 187 of 516 |
| vptr declared where the class has none | 0 | 0 |

Pointers to a class are rare: the rule needs a field's value passed unchanged to a grouped parameter, and most code
reads through it in place (`this->child->size`), or calls a virtual method on it, whose target is unknown. The 387
dev non-pointer members are not yet broken down; a member that is itself a structure starting with a pointer (a
`std::string`'s data pointer) scores here. The review found that a value passed to any decompiled callee, a group of
one included, typed the field (454 -> 387 once fixed), and that an incomplete structure of the class's name (a type
library's forward declaration) would be filled; both fixed before the numbers above. The run took no longer than
slice 2's (7,487 s against 8,262 s, 163 timeouts against 162).

Next (on demand): the class size from `operator new`; pointer-to-class evidence from reads through the value. (Done
2026-12-05, below: size alone does not separate base classes from derived ones; keeping RTTI classes apart does.)

## Class size result (2026-12-05)

Each decompilation reports, for a call that returns a pointer and takes a constant size, the object it returns
(`calls[].object`: the size, the callees' parameters it is passed to, the vtable addresses stored in its first
word), and for each pointer parameter the vtable addresses stored in its first word (`first_word`); a structure
parameter's `pointee_size`. `recover_classes`:

- joins a constructor or destructor to the class whose vtable it stores (the most derived one stored), unless a
  vtable lists the function for another class (a destructor storing its base's vtable);
- sizes a class by the scalar `operator new` (`_Znwm`, `??2@`, or demangled) that most often allocates its objects,
  own-class objects voting first, never below the furthest field; `new[]` and callees that neither read fields nor
  are a class's (`memset`) do not vote;
- keeps classes apart: a call never joins two RTTI classes, a group of no class several classes reach goes to the
  closest class they all are or derive from (none when unrelated), and under single inheritance a derived class
  takes its bases' pointer fields at the same offsets.

The eval names `operator new` from the debug build's symbols before recovering (a static, stripped build has no name
for it and the bundled signatures do not match the C++ runtime; a dynamic build imports it by name), and scores
each structure type's size against the class's `sizeof`:

| | dev | acceptance (Box2D O2) |
|---|---:|---:|
| unified (field types) | 1,609 of 3,593 (1,600) | 435 of 1,369 (399) |
| members the type holds | 52.6% (51.8%) | 44.7% (43.5%) |
| type fields outside the class | 2,697 (3,674) | 138 (247) |
| pointer members held, declared pointers | 2,456 of 4,676 (2,633 of 4,820) | 594 of 1,198 (527 of 1,185) |
| non-pointer members declared pointers | 399 (387) | 6 (6) |
| vptr declared | 772 of 1,550 (702) | 231 of 516 (187) |
| structure size exact / smaller / larger | 1,104 / 1,304 / 324 of 2,732 | 395 / 522 / 33 of 950 |
| ... from the furthest field alone | 1,079 / 1,329 / 324 | 395 / 522 / 33 |
| constructors joined, allocations sizing a class | 484, 8 | 49, 0 |

Size does little here: tinyxml2 allocates its nodes from its own pools and Box2D from a block allocator, so
`operator new` sized a class 8 times, all in jsoncpp. What moved the numbers is the constructor link and keeping
classes apart. A first try joined constructors without keeping classes apart: a derived constructor calling its base's
merged the two classes, and Box2D's type fields outside their class rose from 247 to 2,994 (RTTI-named classes on
x86-64 from 29 to 13). Keeping RTTI classes apart fixed that but sent a base's non-virtual helpers to whichever
derived class reached them first (dev declared pointers 2,633 -> 1,727); the closest-common-base rule and single
inheritance pointer fields brought them back to 2,456. Most structure types are still smaller than the class: a
class's fields no method touches at a constant offset stay unknown. The run took 6,025 s on dev (7,487 s), 197
timeouts (198). The review then found that a helper reached by classes whose closest common base has no methods
of its own went to a further base (whose layout would take the helper's fields); it now stays apart. That fix came
after the numbers above.

Next (on demand): sizes from other evidence (a custom allocator's size argument, `memset`/`memcpy` of the whole
object, an array stride), pointer-to-class evidence from reads through the value.

## Out of scope

MSVC-built code (needs a cl.exe corpus; RTTI and vftables are already read), `__CxxFrameHandler4`, templates beyond
what the corpus holds, multiple and virtual inheritance beyond recognising an adjustor thunk.
