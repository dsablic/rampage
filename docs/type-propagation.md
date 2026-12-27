# Type-propagation reference

`propagate_types` previews bounded cross-call candidates for a selected function; `apply=true` stores accepted
candidates as separate lower-priority hints. It does not rewrite analyst signatures or variable/global types.

Inputs: `at`, optional `apply`, `max_functions` and `max_candidates`. Preview is read-only. Candidate records
identify the source, call site, target storage/parameter/return, proposed type, conflicts and skipped cases.

```json
{
  "path": "tests/data/type-propagation-x64.snapshot.json",
  "at": "0x201170",
  "apply": false,
  "max_functions": 4,
  "max_candidates": 32
}
```

`max_functions` is bounded to 1–32; `max_candidates` to 1–256. Invalid bounds, native retention failures and
unsafe storage mappings return MCP errors without appending hints. A successful preview with no candidates
is not evidence that all requested types were recovered; inspect its skips and limitations.

Explicit analyst annotations take priority. Conflicting sources do not produce an arbitrary winner. Computed
arguments, unsupported ABI mappings and unavailable storage remain unknown rather than becoming guessed
parameter links. Hints bind to a source fingerprint; stale or overridden hints are not silently reused.

Applying hints validates the complete prospective native context and response before appending annotations.
`hint_edits` records each complete old/new function payload, including removals and provenance-only updates.
Preview reports planned edits; `persisted` and the edit counts distinguish durable writes from candidate counts.
An empty `applied` candidate list alone does not imply that no old hints were cleared.
Undo, redo and reopening replay the separate hint state. Target-model import declarations are installed before
analyst signatures, preserving user control over import typing.

Ordinary decompilation may derive an ephemeral bounded context from current explicit inputs. Undoing an applied
hint removes the durable annotation; it does not disable this automatic inference, so the same displayed type
may be derived again. It reads at most seven functions around the one decompiled, 16 KiB of code together; a
larger neighbour (an interpreter loop, say) or one that fails to decompile is left out with a note, which
`propagate_types` does not do. Exact-entry replay uses only its admitted context and does not launch whole-program
propagation. Unsupported multi-hop wrappers remain explicit limitations rather than forced signatures.

Portable `memcpy` uses the selected pointer/size widths. `recv` distinguishes explicit POSIX context from the
Windows socket/length model, and Windows `CreateFileW` uses 16-bit filename elements and the selected x86/x64
calling model. A default compiler or ELF container alone is not a POSIX assertion. Analyst import signatures
remain authoritative; unsupported target/convention combinations are not guessed.

Limits: bounded proven direct-call scalar/pointer evidence, not whole-program type proof, arbitrary alias
analysis, automatic source-layout reconstruction or forced analyst-type replacement.

## Parameter types from a function's own use

Every decompilation also types a recovered parameter from what the function itself does with it, when nothing
stronger exists (no prototype from a symbol, import or library, no analyst type and no hint):

- read or written through at offset 0 only, or indexed as well (`src[0]` and `src + n`, a pointer walked through a
  loop), or only bytes at several offsets: a plain pointer, `xunknownN *` for the one access width or
  `xunknown1 *`;
- read or written at a constant offset beyond the first byte and never indexed: a pointer to a structure built from
  those accesses, named `astruct_<entry>_<register>` (the function's address and the parameter's storage), with
  fields `field_0x<offset>` of the access widths (`xunknownN`);
- called and never dereferenced: `code *`.

The types are inference evidence, never locks: analyst signatures, variable types, stored hints and library
prototypes win, and the types never become propagation sources or annotations. A synthesized structure covers only
the offsets this function touches, so a local that Ghidra unifies with the parameter (a comparison, a copy) shows
accesses past its end as `var[1].field_0x8`. An array read at constant indices (`p[0]`, `p[1]` of an `int *`) is
typed as a structure too: the same accesses cannot tell the two apart. In `a + b` of two variables either may be the
base, so such an add is never evidence that a parameter is a pointer. If Ghidra fails on a function with these types
(a variable-merge conflict), the function is decompiled again without them.

Measured on the parameter-type eval ([plan](plans/2026-11-27-parameter-types.md), slice 1): stripped static builds
of zlib 1.3.1 and Lua 5.4.6 went from 758 to 1,673 of 2,673 declared parameter positions in the right class (28% to
63%), with 13 positions that were right becoming wrong.

## Parameter types from callees

Before a function is decompiled, each direct callee's parameters are locked as the callee's own decompilation
recovers them, with the types its own use gives them (above), leaves first (Ghidra's Decompiler Parameter ID). A
parameter the function passes straight through takes the callee's type, and a wrapper that forwards arguments it
never reads (`f(a, b) { return g(a, b); }`, a tail call too) keeps them. Returns are never locked.

A callee is left unlocked, as Ghidra would leave it, when what it reaches is over 64 functions or holds an indirect
call or jump (a switch table included), a supervisor call or a recursive cycle, and when its own decompilation would
give a misleading prototype:

- it does nothing (a lone `ret`, no parameters recovered): a stub says nothing about what its callers pass;
- it looks variadic (two or more parameters only saved to its stack frame and never read back): its prologue saves
  every argument register for `va_start`, so it seems to take them all;
- it has type hints (stored or automatic): hints reach callers' arguments only through an unlocked prototype;
- it has a float or vector parameter: a callee's float return (`fmod`'s result in `d0`) is not modelled, so a later
  read of that register looks like a parameter;
- its parameters would not keep their registers when laid out again by the calling convention (an AArch64 `x8`
  result pointer read as a parameter).

A call to a callee left unlocked still shows the register arguments Ghidra drops there: a parameter the function only
passes on in place, or a loaded value it also stores. Each one is added when the callee's own code reads the register
before writing it or calling anything, on any path, and its own decompilation keeps it as a parameter; or when it hands
it on, untouched, to a function that does. Where some path has already given the register a value not made from the one
it had, a read of it counts only if no path leaves it unread: the callee may have a local variable there that is not
always set. If the callee does so on every path, the call takes whatever value the register holds for certain; if only
on some, only one the caller itself was given or made for the call. Registers saved whole to the callee's frame may be a
variadic function's unnamed ones, and count as read only where that is ruled out: a later register is read and not
saved, or, on ARM, MIPS and RISC-V, not all later ones are saved. Once every argument register is filled, Ghidra also
takes what lies at the bottom of the caller's frame for arguments. One the first decompilation did not show stays only
where the callee's own decompilation reads that place on the stack as a parameter: on every path, or on some for a value
made for the call or given to the caller on the stack. A register stored there as the caller got it may only be saved,
and a variadic callee reads what not every call passes. The first one refused ends the list. Nothing else about the
callee is assumed, and no argument is taken away or given another value: a call that would lose one keeps what it had
(except a value on the stack left from an earlier call, once that call takes it). The search decompiles the function
again, and its first decompilation is the result if that fails. `/* inferred */` after an argument means that only the
callee's code says it is one: neither the call itself nor a prototype does. `/* r1 left out */` in an argument's place
means that the callee reads a parameter there and the caller's value for it is not known.

An analyst's local edits in a callee (`edit_variable`) stay in its own decompilation: its lock is what it recovers
without them (and without synthesized structures), so an edit never takes arguments away from its callers or reaches
them (`propagate_types` does that). Turned
off with the rest of the parameter evidence (`Project::set_parameter_evidence(false)`).

## Library prototypes from identification

`identify_functions` with `apply` names a matched function and records the library function it matched (the
annotation field `identity`, in the same undoable edit). While the function keeps that name (or `name@2` for a
second match), it takes the library's prototype, as an imported `strlen` does, so its callers' arguments are typed:
a parameter passed to `strlen` is `char *`. Renaming it, or naming a function by hand, gives no prototype: a name the
analyst picks is not a claim about the calling convention. A function an earlier `identify_functions` apply named
(before identities were recorded) gains its identity when identification is applied again. `transfer_annotations`
reports identities as not transferred. Only names the bundled prototype catalog knows (the C
library and Windows APIs) have prototypes; an identified `cJSON_Parse` stays as recovered.

Measured with slice 2 of the [plan](plans/2026-11-27-parameter-types.md) on the zlib and Lua builds: 758 to 2,035
of 2,673 positions in the right class without identification (76%), 2,060 with it; see the plan for the
development and acceptance sets and what broke.

## Shared class types

Each function's own evidence gives a parameter read at constant offsets its own structure, `astruct_<entry>_<register>`,
holding only the fields that function touches, so the methods of one C++ class each see a different, partial type.
`recover_classes` (types group) decompiles every function of up to 1,000 instructions and groups parameters that hold
the same object: a parameter passed unchanged to a direct callee is the callee's parameter too. An argument pairs with
the callee's parameter by the storage the call passes it in, or, when the call's prototype gives none, by its input
slot, and then only when the callee kept as many parameters as the call passes (a callee that dropped an unread
parameter would shift every later one). A callee's parameter joins only when its function reads or writes fields
through it or passes it on, so `free`, `operator delete` or `memset` link nothing. Each group of two or more
parameters with fields becomes one class, named `aclass_<entry>_<register>` after its lowest parameter, as that
parameter's own structure is (`aclass_<entry>_param_<n>` when it has none), whose fields are those its members read or write; where two overlap, the one more
members use wins, then the wider.

With `apply` the classes are written as one undoable batch (annotation field `class_parameters`, each class stored
once with the parameters it types), replacing those of an earlier apply, and decompilation then types each grouped
parameter with its class's structure. That is evidence, as a parameter's own use is: analyst types, hints and
prototypes still win. Applying again with nothing changed writes nothing; `undo` removes the whole batch.

Each function is decompiled within five seconds (`timed_out` counts those that were not; some runtime library
functions keep Ghidra busy for minutes) and without the classes an earlier apply wrote, so a run never feeds on its
predecessor. Through the decompiler worker the functions go in batches of 64, and a batch the worker fails as a whole
(its memory limit, a crash) is split and retried down to single functions.

Virtual methods link through their class's vtable. Where the binary keeps RTTI (Itanium typeinfo, or MSVC complete
object locators), each class's primary vtable is found through it (for Itanium, a word holding the typeinfo's
address after an offset-to-top of zero, followed by slots that are function entries), and the methods it lists all
take the object itself as `this`: their first argument register (`RDI` on x86-64 System V, `RCX` on Windows x64,
`ECX` for 32-bit Windows `__thiscall`, `x0` on AArch64, `r0` on 32-bit ARM and Thumb, `a0` on MIPS and RISC-V,
`r3` on PowerPC) joins one group even when no method calls another. A method whose first parameter is also what it
returns is left out: one returning a class by value takes the return slot's address before `this` on every Itanium
target but AArch64. Classes are told apart by their typeinfo (MSVC: decorated name), so two anonymous-namespace
classes of one name stay apart. Not covered: MinGW PE images (Itanium RTTI in a PE), 64-bit PowerPC ELFv1, whose
vtables point to function descriptors, and slots after one a dynamic linker fills (an inherited imported method). A method several vtables list, inherited rather than overridden, belongs to the base every listing
class derives from; one listed by unrelated classes (`__cxa_pure_virtual`) links nothing. A group holding a class's
methods is named after the class (`tinyxml2::XMLNode`, `rtti` true in the report). Names with template arguments or operators keep the
`aclass_` form, and a name two groups would share goes to the larger. 32-bit x86 Itanium code, whose `this` is on
the stack, gets neither vtable links nor names.

A constructor or destructor that stores a class's vtable in its object's first word (the most derived one, after an
inlined base constructor's store) takes the object as that class's `this` (`constructors` in the report); a function
its vtable lists stays the listing class's, so a destructor storing its base's vtable does not move. Classes stay
apart: a call never joins two classes the RTTI tells apart, so a derived class's constructor or method passing
`this` to its base's links nothing, and each class keeps its own structure. A parameter of no class that several
classes' methods pass `this` to (a base class's non-virtual method) joins the closest class they all are or derive
from, when that class has methods of its own here, and none when they are unrelated or share only a diamond's
top. Under single inheritance (each class one base, taken to be at offset 0) a derived class
takes its bases' pointer fields: a field of the derived class at the same offset and size as one its base declares
a pointer is one too. RTTI is read for base names only, so a virtual base, which is not at offset 0, passes on its
pointer fields as well.

A class's size is the one `operator new` most often allocates for its objects, when a call to scalar `operator new`
(not `new[]`, whose size covers an array) passes the object on to one of the class's methods, or stores the
class's vtable in it (`allocations` in the report); objects of the class itself vote first, so a derived object
passed to its base's constructor does not size the base. Without such a call, or where a field reaches further,
the size is the furthest field's end. The allocator must be named: an import, a symbol, or `identify_functions`
(a static, stripped build's `operator new` is not in the bundled signatures).

Fields are typed from what the functions do with the value they read there (pointer-sized reads only):
- dereferenced, or called: a pointer (`pointer` in the report);
- passed unchanged to a direct callee's parameter that is itself grouped: a pointer to that parameter's class
  (`points_to`), so `this->next` of a list node reads as a `Node *`, and a class may point to itself;
- the object's first word, with a slot read through it and called: the vtable pointer (`vtable`), typed as a
  pointer to code pointers, so a virtual call reads `(*param_1->field_0x0[2])()`. A method that only calls
  through its object's first word gets no structure of its own, so this evidence is taken from every pointer
  parameter, not only from structure fields. A class whose methods its RTTI vtable lists has the vtable pointer
  too, whether or not a method calls through it. A C object whose first member is a table of function pointers
  (`obj->ops->read()`) looks the same and gets one too.

A value passed to an ungrouped callee says nothing about its type (it may be an integer), so it types no field.

The decompilation result's `pointee_fields` show both sides (and `pointee_size` the structure's size): each field's declared type (`pointer`, `vtable`,
`points_to`) and, under `use`, this function's own evidence (`pointer`, `vtable`, and `passed`: the callees'
parameters the value goes to); a parameter's `vtable` flag is the evidence for its first word.

Measured with slices 1 and 2 of the [plan](plans/2026-12-03-cpp-class-layout.md) on tinyxml2 and jsoncpp (x86-64
and AArch64, O0 and O2): of 3,593 parameters that hold a class, 1,600 share their class's most common type (234
before; 1,257 from calls alone), 2,733 point to a structure (1,680), and the members a parameter's type holds rose
from 23% to 52% of its class's on average. 495 parameters' types carry fields outside their class, nearly all past
its end: base classes grouped with derived ones, and a first member grouped with the object that holds it, whose
pointers are the same value. With field types, 2,633 of the 4,820 pointer members those types hold are declared
pointers (387 members that are not pointers are too), but only 13 of 3,298 point to their member's class; the
vtable pointer is declared at 702 of 1,550 parameters whose class has one, and at none whose class has none. With
constructors, classes kept apart and sizes from `operator new` (naming the allocator from the debug build, as an
import would): 1,609 share their class's type, the members a parameter's type holds are 53% of its class's, the type fields
outside their class fall from 3,674 to 2,697, the vtable pointer is declared at 772 positions (702), 2,456 of the 4,676 pointer members held are declared
pointers (2,633 of 4,820), and 1,104 of 2,732
structure types have the class's exact size (1,079 from the furthest field alone; these libraries allocate most
objects from their own pools, so `operator new` sized a class 8 times). On Box2D O2, never tuned on: 435 of 1,369
share their class's type (399), type fields outside their class fall from 247 to 138. See the plan for the targets and
what is left.
