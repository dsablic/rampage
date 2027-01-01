# rampage-decompiler

Embeds Ghidra's decompiler as an in-process library and exposes it to rampage through a small, safe Rust API.
A `Decompiler` is opened once over a program's executable segments and decompiles functions to C on demand.

## Vendored source

`vendor/ghidra/` holds the decompiler's C++ sources, taken from the Ghidra 12.1.4 release
(tag `Ghidra_12.1.4_build`), path `Ghidra/Features/Decompiler/src/decompile/cpp`. They are the decompiler
library set (the Makefile's `LIBDECOMP` sources) without the BFD loader, the Ghidra-process bridge and the
SLEIGH compiler. `src/shim.cc` is rampage's own C ABI over that library.

Vendored integration changes: `loadimage.hh` adds instruction-lookahead, instruction-range validation and
partial-string-read hooks, whose defaults preserve upstream behavior; `sleigh.cc` validates decoded lengths;
`stringmanage.cc` consumes only available string bytes; `sleigh.hh` and `sleigh.cc` expose translation-cache
invalidation without re-registering context variables; `funcdata.cc` resets per-analysis recovery flags.
Type evidence: `coreaction.cc` (`buildLocaltypes`) asks the architecture which type inference starts a value with
(`startingType`, a virtual in `architecture.hh`).
Calls that never return: `flow.cc` (`setupCallindSpecs`) asks the architecture whether a call through a pointer is one
(`neverReturns`, likewise), before it follows the code behind.
Endless loops: `heritage.cc` (`guardEndlessLoops`) keeps the values of globals where a loop that no path leaves starts
over, as Ghidra does at each return; it dropped writes before such a loop. `coreaction.cc` (`ActionVarnodeProps`) does
not put a zero in the place of what these copies hold, which would show as a second write.
Recovery hooks: `coreaction.hh` and `coreaction.cc` let a derived action check a call's arguments (`checkArguments`),
derive them, parameters and results from their trials (`deriveArguments`, `deriveParameters`, `deriveResult`) and settle
a result trial itself (`settleResult`). By default each does what Ghidra's line there did.
Addresses a call is given: `funcdata_varnode.cc` (`storeKeepsArgument`, in `onlyOpUse`) no longer takes a STORE through
an argument register for a use other than the call where the storing instruction also makes the address, or where it
stores a word at exactly the address of a local.
Switch values: `jumptable.cc` (`findSmallestNormal`) keeps a value a guard bounds, not the index of what it was loaded
from, though that has fewer values: the guard may turn some of what is loaded away. A table found in part, as when a
loop enters its switch with a value it knows, is recovered again once the rest of the loop is there, whatever the size
of that part (`matchModel`, `checkForMultistage`; Ghidra does so for one entry only, and mislabels the cases of others).
Given switch cases: `jumptable.cc`/`jumptable.hh` (`JumpBasicOverride`) take the addresses of an override for a whole
table, with repeated entries and entries that are no case, and keep it when the analysis asks for another stage, with a
warning unless the table is known to end there (`setEndKnown`);
`funcdata_block.cc` (`switchOverJumpTables`) drops an override whose jump the flow does not reach.
Stack buffers: `varmap.cc`/`varmap.hh` (`AliasChecker::gatherOffset`, `gatherStep`) take a step back from a pointer for
one below a stack array only as far as its index has not added it; the array's start moved lower in each round of the
analysis otherwise, without end.
Alike variables: `funcdata_varnode.cc` (`buildDynamicSymbol`) names each of more than 8 that one instruction makes in
the same way, as the bytes of a vector, where Ghidra gives up on the function.
Parameter order: `fspec.cc`/`fspec.hh` order two registers for the same parameter (`xmm0` and `rcx` on Windows) by
their place in the specification (`ParamEntry::getPosition`), not in memory, which changed from run to run.
Table entries: `emulateutil.cc` (`getLoadImageValue`) reads only as many bytes as the entry has.
`funcdata.cc` gives a function without a symbol a scope id not yet in use, so that a scratch function's jump tables can
be recovered; `funcdata_block.cc` recovers those only while the scratch function has at most 1,024 p-code operations.
Other vendored sources are unchanged but for small additions that their notices describe.

What needs no patch is done in our own code, by classes that derive from Ghidra's and override its virtual methods.

In `src/shim.cc`, `JumpSleigh` emits the p-code of two kinds of Thumb-1 `bl` as the jump each is: one to a label of its
own function out of `b`'s reach (`far_jumps`), and one to a switch helper of libgcc, `__gnu_thumb1_case_*`
(`switch_helper`), as the table lookup and an indirect jump. Calls and jumps that do not name their function it emits
as direct ones to it where it is given (`call_targets`): those to a stub, and those through a register at a known site.
Everything that reads the callee's code (arguments passed on, results) then works as for any direct call. rampage gives
the PLT stubs of functions the same image exports and MIPS calls through `$t9` that discovery resolved, not those to
imports. `MemArchitecture` names functions `sub_<address>`
(`nameFunction`) and answers what the classes below ask. It names `lr` as the return address of 32-bit ARM, so that
Ghidra turns a jump to it into a return, and its comment database leaves out the warning about that.

`giveSwitchCases` (`src/extensions.hh`) compares the switches Ghidra found after each walk through the flow with those
discovery resolved (`switch_cases`). Where Ghidra has no table or one with other targets, it follows the flow again with
discovery's cases as an override. It does not get to follow such other targets first (`FlowWalk::checkTables`): a table
read past its end leads into other functions, and their tables further on, up to the memory limit.

`src/flow_walk.hh` decides which jumps are calls and which calls do not return, for which `FlowInfo` has no virtual
method, and simplifies stack probes. The translator hands it each instruction's p-code before Ghidra gets it
(`rampage::followFlow` and `StartAnalysis` say for which function; use these, not `Funcdata::followFlow`):

- Tail calls (`callJumpedFunctions`): a direct jump to an entry of which `jumpCallsFunction` says so becomes a CALL and
  a RETURN, a conditional one a branch over them. The walk follows the stack pointer from the entry (`frames`), and a
  jump made while the frame may still be there stays flow into the function's own code. `jumpResult` names where the
  callee leaves its result. An indirect jump that the analysis finds to go to a function (an import through its slot)
  becomes the same: `ResolveCalls` notes it (`resolvedJumps`) and starts the analysis over. The callee's result is not
  the function's where the code speaks against one (`leavesNoResult`): it reads `x8` on AArch64, which passes only the
  address of a structure to return, or another path ends in a library function that returns nothing.
- Tables of functions (`callsFunctions`): a jump through a table whose targets are all such entries, with the frame
  gone, is a call through the table's entry and a RETURN. The walk learns that from the table Ghidra recovers, and
  starts over.
- Calls that do not return (`endsAfterCall`): the path ends at a call, or at the nops behind it, with a literal behind
  it that the function loads or, while the frame is still there, an entry of which `startsSeparateFunction` says that a
  function certainly starts there.
- Loops that probe the stack (`endProbeLoop`): the branch back becomes one subtraction from the stack pointer. The walk
  runs the loop on the known offsets until the branch is not taken, and leaves any loop alone that does more than probe.
  A call that probes (`mov eax, N; call f; sub rsp, rax`) is dropped by the translator, which subtracts N
  (`JumpSleigh::stackProbe`).

C declarations (types, prototypes, globals) are read by `DeclarationParser` in `src/declarations.hh`, not by Ghidra's
`grammar.cc`: it takes a type's name as the name of a member or parameter too, packs structures, gives enumerations the
compiler's `int`, and bounds literals, arrays and sizes. `src/declared_types.hh` has the type factory it fills.
`DeclaredTypes` places fields at given offsets by having Ghidra decode the structure (`defineAggregate`), and
`DeclaredFunction` keeps a function type as declared, before the calling convention lowers it.

`src/reach.hh` names private members of Ghidra's classes through explicit template instantiations (`Reach`), which C++
allows: one that a later Ghidra renames fails the build. With it a second analysis starts from neither the indirect
calls the first one resolved nor the delays it was restarted for, and `src/prototypes.hh` sets and drops what calls of
one function do to registers (`overrideEffects`, `clearEffectOverrides`), tells float argument registers
(`hasFloatRegister`), orders the parameters recovered (`sortCoreBeforeFloat`: core registers, float registers, stack;
for 32-bit ARM, whose conventions in Ghidra list s0-s15 before r0-r3), and reads where a call's recovered arguments were
from the trials Ghidra leaves (`recoveredArguments`).

`src/stack_slots.hh` gives the rules of Darwin's AArch64 convention whose `<goto_stack>` has `align="8"` an action that
takes up whole aligned slots (`GotoStackSlot`). Ghidra does not look at that attribute.

In `src/extensions.hh`, `ExtendedArchitecture` puts these in the place of Ghidra's when it builds its printer, p-code
operations and actions, and refuses to start if an action it replaces is not there as often as expected:

- `Printer` prints comments before and after arguments (`argumentComments`), and names volatile accesses without a
  symbol as the global scope does.
- `CallOperation` types what a call passes in hard-float argument registers as floats, through an undefined parameter
  type only when the callee's prototype was derived (`derivedCalleePrototype`), and keeps unlocked call-result type
  hints during cast inference. `LoadOperation` and `StoreOperation` type the pointer of a vector-width copy as pointing
  at its first unknown byte, not at a register-wide `xunknown1 [16]`.
- `LinkCalls` starts a trial for each argument register a call left out though its callee is known to read it as a
  parameter (`consumedArguments`). `RecoverArguments` accepts for them the caller's own unwritten input and, where the
  callee reads the register on every path, a value the caller also uses elsewhere, but not what an earlier call
  clobbered unless it is that call's result (`isResultRegister`). The shim fills the list after a first pass, from the
  callees' own code, decompiles the function again, and checks the calls of the two against each other (`compareCalls`).
- `RecoverArguments` also bounds how many arguments a variadic call keeps after the fixed ones (`optionalArguments`),
and drops those of an unlocked call on the stack from the first one refused on (`allowsStackArgument`): in the second
pass, one the first did not have and the callee does not read.
- `RecoverResult` keeps a return value the function also stores where callers read it (`callersReadResult`), the result
  of a function it ends with a jump to (`jumpResult`), and, of two return registers that hold one value (`vmov r0,s0` at
  the end), the one it was moved to. It also returns a double as a whole, whose low half only Ghidra takes for the
  result (`joinDouble`); `RecoverCallResults` does the same for the result of a call. `NameRegisters` has a function
  name the register its callers read (`callersResult`) where no instruction does (Ghidra considers no other for a
  result), and the doubles it reads by halves (`readsDoubles`), which keeps them whole.
- `RecoverParameters` finds the function's own parameters, and `RecoverArguments` a call's arguments, as Ghidra does,
  and doubles in float registers too: the hard-float ARM conventions list the registers of their halves only. Both hand
  Ghidra the halves, then join what it accepted. `MarkParameters` marks such a double as a value the program sets, as
  Ghidra marks inputs that may be parameters.
- `startingType` starts type inference from two more things: a value entered with in a hard-float argument register that
  nothing types is a float, and evidence from elsewhere (`setInferenceHint`) counts as the value's own uses do.
  `floatRegisterTyping` is set only when the ELF header declares the hard-float ABI.
- `RecoverArguments` leaves out an argument register that holds only the address a call goes to (`jalr $a1`), which it
  records while the call is still indirect (`callRegisters`), or MIPS's global pointer, unless the callee reads it.
- `FoldTableEntries` reads constants from read-only memory while the targets of an indirect jump are looked for, whether
  or not the C folds them, so that a jump through one known entry of a table is followed. The analysis may start over
  four times (`setMaximumRestarts`), not once, as a switch and a call may each ask for it.
- `FollowGlobalPointer` is a rule of ours that keeps a value known to be MIPS's global pointer on every path (from
  `set_entry_registers`) known after a call that Ghidra takes to change its register. `FollowCalledAddress` does so for
  the address an indirect call goes to, except in a register that returns a value or on the stack.
- `NameRegisters` also cuts the extension of narrow parameters to what a caller guarantees (`extendedArgumentBytes`).
- `FindStringArguments` lets a constant passed as a pointer-sized integer parameter of a derived prototype still be a
  known string's address (`integerPointerArgument`).

### Changing and updating the vendored sources

Change them as little as possible, so that a newer Ghidra brings its fixes and features by itself. Do outside what is
cheap there: override a virtual method, use an existing function, or reach a private member. Do not copy or rewrite a
part of Ghidra to avoid a patch, as its later fixes would not arrive; add a small patch or a one-line hook instead.
Each modified file says so in a line that starts with `// Modified for rampage:`, below its license header. Commit
`8c91a333` holds the sources exactly as in Ghidra's tag `Ghidra_12.1.4_build` (from
`Ghidra/Features/Decompiler/src/decompile/cpp`), so all patches to carry over to a new release are:

```
git diff 8c91a333 -- crates/rampage-decompiler/vendor/ghidra
```

and this lists any modified file whose notice is missing:

```
git diff --name-only 8c91a333 -- crates/rampage-decompiler/vendor/ghidra | xargs grep -L "^// Modified for rampage:"
```

Ghidra is Copyright the National Security Agency, licensed under the Apache License 2.0; `vendor/ghidra/LICENSE`
is that license. rampage's own code uses the workspace's Apache-2.0 license. The root `NOTICE` retains attribution
for vendored components; this crate links the vendored Apache-2.0 sources.

## Memory mappings

`MemoryRegion` maps backed bytes and an explicitly declared zero-fill tail with read/write/execute permissions.
Zero-fill does not allocate its virtual size. Truncated file bytes and sparse capture gaps are unavailable,
not zero-filled. SLEIGH may look ahead beyond a mapping, but every byte of the resulting instruction must be
executable and mapped. Data reads require a complete readable range; strings require a mapped terminator.
`Segment`/`open` remain a convenience for raw readable executable buffers without zero-fill tails.

## Instruction context

Each handle owns its SLEIGH translator so opening another image cannot replace its loader or context. ARM mode
points can be installed with `set_code_modes`; the project layer merges loader ranges with instruction modes
learned by discovery. Every decompilation sets the entry mode explicitly, including ARM rather than Thumb,
and invalidates translation caches. Mixed-mode requests do not depend on which function was requested first.
Equal-valued context points remain barriers between independently decoded code. Context boundaries can be odd
when padding ends a Thumb range; exclusive ends beyond the target address space are not installed as points.
Failed specification initialization keeps translator ownership with Ghidra until initialization succeeds.
Mode points are validated before mutation and passed to the C ABI in batches of at most 4,096, without a
whole-program point-count cutoff. The million-point scale gate runs with
`cargo test -p rampage-decompiler --test integration -- context:: --include-ignored`.

## Compiler specifications and prototypes

The project layer selects Windows specifications for PE, Apple specifications for little-endian ARM64 Mach-O,
macOS specifications for big-endian PowerPC Mach-O, and existing defaults otherwise. A little-endian x86-64 or
ARM64 image whose Go pclntab is go1.18 or later selects `golang`, Go's register ABI; a go1.16 table (go1.16 or
go1.17) and older Go keep the platform default, since go1.16 and earlier pass arguments on the stack.
Go functions on both architectures also get derived prototypes, so values pass between calls: inputs come
from each function's ArgInfo traceback layout, and result counts from the result registers callers read after a
call (including registers passed straight to another call or returned again). A result no caller reads is not
found. Functions that take or return floats, or whose inputs do not fit in registers, keep inferred prototypes;
user signatures replace derived ones. Every derived value is an 8-byte or smaller `xunknown` word, and a
multi-word result is a `go_results_N` struct with fields `r0` to `rN-1`.
Generated result declarations precede analyst types and signatures. A token-equivalent analyst copy is installed
once, including when an earlier analyst declaration depends on it. Arbitrary redefinitions and aliases of these
generated anonymous result types are not supported by this replay guarantee.
`DecompilerOptions` exposes platform/compiler overrides; `Project::set_decompiler_options(None)` restores
format-based selection. The CLI accepts `rampage function decompile IMAGE --at FUNCTION --compiler windows`
(or another advertised compiler ID). Unknown IDs are errors, not silent fallback to the first compiler in a
language definition. Results report the exact selected `language_id`.

Bundled C data organizations explicitly use ILP32 for MIPS32 and PowerPC32 (including Darwin) and LP64 for
SPARC64 and Darwin PowerPC64; these six compiler specifications carry local corrections marked in their XML.
The ARM64 Go specification also carries one: its prototypes pop no stack on return, as `bl` pushes nothing.
Selected C specifications with incompatible pointer/`int`/`long` widths are rejected, including external installs
that still contain the original missing/incorrect widths.

Pointer, `int` and `long` widths come from the selected compiler specification. `Decompiler::c_prototype`
uses those widths for `size_t`, `ssize_t`, `long` and `unsigned long`, and applies `__cdecl` to x86 Windows CRT
functions rather than the specification's default `__stdcall`. The `clangwindows` alias gets identical runtime
handling. Selected POSIX I/O/time declarations also substitute `off_t`, `time_t`, `mode_t` and `pid_t` widths:
Darwin uses 64-bit `off_t` and 16-bit `mode_t`; otherwise they use `long` and 32 bits respectively. `time_t` uses
`long` width and `pid_t` uses 32 bits. These are explicit prototype policies, not universal libc typedef inference:
32-bit Linux unsuffixed I/O uses 32-bit offsets, and 32-bit Darwin uses 32-bit time. Time64/large-file variants
and other library-specific ABI choices need separate evidence. `clock_t` and `pthread_t` are not guessed.
The legacy free `c_prototype` helper remains LP64-only and is not used by the project integration.

These defaults do not establish full ABI parity. Darwin ARM64 selects `apple`, with byte-packed fixed stack
arguments, consecutive integer register allocation, reserved x18 preservation and explicit unnamed-argument
eight-byte stack slots. Bundled Apple rules extend signed/unsigned fixed register inputs smaller than 32 bits
according to their declared integer type only through bit 31 (`NameRegisters`, for every AArch64 `apple` specification);
upper register bits remain unknown. This does not infer missing source types,
change return rules or establish general variadic-call recovery. Other models retain their existing extension rules.
Compiler overrides such as Go or Swift disable automatic C runtime declarations rather than assigning C
signatures to functions using another calling convention.
ARM BE8 selects mixed-endian SLEIGH using loader instruction/data order; compiler-only overrides preserve it.

## Processor specifications

The compiled SLEIGH specifications (`.sla`) and their processor/compiler specs for every supported architecture
are vendored under `specs/` (about 4.5 MB, from the same Ghidra 12.1.4 release) and embedded in the executable.
`sleigh_home` uses `GHIDRA_INSTALL_DIR` when set; otherwise it materializes the embedded files in
`~/.cache/rampage/specs-<content-id>`, verifying bytes and repairing changed files under a cross-process lock.
Relocated executables need neither a build tree nor an external Ghidra installation. A writable HOME cache is
required without an override. s390x has no Ghidra specification and is unsupported.

## Symbols and user types

Runtime prototypes bind by target address, separately from displayed names. Import slots have independent
external function bindings; their contents are not fabricated into resolved pointers. Duplicate low-level slot
registration fails explicitly. Project name changes, undo/redo and refreshed external edits rebuild the cached
engine; anonymous functions named after a runtime function do not gain that runtime signature.
Discovery's listed and inferred noreturn callees are marked by address in both native and worker engines,
including registered import slots. Calls marked `listed` or `inferred` in function graphs have no fall-through;
native SSA treats them as terminal. Conditional calls retain fall-through, resumable traps are not terminal
evidence, and mutual tail-call inference requires a path to an evidenced noreturn call or non-resumable trap.
An unevidenced tail-call cycle remains unknown, not a newly inferred noreturn function.

`set_signature` persists one address-bound declaration; `set_types` persists typedef/struct/union/enum declarations.
`set_global` persists named object declarations on fully mapped, non-executable data ranges. Storage classes and
qualifiers are rejected rather than silently discarded; function-pointer objects remain data. These annotations
are available through API/MCP and participate in shared-log locking, validation and undo/redo. Type removal
is rejected while a signature depends on it. Declarations use sized types, contain no comments/preprocessor
directives, and have decimal array bounds in 1..65536 without leading zeros. Array layouts are at most one MiB;
array parameters require explicit pointers. `rampage type import-debug IMAGE` previews bounded embedded-DWARF
scalar/pointer function signatures; `--apply` merges them without replacing analyst signatures. Aggregate layouts
and external debug files are explicitly skipped with diagnostics. `class_evidence` reports bounded named Itanium
vtable/RTTI candidates and validated code slots without inferring object layouts or applying class types.
Automatic C++ class-layout recovery is not provided.

### Plain-struct layout verification

`Decompiler::inspect_plain_struct(name)` reads a previously parsed, complete flat struct from the selected native
type factory. `assert_plain_struct_layout(expected)` compares its complete layout with an independently supplied
`layout::PlainStructLayout`: struct name/size/alignment, compiler organization, ordered field names/offsets/sizes,
and semantic scalar or scalar-pointer leaf descriptors. Matching display names alone is insufficient.

The bridge accepts only `x86:LE:64:default:gcc`, with measured LP64 widths and primitive alignments, including when
specifications come from an external installation. Limits are 128 fields, 128 bytes per name, 32 KiB cumulative
name/type text, one MiB aggregate size and alignment at most eight bytes. Incomplete types, unions, nested or
recursive aggregates, arrays, bitfields, enums, callbacks, pointer chains and unsupported leaves are refused.
Ordinary mismatches do not modify registered types or prior decompilation results. Inspection exceptions are
contained; failure while storing an error diagnostic poisons the handle and clears results. No padding is
synthesized. Refusal applies to retained native type facts, not syntax already normalized by the C parser.

Inspection measures Ghidra's parsed layout, not a producer's debug layout. Assertions are read-only and ephemeral:
callers must repeat them for every engine/session/compiler-specification rebuild, before dependent prototypes.
This supplies no persistent assertions, debug provenance, DWARF/PDB layout import or general aggregate ABI recovery.
The ordered worker `assert_plain_struct_layout` operation performs the same check, including validation-only requests.
`PlainStructLayout::from_wire(bytes)` preflights raw JSON before Serde can buffer tagged values. A layout/assertion
is limited to 384 KiB encoded data, 64 KiB decoded text including keys/tags, 2,048 nodes and depth 12. Wire strings
and keys are at most 128 decoded bytes, tags 32 bytes, arrays 128 entries and objects 32 keys. These are wire caps
in addition to the semantic limits above. Arbitrary third-party Serde deserializers do not supply this allocation
boundary; use `from_wire` for isolated untrusted JSON.
Layout records require object representation and enum tags require strings; positional Serde alternatives are refused.

The project layer's separate [checked DWARF layout import](../../docs/debug-layout-import.md) persists bounded
assertion-backed declarations and prototypes. Unlike ordinary manual inspection, this path requires the exact
embedded specification manifest and a compatible process-cached context. `verify_bundled_specifications` and
`require_verified_bundled_native_context` expose the respective fresh-worker and native-context checks;
`verify_bundled_plain_struct_counterpart` measures native facts without filling unknown producer evidence.

### Named-type library consistency assertions

`Decompiler::assert_named_types(language_id: &str, organization: DataOrganization, expected: &[NamedType])`
is a separate read-only primitive for nested structs, arrays, unions, enums, self-pointers and declared callbacks.
It checks the live selected language/compiler and pointer/int/long byte widths, then independently calls `get_type`
for every exact root and compares complete metadata. Supply the complete non-core named dependency closure:
native identities terminate recursion at named references, so omitting a child is not a complete assertion.
Stale/conflicting/incomplete/unsupported records fail before success; no parsing, mutation or name creation occurs.
Ordinary failed assertions leave the engine usable. Bitfields remain unsupported by the native parser.

Expected records are consumer measurements that checked-import callers must independently constrain using producer
evidence; their alignments are not producer facts. Success is neither authentication nor producer layout proof.
This does not replace `PlainStructLayout`, checked v1/v2 paths or the exact bundled-context counterpart guards.
`verify_bundled_named_types_counterpart(language_id, organization, expected)` additionally requires the exact
verified bundled native context before and after the assertion, without replacing producer constraints.
The worker's optional `expected_context` manifest SHA-256 pins its embedded bundle before initialization and
selects this guarded counterpart; omission preserves manual assertions, including external specifications.

Preflight precedes native queries, cloning or output allocation: 1..256 roots, 256 fields/dependencies/enum entries/
callback parameters, 256-byte strings, depth 32 and 4096 total identity JSON nodes, and one MiB serialized records.
Native inventory retains its own one-MiB output limit. The worker `assert_named_types` operation uses the same
validation, including validation-only requests, after all library declarations and before dependent annotations.
Raw worker requests receive bounded allocation-free wire preflight before Serde buffering. Direct third-party
Serde decoding is not an allocation-safety guarantee.

## Structured output and limits

Results include semantic tokens and an engine-derived `structure`: typed signature/parameter storage, local
symbols, basic blocks and successor indices, call source/targets and jump-table destinations/partial status.
Storage offsets are qualified by address-space kind and must not be treated as program virtual addresses.
Storage use ranges select Ghidra definition/use points, not value liveness; entry inputs commonly select entry-1.
Single-piece joins may represent floating-point precision extension, not a bytewise copy into the logical type.
The UI pseudocode panel loads in the background and coalesces navigation while a request runs. Semantic tokens
carry byte spans in the rendered C, enabling inline navigation; flow-only records remain spanless.
Native field identifiers are emitted as `field` tokens with exact byte spans and the originating P-code operation
address when available, using Ghidra's field-emission hook rather than scanning the rendered text.
Jump tables include recovered raw case-value bit patterns, with null for absent labels. Engine output is evidence,
not a guarantee of recovered source types or original source structure.

Recovery diagnostics export the engine's warning database, current-pass bad-data/unimplemented flags and counts
of unresolved calls, indirect jumps and partial jump tables. `recovery_status` distinguishes `incomplete`,
`warnings`, `no_reported_issues` and `unavailable`; producing C is not proof of usable recovery, and absence of
reported issues is not proof of correctness. Older result producers without diagnostics remain `unavailable`.
The CLI and pseudocode panel surface issues; corpus reports keep output success and recovery-status counts
separate. Header warnings have no instruction address; body warnings carry their engine instruction address.

Text output is bounded to four MiB and tokens to 262,144; the engine also retains its instruction-flow bound.
`rampage function decompile IMAGE --at FUNCTION --isolated` uses a supervised sibling `rampage-worker`;
`RAMPAGE_WORKER` explicitly selects the executable for sessions (including UI/MCP). `Project::set_decompiler_worker`
enables it programmatically. Sessions select a sibling worker automatically when installed beside the application;
`tools/install.sh` installs the worker and CLI together, optionally with the UI. Direct `Project` construction
remains explicitly opt-in; `Session::open` also selects a sibling worker when present. Worker protocol version 15
carries ordered symbol/type/prototype/global/mode, `no_return`, data-name/region, volatile-range, read-only folding,
callee-inference, pointer-table name, result-register, local-variable, soft-type-hint and layout-assertion operations,
entry register values (MIPS `$t9` and `$gp`) and the Xtensa call0 model; code-mode points are packed into one string, so
a large Raw image stays within the JSON depth and node limits. Mismatched request or response versions are rejected, and
since version 22 a request names the supervisor's build (`rampage-build-stamp`: the version and a hash of the vendored
Ghidra sources, the shim, the bundled specifications and the worker's Rust): a worker built from other sources refuses
it instead of decompiling with its own engine. Install (or rebuild: `cargo build -p rampage-cli -p rampage-worker`) CLI
and worker together. The protocol bounds input/output, drains pipes concurrently, cancels/times out and reaps failed
children without native fallback. Hard wire limits are 128 MiB requests, 16 MiB stdout and 64 KiB stderr. Defaults are
30 seconds and one GiB memory. Linux uses hard AS/DATA limits; macOS samples RSS and can overshoot between samples.
Supervision is supported on 64-bit Linux/macOS and is not an OS sandbox. All native C ABI operations contain C++
exceptions; unexpected partial native failures poison the handle and retain unsafe state until process exit rather
than risking cleanup through corrupt ownership. In-process mode must still be limited to trusted inputs: exception
containment does not prevent native memory-safety bugs. Broader supervisor platform support remains separate work.
